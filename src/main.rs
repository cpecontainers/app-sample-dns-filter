//! A DNS filter for the home, run on its gateway.
//!
//! The home's devices are given the app's address as their DNS server.
//! Each query is refused or passed to the upstream resolver. What is
//! refused is a policy a Controller writes over USP into the app's own
//! object, `Device.X_CPECONTAINERS-IO_DNSFilter.`, served through the
//! gateway's USP Broker: lists of domains, and rules saying which list is
//! blocked for which device and when. The Controller reads the counters
//! there and subscribes to `Blocked!` to be told of each refusal.
//!
//! DNS over HTTPS would take a device's lookups past all of that, so the
//! app refuses the names of the well-known DoH resolvers and, when told
//! which firewall chain to use, keeps rules in the gateway's own
//! TR-181 firewall that drop traffic to their addresses. That half talks
//! to the gateway's data model as a USP client, the same way on every
//! firmware.

mod dns;
mod doh;
mod gateway;
mod policy;
mod schema;
mod server;

use schema::{CLIENTS, ROOT};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use usp::tree::Tree;

const CLIENT_ENDPOINT: &str = "os::dns-filter-client";
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH: Duration = Duration::from_secs(30);
const FIREWALL_REFRESH: Duration = Duration::from_secs(300);

type Emit = Box<dyn Fn(&[(&str, String)]) + Send + Sync>;

pub struct Ctx {
    tree: Arc<Mutex<Tree>>,
    policy: Mutex<(u64, Arc<policy::Policy>)>,
    hosts: Mutex<HashMap<IpAddr, String>>,
    offset: AtomicI64,
    upstream: Mutex<SocketAddr>,
    clients: Mutex<HashMap<IpAddr, String>>,
    emit: Emit,
    pub in_flight: AtomicUsize,
}

impl Ctx {
    pub fn upstream(&self) -> SocketAddr {
        *self.upstream.lock().unwrap()
    }

    fn current(&self) -> Arc<policy::Policy> {
        let t = self.tree.lock().unwrap();
        let mut p = self.policy.lock().unwrap();
        if p.0 != t.generation() {
            *p = (t.generation(), Arc::new(policy::Policy::read(&t)));
        }
        p.1.clone()
    }

    fn bump(t: &mut Tree, object: &str, name: &'static str) {
        let n: u64 = t.value(object, name).parse().unwrap_or(0);
        t.set(object, name, (n + 1).to_string());
    }

    pub fn count(&self, name: &'static str) {
        Ctx::bump(&mut self.tree.lock().unwrap(), ROOT, name);
    }

    /// Why the query for `name` from `client` is refused, if it is,
    /// counting it either way and reporting a refusal.
    pub fn decide(&self, client: IpAddr, name: &str, tagged: Option<&str>) -> Option<String> {
        let (client, mac) = {
            let hosts = self.hosts.lock().unwrap();
            match tagged {
                // The device's own address, when the gateway's host table
                // knows the MAC; else the forwarder's.
                Some(m) => {
                    let ip = hosts.iter().find(|(_, v)| v.as_str() == m).map(|(k, _)| *k);
                    (ip.unwrap_or(client), Some(m.to_string()))
                }
                None => (client, hosts.get(&client).cloned()),
            }
        };
        let now = gateway::week_minute(gateway::now(), self.offset.load(Ordering::Relaxed));
        let reason = self.current().decide(name, mac.as_deref(), now);
        let row = self.client_row(client, mac.as_deref());
        {
            let mut t = self.tree.lock().unwrap();
            Ctx::bump(&mut t, ROOT, "Queries");
            if let Some(r) = &row {
                Ctx::bump(&mut t, r, "Queries");
            }
            if reason.is_some() {
                Ctx::bump(&mut t, ROOT, "Blocked");
                if let Some(r) = &row {
                    Ctx::bump(&mut t, r, "Blocked");
                }
            }
        }
        if let Some(why) = &reason {
            let mac = mac.unwrap_or_default();
            println!(
                r#"{{"app":"dns-filter","blocked":"{name}","client":"{client}","mac":"{mac}","reason":"{why}"}}"#
            );
            (self.emit)(&[
                ("Name", name.to_string()),
                ("Client", client.to_string()),
                ("MACAddress", mac),
                ("Reason", why.clone()),
            ]);
        }
        reason
    }

    /// The Client row for an address, made the first time it asks.
    fn client_row(&self, client: IpAddr, mac: Option<&str>) -> Option<String> {
        let mut rows = self.clients.lock().unwrap();
        if let Some(r) = rows.get(&client) {
            return Some(r.clone());
        }
        if rows.len() >= schema::MAX_ROWS {
            return None;
        }
        let ip = client.to_string();
        let row = self.tree.lock().unwrap().add(
            CLIENTS,
            &[("IPAddress", &ip), ("MACAddress", mac.unwrap_or(""))],
        )?;
        rows.insert(client, row.clone());
        Some(row)
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn parse_addr(s: &str) -> Option<SocketAddr> {
    s.parse()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
}

/// The resolver to pass queries to: the one written to the app, else the
/// one the container was given, else the gateway it routes through. A
/// loopback resolver is skipped: in the app's own namespace that is the
/// app.
fn upstream(written: &str) -> Option<SocketAddr> {
    if let Some(a) = parse_addr(written) {
        return Some(a);
    }
    if let Some(a) = env("DNS_FILTER_UPSTREAM").and_then(|s| parse_addr(&s)) {
        return Some(a);
    }
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let from_resolv = resolv
        .lines()
        .filter_map(|l| l.strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse::<IpAddr>().ok())
        .find(|a| !a.is_loopback());
    if let Some(ip) = from_resolv {
        return Some(SocketAddr::new(ip, 53));
    }
    // /proc/net/route: the default route's gateway, little-endian hex.
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    route.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.get(1) != Some(&"00000000") {
            return None;
        }
        let g = u32::from_str_radix(f.get(2)?, 16).ok()?;
        Some(SocketAddr::new(IpAddr::from(g.to_le_bytes()), 53))
    })
}

/// The firewall rules wanted now: the chain and source interface, when
/// DoH blocking is on and both are written.
fn firewall_target(t: &Tree) -> Option<(String, String)> {
    let on = matches!(t.value(ROOT, "BlockDoH"), "true" | "1");
    let chain = t.value(ROOT, "FirewallChain");
    let source = t.value(ROOT, "FirewallSourceInterface");
    (on && !chain.is_empty() && !source.is_empty()).then(|| (chain.to_string(), source.to_string()))
}

/// Brings the gateway's firewall to `want`, removing the app's rules
/// from a chain it no longer uses. Returns the status to publish.
fn apply_firewall(
    g: &mut usp::client::Client,
    applied: &Option<(String, String)>,
    want: &Option<(String, String)>,
) -> (String, usize) {
    if let Some((old, _)) = applied {
        if want.as_ref().map(|w| &w.0) != Some(old) {
            for e in gateway::clear(g, old).errors {
                eprintln!("dns-filter: firewall: {e}");
            }
        }
    }
    let Some((chain, source)) = want else {
        return ("Disabled".to_string(), 0);
    };
    let out = gateway::reconcile(g, chain, source, &gateway::wanted_rules());
    for e in &out.errors {
        eprintln!("dns-filter: firewall: {e}");
    }
    let status = match out.errors.first() {
        None => "Applied".to_string(),
        Some(e) => format!("Error: {e}"),
    };
    (status, out.rules)
}

/// What the app keeps in step with the gateway, every REFRESH: the
/// home's devices, the local clock, the upstream, and its firewall rules.
fn gateway_loop(ctx: Arc<Ctx>, socket: Option<String>) {
    let mut applied: Option<(String, String)> = None;
    let mut last_firewall: Option<Instant> = None;
    loop {
        let (written_upstream, want) = {
            let t = ctx.tree.lock().unwrap();
            (t.value(ROOT, "Upstream").to_string(), firewall_target(&t))
        };
        if let Some(u) = upstream(&written_upstream) {
            *ctx.upstream.lock().unwrap() = u;
            ctx.tree
                .lock()
                .unwrap()
                .set(ROOT, "ActiveUpstream", u.to_string());
        }
        let mut hosts = gateway::arp();
        match usp::client::Client::connect(socket.as_deref(), CLIENT_ENDPOINT, GATEWAY_TIMEOUT) {
            Ok(mut g) => {
                match gateway::hosts(&mut g) {
                    Ok(h) => hosts.extend(h),
                    Err(e) => eprintln!("dns-filter: Device.Hosts: {e}"),
                }
                let local = gateway::Gateway::get(&mut g, &["Device.Time.CurrentLocalTime"]);
                if let Some(o) = local
                    .ok()
                    .and_then(|p| gateway::local_offset(&p.first()?.1, gateway::now()))
                {
                    ctx.offset.store(o, Ordering::Relaxed);
                    ctx.tree
                        .lock()
                        .unwrap()
                        .set(ROOT, "LocalTimeOffset", o.to_string());
                }
                let due = last_firewall.is_none_or(|t| t.elapsed() >= FIREWALL_REFRESH);
                if want != applied || due {
                    let (status, rules) = apply_firewall(&mut g, &applied, &want);
                    let mut t = ctx.tree.lock().unwrap();
                    t.set(ROOT, "FirewallStatus", status);
                    t.set(ROOT, "FirewallRules", rules.to_string());
                    applied = want;
                    last_firewall = Some(Instant::now());
                }
            }
            Err(e) => eprintln!("dns-filter: the gateway's data model cannot be reached: {e}"),
        }
        *ctx.hosts.lock().unwrap() = hosts;
        std::thread::sleep(REFRESH);
    }
}

fn main() {
    let listen = env("DNS_FILTER_LISTEN").unwrap_or_else(|| "0.0.0.0:53".to_string());
    let Ok(listen) = listen.parse::<SocketAddr>() else {
        eprintln!("dns-filter: DNS_FILTER_LISTEN is an address and port");
        std::process::exit(2);
    };
    let (udp, tcp) = match (UdpSocket::bind(listen), TcpListener::bind(listen)) {
        (Ok(u), Ok(t)) => (u, t),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("dns-filter: cannot listen on {listen}: {e}");
            std::process::exit(1);
        }
    };

    let tree = Arc::new(Mutex::new(Tree::new(schema::SCHEMA).rules(schema::rules)));
    let service = usp::service::start_tree(
        "os::dns-filter",
        ROOT,
        "urn:cpecontainers-io:dns-filter-1-0-0",
        tree.clone(),
        env("DNS_FILTER_SERVICE_SOCKET"),
    );
    let emit: Emit = Box::new(move |args| service.event_at(ROOT, "Blocked!", args));
    let first = upstream("").unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5353)));
    let ctx = Arc::new(Ctx {
        tree,
        policy: Mutex::new((u64::MAX, Arc::new(policy::Policy::default()))),
        hosts: Mutex::new(HashMap::new()),
        offset: AtomicI64::new(0),
        upstream: Mutex::new(first),
        clients: Mutex::new(HashMap::new()),
        emit,
        in_flight: AtomicUsize::new(0),
    });
    eprintln!("dns-filter: listening on {listen}, upstream {first}");

    let socket = env("DNS_FILTER_CLIENT_SOCKET");
    let g = ctx.clone();
    std::thread::spawn(move || gateway_loop(g, socket));
    let c = ctx.clone();
    std::thread::spawn(move || server::tcp(c, tcp));
    server::udp(ctx, udp);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Ctx {
        let mut t = Tree::new(schema::SCHEMA).rules(schema::rules);
        t.add(
            schema::LISTS,
            &[("Alias", "games"), ("Domains", "game.example")],
        );
        t.add(schema::RULES, &[("List", "games")]);
        Ctx {
            tree: Arc::new(Mutex::new(t)),
            policy: Mutex::new((u64::MAX, Arc::new(policy::Policy::default()))),
            hosts: Mutex::new(HashMap::new()),
            offset: AtomicI64::new(0),
            upstream: Mutex::new("127.0.0.1:53".parse().unwrap()),
            clients: Mutex::new(HashMap::new()),
            emit: Box::new(|_| {}),
            in_flight: AtomicUsize::new(0),
        }
    }

    #[test]
    fn a_blocked_name_is_refused_counted_and_not_forwarded() {
        let c = ctx();
        let client: IpAddr = "192.168.1.20".parse().unwrap();
        let q = dns::query(1, "play.game.example");
        let a = server::answer(&c, client, &q, |_| panic!("forwarded")).unwrap();
        assert_eq!(a[3] & 0x0f, 3);
        let t = c.tree.lock().unwrap();
        assert_eq!(t.value(ROOT, "Blocked"), "1");
        assert_eq!(t.value(&t.rows(CLIENTS)[0], "Blocked"), "1");
    }

    #[test]
    fn an_allowed_name_gets_the_upstream_answer_or_servfail() {
        let c = ctx();
        let client: IpAddr = "192.168.1.20".parse().unwrap();
        let q = dns::query(2, "example.com");
        let a = server::answer(&c, client, &q, |q| Some(q.to_vec())).unwrap();
        assert_eq!(a, q);
        let a = server::answer(&c, client, &q, |_| None).unwrap();
        assert_eq!(a[3] & 0x0f, 2);
        assert_eq!(c.tree.lock().unwrap().value(ROOT, "Failed"), "1");
    }

    #[test]
    fn the_upstream_written_to_the_app_comes_first() {
        assert_eq!(
            upstream("192.0.2.53"),
            Some("192.0.2.53:53".parse().unwrap())
        );
        assert_eq!(
            upstream("192.0.2.53:5353"),
            Some("192.0.2.53:5353".parse().unwrap())
        );
    }
}
