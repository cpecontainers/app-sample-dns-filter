//! What the app reads from and writes to the gateway's own data model,
//! through its USP Broker: the home's devices, the local clock, and the
//! rules it keeps in the gateway's firewall.
//!
//! The firewall rules are standard TR-181 (`Device.Firewall.Chain.{i}.
//! Rule.{i}.`) where the firmware has it. RDK-B has no TR-181 chains;
//! its firewall builds rules from its parental control tables instead,
//! so there the same rules are written as rows of those.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Every rule this app makes has an alias starting with this.
const OWN: &str = "cpec-dns-";

/// The gateway's data model, as much of it as the app uses. The USP
/// client is one; the tests have another.
///
/// Writes go in batches: a gateway applies each USP message as one
/// change, and some rebuild their whole firewall for it (seconds on the
/// iopsys stack), so a rule a message would make a big list slow to
/// apply.
pub trait Gateway {
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String>;
    /// Adds rows in one message, each on its own, and returns each
    /// row's path or why the gateway refused it, in order.
    fn add_each(
        &mut self,
        rows: &[(&str, &[(&str, &str)])],
    ) -> Result<Vec<Result<String, String>>, String>;
    /// Adds rows in one message, all or none. `Refused` when the gateway
    /// answered no; any other failure leaves the outcome unknown.
    fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, WriteError>;
    /// Deletes rows in one message.
    fn delete_all(&mut self, rows: &[&str]) -> Result<(), String>;
    /// Sets parameters of objects in one message, all or none.
    fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String>;
}

impl Gateway for usp::client::Client {
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
        let found = usp::client::Client::get(self, paths).map_err(|e| e.to_string())?;
        if let Some((code, message)) = found.iter().find_map(|f| f.error.clone()) {
            return Err(format!("USP error {code}: {message}"));
        }
        Ok(found.into_iter().flat_map(|f| f.params).collect())
    }

    fn add_each(
        &mut self,
        rows: &[(&str, &[(&str, &str)])],
    ) -> Result<Vec<Result<String, String>>, String> {
        Ok(usp::client::Client::add_each(self, rows)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.map_err(|e| e.to_string()))
            .collect())
    }

    fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, WriteError> {
        usp::client::Client::add_all(self, rows).map_err(|e| match e {
            usp::client::Error::Usp { .. } => WriteError::Refused,
            _ => WriteError::Unanswered(e.to_string()),
        })
    }

    fn delete_all(&mut self, rows: &[&str]) -> Result<(), String> {
        usp::client::Client::delete(self, rows)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String> {
        usp::client::Client::set_all(self, objects).map_err(|e| e.to_string())
    }
}

/// Why a write did not go through.
#[derive(Debug)]
pub enum WriteError {
    /// The gateway answered and refused it.
    Refused,
    /// No answer, or an unreadable one: the gateway may still apply it,
    /// so it is not sent again until the next pass reads what is there.
    Unanswered(String),
}

/// The home's devices by address, from `Device.Hosts.Host.{i}.`.
pub fn hosts(g: &mut impl Gateway) -> Result<HashMap<IpAddr, String>, String> {
    let params = g.get(&[
        "Device.Hosts.Host.*.IPAddress",
        "Device.Hosts.Host.*.PhysAddress",
    ])?;
    let mut by_row: HashMap<&str, (Option<IpAddr>, Option<String>)> = HashMap::new();
    for (path, value) in &params {
        if let Some(row) = path.strip_suffix("IPAddress") {
            by_row.entry(row).or_default().0 = value.parse().ok();
        } else if let Some(row) = path.strip_suffix("PhysAddress") {
            by_row.entry(row).or_default().1 = Some(value.to_ascii_lowercase());
        }
    }
    Ok(by_row
        .into_values()
        .filter_map(|(ip, mac)| Some((ip?, mac?)))
        .collect())
}

/// The neighbours this container has heard from, for a gateway that
/// does not serve its host table.
pub fn arp() -> HashMap<IpAddr, String> {
    std::fs::read_to_string("/proc/net/arp")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let mac = f.get(3)?;
            (*mac != "00:00:00:00:00:00").then(|| Some((f[0].parse().ok()?, mac.to_string())))?
        })
        .collect()
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Minutes the gateway's local time is ahead of UTC, from its
/// `Device.Time.CurrentLocalTime`, to the nearest quarter hour. The
/// wall clock part is compared with UTC now, so it works whether or not
/// the firmware writes an offset.
pub fn local_offset(current_local_time: &str, now: i64) -> Option<i64> {
    let s = current_local_time.get(..19)?;
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let secs = days_from_civil(n(0..4)?, n(5..7)?, n(8..10)?) * 86400
        + n(11..13)? * 3600
        + n(14..16)? * 60
        + n(17..19)?;
    let minutes = (secs - now) as f64 / 60.0;
    let rounded = (minutes / 15.0).round() as i64 * 15;
    (rounded.abs() <= 14 * 60).then_some(rounded)
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Local time as minutes since Monday 00:00.
pub fn week_minute(now: i64, offset_minutes: i64) -> u32 {
    let local_min = now.div_euclid(60) + offset_minutes;
    // 1970-01-01 was a Thursday: three days after a Monday.
    ((local_min + 3 * 1440).rem_euclid(7 * 1440)) as u32
}

/// One rule the app wants in the gateway's firewall.
#[derive(Debug, Clone, PartialEq)]
pub struct FwRule {
    pub alias: String,
    pub description: String,
    pub dest_ip: String,
    pub ip_version: &'static str,
    pub protocol: &'static str,
    pub dest_port: &'static str,
}

/// The rules for blocking DNS over HTTPS and TLS past the filter: every
/// listed resolver address, and DNS over TLS to anywhere.
pub fn wanted_rules() -> Vec<FwRule> {
    let mut rules: Vec<FwRule> = crate::doh::RESOLVER_ADDRESSES
        .iter()
        .map(|a| FwRule {
            alias: format!("{OWN}{}", a.replace([':', '.'], "-")),
            description: format!("dns-filter: public resolver {a}"),
            dest_ip: a.to_string(),
            ip_version: if a.contains(':') { "6" } else { "4" },
            protocol: "-1",
            dest_port: "-1",
        })
        .collect();
    // One rule for both IP versions: one row fewer to write.
    rules.push(FwRule {
        alias: format!("{OWN}dot"),
        description: "dns-filter: DNS over TLS".to_string(),
        dest_ip: String::new(),
        ip_version: "-1",
        protocol: "6",
        dest_port: "853",
    });
    rules
}

#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    pub rules: usize,
    pub added: usize,
    pub removed: usize,
    pub errors: Vec<String>,
}

/// Makes this app's rows in `chain` match `wanted`: removes the ones not
/// wanted, adds the missing ones. Rows it did not make are never
/// touched. One message removes and one adds, however many rows, and a
/// row is created whole and enabled, so the gateway never acts on half a
/// rule. The adding message is all or nothing, because that is one
/// transaction and so one firewall rebuild; a gateway commits each row of
/// a message that allows partial success on its own. Only when the
/// firmware refuses the batch does a second message, allowing partial
/// success, put in the rows it takes and name the ones it does not.
pub fn reconcile(
    g: &mut impl Gateway,
    chain: &str,
    source: &str,
    destination: &str,
    order: Option<u32>,
    wanted: &[FwRule],
) -> Outcome {
    let mut out = Outcome::default();
    let table = format!("{chain}Rule.");
    let present = match g.get(&[&format!("{table}*.Alias")]) {
        Ok(p) => p,
        Err(e) => {
            out.errors.push(format!("reading {table}: {e}"));
            return out;
        }
    };
    let mut kept: Vec<String> = Vec::new();
    let mut stale: Vec<String> = Vec::new();
    for (path, alias) in present {
        if !alias.starts_with(OWN) {
            continue;
        }
        let row = path.trim_end_matches("Alias").to_string();
        if wanted.iter().any(|w| w.alias == alias) && !kept.contains(&alias) {
            kept.push(alias);
        } else {
            stale.push(row);
        }
    }
    if !stale.is_empty() {
        let rows: Vec<&str> = stale.iter().map(String::as_str).collect();
        match g.delete_all(&rows) {
            Ok(()) => out.removed = stale.len(),
            Err(e) => out
                .errors
                .push(format!("removing {} rules: {e}", stale.len())),
        }
    }
    let missing: Vec<&FwRule> = wanted.iter().filter(|w| !kept.contains(&w.alias)).collect();
    // Consecutive positions from `order`: one row asking for 1 and the
    // next for 1 again makes firmware renumber the chain under the batch.
    let orders: Vec<String> = (0..missing.len() as u32)
        .map(|i| order.map(|o| (o + i).to_string()).unwrap_or_default())
        .collect();
    let params: Vec<Vec<(&str, &str)>> = missing
        .iter()
        .zip(&orders)
        .map(|(w, o)| rule_params(w, source, destination, o))
        .collect();
    let rows: Vec<(&str, &[(&str, &str)])> = params
        .iter()
        .map(|p| (table.as_str(), p.as_slice()))
        .collect();
    if !rows.is_empty() {
        match g.add_all(&rows) {
            Ok(_) => out.added = rows.len(),
            Err(WriteError::Unanswered(e)) => {
                out.errors.push(format!("adding {} rules: {e}", rows.len()))
            }
            Err(WriteError::Refused) => match g.add_each(&rows) {
                Ok(results) => {
                    for (w, r) in missing.iter().zip(results) {
                        match r {
                            Ok(_) => out.added += 1,
                            Err(e) => out.errors.push(format!("{}: {e}", w.alias)),
                        }
                    }
                }
                Err(e) => out.errors.push(format!("adding {} rules: {e}", rows.len())),
            },
        }
    }
    out.rules = kept.len() + out.added;
    out
}

fn rule_params<'a>(
    w: &'a FwRule,
    source: &'a str,
    destination: &'a str,
    order: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut params: Vec<(&str, &str)> = vec![
        ("Alias", &w.alias),
        ("Enable", "true"),
        ("Description", &w.description),
        ("Target", "Drop"),
        ("IPVersion", w.ip_version),
        ("Protocol", w.protocol),
        ("SourceInterface", source),
    ];
    if !w.dest_ip.is_empty() {
        params.push(("DestIP", &w.dest_ip));
    }
    if w.dest_port != "-1" {
        params.push(("DestPort", w.dest_port));
    }
    if !destination.is_empty() {
        params.push(("DestInterface", destination));
    }
    // TR-181 moves the rules already at that position down.
    if !order.is_empty() {
        params.push(("Order", order));
    }
    params
}

/// Removes every rule this app made in `chain`.
pub fn clear(g: &mut impl Gateway, chain: &str) -> Outcome {
    reconcile(g, chain, "", "", None, &[])
}

/// RDK-B's parental control, the root its firewall builds rules from.
pub const PARENTAL_CONTROL: &str = "Device.X_Comcast_com_ParentalControl.";

/// The row a rule becomes in RDK-B's parental control: a blocked site
/// for an address (dropped on TCP 80 and 443 and UDP 443), a blocked
/// service for a port. RDK-B refuses an IPv6 address as a site, so an
/// IPv6 address goes in as its resolver's hostname, which the firewall
/// resolves to every address, IPv4 and IPv6, at each rebuild.
fn parental_row(w: &FwRule) -> (&'static str, Vec<(&'static str, String)>) {
    if w.dest_ip.is_empty() {
        let protocol = match w.protocol {
            "6" => "TCP",
            "17" => "UDP",
            _ => "BOTH",
        };
        (
            "ManagedServices.Service.",
            vec![
                ("Description", w.description.clone()),
                ("Protocol", protocol.to_string()),
                ("StartPort", w.dest_port.to_string()),
                ("EndPort", w.dest_port.to_string()),
                ("AlwaysBlock", "true".to_string()),
            ],
        )
    } else {
        ("ManagedSites.BlockedSite.", {
            vec![
                ("Site", site_url(&w.dest_ip)),
                ("BlockMethod", "URL".to_string()),
                ("AlwaysBlock", "true".to_string()),
            ]
        })
    }
}

fn site_url(ip: &str) -> String {
    let host = crate::doh::IPV6_HOSTS
        .iter()
        .find(|(a, _)| *a == ip)
        .map_or(ip, |(_, h)| h);
    format!("https://{host}")
}

/// A rule to add, the table it goes in, and its parameters.
type ParentalAdd<'a> = (&'a FwRule, String, Vec<(&'static str, String)>);

/// What of the app's is in RDK-B's parental control now.
#[derive(Default)]
struct ParentalState {
    /// Rows wanted and present, by site or description.
    kept: Vec<String>,
    /// The app's rows no longer wanted, and duplicates.
    stale: Vec<String>,
    /// The tables whose Enable is off.
    disabled: Vec<String>,
}

fn read_parental(g: &mut impl Gateway, wanted: &[FwRule]) -> Result<ParentalState, String> {
    let sites = format!("{PARENTAL_CONTROL}ManagedSites.");
    let services = format!("{PARENTAL_CONTROL}ManagedServices.");
    let present = g.get(&[
        &format!("{sites}BlockedSite.*.Site"),
        &format!("{services}Service.*.Description"),
        &format!("{sites}Enable"),
        &format!("{services}Enable"),
    ])?;
    let own_sites: Vec<String> = crate::doh::RESOLVER_ADDRESSES
        .iter()
        .map(|a| site_url(a))
        .collect();
    let mut state = ParentalState::default();
    for (path, value) in &present {
        let row = if let Some(row) = path.strip_suffix("Site") {
            own_sites.contains(value).then_some(row)
        } else if let Some(row) = path.strip_suffix("Description") {
            value.starts_with("dns-filter:").then_some(row)
        } else {
            if path.ends_with(".Enable") && !matches!(value.as_str(), "true" | "1") {
                state
                    .disabled
                    .push(path.trim_end_matches("Enable").to_string());
            }
            None
        };
        let Some(row) = row else { continue };
        let wanted_here = wanted.iter().any(|w| parental_row(w).1[0].1 == *value);
        if wanted_here && !state.kept.contains(value) {
            state.kept.push(value.clone());
        } else {
            state.stale.push(row.to_string());
        }
    }
    Ok(state)
}

/// The rows to add: each wanted row not kept, once. Two addresses of one
/// resolver are one hostname row.
fn missing_parental<'a>(wanted: &'a [FwRule], kept: &[String]) -> Vec<ParentalAdd<'a>> {
    let mut missing: Vec<ParentalAdd> = Vec::new();
    for w in wanted {
        let (table, params) = parental_row(w);
        let key = &params[0].1;
        if !kept.contains(key) && !missing.iter().any(|(_, _, p)| &p[0].1 == key) {
            missing.push((w, format!("{PARENTAL_CONTROL}{table}"), params));
        }
    }
    missing
}

/// Makes this app's rows in RDK-B's parental control match `wanted`, in
/// one Get, one Delete and one Add however many rows. A blocked site
/// has neither alias nor description, so a site row for one of the
/// listed resolvers counts as the app's; a service row is the app's by
/// its description. Both tables only act while their Enable is on, so
/// that is set too, and never turned off: rows the operator made may
/// rely on it.
///
/// RDK-B's agent does not take back the rows of an Add it refuses, so
/// after a refusal the tables are read again and only what is still
/// missing goes in, row by row.
pub fn reconcile_parental_control(g: &mut impl Gateway, wanted: &[FwRule]) -> Outcome {
    let mut out = Outcome::default();
    let state = match read_parental(g, wanted) {
        Ok(s) => s,
        Err(e) => {
            out.errors.push(format!("reading {PARENTAL_CONTROL}: {e}"));
            return out;
        }
    };
    if !state.stale.is_empty() {
        let rows: Vec<&str> = state.stale.iter().map(String::as_str).collect();
        match g.delete_all(&rows) {
            Ok(()) => out.removed = state.stale.len(),
            Err(e) => out
                .errors
                .push(format!("removing {} rows: {e}", state.stale.len())),
        }
    }
    let mut kept = state.kept;
    let missing = missing_parental(wanted, &kept);
    let refused = !missing.is_empty()
        && match g.add_all(
            &as_rows(&missing)
                .iter()
                .map(|(t, p)| (*t, p.as_slice()))
                .collect::<Vec<_>>(),
        ) {
            Ok(_) => {
                out.added = missing.len();
                false
            }
            Err(WriteError::Unanswered(e)) => {
                out.errors
                    .push(format!("adding {} rows: {e}", missing.len()));
                false
            }
            Err(WriteError::Refused) => true,
        };
    if refused {
        match read_parental(g, wanted) {
            Ok(again) => kept = again.kept,
            Err(e) => {
                out.errors.push(format!("reading {PARENTAL_CONTROL}: {e}"));
                return out;
            }
        }
        let missing = missing_parental(wanted, &kept);
        let rows = as_rows(&missing);
        let rows: Vec<(&str, &[(&str, &str)])> =
            rows.iter().map(|(t, p)| (*t, p.as_slice())).collect();
        match g.add_each(&rows) {
            Ok(results) => {
                for ((w, _, _), r) in missing.iter().zip(results) {
                    match r {
                        Ok(_) => out.added += 1,
                        Err(e) => out.errors.push(format!("{}: {e}", w.alias)),
                    }
                }
            }
            Err(e) => out.errors.push(format!("adding {} rows: {e}", rows.len())),
        }
    }
    out.rules = kept.len() + out.added;
    if out.rules > 0 && !state.disabled.is_empty() {
        let on: &[(&str, &str)] = &[("Enable", "true")];
        let objects: Vec<(&str, &[(&str, &str)])> =
            state.disabled.iter().map(|o| (o.as_str(), on)).collect();
        if let Err(e) = g.set_all(&objects) {
            out.errors
                .push(format!("enabling {}: {e}", state.disabled.join(", ")));
        }
    }
    out
}

fn as_rows<'a>(missing: &'a [ParentalAdd]) -> Vec<(&'a str, Vec<(&'a str, &'a str)>)> {
    missing
        .iter()
        .map(|(_, t, p)| {
            (
                t.as_str(),
                p.iter().map(|(k, v)| (*k, v.as_str())).collect(),
            )
        })
        .collect()
}

/// prplOS's PacketInterception, which shows the app each query on its
/// way in (see `intercept`).
pub const PACKET_INTERCEPTION: &str = "Device.PacketInterception.";
/// The alias of every row the app makes there.
const PI_OWN: &str = "cpec-dns-filter";

/// Makes the app's rows in PacketInterception show it every UDP packet
/// forwarded to `own`, on the socket at `uri`, or removes them when
/// `own` is `None`. The socket is opened to every local user (`Mode`),
/// because the app runs as another user in its container. Returns
/// whether the rows are in place.
pub fn reconcile_interception(
    g: &mut impl Gateway,
    own: Option<std::net::SocketAddr>,
    uri: &str,
) -> Result<bool, String> {
    let pi = PACKET_INTERCEPTION;
    let present = g.get(&[
        &format!("{pi}Enable"),
        &format!("{pi}CommunicationConfig.Socket.*.Alias"),
        &format!("{pi}Condition.*.Alias"),
        &format!("{pi}Condition.*.DestIP"),
        &format!("{pi}Condition.*.DestPort"),
        &format!("{pi}PacketHandler.*.Alias"),
        &format!("{pi}Interception.*.Alias"),
        &format!("{pi}Interception.*.Intercept.*.Alias"),
        &format!("{pi}Interception.*.Intercept.*.CommunicationConfig.*.Alias"),
    ])?;
    let row_of = |table: &str| -> Option<String> {
        present.iter().find_map(|(p, v)| {
            let row = p.strip_suffix("Alias")?;
            let rest = row.strip_prefix(&format!("{pi}{table}"))?;
            (v == PI_OWN && !rest.trim_end_matches('.').contains('.')).then(|| row.to_string())
        })
    };
    let value = |row: &str, name: &str| {
        present
            .iter()
            .find(|(p, _)| *p == format!("{row}{name}"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let socket = row_of("CommunicationConfig.Socket.");
    let condition = row_of("Condition.");
    let handler = row_of("PacketHandler.");
    let interception = row_of("Interception.");

    let Some(own) = own else {
        let rows: Vec<String> = [interception, condition, handler, socket]
            .into_iter()
            .flatten()
            .collect();
        if !rows.is_empty() {
            let r: Vec<&str> = rows.iter().map(String::as_str).collect();
            g.delete_all(&r)?;
        }
        return Ok(false);
    };
    let ip = own.ip().to_string();
    let port = own.port().to_string();
    let version = if own.is_ipv4() { "4" } else { "6" };

    let socket_p: Vec<(&str, &str)> = vec![
        ("Alias", PI_OWN),
        ("URI", uri),
        ("Mode", "0666"),
        ("Event", "false"),
        ("Enable", "true"),
    ];
    let condition_p: Vec<(&str, &str)> = vec![
        ("Alias", PI_OWN),
        ("Protocol", "UDP"),
        ("DestIP", &ip),
        ("DestPort", &port),
        ("IPVersion", version),
    ];
    let handler_p: Vec<(&str, &str)> = vec![
        ("Alias", PI_OWN),
        ("Enable", "true"),
        ("DefaultVerdict", "ACCEPT"),
    ];
    let interception_p: Vec<(&str, &str)> = vec![
        ("Alias", PI_OWN),
        ("TrafficRoute", "FORWARD"),
        ("Enable", "true"),
    ];
    let socket_t = format!("{pi}CommunicationConfig.Socket.");
    let condition_t = format!("{pi}Condition.");
    let handler_t = format!("{pi}PacketHandler.");
    let interception_t = format!("{pi}Interception.");
    let mut rows: Vec<(&str, &[(&str, &str)])> = Vec::new();
    if socket.is_none() {
        rows.push((&socket_t, &socket_p));
    }
    if condition.is_none() {
        rows.push((&condition_t, &condition_p));
    }
    if handler.is_none() {
        rows.push((&handler_t, &handler_p));
    }
    if interception.is_none() {
        rows.push((&interception_t, &interception_p));
    }
    // The intercept names its condition, handler and socket by alias, so
    // they go in first, in a message of their own.
    if !rows.is_empty() {
        g.add_all(&rows).map_err(|e| match e {
            WriteError::Refused => "PacketInterception refused the app's rows".to_string(),
            WriteError::Unanswered(e) => e,
        })?;
    }
    if let Some(c) = &condition {
        if value(c, "DestIP") != ip || value(c, "DestPort") != port {
            let p: &[(&str, &str)] = &[("DestIP", &ip), ("DestPort", &port)];
            g.set_all(&[(c, p)])?;
        }
    }
    let mine = format!("{pi}Interception.[Alias==\"{PI_OWN}\"].");
    let intercept_present = present.iter().any(|(p, v)| {
        v == PI_OWN && p.contains(".Intercept.") && !p.contains(".CommunicationConfig.")
    });
    let link_present = present.iter().any(|(p, v)| {
        v == PI_OWN && p.contains(".Intercept.") && p.contains(".CommunicationConfig.")
    });
    if !intercept_present {
        let p: &[(&str, &str)] = &[
            ("Alias", PI_OWN),
            ("Condition", PI_OWN),
            ("PacketHandler", PI_OWN),
            ("Direction", "original"),
            ("NumberOfPackets", "0"),
            ("Enable", "true"),
        ];
        g.add_all(&[(&format!("{mine}Intercept."), p)])
            .map_err(|_| "PacketInterception refused the app's intercept".to_string())?;
    }
    if !link_present {
        let p: &[(&str, &str)] = &[
            ("Alias", PI_OWN),
            ("CommunicationConfig", PI_OWN),
            ("Priority", "1"),
        ];
        let table = format!("{mine}Intercept.[Alias==\"{PI_OWN}\"].CommunicationConfig.");
        g.add_all(&[(&table, p)])
            .map_err(|_| "PacketInterception refused the app's socket link".to_string())?;
    }
    if !matches!(
        value("Device.PacketInterception.", "Enable").as_str(),
        "true" | "1"
    ) {
        let p: &[(&str, &str)] = &[("Enable", "true")];
        g.set_all(&[(pi, p)])?;
    }
    Ok(true)
}

/// Keeps the DNS server a DHCP pool hands out set to the app's own
/// address, or hands the pool back to the gateway (an empty list, which
/// means the gateway itself) when `own` is `None`.
pub fn reconcile_pool(
    g: &mut impl Gateway,
    pool: &str,
    own: Option<std::net::IpAddr>,
) -> Result<bool, String> {
    let current = g
        .get(&[&format!("{pool}DNSServers")])?
        .into_iter()
        .next()
        .map(|(_, v)| v)
        .unwrap_or_default();
    let want = own.map(|ip| ip.to_string()).unwrap_or_default();
    if current != want {
        let p: &[(&str, &str)] = &[("DNSServers", &want)];
        g.set_all(&[(pool, p)])?;
    }
    Ok(own.is_some())
}

/// The resolvers the gateway itself uses: `Device.DNS.Client.Server`,
/// else the relay's forwarding servers, which is where prplOS keeps the
/// ISP's (its client list holds only its own relay, on loopback). The app
/// forwards to these rather than back through the gateway's relay, which
/// stops answering while it restarts for any DHCP or DNS change, and
/// which may itself forward to the app.
pub fn resolvers(g: &mut impl Gateway) -> Result<Vec<IpAddr>, String> {
    let params = g.get(&[
        "Device.DNS.Client.Server.*.DNSServer",
        "Device.DNS.Relay.Forwarding.*.DNSServer",
    ])?;
    let usable = |a: &IpAddr| !a.is_loopback() && !a.is_unspecified();
    let pick = |table: &str| -> Vec<IpAddr> {
        params
            .iter()
            .filter(|(p, _)| p.contains(table))
            .flat_map(|(_, v)| v.split(','))
            .filter_map(|v| v.trim().parse::<IpAddr>().ok())
            .filter(usable)
            .collect()
    };
    let client = pick("DNS.Client.Server.");
    Ok(if client.is_empty() {
        pick("DNS.Relay.Forwarding.")
    } else {
        client
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        rows: Vec<(String, Vec<(String, String)>)>,
        next: u32,
        /// A row with this parameter set to this value is refused.
        refuse: Option<(&'static str, &'static str)>,
        /// Write messages received.
        messages: usize,
        /// Adds go unanswered.
        silent: bool,
        /// Parameters outside any table.
        values: Vec<(String, String)>,
        /// A refused all-or-nothing Add keeps the rows made before the
        /// refused one.
        leaky: bool,
    }

    impl Gateway for Fake {
        fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
            let mut out = Vec::new();
            for path in paths {
                let Some((table, name)) = path.split_once("*.") else {
                    out.extend(self.values.iter().filter(|(k, _)| k == path).cloned());
                    continue;
                };
                out.extend(self.rows.iter().filter_map(|(row, ps)| {
                    let rest = row.strip_prefix(table)?;
                    if rest.trim_end_matches('.').contains('.') {
                        return None;
                    }
                    let v = ps.iter().find(|(k, _)| k == name)?;
                    Some((format!("{row}{name}"), v.1.clone()))
                }));
            }
            Ok(out)
        }
        fn add_each(
            &mut self,
            rows: &[(&str, &[(&str, &str)])],
        ) -> Result<Vec<Result<String, String>>, String> {
            self.messages += 1;
            let mut out = Vec::new();
            for (table, params) in rows {
                if let Some((k, v)) = self.refuse {
                    if params.contains(&(k, v)) {
                        out.push(Err(format!("{k}: 7004 not present in the schema")));
                        continue;
                    }
                }
                self.next += 1;
                let row = format!("{table}{}.", self.next);
                let ps = params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                self.rows.push((row.clone(), ps));
                out.push(Ok(row));
            }
            Ok(out)
        }
        fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, WriteError> {
            if self.silent {
                self.messages += 1;
                return Err(WriteError::Unanswered("timed out".into()));
            }
            if let Some((k, v)) = self.refuse {
                if let Some(at) = rows.iter().position(|(_, ps)| ps.contains(&(k, v))) {
                    if self.leaky {
                        self.add_each(&rows[..at]).unwrap();
                    } else {
                        self.messages += 1;
                    }
                    return Err(WriteError::Refused);
                }
            }
            self.add_each(rows)
                .map_err(|_| WriteError::Refused)?
                .into_iter()
                .collect::<Result<_, _>>()
                .map_err(|_| WriteError::Refused)
        }
        fn delete_all(&mut self, rows: &[&str]) -> Result<(), String> {
            self.messages += 1;
            self.rows.retain(|(r, _)| !rows.contains(&r.as_str()));
            Ok(())
        }
        fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String> {
            self.messages += 1;
            for (object, params) in objects {
                for (k, v) in *params {
                    let path = format!("{object}{k}");
                    self.values.retain(|(p, _)| *p != path);
                    self.values.push((path, v.to_string()));
                }
            }
            Ok(())
        }
    }

    const CHAIN: &str = "Device.Firewall.Chain.1.";

    #[test]
    fn reconcile_writes_the_whole_list_in_one_message_and_leaves_other_rules_alone() {
        let mut g = Fake::default();
        g.add_each(&[(&format!("{CHAIN}Rule."), &[("Alias", "operator-rule")])])
            .unwrap();
        g.messages = 0;
        let wanted = wanted_rules();
        let first = reconcile(
            &mut g,
            CHAIN,
            "Device.IP.Interface.1.",
            "",
            Some(1),
            &wanted,
        );
        assert_eq!(first.added, wanted.len());
        assert!(first.errors.is_empty());
        assert_eq!(g.messages, 1);
        let second = reconcile(
            &mut g,
            CHAIN,
            "Device.IP.Interface.1.",
            "",
            Some(1),
            &wanted,
        );
        assert_eq!(
            (second.added, second.removed, second.rules),
            (0, 0, wanted.len())
        );
        assert_eq!(g.messages, 1);
        let cleared = clear(&mut g, CHAIN);
        assert_eq!(cleared.removed, wanted.len());
        assert_eq!(g.messages, 2);
        assert_eq!(g.rows.len(), 1);
    }

    #[test]
    fn a_row_the_firmware_refuses_is_named_and_the_rest_still_go_in() {
        let mut g = Fake {
            refuse: Some(("IPVersion", "6")),
            ..Default::default()
        };
        let wanted = wanted_rules();
        let v6 = wanted.iter().filter(|w| w.ip_version == "6").count();
        let out = reconcile(&mut g, CHAIN, "", "", None, &wanted);
        assert_eq!(out.added, wanted.len() - v6);
        assert_eq!(out.errors.len(), v6);
        assert!(out.errors.iter().all(|e| e.contains("IPVersion")));
        assert_eq!(g.rows.len(), wanted.len() - v6);
        assert_eq!(
            g.messages, 2,
            "the batch, then one message naming the refused rows"
        );
    }

    #[test]
    fn an_unanswered_batch_is_not_sent_again_row_by_row() {
        let mut g = Fake {
            silent: true,
            ..Default::default()
        };
        let out = reconcile(&mut g, CHAIN, "", "", None, &wanted_rules());
        assert_eq!((out.added, g.messages), (0, 1));
        assert_eq!(out.errors.len(), 1);
    }

    #[test]
    fn rdkb_parental_control_gets_a_site_per_address_and_a_service_for_dot() {
        let sites = format!("{PARENTAL_CONTROL}ManagedSites.");
        let services = format!("{PARENTAL_CONTROL}ManagedServices.");
        let mut g = Fake {
            values: vec![
                (format!("{sites}Enable"), "false".into()),
                (format!("{services}Enable"), "true".into()),
            ],
            ..Default::default()
        };
        g.add_each(&[
            (
                &format!("{sites}BlockedSite."),
                &[("Site", "https://example.com")],
            ),
            (
                &format!("{services}Service."),
                &[("Description", "operator: games")],
            ),
        ])
        .unwrap();
        g.messages = 0;
        let wanted = wanted_rules();
        // Ten IPv4 sites, three resolver hostnames for six IPv6
        // addresses, one service.
        let rows = 14;
        let out = reconcile_parental_control(&mut g, &wanted);
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!((out.added, out.rules), (rows, rows));
        assert_eq!(g.messages, 2, "one add, one enable");
        let dot = g
            .rows
            .iter()
            .find(|(_, ps)| ps.contains(&("StartPort".into(), "853".into())))
            .unwrap();
        assert!(dot.1.contains(&("Protocol".into(), "TCP".into())));
        assert!(g
            .rows
            .iter()
            .any(|(_, ps)| ps.contains(&("Site".into(), "https://one.one.one.one".into()))));
        assert!(g
            .values
            .contains(&(format!("{sites}Enable"), "true".into())));

        g.messages = 0;
        let again = reconcile_parental_control(&mut g, &wanted);
        assert_eq!((again.added, again.removed, g.messages), (0, 0, 0));

        let cleared = reconcile_parental_control(&mut g, &[]);
        assert_eq!(cleared.removed, rows);
        assert_eq!(g.rows.len(), 2, "the operator's rows stay");
        assert!(g
            .values
            .contains(&(format!("{sites}Enable"), "true".into())));
    }

    #[test]
    fn rdkb_rows_left_by_a_refused_add_are_not_added_twice() {
        // The agent keeps the rows it made before the one it refused.
        let mut g = Fake {
            refuse: Some(("Protocol", "TCP")),
            leaky: true,
            ..Default::default()
        };
        let wanted = wanted_rules();
        let out = reconcile_parental_control(&mut g, &wanted);
        assert_eq!(out.rules, 13);
        assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
        assert_eq!(g.rows.len(), 13, "no row twice");
    }

    #[test]
    fn the_gateways_resolvers_skip_its_own_loopback_relay() {
        let mut g = Fake::default();
        g.add_each(&[
            ("Device.DNS.Client.Server.", &[("DNSServer", "127.0.0.1")]),
            (
                "Device.DNS.Relay.Forwarding.",
                &[("DNSServer", "203.0.113.53,203.0.113.54")],
            ),
        ])
        .unwrap();
        let want: Vec<IpAddr> = vec![
            "203.0.113.53".parse().unwrap(),
            "203.0.113.54".parse().unwrap(),
        ];
        assert_eq!(resolvers(&mut g).unwrap(), want);
        g.add_each(&[(
            "Device.DNS.Client.Server.",
            &[("DNSServer", "198.51.100.1")],
        )])
        .unwrap();
        assert_eq!(
            resolvers(&mut g).unwrap(),
            vec!["198.51.100.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn local_time_offset_is_read_from_the_wall_clock() {
        // 2026-12-21T12:00:00Z
        let now = days_from_civil(2026, 12, 21) * 86400 + 12 * 3600;
        assert_eq!(local_offset("2026-12-21T12:00:07Z", now), Some(0));
        assert_eq!(local_offset("2026-12-21T13:00:02+01:00", now), Some(60));
        assert_eq!(local_offset("garbage", now), None);
        // A Monday at 12:00 UTC.
        assert_eq!(week_minute(now, 0), 12 * 60);
    }
}
