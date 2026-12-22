//! The app's object in the gateway's data model, and the checks a
//! Controller's change has to pass before it is kept.
//!
//! `List` rows are sets of domains. `Rule` rows say which list is blocked
//! for which device and when. `Client` rows are what the app has seen,
//! one per address that asked it something.

use usp::tree::{obj, p, Access, Obj, Refusal, Tree, ERR_INVALID_VALUE, P};
use usp::{BOOLEAN, STRING, UNSIGNED_INT, UNSIGNED_LONG};

const RO: Access = Access::ReadOnly;
const RW: Access = Access::ReadWrite;

pub const ROOT: &str = "Device.X_CPECONTAINERS-IO_DNSFilter.";
pub const LISTS: &str = "Device.X_CPECONTAINERS-IO_DNSFilter.List.";
pub const RULES: &str = "Device.X_CPECONTAINERS-IO_DNSFilter.Rule.";
pub const CLIENTS: &str = "Device.X_CPECONTAINERS-IO_DNSFilter.Client.";

/// The most domains a list may hold, and rows a table may hold: a
/// gateway's memory is the budget.
pub const MAX_DOMAINS: usize = 2000;
pub const MAX_ROWS: usize = 64;

const fn with_default(p: P, default: &'static str) -> P {
    P { default, ..p }
}

const ALIAS: P = p("Alias", STRING, RW);
const ENABLE: P = with_default(p("Enable", BOOLEAN, RW), "true");

pub static SCHEMA: &[Obj] = &[
    Obj {
        events: &[("Blocked!", &["Name", "Client", "MACAddress", "Reason"])],
        ..obj(
            ROOT,
            false,
            &[
                ENABLE,
                // Empty: the resolver the container was given, else the
                // gateway it routes through.
                p("Upstream", STRING, RW),
                with_default(p("BlockDoH", BOOLEAN, RW), "true"),
                // The gateway's firewall chain the app writes its DoH rules
                // to, such as Device.Firewall.Chain.1., and the interface
                // the home's traffic arrives on. Both empty: no rules. On
                // RDK-B, which has no TR-181 chains, the chain is
                // Device.X_Comcast_com_ParentalControl. and needs no
                // interface: the rules go in as its blocked sites and
                // services.
                p("FirewallChain", STRING, RW),
                p("FirewallSourceInterface", STRING, RW),
                // The interface the traffic leaves by, such as the WAN's.
                // Some firmware needs it to apply a rule to forwarded
                // traffic rather than traffic to the gateway itself.
                p("FirewallDestinationInterface", STRING, RW),
                // Where in the chain the rules go: the position of the
                // first, such as 1 for above the firmware's own accepts.
                // Empty: at the end, which suits a chain with no
                // catch-all accept.
                p("FirewallOrder", UNSIGNED_INT, RW),
                with_default(p("FirewallStatus", STRING, RO), "Disabled"),
                with_default(p("FirewallRules", UNSIGNED_INT, RO), "0"),
                // On prplOS, whose port forward to the app shows every
                // query as the gateway's: the app asks the gateway's
                // PacketInterception to show it each query on its way in,
                // so a rule for one device applies to that device.
                with_default(p("PacketInterception", BOOLEAN, RW), "false"),
                with_default(p("PacketInterceptionStatus", STRING, RO), "Disabled"),
                // Where the app has its own address on the home's network
                // (OpenWrt): the DHCP pool, such as
                // Device.DHCPv4.Server.Pool.1., whose DNS server the app
                // keeps set to its own address, so devices ask it directly
                // and each is seen as itself. Empty: the pool is left alone.
                p("DHCPServerPool", STRING, RW),
                with_default(p("DHCPServerPoolStatus", STRING, RO), "Disabled"),
                with_default(p("Queries", UNSIGNED_LONG, RO), "0"),
                with_default(p("Blocked", UNSIGNED_LONG, RO), "0"),
                with_default(p("Failed", UNSIGNED_LONG, RO), "0"),
                p("ActiveUpstream", STRING, RO),
                // How far the gateway's local time is from UTC, in minutes:
                // the clock Rule windows are read against.
                with_default(p("LocalTimeOffset", STRING, RO), "0"),
            ],
        )
    },
    Obj {
        keys: &["Alias"],
        ..obj(
            "Device.X_CPECONTAINERS-IO_DNSFilter.List.{i}.",
            true,
            &[ALIAS, ENABLE, p("Domains", STRING, RW)],
        )
    },
    Obj {
        keys: &["Alias"],
        ..obj(
            "Device.X_CPECONTAINERS-IO_DNSFilter.Rule.{i}.",
            true,
            &[
                ALIAS,
                ENABLE,
                // The Alias of a List row.
                p("List", STRING, RW),
                // Empty: every device in the home.
                p("MACAddress", STRING, RW),
                // Mon,Tue,...; empty: every day.
                p("Days", STRING, RW),
                // HH:MM, local time. Both empty: always. A window may run
                // past midnight (21:00 to 07:00).
                p("StartTime", STRING, RW),
                p("EndTime", STRING, RW),
            ],
        )
    },
    Obj {
        keys: &["IPAddress"],
        ..obj(
            "Device.X_CPECONTAINERS-IO_DNSFilter.Client.{i}.",
            false,
            &[
                p("IPAddress", STRING, RO),
                p("MACAddress", STRING, RO),
                with_default(p("Queries", UNSIGNED_LONG, RO), "0"),
                with_default(p("Blocked", UNSIGNED_LONG, RO), "0"),
            ],
        )
    },
];

pub const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Minutes after midnight for `HH:MM`.
pub fn minutes(hhmm: &str) -> Option<u16> {
    let (h, m) = hhmm.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// A day mask, bit 0 Monday, from `Mon,Tue`; every day when empty.
pub fn day_mask(days: &str) -> Option<u8> {
    if days.trim().is_empty() {
        return Some(0x7f);
    }
    days.split(',').try_fold(0u8, |mask, d| {
        let i = DAYS.iter().position(|n| n.eq_ignore_ascii_case(d.trim()))?;
        Some(mask | 1 << i)
    })
}

pub fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A domain as a list holds it: letters, digits, hyphens and dots, no
/// empty label.
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub fn domains(list: &str) -> impl Iterator<Item = String> + '_ {
    list.split(',')
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
}

fn refuse(path: String, message: &str) -> Result<(), Refusal> {
    Err(Refusal::new(path, ERR_INVALID_VALUE, message))
}

/// The checks across parameters, run on the whole tree before a
/// Controller's change is kept.
pub fn rules(t: &Tree) -> Result<(), Refusal> {
    let lists = t.rows(LISTS);
    let rules = t.rows(RULES);
    if lists.len() > MAX_ROWS || rules.len() > MAX_ROWS {
        return refuse(ROOT.to_string(), "at most 64 lists and 64 rules");
    }
    for row in &lists {
        let all = t.value(row, "Domains");
        let mut n = 0;
        for d in domains(all) {
            n += 1;
            if !valid_domain(&d) {
                return refuse(format!("{row}Domains"), "not a domain name");
            }
        }
        if n > MAX_DOMAINS {
            return refuse(format!("{row}Domains"), "at most 2000 domains a list");
        }
    }
    for row in &rules {
        // A rule for a list that is not there would block nothing and say
        // nothing, so it is refused, and so is deleting a list in use.
        let list = t.value(row, "List");
        if !lists.iter().any(|l| t.value(l, "Alias") == list) {
            return refuse(format!("{row}List"), "the Alias of a List row");
        }
        let mac = t.value(row, "MACAddress");
        if !mac.is_empty() && !valid_mac(mac) {
            return refuse(
                format!("{row}MACAddress"),
                "a MAC address, aa:bb:cc:dd:ee:ff",
            );
        }
        if day_mask(t.value(row, "Days")).is_none() {
            return refuse(format!("{row}Days"), "days as Mon,Tue,Wed,Thu,Fri,Sat,Sun");
        }
        let (start, end) = (t.value(row, "StartTime"), t.value(row, "EndTime"));
        match (start.is_empty(), end.is_empty()) {
            (true, true) => {}
            (false, false) if minutes(start).is_some() && minutes(end).is_some() => {}
            _ => {
                return refuse(
                    format!("{row}StartTime"),
                    "StartTime and EndTime as HH:MM, both or neither",
                )
            }
        }
    }
    let pool = t.value(ROOT, "DHCPServerPool");
    let a_pool = pool.starts_with("Device.DHCPv4.Server.Pool.") && pool.ends_with('.');
    if !pool.is_empty() && !a_pool {
        return refuse(
            format!("{ROOT}DHCPServerPool"),
            "a pool's path, Device.DHCPv4.Server.Pool.{i}.",
        );
    }
    let chain = t.value(ROOT, "FirewallChain");
    let a_chain = chain.starts_with("Device.Firewall.Chain.") && chain.ends_with('.');
    if !chain.is_empty() && !a_chain && chain != crate::gateway::PARENTAL_CONTROL {
        return refuse(
            format!("{ROOT}FirewallChain"),
            "a chain's path, Device.Firewall.Chain.{i}., or Device.X_Comcast_com_ParentalControl.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> Tree {
        Tree::new(SCHEMA).rules(rules)
    }

    fn add(t: &mut Tree, table: &str, settings: &[(&str, &str)]) -> Result<String, Refusal> {
        let s: Vec<(String, String)> = settings
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        t.controller_add(table, &s).map(|(row, _)| row)
    }

    #[test]
    fn times_and_days_are_read_strictly() {
        assert_eq!(minutes("21:30"), Some(1290));
        assert_eq!(minutes("24:00"), None);
        assert_eq!(minutes("9:00"), None);
        assert_eq!(day_mask(""), Some(0x7f));
        assert_eq!(day_mask("Mon, sat"), Some(0b010_0001));
        assert_eq!(day_mask("Monday"), None);
    }

    #[test]
    fn a_rule_with_half_a_window_is_refused_whole() {
        let mut t = tree();
        add(
            &mut t,
            LISTS,
            &[("Alias", "games"), ("Domains", "fortnite.com")],
        )
        .unwrap();
        assert!(add(&mut t, RULES, &[("List", "games"), ("StartTime", "21:00")]).is_err());
        assert!(t.rows(RULES).is_empty());
        assert!(add(
            &mut t,
            RULES,
            &[
                ("List", "games"),
                ("StartTime", "21:00"),
                ("EndTime", "07:00")
            ]
        )
        .is_ok());
    }

    #[test]
    fn a_rule_names_a_list_that_is_there() {
        let mut t = tree();
        let path = format!("{LISTS}[Alias==\"games\"]");
        assert!(add(&mut t, RULES, &[("List", path.as_str())]).is_err());
        add(
            &mut t,
            LISTS,
            &[("Alias", "games"), ("Domains", "fortnite.com")],
        )
        .unwrap();
        assert!(add(&mut t, RULES, &[("List", "games")]).is_ok());
        assert!(t.rows(RULES).len() == 1);
    }

    #[test]
    fn a_list_holds_domain_names_only() {
        let mut t = tree();
        assert!(add(&mut t, LISTS, &[("Domains", "example.com, bad name.com")]).is_err());
        assert!(add(&mut t, LISTS, &[("Domains", "example.com,Example.NET.")]).is_ok());
        let row = &t.rows(LISTS)[0];
        let got: Vec<String> = domains(t.value(row, "Domains")).collect();
        assert_eq!(got, ["example.com", "example.net"]);
    }

    #[test]
    fn a_rule_names_a_device_by_its_mac() {
        let mut t = tree();
        add(
            &mut t,
            LISTS,
            &[("Alias", "games"), ("Domains", "fortnite.com")],
        )
        .unwrap();
        let rule = |mac| [("List", "games"), ("MACAddress", mac)];
        assert!(add(&mut t, RULES, &rule("02:00:00:00:00:0g")).is_err());
        assert!(add(&mut t, RULES, &rule("02:00:00:00:00:0a")).is_ok());
    }
}
