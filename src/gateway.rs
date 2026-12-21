//! What the app reads from and writes to the gateway's own data model,
//! through its USP Broker: the home's devices, the local clock, and the
//! rules it keeps in the gateway's firewall.
//!
//! The firewall rules are standard TR-181 (`Device.Firewall.Chain.{i}.
//! Rule.{i}.`), so the same code asks every firmware the same thing.
//! What each firmware does with it is what a compatibility record says.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Every rule this app makes has an alias starting with this.
const OWN: &str = "cpec-dns-";

/// The gateway's data model, as much of it as the app uses. The USP
/// client is one; the tests have another.
pub trait Gateway {
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String>;
    fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String>;
    fn set(&mut self, object: &str, params: &[(&str, &str)]) -> Result<(), String>;
    fn delete(&mut self, object: &str) -> Result<(), String>;
}

impl Gateway for usp::client::Client {
    fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
        let found = usp::client::Client::get(self, paths).map_err(|e| e.to_string())?;
        if let Some((code, message)) = found.iter().find_map(|f| f.error.clone()) {
            return Err(format!("USP error {code}: {message}"));
        }
        Ok(found.into_iter().flat_map(|f| f.params).collect())
    }

    fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String> {
        usp::client::Client::add(self, table, params).map_err(|e| e.to_string())
    }

    fn set(&mut self, object: &str, params: &[(&str, &str)]) -> Result<(), String> {
        usp::client::Client::set(self, object, params).map_err(|e| e.to_string())
    }

    fn delete(&mut self, object: &str) -> Result<(), String> {
        usp::client::Client::delete(self, &[object])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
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
    for v in ["4", "6"] {
        rules.push(FwRule {
            alias: format!("{OWN}dot-v{v}"),
            description: "dns-filter: DNS over TLS".to_string(),
            dest_ip: String::new(),
            ip_version: if v == "4" { "4" } else { "6" },
            protocol: "6",
            dest_port: "853",
        });
    }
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
/// touched. A row is made disabled and enabled last, so the gateway
/// never acts on half a rule.
pub fn reconcile(g: &mut impl Gateway, chain: &str, source: &str, wanted: &[FwRule]) -> Outcome {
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
    for (path, alias) in present {
        if !alias.starts_with(OWN) {
            continue;
        }
        let row = path.trim_end_matches("Alias").to_string();
        if wanted.iter().any(|w| w.alias == alias) && !kept.contains(&alias) {
            kept.push(alias);
        } else {
            match g.delete(&row) {
                Ok(()) => out.removed += 1,
                Err(e) => out.errors.push(format!("removing {row}: {e}")),
            }
        }
    }
    for w in wanted.iter().filter(|w| !kept.contains(&w.alias)) {
        let mut params: Vec<(&str, &str)> = vec![
            ("Alias", &w.alias),
            ("Enable", "false"),
            // First in the chain, above the firmware's own accepts: TR-181
            // moves the rules already there down one.
            ("Order", "1"),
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
        match g.add(&table, &params).and_then(|row| {
            g.set(&row, &[("Enable", "true")]).inspect_err(|_| {
                let _ = g.delete(&row);
            })
        }) {
            Ok(()) => out.added += 1,
            Err(e) => out.errors.push(format!("{}: {e}", w.alias)),
        }
    }
    out.rules = kept.len() + out.added;
    out
}

/// Removes every rule this app made in `chain`.
pub fn clear(g: &mut impl Gateway, chain: &str) -> Outcome {
    reconcile(g, chain, "", &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        rows: Vec<(String, Vec<(String, String)>)>,
        next: u32,
        refuse_param: Option<&'static str>,
    }

    impl Gateway for Fake {
        fn get(&mut self, paths: &[&str]) -> Result<Vec<(String, String)>, String> {
            let name = paths[0].rsplit('.').next().unwrap();
            Ok(self
                .rows
                .iter()
                .filter_map(|(row, ps)| {
                    let v = ps.iter().find(|(k, _)| k == name)?;
                    Some((format!("{row}{name}"), v.1.clone()))
                })
                .collect())
        }
        fn add(&mut self, table: &str, params: &[(&str, &str)]) -> Result<String, String> {
            if let Some(bad) = self.refuse_param {
                if params.iter().any(|(k, _)| *k == bad) {
                    return Err(format!("{bad}: 7010 unsupported parameter"));
                }
            }
            self.next += 1;
            let row = format!("{table}{}.", self.next);
            let ps = params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            self.rows.push((row.clone(), ps));
            Ok(row)
        }
        fn set(&mut self, object: &str, params: &[(&str, &str)]) -> Result<(), String> {
            let row = self
                .rows
                .iter_mut()
                .find(|(r, _)| r == object)
                .ok_or("no row")?;
            for (k, v) in params {
                row.1.retain(|(n, _)| n != k);
                row.1.push((k.to_string(), v.to_string()));
            }
            Ok(())
        }
        fn delete(&mut self, object: &str) -> Result<(), String> {
            self.rows.retain(|(r, _)| r != object);
            Ok(())
        }
    }

    const CHAIN: &str = "Device.Firewall.Chain.1.";

    #[test]
    fn reconcile_adds_once_and_leaves_other_rules_alone() {
        let mut g = Fake::default();
        g.add(&format!("{CHAIN}Rule."), &[("Alias", "operator-rule")])
            .unwrap();
        let wanted = wanted_rules();
        let first = reconcile(&mut g, CHAIN, "Device.IP.Interface.1.", &wanted);
        assert_eq!(first.added, wanted.len());
        assert!(first.errors.is_empty());
        let second = reconcile(&mut g, CHAIN, "Device.IP.Interface.1.", &wanted);
        assert_eq!(
            (second.added, second.removed, second.rules),
            (0, 0, wanted.len())
        );
        let cleared = clear(&mut g, CHAIN);
        assert_eq!(cleared.removed, wanted.len());
        assert_eq!(g.rows.len(), 1);
    }

    #[test]
    fn a_firmware_refusing_a_parameter_is_reported_not_half_applied() {
        let mut g = Fake {
            refuse_param: Some("IPVersion"),
            ..Default::default()
        };
        let out = reconcile(&mut g, CHAIN, "", &wanted_rules());
        assert_eq!(out.added, 0);
        assert!(out.errors[0].contains("IPVersion"));
        assert!(g.rows.is_empty());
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
