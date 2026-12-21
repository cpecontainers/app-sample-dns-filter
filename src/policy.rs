//! The policy in force: the lists and rules a Controller wrote, read out
//! of the tree once per change rather than once per query.

use crate::schema::{self, LISTS, ROOT, RULES};
use std::collections::BTreeMap;
use usp::tree::Tree;

struct Rule {
    list: String,
    /// Lower case; None for every device.
    mac: Option<String>,
    days: u8,
    /// Minutes after midnight, start and end; None for always.
    window: Option<(u16, u16)>,
}

#[derive(Default)]
pub struct Policy {
    pub enabled: bool,
    pub block_doh: bool,
    lists: BTreeMap<String, Vec<String>>,
    rules: Vec<Rule>,
}

fn on(v: &str) -> bool {
    v == "true" || v == "1"
}

impl Policy {
    pub fn read(t: &Tree) -> Policy {
        let lists = t
            .rows(LISTS)
            .iter()
            .filter(|r| on(t.value(r, "Enable")))
            .map(|r| {
                (
                    t.value(r, "Alias").to_string(),
                    schema::domains(t.value(r, "Domains")).collect(),
                )
            })
            .collect();
        let rules = t
            .rows(RULES)
            .iter()
            .filter(|r| on(t.value(r, "Enable")))
            .filter_map(|r| {
                let mac = t.value(r, "MACAddress");
                let (start, end) = (t.value(r, "StartTime"), t.value(r, "EndTime"));
                Some(Rule {
                    list: t.value(r, "List").to_string(),
                    mac: (!mac.is_empty()).then(|| mac.to_ascii_lowercase()),
                    days: schema::day_mask(t.value(r, "Days"))?,
                    window: if start.is_empty() {
                        None
                    } else {
                        Some((schema::minutes(start)?, schema::minutes(end)?))
                    },
                })
            })
            .collect();
        Policy {
            enabled: on(t.value(ROOT, "Enable")),
            block_doh: on(t.value(ROOT, "BlockDoH")),
            lists,
            rules,
        }
    }

    /// Why `name` is refused to the device `mac` at `now`, local time as
    /// minutes since Monday 00:00; None when it is answered.
    pub fn decide(&self, name: &str, mac: Option<&str>, now: u32) -> Option<String> {
        if !self.enabled {
            return None;
        }
        if self.block_doh {
            if let Some(why) = crate::doh::refused(name) {
                return Some(why.to_string());
            }
        }
        let mac = mac.map(str::to_ascii_lowercase);
        self.rules
            .iter()
            .filter(|r| match &r.mac {
                None => true,
                Some(m) => mac.as_deref() == Some(m.as_str()),
            })
            .filter(|r| active(r, now))
            .find(|r| {
                self.lists
                    .get(&r.list)
                    .is_some_and(|ds| ds.iter().any(|d| crate::dns::within(name, d)))
            })
            .map(|r| r.list.clone())
    }
}

/// Whether a rule's window covers `now`. A window that runs past
/// midnight belongs to the day it starts on.
fn active(r: &Rule, now: u32) -> bool {
    let day = (now / 1440) as u8;
    let minute = (now % 1440) as u16;
    let on_day = |d: u8| r.days & (1 << (d % 7)) != 0;
    match r.window {
        None => on_day(day),
        Some((start, end)) if start <= end => on_day(day) && minute >= start && minute < end,
        Some((start, end)) => {
            (on_day(day) && minute >= start) || (on_day((day + 6) % 7) && minute < end)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::SCHEMA;

    const KID: &str = "02:00:00:00:00:0a";
    /// Monday 00:00 plus days, hours and minutes.
    fn at(day: u32, h: u32, m: u32) -> u32 {
        day * 1440 + h * 60 + m
    }

    fn policy(rule: &[(&str, &str)]) -> Policy {
        let mut t = Tree::new(SCHEMA);
        t.add(
            LISTS,
            &[
                ("Alias", "games"),
                ("Enable", "true"),
                ("Domains", "game.example"),
            ],
        );
        let mut settings = vec![("Enable", "true"), ("List", "games")];
        settings.extend_from_slice(rule);
        t.add(RULES, &settings);
        Policy::read(&t)
    }

    #[test]
    fn a_device_rule_blocks_that_device_only() {
        let p = policy(&[("MACAddress", KID)]);
        assert_eq!(
            p.decide("cdn.game.example", Some(KID), 0).as_deref(),
            Some("games")
        );
        assert_eq!(
            p.decide("cdn.game.example", Some("02:00:00:00:00:0b"), 0),
            None
        );
        assert_eq!(p.decide("cdn.game.example", None, 0), None);
        assert_eq!(p.decide("example.com", Some(KID), 0), None);
    }

    #[test]
    fn a_window_past_midnight_holds_into_the_next_morning() {
        let p = policy(&[
            ("Days", "Mon"),
            ("StartTime", "21:00"),
            ("EndTime", "07:00"),
        ]);
        assert!(p.decide("game.example", None, at(0, 20, 59)).is_none());
        assert!(p.decide("game.example", None, at(0, 21, 0)).is_some());
        assert!(p.decide("game.example", None, at(1, 6, 59)).is_some());
        assert!(p.decide("game.example", None, at(1, 7, 0)).is_none());
        assert!(p.decide("game.example", None, at(1, 22, 0)).is_none());
    }

    #[test]
    fn doh_resolvers_are_refused_unless_switched_off() {
        let mut p = policy(&[]);
        assert_eq!(
            p.decide("dns.google", None, 0).as_deref(),
            Some("DoH resolver")
        );
        p.block_doh = false;
        assert_eq!(p.decide("dns.google", None, 0), None);
        p.enabled = false;
        assert_eq!(p.decide("game.example", None, 0), None);
    }
}
