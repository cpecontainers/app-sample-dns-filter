//! DNS over HTTPS and DNS over TLS take a device's lookups past the
//! filter. Two layers stop the well-known ones: the filter refuses their
//! names, so a device that looks its resolver up gets nothing; and the
//! gateway's firewall drops traffic to their published addresses, so a
//! device that has the address built in gets nothing either. Neither
//! stops a resolver nobody has listed.

/// The hostnames of public DNS over HTTPS resolvers, from each
/// operator's own documentation. A name under one of these is refused.
pub const RESOLVER_NAMES: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "dns.alidns.com",
    "doh.pub",
    "dns.controld.com",
];

/// Names whose refusal tells a device the network filters DNS. Firefox
/// turns its own DNS over HTTPS off when `use-application-dns.net` does
/// not resolve; Apple devices turn iCloud Private Relay off when the two
/// `mask` names do not.
pub const CANARY_NAMES: &[&str] = &[
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

/// The published anycast addresses of those resolvers, for the
/// gateway's firewall. Everything to these addresses is dropped: they
/// serve DNS and nothing else.
pub const RESOLVER_ADDRESSES: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2620:fe::fe",
    "2620:fe::9",
];

/// The resolver hostname each IPv6 address above is published for, for
/// a firewall that takes a name where it will not take an IPv6 address
/// (RDK-B's blocked sites) and drops every address the name resolves to.
pub const IPV6_HOSTS: &[(&str, &str)] = &[
    ("2001:4860:4860::8888", "dns.google"),
    ("2001:4860:4860::8844", "dns.google"),
    ("2606:4700:4700::1111", "one.one.one.one"),
    ("2606:4700:4700::1001", "one.one.one.one"),
    ("2620:fe::fe", "dns.quad9.net"),
    ("2620:fe::9", "dns.quad9.net"),
];

/// Why a name is refused, if it is one of the above.
pub fn refused(name: &str) -> Option<&'static str> {
    if CANARY_NAMES.iter().any(|c| crate::dns::within(name, c)) {
        return Some("DoH canary");
    }
    RESOLVER_NAMES
        .iter()
        .any(|r| crate::dns::within(name, r))
        .then_some("DoH resolver")
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolver_names_and_canaries_are_refused_and_nothing_else() {
        assert_eq!(super::refused("dns.google"), Some("DoH resolver"));
        assert_eq!(
            super::refused("mozilla.cloudflare-dns.com"),
            Some("DoH resolver")
        );
        assert_eq!(
            super::refused("use-application-dns.net"),
            Some("DoH canary")
        );
        assert_eq!(super::refused("google.com"), None);
        assert_eq!(super::refused("www.cloudflare.com"), None);
    }

    #[test]
    fn every_ipv6_address_has_its_hostname() {
        for a in super::RESOLVER_ADDRESSES.iter().filter(|a| a.contains(':')) {
            let host = super::IPV6_HOSTS.iter().find(|(x, _)| x == a);
            assert!(host.is_some(), "{a}");
            assert_eq!(super::refused(host.unwrap().1), Some("DoH resolver"));
        }
    }

    #[test]
    fn every_address_parses() {
        for a in super::RESOLVER_ADDRESSES {
            assert!(a.parse::<std::net::IpAddr>().is_ok(), "{a}");
        }
    }
}
