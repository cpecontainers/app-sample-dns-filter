//! The little of the DNS wire format the filter needs: the name a query
//! asks for, and a refusal of it. Everything else is passed through
//! untouched, so the answers a device gets are the upstream's own.

/// The name in a query's first question, lower case, without the
/// trailing dot. None for anything that is not a plain query.
pub fn question(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    // A response, or an opcode other than QUERY, is not filtered.
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 || qdcount == 0 {
        return None;
    }
    let mut name = String::new();
    let mut i = 12;
    loop {
        let len = *msg.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        // Compression has no place in a question.
        if len > 63 {
            return None;
        }
        let label = msg.get(i..i + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            name.push(b.to_ascii_lowercase() as char);
        }
        i += len;
        if name.len() > 253 {
            return None;
        }
    }
    // QTYPE and QCLASS follow.
    msg.get(i..i + 4)?;
    Some(name)
}

/// The end of the first question, so a reply can repeat it.
fn question_end(msg: &[u8]) -> Option<usize> {
    let mut i = 12;
    loop {
        let len = *msg.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        i += len;
    }
    (i + 4 <= msg.len()).then_some(i + 4)
}

/// NXDOMAIN for a query: its ID, its question, recursion available. A
/// browser reads NXDOMAIN for `use-application-dns.net` as the network
/// asking it not to use its own DNS over HTTPS.
pub fn nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    let end = question_end(query)?;
    let mut r = Vec::with_capacity(end);
    r.extend_from_slice(&query[0..2]);
    let rd = query[2] & 0x01;
    // QR, opcode QUERY, RD as asked; RA, RCODE 3.
    r.push(0x80 | rd);
    r.push(0x80 | 0x03);
    r.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    r.extend_from_slice(&query[12..end]);
    Some(r)
}

/// SERVFAIL, for a query the upstream did not answer.
pub fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    let mut r = nxdomain(query)?;
    r[3] = 0x80 | 0x02;
    Some(r)
}

/// The EDNS option a forwarding resolver adds with the asking device's
/// MAC address: dnsmasq's `add-mac`, as 6 bytes or as text.
const OPT_MAC: u16 = 65001;

/// The OPT record of a query with no answer or authority records, as
/// the offset of its options and their length.
fn opt_options(msg: &[u8]) -> Option<(usize, usize, usize)> {
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
    if msg.len() < 12 || count(4) != 1 || count(6) != 0 || count(8) != 0 || count(10) != 1 {
        return None;
    }
    let i = question_end(msg)?;
    // OPT has the root as its name and type 41.
    if *msg.get(i)? != 0 || msg.get(i + 1..i + 3)? != [0, 41] {
        return None;
    }
    let rdlen_at = i + 9;
    let rdlen = u16::from_be_bytes([*msg.get(rdlen_at)?, *msg.get(rdlen_at + 1)?]) as usize;
    let start = rdlen_at + 2;
    (start + rdlen == msg.len()).then_some((rdlen_at, start, rdlen))
}

/// The asking device's MAC address, when the resolver that forwarded
/// the query tagged it.
pub fn tagged_mac(msg: &[u8]) -> Option<String> {
    let (_, start, len) = opt_options(msg)?;
    let mut i = start;
    while i + 4 <= start + len {
        let code = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let olen = u16::from_be_bytes([msg[i + 2], msg[i + 3]]) as usize;
        let data = msg.get(i + 4..i + 4 + olen)?;
        if code == OPT_MAC {
            return match data.len() {
                6 => Some(
                    data.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                ),
                _ => std::str::from_utf8(data)
                    .ok()
                    .map(str::to_ascii_lowercase)
                    .filter(|m| crate::schema::valid_mac(m)),
            };
        }
        i += 4 + olen;
    }
    None
}

/// The query without the MAC tag, so a device's MAC address goes no
/// further than the home. Unchanged when it carries none.
pub fn untagged(msg: &[u8]) -> Vec<u8> {
    let Some((rdlen_at, start, len)) = opt_options(msg) else {
        return msg.to_vec();
    };
    let mut options = Vec::with_capacity(len);
    let mut i = start;
    while i + 4 <= start + len {
        let code = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let olen = u16::from_be_bytes([msg[i + 2], msg[i + 3]]) as usize;
        let end = (i + 4 + olen).min(start + len);
        if code != OPT_MAC {
            options.extend_from_slice(&msg[i..end]);
        }
        i = end;
    }
    let mut out = msg[..rdlen_at].to_vec();
    out.extend_from_slice(&(options.len() as u16).to_be_bytes());
    out.extend_from_slice(&options);
    out
}

/// Whether `name` is `domain` or a name under it.
pub fn within(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

#[cfg(test)]
pub fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_read_from_the_question() {
        assert_eq!(
            question(&query(7, "WWW.Example.com")).as_deref(),
            Some("www.example.com")
        );
        let mut response = query(7, "example.com");
        response[2] |= 0x80;
        assert_eq!(question(&response), None);
        assert_eq!(question(&query(7, "example.com")[..20]), None);
    }

    #[test]
    fn a_refusal_keeps_the_id_and_the_question() {
        let q = query(0xbeef, "example.com");
        let r = nxdomain(&q).unwrap();
        assert_eq!(&r[0..2], &[0xbe, 0xef]);
        assert_eq!(r[3] & 0x0f, 3);
        assert_eq!(&r[12..], &q[12..]);
        assert_eq!(servfail(&q).unwrap()[3] & 0x0f, 2);
    }

    /// A query with an OPT record carrying `options`.
    fn with_opt(options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut q = query(9, "example.com");
        q[11] = 1;
        let mut rdata = Vec::new();
        for (code, data) in options {
            rdata.extend_from_slice(&code.to_be_bytes());
            rdata.extend_from_slice(&(data.len() as u16).to_be_bytes());
            rdata.extend_from_slice(data);
        }
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
        q.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        q.extend_from_slice(&rdata);
        q
    }

    #[test]
    fn the_mac_a_resolver_tagged_is_read_in_either_form() {
        let raw = with_opt(&[(65001, &[0x02, 0, 0, 0, 0, 0x10])]);
        assert_eq!(tagged_mac(&raw).as_deref(), Some("02:00:00:00:00:10"));
        let text = with_opt(&[
            (8, &[0, 1, 24, 0, 192, 168, 1]),
            (65001, b"02:00:00:00:00:0A"),
        ]);
        assert_eq!(tagged_mac(&text).as_deref(), Some("02:00:00:00:00:0a"));
        assert_eq!(tagged_mac(&query(1, "example.com")), None);
    }

    #[test]
    fn the_mac_tag_is_removed_before_the_query_goes_upstream() {
        let q = with_opt(&[
            (8, &[0, 1, 24, 0, 192, 168, 1]),
            (65001, &[2, 0, 0, 0, 0, 16]),
        ]);
        let out = untagged(&q);
        assert_eq!(tagged_mac(&out), None);
        assert_eq!(out, with_opt(&[(8, &[0, 1, 24, 0, 192, 168, 1])]));
        let plain = query(1, "example.com");
        assert_eq!(untagged(&plain), plain);
    }

    #[test]
    fn within_a_domain_means_on_a_label_boundary() {
        assert!(within("example.com", "example.com"));
        assert!(within("a.b.example.com", "example.com"));
        assert!(!within("badexample.com", "example.com"));
        assert!(!within("com", "example.com"));
    }
}
