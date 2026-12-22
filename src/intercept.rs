//! Which home device sent a query, where the gateway hides it.
//!
//! prplOS forwards the home's DNS to the app with a port forward that
//! also rewrites the source to the gateway's own address, so every query
//! arrives from the gateway. Its PacketInterception component can hand
//! the app each query on its way in, before that rewrite: the app reads
//! the sender's address and MAC from it, notes them against the query's
//! ID and name, and lets the packet through. The packet reaches the app's
//! DNS socket only after that, so the note is always there first.
//!
//! The socket speaks IMTP, the framing of USP's Unix domain socket
//! transport: `_USP`, a 32-bit big-endian length, then records of a type
//! byte, a 32-bit big-endian length and the value. The values are the C
//! structures of prpl's libnetlink-utils and libpacket-interception, in
//! the gateway's byte order.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SYNC: &[u8; 4] = b"_USP";
const PACKET_ID: u8 = 205;
const PACKET_META: u8 = 206;
const PACKET_PAYLOAD: u8 = 207;
const PACKET_VERDICT: u8 = 208;
/// `packet_data_t` is packed: family, hwproto, hook, mark, a 12-byte
/// timestamp and four interface indexes come before the hardware address.
const META_HWADDR: usize = 36;
const META_HWADDR_LEN: usize = 44;
const NF_ACCEPT: u32 = 1;
/// How long a note is kept: the query reaches the app within milliseconds.
const KEEP: Duration = Duration::from_secs(5);

/// One query as it entered the gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Sender {
    pub address: IpAddr,
    pub mac: Option<String>,
}

/// Queries seen on their way in, by DNS ID and question name.
#[derive(Default)]
pub struct Seen {
    by_query: HashMap<(u16, String), (Sender, Instant)>,
}

impl Seen {
    pub fn note(&mut self, id: u16, name: String, sender: Sender) {
        let now = Instant::now();
        self.by_query
            .retain(|_, (_, at)| now.duration_since(*at) < KEEP);
        self.by_query.insert((id, name), (sender, now));
    }

    /// Who sent the query with this ID and name, once.
    pub fn take(&mut self, id: u16, name: &str) -> Option<Sender> {
        let (sender, at) = self.by_query.remove(&(id, name.to_string()))?;
        (at.elapsed() < KEEP).then_some(sender)
    }
}

/// The records of one frame, by type.
fn records(body: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let kind = *body.get(at)?;
        let len = u32::from_be_bytes(body.get(at + 1..at + 5)?.try_into().ok()?) as usize;
        out.push((kind, body.get(at + 5..at + 5 + len)?));
        at += 5 + len;
    }
    Some(out)
}

fn record(kind: u8, value: &[u8], out: &mut Vec<u8>) {
    out.push(kind);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// The frame that lets the packet with this ID through unchanged.
pub fn accept(packet_id: &[u8]) -> Vec<u8> {
    // packet_verdict_t: verdict, mark, mark_mask, connmark, connmark_mask
    // (a zero mask leaves a mark as it is), offload, then padding.
    let mut verdict = [0u8; 24];
    verdict[..4].copy_from_slice(&NF_ACCEPT.to_ne_bytes());
    let mut body = Vec::new();
    record(PACKET_ID, packet_id, &mut body);
    record(PACKET_VERDICT, &verdict, &mut body);
    let mut frame = SYNC.to_vec();
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// A query in a frame: its packet ID, who sent it, its DNS ID and name.
/// `None` for a frame that is not an IPv4 or IPv6 UDP DNS query.
pub fn query(body: &[u8]) -> Option<(Vec<u8>, Sender, u16, String)> {
    let recs = records(body)?;
    let find = |k| recs.iter().find(|(kind, _)| *kind == k).map(|(_, v)| *v);
    let id = find(PACKET_ID)?.to_vec();
    let meta = find(PACKET_META);
    let packet = find(PACKET_PAYLOAD)?;
    let (address, udp) = match packet.first()? >> 4 {
        4 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            (*packet.get(9)? == 17).then_some(())?;
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            (IpAddr::from(src), packet.get(ihl..)?)
        }
        6 => {
            (*packet.get(6)? == 17).then_some(())?;
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            (IpAddr::from(src), packet.get(40..)?)
        }
        _ => return None,
    };
    let dns = udp.get(8..)?;
    let dns_id = u16::from_be_bytes(dns.get(..2)?.try_into().ok()?);
    let name = crate::dns::question(dns)?;
    let mac = meta.and_then(|m| {
        let len = u16::from_ne_bytes(
            m.get(META_HWADDR_LEN..META_HWADDR_LEN + 2)?
                .try_into()
                .ok()?,
        );
        let hw = m.get(META_HWADDR..META_HWADDR + 6)?;
        (len == 6).then(|| {
            hw.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        })
    });
    Some((id, Sender { address, mac }, dns_id, name))
}

/// Reads one frame's body. `None` at the end of the stream.
fn read_frame(s: &mut UnixStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 8];
    match s.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    if &head[..4] != SYNC {
        return Err(std::io::Error::other("not an IMTP frame"));
    }
    let mut body = vec![0u8; u32::from_be_bytes(head[4..].try_into().unwrap()) as usize];
    s.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Takes queries from the gateway's PacketInterception socket for as long
/// as the app runs, reconnecting when the gateway closes it. Every packet
/// is let through: the app answers the query itself.
pub fn run(path: String, seen: Arc<Mutex<Seen>>) {
    let mut said = false;
    loop {
        match UnixStream::connect(&path) {
            Ok(mut s) => {
                eprintln!("dns-filter: packet interception: connected to {path}");
                said = false;
                loop {
                    let body = match read_frame(&mut s) {
                        Ok(Some(b)) => b,
                        Ok(None) => break,
                        Err(e) => {
                            eprintln!("dns-filter: packet interception: {e}");
                            break;
                        }
                    };
                    let Some(recs) = records(&body) else { continue };
                    let Some(id) = recs
                        .iter()
                        .find(|(k, _)| *k == PACKET_ID)
                        .map(|(_, v)| v.to_vec())
                    else {
                        continue;
                    };
                    if let Some((_, sender, dns_id, name)) = query(&body) {
                        seen.lock().unwrap().note(dns_id, name, sender);
                    }
                    if let Err(e) = s.write_all(&accept(&id)) {
                        eprintln!("dns-filter: packet interception: {e}");
                        break;
                    }
                }
            }
            Err(e) if !said => {
                eprintln!("dns-filter: packet interception: {path}: {e}");
                said = true;
            }
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_for(src: [u8; 4], mac: [u8; 6], dns_id: u16, name: &str) -> Vec<u8> {
        let mut dns = dns_id.to_be_bytes().to_vec();
        dns.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut udp = vec![0xc3, 0x50, 0x14, 0xe9, 0, 0, 0, 0];
        udp.extend_from_slice(&dns);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&[192, 168, 3, 104]);
        ip.extend_from_slice(&udp);
        let mut meta = vec![0u8; 62];
        meta[META_HWADDR..META_HWADDR + 6].copy_from_slice(&mac);
        meta[META_HWADDR_LEN..META_HWADDR_LEN + 2].copy_from_slice(&6u16.to_ne_bytes());
        let mut body = Vec::new();
        record(PACKET_ID, &[0, 0, 0, 0, 7, 0, 0, 0], &mut body);
        record(PACKET_META, &meta, &mut body);
        record(PACKET_PAYLOAD, &ip, &mut body);
        body
    }

    #[test]
    fn a_query_is_read_with_its_sender() {
        let body = frame_for(
            [192, 168, 1, 50],
            [2, 0, 0, 0, 0, 0x10],
            0x1234,
            "fortnite.com",
        );
        let (id, sender, dns_id, name) = query(&body).unwrap();
        assert_eq!(id, [0, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(sender.address, "192.168.1.50".parse::<IpAddr>().unwrap());
        assert_eq!(sender.mac.as_deref(), Some("02:00:00:00:00:10"));
        assert_eq!((dns_id, name.as_str()), (0x1234, "fortnite.com"));
    }

    #[test]
    fn the_verdict_echoes_the_packet_id_and_accepts() {
        let f = accept(&[0, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(&f[..4], b"_USP");
        let recs = records(&f[8..]).unwrap();
        assert_eq!(recs[0], (PACKET_ID, &[0u8, 0, 0, 0, 7, 0, 0, 0][..]));
        assert_eq!(recs[1].0, PACKET_VERDICT);
        assert_eq!(recs[1].1.len(), 24);
        assert_eq!(
            u32::from_ne_bytes(recs[1].1[..4].try_into().unwrap()),
            NF_ACCEPT
        );
    }

    #[test]
    fn a_note_is_taken_once() {
        let mut seen = Seen::default();
        let s = Sender {
            address: "192.168.1.50".parse().unwrap(),
            mac: None,
        };
        seen.note(7, "example.com".into(), s.clone());
        assert_eq!(seen.take(7, "example.com"), Some(s));
        assert_eq!(seen.take(7, "example.com"), None);
    }
}
