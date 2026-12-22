//! The DNS side: queries from the home's devices over UDP and TCP, each
//! refused or passed to the upstream resolver and its answer passed back
//! unchanged.

use crate::{dns, Ctx};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// How long the last try waits, and how long a TCP exchange may take.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// Queries answered at once. A home sends a few a second; a flood past
/// this is dropped rather than spending the gateway's memory on threads.
const IN_FLIGHT: usize = 64;

/// The answer for one query from `client`: a refusal, or the upstream's.
pub fn answer(
    ctx: &Ctx,
    client: IpAddr,
    query: &[u8],
    forward: impl Fn(&[u8]) -> Result<Vec<u8>, String>,
) -> Option<Vec<u8>> {
    let Some(name) = dns::question(query) else {
        // Not a plain query: passed through, so nothing is broken by it.
        return forward(query).ok();
    };
    // Behind a gateway that forwards its own DNS here, every query comes
    // from the gateway; the device is the MAC the gateway tagged, or the
    // sender the gateway's packet interception showed on the way in.
    let (client, tagged) = match dns::tagged_mac(query) {
        Some(m) => (client, Some(m)),
        None => match ctx.intercepted(query, &name) {
            Some(s) => (s.address, s.mac),
            None => (client, None),
        },
    };
    // A refusal is counted and reported by decide.
    if ctx.decide(client, &name, tagged.as_deref()).is_some() {
        return dns::nxdomain(query);
    }
    match forward(&dns::untagged(query)) {
        Ok(a) => Some(a),
        Err(e) => {
            eprintln!("dns-filter: upstream {} for {name}: {e}", ctx.upstream());
            ctx.count("Failed");
            dns::servfail(query)
        }
    }
}

/// When the query is sent again while no answer has come, from its
/// first sending: a lost datagram is answered a second later rather than
/// failed, the way a stub resolver retries. A device waits about five
/// seconds for its own answer, so the last try leaves time for one.
const RETRIES: [Duration; 3] = [
    Duration::from_millis(0),
    Duration::from_millis(1000),
    Duration::from_millis(2500),
];

fn forward_udp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let local: SocketAddr = if upstream.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(local).map_err(|e| format!("bind: {e}"))?;
    s.connect(upstream).map_err(|e| format!("connect: {e}"))?;
    let start = std::time::Instant::now();
    let mut buf = vec![0u8; 4096];
    let mut last = String::from("no answer");
    for (i, at) in RETRIES.iter().enumerate() {
        let until = RETRIES
            .get(i + 1)
            .copied()
            .unwrap_or(UPSTREAM_TIMEOUT + *at);
        if start.elapsed() < *at {
            std::thread::sleep(*at - start.elapsed());
        }
        if let Err(e) = s.send(query) {
            last = format!("send: {e}");
            continue;
        }
        while let Some(left) = until.checked_sub(start.elapsed()).filter(|d| !d.is_zero()) {
            s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
            match s.recv(&mut buf) {
                // Only the answer to this query: same ID.
                Ok(n) if n >= 2 && buf[..2] == query[..2] => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(_) => {}
                Err(e) => {
                    last = format!("receive: {e}");
                    break;
                }
            }
        }
    }
    Err(format!(
        "{last}, {} tries in {:.1}s",
        RETRIES.len(),
        start.elapsed().as_secs_f32()
    ))
}

fn forward_tcp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    fn e(what: &'static str) -> impl Fn(std::io::Error) -> String {
        move |err| format!("{what}: {err}")
    }
    let mut s = TcpStream::connect_timeout(&upstream, UPSTREAM_TIMEOUT).map_err(e("connect"))?;
    s.set_read_timeout(Some(UPSTREAM_TIMEOUT))
        .map_err(e("timeout"))?;
    s.set_write_timeout(Some(UPSTREAM_TIMEOUT))
        .map_err(e("timeout"))?;
    s.write_all(&(query.len() as u16).to_be_bytes())
        .map_err(e("send"))?;
    s.write_all(query).map_err(e("send"))?;
    read_framed(&mut s).ok_or_else(|| "no answer".to_string())
}

fn read_framed(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).ok()?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut msg).ok()?;
    Some(msg)
}

pub fn udp(ctx: Arc<Ctx>, socket: UdpSocket) {
    let socket = Arc::new(socket);
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        if ctx.in_flight.fetch_add(1, Ordering::SeqCst) >= IN_FLIGHT {
            ctx.in_flight.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (ctx, socket, query) = (ctx.clone(), socket.clone(), buf[..n].to_vec());
        std::thread::spawn(move || {
            let upstream = ctx.upstream();
            if let Some(a) = answer(&ctx, from.ip(), &query, |q| forward_udp(upstream, q)) {
                let _ = socket.send_to(&a, from);
            }
            ctx.in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

pub fn tcp(ctx: Arc<Ctx>, listener: TcpListener) {
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        if ctx.in_flight.fetch_add(1, Ordering::SeqCst) >= IN_FLIGHT {
            ctx.in_flight.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
            if let Ok(from) = conn.peer_addr() {
                while let Some(query) = read_framed(&mut conn) {
                    let upstream = ctx.upstream();
                    let Some(a) = answer(&ctx, from.ip(), &query, |q| forward_tcp(upstream, q))
                    else {
                        break;
                    };
                    if conn.write_all(&(a.len() as u16).to_be_bytes()).is_err()
                        || conn.write_all(&a).is_err()
                    {
                        break;
                    }
                }
            }
            ctx.in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_query_is_sent_again_and_answered() {
        let up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = up.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // The first copy is lost; the second is answered.
            up.recv_from(&mut buf).unwrap();
            let (n, from) = up.recv_from(&mut buf).unwrap();
            up.send_to(&buf[..n], from).unwrap();
        });
        let query = [0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let started = std::time::Instant::now();
        assert_eq!(forward_udp(addr, &query).as_deref(), Ok(&query[..]));
        assert!(started.elapsed() >= Duration::from_millis(900));
    }
}
