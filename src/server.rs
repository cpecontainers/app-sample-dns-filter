//! The DNS side: queries from the home's devices over UDP and TCP, each
//! refused or passed to the upstream resolver and its answer passed back
//! unchanged.

use crate::{dns, Ctx};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// Queries answered at once. A home sends a few a second; a flood past
/// this is dropped rather than spending the gateway's memory on threads.
const IN_FLIGHT: usize = 64;

/// The answer for one query from `client`: a refusal, or the upstream's.
pub fn answer(
    ctx: &Ctx,
    client: IpAddr,
    query: &[u8],
    forward: impl Fn(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let Some(name) = dns::question(query) else {
        // Not a plain query: passed through, so nothing is broken by it.
        return forward(query);
    };
    // Behind a gateway that forwards its own DNS here, every query comes
    // from the gateway; the device is the MAC the gateway tagged.
    let tagged = dns::tagged_mac(query);
    // A refusal is counted and reported by decide.
    if ctx.decide(client, &name, tagged.as_deref()).is_some() {
        return dns::nxdomain(query);
    }
    match forward(&dns::untagged(query)) {
        Some(a) => Some(a),
        None => {
            ctx.count("Failed");
            dns::servfail(query)
        }
    }
}

fn forward_udp(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let local: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let s = UdpSocket::bind(local).ok()?;
    s.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    s.connect(upstream).ok()?;
    s.send(query).ok()?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = s.recv(&mut buf).ok()?;
        // Only the answer to this query: same ID.
        if n >= 2 && buf[..2] == query[..2] {
            buf.truncate(n);
            return Some(buf);
        }
    }
}

fn forward_tcp(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&upstream, UPSTREAM_TIMEOUT).ok()?;
    s.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    s.set_write_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    s.write_all(&(query.len() as u16).to_be_bytes()).ok()?;
    s.write_all(query).ok()?;
    read_framed(&mut s)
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
