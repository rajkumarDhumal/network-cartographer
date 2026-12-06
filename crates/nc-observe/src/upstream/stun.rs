//! STUN (RFC 5389) Binding client: learns the public (server-reflexive) IPv4 address and port.
//!
//! Only used when "internet diagnostics" is enabled (callers enforce that). One UDP request per server,
//! retransmitted once at half the timeout.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::discovery::announce::pseudo_random;

/// Public STUN servers tried in order by callers.
pub const DEFAULT_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Pre-RFC 5389 drafts used this code point for XOR-MAPPED-ADDRESS; some old servers still send it.
const ATTR_XOR_MAPPED_ADDRESS_OLD: u16 = 0x8020;
const FAMILY_IPV4: u8 = 0x01;

/// 20-byte Binding Request with no attributes.
pub fn build_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // message length 0
    m[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m[8..20].copy_from_slice(txid);
    m
}

/// Random 96-bit transaction id.
pub fn new_txid() -> [u8; 12] {
    let a = pseudo_random().to_be_bytes();
    let b = pseudo_random().to_be_bytes();
    let mut t = [0u8; 12];
    t[..8].copy_from_slice(&a);
    t[8..].copy_from_slice(&b[..4]);
    t
}

/// Parse a Binding Success Response for transaction `txid`. Prefers XOR-MAPPED-ADDRESS, falls back to
/// MAPPED-ADDRESS. None for other message types, a wrong cookie/txid, IPv6-only answers or garbage.
pub fn parse_binding_response(msg: &[u8], txid: &[u8; 12]) -> Option<SocketAddrV4> {
    if msg.len() < 20 {
        return None;
    }
    let mtype = u16::from_be_bytes([msg[0], msg[1]]);
    let mlen = u16::from_be_bytes([msg[2], msg[3]]) as usize;
    let cookie = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
    if mtype != BINDING_SUCCESS || cookie != MAGIC_COOKIE || &msg[8..20] != txid {
        return None;
    }
    // Tolerate a truncated datagram: parse what is there.
    let attrs = &msg[20..msg.len().min(20 + mlen)];
    let mut xor = None;
    let mut plain = None;
    let mut pos = 0;
    while pos + 4 <= attrs.len() {
        let atype = u16::from_be_bytes([attrs[pos], attrs[pos + 1]]);
        let alen = u16::from_be_bytes([attrs[pos + 2], attrs[pos + 3]]) as usize;
        let Some(value) = attrs.get(pos + 4..pos + 4 + alen) else { break };
        match atype {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_OLD if xor.is_none() => {
                xor = parse_address(value).map(|(port, ip)| {
                    let port = port ^ (MAGIC_COOKIE >> 16) as u16;
                    let ip = u32::from(ip) ^ MAGIC_COOKIE;
                    SocketAddrV4::new(Ipv4Addr::from(ip), port)
                });
            }
            ATTR_MAPPED_ADDRESS if plain.is_none() => {
                plain = parse_address(value).map(|(port, ip)| SocketAddrV4::new(ip, port));
            }
            _ => {}
        }
        // Attributes are padded to a multiple of 4 bytes.
        pos += 4 + alen.div_ceil(4) * 4;
    }
    xor.or(plain)
}

/// (port, address) of an IPv4 (XOR-)MAPPED-ADDRESS value, not yet un-XORed.
fn parse_address(v: &[u8]) -> Option<(u16, Ipv4Addr)> {
    if v.len() < 8 || v[1] != FAMILY_IPV4 {
        return None;
    }
    Some((u16::from_be_bytes([v[2], v[3]]), Ipv4Addr::new(v[4], v[5], v[6], v[7])))
}

fn resolve_v4(server: &str) -> io::Result<SocketAddrV4> {
    server
        .to_socket_addrs()?
        .find_map(|a| match a {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, format!("{server}: no IPv4 address")))
}

/// Mapping-behaviour test (plan v1.1): query each server from ONE local UDP socket, so the NAT's
/// mapping for the same internal ip:port can be compared across destinations.
/// Returns the local port and, per server that answered, the mapped public address.
pub fn mapping_test(servers: &[&str], timeout: Duration) -> io::Result<(u16, Vec<(String, SocketAddrV4)>)> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    let local_port = sock.local_addr()?.port();
    let mut out = vec![];
    for s in servers {
        let Ok(dest) = resolve_v4(s) else { continue };
        if let Ok(m) = binding_on(&sock, dest, timeout) {
            out.push(((*s).to_string(), m));
        }
    }
    Ok((local_port, out))
}

/// Port-allocation probe (Phase 9, spike X2): `n` fresh UDP sockets, one Binding each, `gap` apart.
/// Returns (local port, mapped public address) for each socket that got an answer. Load: `n` tiny UDP
/// packets to one STUN server: the same as a video call setting up.
pub fn port_block_probe(server: &str, n: u32, gap: Duration, timeout: Duration) -> io::Result<Vec<(u16, SocketAddrV4)>> {
    let dest = resolve_v4(server)?;
    let mut out = vec![];
    for i in 0..n {
        if i > 0 {
            std::thread::sleep(gap);
        }
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        let local = sock.local_addr()?.port();
        if let Ok(m) = binding_on(&sock, dest, timeout) {
            out.push((local, m));
        }
    }
    Ok(out)
}

/// One Binding transaction on an unconnected socket; replies from other sources are ignored.
fn binding_on(sock: &UdpSocket, dest: SocketAddrV4, timeout: Duration) -> io::Result<SocketAddrV4> {
    let txid = new_txid();
    let req = build_binding_request(&txid);
    let start = Instant::now();
    let deadline = start + timeout;
    let mut retransmit_at = Some(start + timeout / 2);
    sock.send_to(&req, dest)?;
    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("{dest}: no STUN response")));
        }
        if let Some(at) = retransmit_at
            && now >= at
        {
            let _ = sock.send_to(&req, dest);
            retransmit_at = None;
        }
        let until = retransmit_at.map_or(deadline, |at| at.min(deadline));
        sock.set_read_timeout(Some(until.saturating_duration_since(now).max(Duration::from_millis(1))))?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from == SocketAddr::V4(dest) => {
                if let Some(addr) = parse_binding_response(&buf[..n], &txid) {
                    return Ok(addr);
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Send a Binding Request to `server` ("host:port", resolved to IPv4) and return the mapped address.
/// Retransmits once at half the timeout. Errors: resolution failure, no IPv4 address, socket errors,
/// `TimedOut` when no valid response arrived.
pub fn binding(server: &str, timeout: Duration) -> io::Result<SocketAddrV4> {
    let dest = resolve_v4(server)?;
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    sock.connect(dest)?;
    let txid = new_txid();
    let req = build_binding_request(&txid);
    let start = Instant::now();
    let deadline = start + timeout;
    let mut retransmit_at = Some(start + timeout / 2);
    sock.send(&req)?;
    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("{server}: no STUN response")));
        }
        if let Some(at) = retransmit_at
            && now >= at
        {
            let _ = sock.send(&req);
            retransmit_at = None;
        }
        let until = retransmit_at.map_or(deadline, |at| at.min(deadline));
        let wait = until.saturating_duration_since(now).max(Duration::from_millis(1));
        sock.set_read_timeout(Some(wait))?;
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Some(addr) = parse_binding_response(&buf[..n], &txid) {
                    return Ok(addr);
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            // ICMP port unreachable surfaces as ConnectionReset on Windows: the server is not listening.
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn attr(t: u16, v: &[u8]) -> Vec<u8> {
        let mut a = t.to_be_bytes().to_vec();
        a.extend_from_slice(&(v.len() as u16).to_be_bytes());
        a.extend_from_slice(v);
        while !a.len().is_multiple_of(4) {
            a.push(0);
        }
        a
    }

    fn response(attrs: &[Vec<u8>], txid: &[u8; 12]) -> Vec<u8> {
        let body: Vec<u8> = attrs.concat();
        let mut m = BINDING_SUCCESS.to_be_bytes().to_vec();
        m.extend_from_slice(&(body.len() as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(txid);
        m.extend_from_slice(&body);
        m
    }

    fn xor_value(ip: Ipv4Addr, port: u16) -> Vec<u8> {
        let xport = port ^ 0x2112;
        let xip = u32::from(ip) ^ 0x2112_A442;
        let mut v = vec![0, 1];
        v.extend_from_slice(&xport.to_be_bytes());
        v.extend_from_slice(&xip.to_be_bytes());
        v
    }

    fn plain_value(ip: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut v = vec![0, 1];
        v.extend_from_slice(&port.to_be_bytes());
        v.extend_from_slice(&ip.octets());
        v
    }

    #[test]
    fn request_layout() {
        let r = build_binding_request(&TXID);
        assert_eq!(&r[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&r[8..], &TXID);
        assert_ne!(new_txid(), new_txid());
    }

    #[test]
    fn parses_xor_mapped_preferred() {
        let public = Ipv4Addr::new(203, 0, 113, 77);
        let msg = response(
            &[
                attr(0x8022, b"test software"), // SOFTWARE (odd length, padded)
                attr(ATTR_MAPPED_ADDRESS, &plain_value(Ipv4Addr::new(192, 0, 2, 1), 1)),
                attr(ATTR_XOR_MAPPED_ADDRESS, &xor_value(public, 54321)),
            ],
            &TXID,
        );
        assert_eq!(parse_binding_response(&msg, &TXID), Some(SocketAddrV4::new(public, 54321)));
    }

    #[test]
    fn falls_back_to_mapped_address() {
        let msg = response(&[attr(ATTR_MAPPED_ADDRESS, &plain_value(Ipv4Addr::new(198, 51, 100, 9), 4000))], &TXID);
        assert_eq!(parse_binding_response(&msg, &TXID), Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 4000)));
        // IPv6 XOR-MAPPED-ADDRESS is skipped, MAPPED-ADDRESS used.
        let mut v6 = vec![0, 2, 0, 1];
        v6.extend_from_slice(&[0u8; 16]);
        let msg =
            response(&[attr(ATTR_XOR_MAPPED_ADDRESS, &v6), attr(ATTR_MAPPED_ADDRESS, &plain_value(Ipv4Addr::new(198, 51, 100, 9), 4000))], &TXID);
        assert_eq!(parse_binding_response(&msg, &TXID).map(|a| *a.ip()), Some(Ipv4Addr::new(198, 51, 100, 9)));
    }

    #[test]
    fn rejects_wrong_txid_type_cookie() {
        let good = response(&[attr(ATTR_XOR_MAPPED_ADDRESS, &xor_value(Ipv4Addr::new(1, 2, 3, 4), 5))], &TXID);
        assert!(parse_binding_response(&good, &TXID).is_some());
        assert!(parse_binding_response(&good, &[0; 12]).is_none());
        let mut bad_type = good.clone();
        bad_type[1] = 0x11; // 0x0111 = error response
        assert!(parse_binding_response(&bad_type, &TXID).is_none());
        let mut bad_cookie = good.clone();
        bad_cookie[4] = 0;
        assert!(parse_binding_response(&bad_cookie, &TXID).is_none());
        assert!(parse_binding_response(&response(&[], &TXID), &TXID).is_none());
        assert!(parse_binding_response(&[], &TXID).is_none());
    }

    #[test]
    fn malformed_no_panic() {
        let good = response(&[attr(0x8022, b"abc"), attr(ATTR_XOR_MAPPED_ADDRESS, &xor_value(Ipv4Addr::new(1, 2, 3, 4), 5))], &TXID);
        for i in 0..good.len() {
            let _ = parse_binding_response(&good[..i], &TXID);
        }
        for i in 20..good.len() {
            for b in [0u8, 0xFF, 0x7F] {
                let mut m = good.clone();
                m[i] = b;
                let _ = parse_binding_response(&m, &TXID);
            }
        }
        // Length fields pointing past the end.
        let mut m = good.clone();
        m[2] = 0xFF;
        m[3] = 0xFF;
        let _ = parse_binding_response(&m, &TXID);
    }
}
