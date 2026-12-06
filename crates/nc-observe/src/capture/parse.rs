//! Frame parsing (Phase 7). Pure, allocation-light and panic-free on any input (truncated, mutated, hostile).
//!
//! Input is an Ethernet-framed (DLT_EN10MB) frame. Output is header fields plus a small set of decoded,
//! whitelisted application events (DNS/mDNS/LLMNR/NBNS names, mDNS offered/sought service types with SRV ports
//! and whitelisted TXT keys, DHCP options, ARP/ND fields, SSDP USN/SERVER/LOCATION/NT/NTS/ST, WS-Discovery
//! action and types, IGMP/MLD joined groups). **No other payload bytes leave this module**: there is no field
//! that carries raw payload.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Frame, LocalIdentity};

pub mod arp;
pub mod dhcp;
pub mod dns;
pub mod igmp;
pub mod ndp;
pub mod ssdp;
pub mod wsd;

pub use arp::{ArpKind, ArpMsg};
pub use dhcp::DhcpMsg;
pub use dns::{DnsMsg, LlmnrName, MdnsNames, MdnsOffer, MdnsQuery, NbnsName};
pub use igmp::McastReport;
pub use ndp::NdpMsg;
pub use ssdp::{SsdpNotify, SsdpSearch};
pub use wsd::{WsdKind, WsdMsg};

pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IPV6: u16 = 0x86DD;
pub const ETH_VLAN: u16 = 0x8100;
pub const ETH_QINQ: u16 = 0x88A8;
pub const ETH_EAPOL: u16 = 0x888E;
pub const ETH_LLDP: u16 = 0x88CC;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_IGMP: u8 = 2;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;

/// Max IPv6 extension headers walked before giving up on the transport header.
const MAX_IPV6_EXT: usize = 8;
/// Max VLAN tags unwrapped (802.1Q, QinQ).
const MAX_VLAN_TAGS: usize = 2;

/// The three visibility bands of plan M4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Band {
    OwnUnicast,
    BroadcastMulticast,
    OtherUnicast,
}

/// Layer-2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L2 {
    pub src: [u8; 6],
    pub dst: [u8; 6],
    /// Inner ethertype after VLAN tags (an 802.3 length value for LLC frames).
    pub ethertype: u16,
    /// Outer VLAN id, when tagged.
    pub vlan: Option<u16>,
}

/// A decoded application-level event. At most one per frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Dns(DnsMsg),
    Mdns(MdnsNames),
    Llmnr(LlmnrName),
    Nbns(NbnsName),
    Dhcp(DhcpMsg),
    Arp(ArpMsg),
    Ndp(NdpMsg),
    Ssdp(SsdpNotify),
    /// mDNS query: service types the sender looks for.
    MdnsQuery(MdnsQuery),
    /// SSDP M-SEARCH: the search target the sender looks for.
    SsdpSearch(SsdpSearch),
    /// WS-Discovery Hello/Bye/Probe/…Matches.
    Wsd(WsdMsg),
    /// IGMP / MLD membership report.
    Mcast(McastReport),
}

/// Everything extracted from one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// None when the frame is shorter than an Ethernet header.
    pub l2: Option<L2>,
    pub band: Band,
    /// "arp", "ipv4/tcp", "ipv6/icmpv6", "eapol", "lldp", "ipv4/igmp", "ipv4/other", "llc", "other:0x88b5", "truncated".
    pub protocol: String,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    /// IPv4 protocol / IPv6 final next-header.
    pub ip_proto: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    /// IPv4 TTL / IPv6 hop limit.
    pub ttl: Option<u8>,
    pub event: Option<Event>,
}

impl Parsed {
    fn empty() -> Self {
        Self {
            l2: None,
            band: Band::OtherUnicast,
            protocol: "truncated".into(),
            src_ip: None,
            dst_ip: None,
            ip_proto: None,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            ttl: None,
            event: None,
        }
    }

    /// Flow protocol name: tcp | udp | icmp | icmpv6 | other.
    pub fn transport(&self) -> &'static str {
        match self.ip_proto {
            Some(IPPROTO_TCP) => "tcp",
            Some(IPPROTO_UDP) => "udp",
            Some(IPPROTO_ICMP) => "icmp",
            Some(IPPROTO_ICMPV6) => "icmpv6",
            _ => "other",
        }
    }
}

// ---- byte helpers (shared by the submodules) ----

pub(crate) fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at.checked_add(1)?)?]))
}

pub(crate) fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn mac_at(b: &[u8], at: usize) -> Option<[u8; 6]> {
    b.get(at..at.checked_add(6)?)?.try_into().ok()
}

pub(crate) fn ipv4_at(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(Ipv4Addr::from(s))
}

pub(crate) fn ipv6_at(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    let s: [u8; 16] = b.get(at..at.checked_add(16)?)?.try_into().ok()?;
    Some(Ipv6Addr::from(s))
}

/// Printable text from untrusted bytes: lossy UTF-8, control characters dropped, trimmed, at most `max` chars.
pub(crate) fn clean_text(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    let out: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    out.trim().to_string()
}

/// Does `s` look like a hardware or device identifier: a MAC ("aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff"), a UUID,
/// or any run of ≥ 12 hex digits (serial numbers, device ids)?
pub(crate) fn looks_like_identifier(s: &str) -> bool {
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 12 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    // MACs with separators: 12 hex digits in groups of 2 or 4, and nothing but separators between them.
    let hex: usize = s.chars().filter(char::is_ascii_hexdigit).count();
    let only_hex_and_sep = s.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.'));
    let groups: Vec<usize> = s.split([':', '-', '.']).map(str::len).collect();
    only_hex_and_sep && hex == 12 && (groups.len() == 6 && groups.iter().all(|g| *g == 2) || groups.len() == 3 && groups.iter().all(|g| *g == 4))
}

/// A cleaned announcement value ([`clean_text`], ≤ `max` chars), or None when empty or identifier-like.
pub(crate) fn safe_value(bytes: &[u8], max: usize) -> Option<String> {
    let v = clean_text(bytes, max);
    (!v.is_empty() && !looks_like_identifier(&v)).then_some(v)
}

/// "http://host:port/path?q" → "host:port" (default port 80 for http, 443 for https). No path, query or user info.
pub(crate) fn url_host_port(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    if authority.is_empty() || authority.len() > 64 {
        return None;
    }
    let has_port = match authority.rfind(':') {
        Some(i) => authority.rfind(']').is_none_or(|b| i > b) && authority[i + 1..].parse::<u16>().is_ok(),
        None => false,
    };
    if has_port {
        return Some(authority.to_string());
    }
    let port = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Some(authority.to_string()),
    };
    Some(format!("{authority}:{port}"))
}

// ---- frame parsing ----

/// Parse one Ethernet frame. Never panics; a damaged layer stops decoding at that layer.
pub fn parse_frame(f: &Frame, local: &LocalIdentity) -> Parsed {
    let d = f.data;
    let mut p = Parsed::empty();
    let (Some(dst), Some(src), Some(mut ethertype)) = (mac_at(d, 0), mac_at(d, 6), be16(d, 12)) else {
        return p;
    };
    let mut off = 14usize;
    let mut vlan = None;
    let mut tag_truncated = false;
    for _ in 0..MAX_VLAN_TAGS {
        if !matches!(ethertype, ETH_VLAN | ETH_QINQ | 0x9100) {
            break;
        }
        match (be16(d, off), be16(d, off + 2)) {
            (Some(tci), Some(inner)) => {
                vlan.get_or_insert(tci & 0x0FFF);
                ethertype = inner;
                off += 4;
            }
            _ => {
                tag_truncated = true;
                break;
            }
        }
    }
    p.l2 = Some(L2 { src, dst, ethertype, vlan });
    let body = d.get(off..).unwrap_or(&[]);

    p.protocol = if tag_truncated {
        "truncated".into()
    } else {
        match ethertype {
            ETH_ARP => {
                p.event = arp::parse(body).map(Event::Arp);
                "arp".into()
            }
            ETH_IPV4 => parse_ipv4(body, &mut p),
            ETH_IPV6 => parse_ipv6(body, &mut p),
            ETH_EAPOL => "eapol".into(),
            ETH_LLDP => "lldp".into(),
            t if t < 0x0600 => "llc".into(),
            t => format!("other:0x{t:04x}"),
        }
    };
    p.band = band(&src, &dst, p.src_ip, p.dst_ip, local);
    p
}

fn band(src: &[u8; 6], dst: &[u8; 6], sip: Option<IpAddr>, dip: Option<IpAddr>, local: &LocalIdentity) -> Band {
    if dst[0] & 1 == 1 {
        return Band::BroadcastMulticast;
    }
    let mac_ours = local.macs.iter().any(|m| m == src || m == dst);
    let ip_ours = [sip, dip].into_iter().flatten().any(|ip| is_local_ip(ip, local));
    if mac_ours || ip_ours { Band::OwnUnicast } else { Band::OtherUnicast }
}

/// Is `ip` one of the observer's own addresses?
pub fn is_local_ip(ip: IpAddr, local: &LocalIdentity) -> bool {
    match ip {
        IpAddr::V4(a) => local.ipv4.contains(&a),
        IpAddr::V6(a) => local.ipv6.contains(&a),
    }
}

fn parse_ipv4(ip: &[u8], p: &mut Parsed) -> String {
    let Some(&vihl) = ip.first() else { return "ipv4/other".into() };
    let ihl = usize::from(vihl & 0x0F) * 4;
    if vihl >> 4 != 4 || ihl < 20 || ip.len() < ihl {
        return "ipv4/other".into();
    }
    let (Some(total), Some(frag), Some(src), Some(dst)) = (be16(ip, 2), be16(ip, 6), ipv4_at(ip, 12), ipv4_at(ip, 16)) else {
        return "ipv4/other".into();
    };
    let proto = ip[9];
    p.ttl = Some(ip[8]);
    p.ip_proto = Some(proto);
    p.src_ip = Some(IpAddr::V4(src));
    p.dst_ip = Some(IpAddr::V4(dst));
    let total = usize::from(total);
    let end = if total >= ihl { total.min(ip.len()) } else { ip.len() };
    let first_fragment = frag & 0x1FFF == 0;
    if first_fragment && let Some(l4) = ip.get(ihl..end) {
        parse_l4(proto, l4, p);
    }
    match proto {
        IPPROTO_TCP => "ipv4/tcp",
        IPPROTO_UDP => "ipv4/udp",
        IPPROTO_ICMP => "ipv4/icmp",
        IPPROTO_IGMP => "ipv4/igmp",
        _ => "ipv4/other",
    }
    .into()
}

fn parse_ipv6(ip: &[u8], p: &mut Parsed) -> String {
    let Some(&v) = ip.first() else { return "ipv6/other".into() };
    let (Some(plen), Some(src), Some(dst)) = (be16(ip, 4), ipv6_at(ip, 8), ipv6_at(ip, 24)) else {
        return "ipv6/other".into();
    };
    if v >> 4 != 6 {
        return "ipv6/other".into();
    }
    p.ttl = Some(ip[7]);
    p.src_ip = Some(IpAddr::V6(src));
    p.dst_ip = Some(IpAddr::V6(dst));
    let end = if plen == 0 { ip.len() } else { (40 + usize::from(plen)).min(ip.len()) };
    let mut next = ip[6];
    let mut off = 40usize;
    let mut l4_ok = true;
    for _ in 0..MAX_IPV6_EXT {
        let ext_len = match next {
            0 | 43 | 60 => ip.get(off + 1).map(|l| (usize::from(*l) + 1) * 8),
            51 => ip.get(off + 1).map(|l| (usize::from(*l) + 2) * 4),
            44 => {
                if be16(ip, off + 2).is_none_or(|fo| fo >> 3 != 0) {
                    l4_ok = false;
                }
                Some(8)
            }
            _ => break,
        };
        let (Some(len), Some(&n)) = (ext_len, ip.get(off)) else {
            l4_ok = false;
            break;
        };
        next = n;
        off += len;
    }
    if matches!(next, 0 | 43 | 60 | 51 | 44) {
        l4_ok = false; // too many extension headers
    }
    p.ip_proto = Some(next);
    if l4_ok && let Some(l4) = ip.get(off..end) {
        parse_l4(next, l4, p);
    }
    match next {
        IPPROTO_TCP => "ipv6/tcp",
        IPPROTO_UDP => "ipv6/udp",
        IPPROTO_ICMPV6 => "ipv6/icmpv6",
        _ => "ipv6/other",
    }
    .into()
}

fn parse_l4(proto: u8, l4: &[u8], p: &mut Parsed) {
    match proto {
        IPPROTO_TCP => {
            let (Some(sp), Some(dp), Some(&doff), Some(&flags)) = (be16(l4, 0), be16(l4, 2), l4.get(12), l4.get(13)) else {
                return;
            };
            p.src_port = Some(sp);
            p.dst_port = Some(dp);
            p.tcp_flags = Some(flags);
            // DNS over TCP: best effort when one segment carries a whole length-prefixed message.
            if sp == 53 || dp == 53 {
                let hdr = usize::from(doff >> 4) * 4;
                if hdr >= 20
                    && let Some(seg) = l4.get(hdr..)
                    && let Some(mlen) = be16(seg, 0)
                    && let Some(msg) = seg.get(2..2 + usize::from(mlen))
                {
                    p.event = dns::parse_unicast(msg).map(Event::Dns);
                }
            }
        }
        IPPROTO_UDP => {
            let (Some(sp), Some(dp), Some(ulen)) = (be16(l4, 0), be16(l4, 2), be16(l4, 4)) else { return };
            p.src_port = Some(sp);
            p.dst_port = Some(dp);
            let end = if usize::from(ulen) >= 8 { usize::from(ulen).min(l4.len()) } else { l4.len() };
            let payload = l4.get(8..end).unwrap_or(&[]);
            p.event = udp_event(sp, dp, payload);
        }
        IPPROTO_ICMPV6 => {
            p.event = ndp::parse(l4).map(Event::Ndp).or_else(|| igmp::parse_mld(l4).map(Event::Mcast));
        }
        IPPROTO_IGMP => p.event = igmp::parse_igmp(l4).map(Event::Mcast),
        _ => {}
    }
}

fn udp_event(sp: u16, dp: u16, payload: &[u8]) -> Option<Event> {
    let either = |port: u16| sp == port || dp == port;
    if either(5353) {
        dns::parse_mdns(payload).map(Event::Mdns).or_else(|| dns::parse_mdns_query(payload).map(Event::MdnsQuery))
    } else if either(3702) {
        wsd::parse(payload).map(Event::Wsd)
    } else if either(5355) {
        dns::parse_llmnr(payload).map(Event::Llmnr)
    } else if either(137) {
        dns::parse_nbns(payload).map(Event::Nbns)
    } else if either(53) {
        dns::parse_unicast(payload).map(Event::Dns)
    } else if (either(67) && either(68)) || (sp == 67 && dp == 67) {
        dhcp::parse(payload).map(Event::Dhcp)
    } else if either(1900) {
        ssdp::parse(payload).map(Event::Ssdp).or_else(|| ssdp::parse_search(payload).map(Event::SsdpSearch))
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Byte-by-byte frame builders shared by the parser and aggregator tests.
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const ME: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    pub const GW: [u8; 6] = [0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5];
    pub const PEER: [u8; 6] = [0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03];
    pub const BCAST: [u8; 6] = [0xff; 6];
    pub const MY_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    pub const GW_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    pub const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

    pub fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(14 + body.len());
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8, l4: &[u8]) -> Vec<u8> {
        let total = (20 + l4.len()) as u16;
        let mut h = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, ttl, proto, 0, 0];
        h[2..4].copy_from_slice(&total.to_be_bytes());
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(l4);
        h
    }

    pub fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: u8, hop: u8, l4: &[u8]) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        h.push(next);
        h.push(hop);
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(l4);
        h
    }

    pub fn udp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sp.to_be_bytes());
        u.extend_from_slice(&dp.to_be_bytes());
        u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        u
    }

    pub fn tcp(sp: u16, dp: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sp.to_be_bytes());
        t.extend_from_slice(&dp.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend_from_slice(payload);
        t
    }

    pub fn udp4_frame(dst_mac: [u8; 6], src_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        eth(dst_mac, src_mac, 0x0800, &ipv4(src, dst, 17, 64, &udp(sp, dp, payload)))
    }

    pub fn tcp4_frame(dst_mac: [u8; 6], src_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, flags: u8) -> Vec<u8> {
        eth(dst_mac, src_mac, 0x0800, &ipv4(src, dst, 6, 64, &tcp(sp, dp, flags, &[])))
    }

    /// ARP (Ethernet/IPv4) body.
    pub fn arp_body(op: u16, sha: [u8; 6], spa: Ipv4Addr, tha: [u8; 6], tpa: Ipv4Addr) -> Vec<u8> {
        let mut a = vec![0, 1, 0x08, 0x00, 6, 4];
        a.extend_from_slice(&op.to_be_bytes());
        a.extend_from_slice(&sha);
        a.extend_from_slice(&spa.octets());
        a.extend_from_slice(&tha);
        a.extend_from_slice(&tpa.octets());
        a
    }

    pub fn arp_frame(dst: [u8; 6], op: u16, sha: [u8; 6], spa: Ipv4Addr, tha: [u8; 6], tpa: Ipv4Addr) -> Vec<u8> {
        eth(dst, sha, 0x0806, &arp_body(op, sha, spa, tha, tpa))
    }

    /// DNS name in wire format (uncompressed).
    pub fn qname(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    /// DNS header.
    pub fn dns_header(id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
        [id, flags, qd, an, ns, ar].iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    /// Resource record with a raw owner name and rdata.
    pub fn rr(owner: &[u8], rtype: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
        let mut v = owner.to_vec();
        v.extend_from_slice(&rtype.to_be_bytes());
        v.extend_from_slice(&class.to_be_bytes());
        v.extend_from_slice(&120u32.to_be_bytes());
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    /// A query for `name` (A, IN).
    pub fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut m = dns_header(id, 0x0100, 1, 0, 0, 0);
        m.extend_from_slice(&qname(name));
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    /// Response: question + a CNAME (owner compressed to the question) + an A record for the CNAME target
    /// (owner compressed into the CNAME rdata).
    pub fn dns_response_cname(id: u16, name: &str, cname: &str, addr: Ipv4Addr) -> Vec<u8> {
        let mut m = dns_header(id, 0x8180, 1, 2, 0, 0);
        m.extend_from_slice(&qname(name));
        m.extend_from_slice(&[0, 1, 0, 1]);
        let cname_rdata_off = m.len() + 12; // owner ptr (2) + type/class/ttl/rdlen (10)
        m.extend_from_slice(&rr(&[0xC0, 12], 5, 1, &qname(cname)));
        let ptr = [0xC0 | ((cname_rdata_off >> 8) as u8), cname_rdata_off as u8];
        m.extend_from_slice(&rr(&ptr, 1, 1, &addr.octets()));
        m
    }

    /// Deterministic xorshift for mutation tests.
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    pub fn local() -> super::LocalIdentity {
        super::LocalIdentity { macs: vec![ME], ipv4: vec![MY_IP], ipv6: vec!["fe80::11".parse().unwrap()] }
    }

    /// Every truncation and many random mutations of `frame` parse without panicking.
    pub fn no_panic(frame: &[u8], seed: u64) {
        let l = local();
        let run = |d: &[u8]| {
            let _ = super::parse_frame(&super::Frame { ts: chrono::Utc::now(), data: d, orig_len: d.len() as u32 }, &l);
        };
        for n in 0..=frame.len() {
            run(&frame[..n]);
        }
        let mut rng = Rng(seed | 1);
        for _ in 0..400 {
            let mut m = frame.to_vec();
            let flips = 1 + (rng.next() % 6) as usize;
            for _ in 0..flips {
                let i = (rng.next() as usize) % m.len().max(1);
                if let Some(b) = m.get_mut(i) {
                    *b = rng.next() as u8;
                }
            }
            let cut = (rng.next() as usize) % (m.len() + 1);
            run(&m);
            run(&m[..cut]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use chrono::Utc;

    fn parse(data: &[u8]) -> Parsed {
        parse_frame(&Frame { ts: Utc::now(), data, orig_len: data.len() as u32 }, &local())
    }

    #[test]
    fn tcp_syn_own_unicast() {
        let f = tcp4_frame(GW, ME, MY_IP, Ipv4Addr::new(1, 1, 1, 1), 50000, 443, TCP_SYN);
        let p = parse(&f);
        assert_eq!(p.protocol, "ipv4/tcp");
        assert_eq!(p.band, Band::OwnUnicast);
        assert_eq!(p.src_port, Some(50000));
        assert_eq!(p.dst_port, Some(443));
        assert_eq!(p.tcp_flags, Some(TCP_SYN));
        assert_eq!(p.ttl, Some(64));
        assert_eq!(p.transport(), "tcp");
        no_panic(&f, 1);
    }

    #[test]
    fn other_unicast_and_broadcast_bands() {
        let f = tcp4_frame(PEER, GW, Ipv4Addr::new(8, 8, 8, 8), PEER_IP, 443, 40000, 0x10);
        assert_eq!(parse(&f).band, Band::OtherUnicast);
        let a = arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], GW_IP);
        assert_eq!(parse(&a).band, Band::BroadcastMulticast);
        // Our own broadcast is still the broadcast band.
        let a = arp_frame(BCAST, 1, ME, MY_IP, [0; 6], GW_IP);
        assert_eq!(parse(&a).band, Band::BroadcastMulticast);
    }

    #[test]
    fn vlan_tagged_frame() {
        let inner = ipv4(MY_IP, GW_IP, 17, 64, &udp(5000, 6000, b"x"));
        let mut body = vec![0x20, 0x0A, 0x08, 0x00]; // PCP 1, VID 10, inner IPv4
        body.extend_from_slice(&inner);
        let f = eth(GW, ME, ETH_VLAN, &body);
        let p = parse(&f);
        assert_eq!(p.l2.unwrap().vlan, Some(10));
        assert_eq!(p.l2.unwrap().ethertype, ETH_IPV4);
        assert_eq!(p.protocol, "ipv4/udp");
        assert_eq!(p.dst_port, Some(6000));
        no_panic(&f, 2);
    }

    #[test]
    fn ipv6_udp_and_labels() {
        let src: Ipv6Addr = "fe80::11".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let f = eth(GW, ME, ETH_IPV6, &ipv6(src, dst, 17, 64, &udp(40000, 443, b"q")));
        let p = parse(&f);
        assert_eq!(p.protocol, "ipv6/udp");
        assert_eq!(p.band, Band::OwnUnicast);
        assert_eq!(p.dst_port, Some(443));
        assert_eq!(p.ttl, Some(64));
        no_panic(&f, 3);

        // Hop-by-hop extension header before UDP.
        let mut l4 = vec![17, 0, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&udp(1, 2, b""));
        let f = eth(GW, ME, ETH_IPV6, &ipv6(src, dst, 0, 1, &l4));
        let p = parse(&f);
        assert_eq!((p.protocol.as_str(), p.dst_port), ("ipv6/udp", Some(2)));

        assert_eq!(parse(&eth(BCAST, PEER, ETH_EAPOL, &[1, 2, 3])).protocol, "eapol");
        assert_eq!(parse(&eth([0x01, 0x80, 0xc2, 0, 0, 0x0e], PEER, ETH_LLDP, &[])).protocol, "lldp");
        assert_eq!(parse(&eth(BCAST, PEER, 0x88b5, &[])).protocol, "other:0x88b5");
        let igmp = eth([1, 0, 0x5e, 0, 0, 0x16], PEER, ETH_IPV4, &ipv4(PEER_IP, Ipv4Addr::new(224, 0, 0, 22), 2, 1, &[0x22; 8]));
        assert_eq!(parse(&igmp).protocol, "ipv4/igmp");
        assert_eq!(parse(&[1, 2, 3]).protocol, "truncated");
    }

    #[test]
    fn dns_over_tcp_single_segment() {
        let q = dns_query(7, "example.com", 1);
        let mut payload = (q.len() as u16).to_be_bytes().to_vec();
        payload.extend_from_slice(&q);
        let f = eth(GW, ME, ETH_IPV4, &ipv4(MY_IP, GW_IP, 6, 64, &tcp(50000, 53, 0x18, &payload)));
        match parse(&f).event {
            Some(Event::Dns(m)) => assert_eq!((m.id, m.qname.as_str(), m.response), (7, "example.com", false)),
            e => panic!("{e:?}"),
        }
        no_panic(&f, 4);
    }

    #[test]
    fn non_first_fragment_has_no_ports() {
        let mut ip = ipv4(MY_IP, GW_IP, 17, 64, &udp(53, 53, b"zzzz"));
        ip[6] = 0x00;
        ip[7] = 0x10; // fragment offset 16
        let p = parse(&eth(GW, ME, ETH_IPV4, &ip));
        assert_eq!(p.protocol, "ipv4/udp");
        assert_eq!(p.src_port, None);
    }

    #[test]
    fn identifier_screen_and_url_host_port() {
        for id in [
            "3c:22:fb:01:02:03",
            "3C-22-FB-01-02-03",
            "3c22.fb01.0203",
            "3c22fb010203",
            "550e8400-e29b-41d4-a716-446655440000",
            "SN 0123456789ABCDEF",
        ] {
            assert!(looks_like_identifier(id), "{id}");
        }
        for ok in ["Chromecast Ultra", "AppleTV6,2", "HP LaserJet 400 M401dne", "10.15.7", "Living Room", "1.2.3.4.5.6"] {
            assert!(!looks_like_identifier(ok), "{ok}");
        }
        assert_eq!(safe_value(b"  \x01Model X\x7f ", 128).as_deref(), Some("Model X"));
        assert_eq!(safe_value(b"aa:bb:cc:dd:ee:ff", 128), None);
        assert_eq!(safe_value(b"   ", 128), None);
        assert_eq!(url_host_port("http://192.168.1.20:8080/desc.xml").as_deref(), Some("192.168.1.20:8080"));
        assert_eq!(url_host_port("http://printer.local/x?y").as_deref(), Some("printer.local:80"));
        assert_eq!(url_host_port("https://user:pw@nas.local/").as_deref(), Some("nas.local:443"));
        assert_eq!(url_host_port("http://[fe80::1]:5000/a").as_deref(), Some("[fe80::1]:5000"));
        assert_eq!(url_host_port("http://[fe80::1]/a").as_deref(), Some("[fe80::1]:80"));
        assert_eq!(url_host_port("not a url"), None);
        assert_eq!(url_host_port("http:///path"), None);
    }

    /// Every new discovery frame cut at every length (and mutated) never panics.
    #[test]
    fn discovery_frames_truncated_never_panic() {
        use super::dns::tests::{mdns_announce, mdns_query};
        use super::igmp::tests::{igmpv3_frame, mldv2_frame};
        use super::ndp::tests::dad_frame;
        let mdns = |m: &[u8]| udp4_frame([1, 0, 0x5e, 0, 0, 0xfb], PEER, PEER_IP, Ipv4Addr::new(224, 0, 0, 251), 5353, 5353, m);
        let frames = [
            mdns(&mdns_announce()),
            mdns(&mdns_query()),
            udp4_frame(BCAST, PEER, PEER_IP, Ipv4Addr::BROADCAST, 50000, 5355, &dns_query(1, "wpad", 1)),
            udp4_frame(BCAST, PEER, PEER_IP, Ipv4Addr::BROADCAST, 3702, 3702, b"<a:Action>x/Hello</a:Action><d:Types>wsdp:Device</d:Types>"),
            udp4_frame(BCAST, PEER, PEER_IP, Ipv4Addr::BROADCAST, 1900, 1900, b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"),
            igmpv3_frame(PEER, PEER_IP),
            mldv2_frame(PEER, "fe80::1".parse().unwrap()),
            dad_frame(PEER, "fe80::1234".parse().unwrap()),
        ];
        for (i, f) in frames.iter().enumerate() {
            no_panic(f, 100 + i as u64);
            // Also feed every truncated payload straight to each parser.
            for n in 0..=f.len() {
                let b = &f[..n];
                let _ = (dns::parse_mdns(b), dns::parse_mdns_query(b), dns::parse_llmnr(b), dns::parse_nbns(b));
                let _ = (ssdp::parse(b), ssdp::parse_search(b), wsd::parse(b), igmp::parse_igmp(b), igmp::parse_mld(b));
                let _ = ndp::parse(b);
            }
        }
    }

    #[test]
    fn random_garbage_never_panics() {
        let l = local();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..3000 {
            let len = (rng.next() % 200) as usize;
            let mut v: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // Steer some toward interesting ethertypes.
            if v.len() > 14 {
                let et: [u16; 4] = [ETH_IPV4, ETH_IPV6, ETH_ARP, ETH_VLAN];
                v[12..14].copy_from_slice(&et[(rng.next() % 4) as usize].to_be_bytes());
            }
            let _ = parse_frame(&Frame { ts: Utc::now(), data: &v, orig_len: len as u32 }, &l);
        }
    }
}
