//! ARP (Ethernet / IPv4 only).
use std::net::Ipv4Addr;

use super::{be16, ipv4_at, mac_at};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArpKind {
    Request,
    Reply,
    /// Sender IP == target IP (announcement), request or reply.
    Gratuitous,
}

impl ArpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Reply => "reply",
            Self::Gratuitous => "gratuitous",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpMsg {
    /// 1 request, 2 reply.
    pub op: u16,
    pub kind: ArpKind,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

/// Parse an ARP body (after the Ethernet header). None unless Ethernet/IPv4 with op 1 or 2.
pub fn parse(b: &[u8]) -> Option<ArpMsg> {
    if be16(b, 0)? != 1 || be16(b, 2)? != 0x0800 || *b.get(4)? != 6 || *b.get(5)? != 4 {
        return None;
    }
    let op = be16(b, 6)?;
    let sender_mac = mac_at(b, 8)?;
    let sender_ip = ipv4_at(b, 14)?;
    let target_mac = mac_at(b, 18)?;
    let target_ip = ipv4_at(b, 24)?;
    let kind = match op {
        _ if (op == 1 || op == 2) && sender_ip == target_ip && !sender_ip.is_unspecified() => ArpKind::Gratuitous,
        1 => ArpKind::Request,
        2 => ArpKind::Reply,
        _ => return None,
    };
    Some(ArpMsg { op, kind, sender_mac, sender_ip, target_mac, target_ip })
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    fn arp_of(f: &[u8]) -> ArpMsg {
        let p = parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local());
        assert_eq!(p.protocol, "arp");
        match p.event {
            Some(Event::Arp(a)) => a,
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn request_reply_gratuitous() {
        let req = arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], GW_IP);
        let a = arp_of(&req);
        assert_eq!((a.kind, a.sender_ip, a.target_ip, a.sender_mac), (ArpKind::Request, PEER_IP, GW_IP, PEER));
        no_panic(&req, 11);

        let mut rep = arp_frame(ME, 2, GW, GW_IP, ME, MY_IP);
        rep.extend_from_slice(&[0; 18]); // Ethernet padding is ignored
        let a = arp_of(&rep);
        assert_eq!((a.kind, a.sender_mac, a.target_ip), (ArpKind::Reply, GW, MY_IP));
        no_panic(&rep, 12);

        let g = arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], PEER_IP);
        assert_eq!(arp_of(&g).kind, ArpKind::Gratuitous);
        let g = arp_frame(BCAST, 2, PEER, PEER_IP, BCAST, PEER_IP);
        assert_eq!(arp_of(&g).kind, ArpKind::Gratuitous);
        no_panic(&g, 13);

        // ARP probe (sender 0.0.0.0) is a request, not gratuitous.
        let probe = arp_frame(BCAST, 1, PEER, Ipv4Addr::UNSPECIFIED, [0; 6], Ipv4Addr::UNSPECIFIED);
        assert_eq!(arp_of(&probe).kind, ArpKind::Request);
    }

    #[test]
    fn rejects_non_ethernet_ipv4() {
        let mut b = arp_body(1, PEER, PEER_IP, [0; 6], GW_IP);
        b[5] = 16;
        assert!(parse(&b).is_none());
        let b = arp_body(3, PEER, PEER_IP, [0; 6], GW_IP);
        assert!(parse(&b).is_none());
        assert!(parse(&b[..27]).is_none());
    }
}
