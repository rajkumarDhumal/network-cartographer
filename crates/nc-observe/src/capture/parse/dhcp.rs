//! DHCPv4 (BOOTP + options). Only whitelisted fields are kept: message type, chaddr, yiaddr, ciaddr and options
//! 3, 6, 12, 50, 54, 55, 60. At most 64 options are walked; lists are capped.
use std::net::Ipv4Addr;

use super::{clean_text, ipv4_at, mac_at};

const MAGIC: [u8; 4] = [99, 130, 83, 99];
const OPTIONS_AT: usize = 240;
const MAX_OPTIONS: usize = 64;
const MAX_ADDRS: usize = 8;
const MAX_PRL: usize = 64;
const MAX_TEXT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMsg {
    /// 1 BOOTREQUEST, 2 BOOTREPLY.
    pub op: u8,
    /// Option 53.
    pub msg_type: Option<u8>,
    pub xid: u32,
    /// chaddr (when htype is Ethernet).
    pub client_mac: [u8; 6],
    pub ciaddr: Option<Ipv4Addr>,
    pub yiaddr: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub hostname: Option<String>,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub param_request_list: Vec<u8>,
    pub vendor_class: Option<String>,
}

impl DhcpMsg {
    /// discover | offer | request | decline | ack | nak | release | inform | other
    pub fn type_name(&self) -> &'static str {
        match self.msg_type {
            Some(1) => "discover",
            Some(2) => "offer",
            Some(3) => "request",
            Some(4) => "decline",
            Some(5) => "ack",
            Some(6) => "nak",
            Some(7) => "release",
            Some(8) => "inform",
            _ => "other",
        }
    }

    /// Sent by a client (discover/request/decline/release/inform).
    pub fn from_client(&self) -> bool {
        self.op == 1
    }
}

fn nonzero(a: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    a.filter(|a| !a.is_unspecified())
}

fn addr_list(v: &[u8]) -> Vec<Ipv4Addr> {
    v.as_chunks::<4>().0.iter().take(MAX_ADDRS).map(|c| Ipv4Addr::from(*c)).collect()
}

fn text(v: &[u8]) -> Option<String> {
    Some(clean_text(v, MAX_TEXT)).filter(|s| !s.is_empty())
}

/// Parse a DHCP message (UDP payload). None without the magic cookie or for non-Ethernet chaddr.
pub fn parse(b: &[u8]) -> Option<DhcpMsg> {
    let op = *b.first()?;
    if !(op == 1 || op == 2) || *b.get(1)? != 1 || *b.get(2)? != 6 || b.get(236..240)? != MAGIC {
        return None;
    }
    let mut m = DhcpMsg {
        op,
        msg_type: None,
        xid: super::be32(b, 4)?,
        client_mac: mac_at(b, 28)?,
        ciaddr: nonzero(ipv4_at(b, 12)),
        yiaddr: nonzero(ipv4_at(b, 16)),
        routers: vec![],
        dns_servers: vec![],
        hostname: None,
        requested_ip: None,
        server_id: None,
        param_request_list: vec![],
        vendor_class: None,
    };
    let mut pos = OPTIONS_AT;
    let mut options = 0;
    // Pads are cheap but still bounded: at most 4 steps per allowed option.
    for _ in 0..MAX_OPTIONS * 4 {
        let Some(&code) = b.get(pos) else { break };
        match code {
            0 => {
                pos += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        options += 1;
        if options > MAX_OPTIONS {
            break;
        }
        let Some(&len) = b.get(pos + 1) else { break };
        let Some(v) = b.get(pos + 2..pos + 2 + usize::from(len)) else { break };
        match code {
            53 if len == 1 => m.msg_type = Some(v[0]),
            3 => m.routers = addr_list(v),
            6 => m.dns_servers = addr_list(v),
            12 => m.hostname = text(v),
            50 if len == 4 => m.requested_ip = nonzero(ipv4_at(v, 0)),
            54 if len == 4 => m.server_id = nonzero(ipv4_at(v, 0)),
            55 => m.param_request_list = v.iter().copied().take(MAX_PRL).collect(),
            60 => m.vendor_class = text(v),
            _ => {}
        }
        pos += 2 + usize::from(len);
    }
    Some(m)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    /// BOOTP + options body.
    pub fn dhcp_body(op: u8, chaddr: [u8; 6], yiaddr: Ipv4Addr, options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[0] = op;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        b[16..20].copy_from_slice(&yiaddr.octets());
        b[28..34].copy_from_slice(&chaddr);
        b[236..240].copy_from_slice(&MAGIC);
        for (code, v) in options {
            b.push(*code);
            b.push(v.len() as u8);
            b.extend_from_slice(v);
        }
        b.push(255);
        b
    }

    pub fn discover(chaddr: [u8; 6]) -> Vec<u8> {
        let body =
            dhcp_body(1, chaddr, Ipv4Addr::UNSPECIFIED, &[(53, &[1]), (55, &[1, 3, 6, 15, 119, 252]), (60, b"android-dhcp-14"), (12, b"Pixel-8")]);
        udp4_frame(BCAST, chaddr, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, &body)
    }

    pub fn offer(server_mac: [u8; 6], server: Ipv4Addr, chaddr: [u8; 6], yiaddr: Ipv4Addr) -> Vec<u8> {
        let body = dhcp_body(
            2,
            chaddr,
            yiaddr,
            &[(53, &[2]), (54, &server.octets()), (3, &server.octets()), (6, &[8, 8, 8, 8, 1, 1, 1, 1]), (51, &[0, 1, 81, 128])],
        );
        udp4_frame(BCAST, server_mac, server, Ipv4Addr::BROADCAST, 67, 68, &body)
    }

    fn dhcp_of(f: &[u8]) -> DhcpMsg {
        match parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local()).event {
            Some(Event::Dhcp(d)) => d,
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn discover_options() {
        let f = discover(PEER);
        let d = dhcp_of(&f);
        assert_eq!(d.type_name(), "discover");
        assert!(d.from_client());
        assert_eq!(d.client_mac, PEER);
        assert_eq!(d.param_request_list, vec![1, 3, 6, 15, 119, 252]);
        assert_eq!(d.vendor_class.as_deref(), Some("android-dhcp-14"));
        assert_eq!(d.hostname.as_deref(), Some("Pixel-8"));
        assert_eq!(d.yiaddr, None);
        no_panic(&f, 31);
    }

    #[test]
    fn offer_fields() {
        let f = offer(GW, GW_IP, PEER, PEER_IP);
        let d = dhcp_of(&f);
        assert_eq!(d.type_name(), "offer");
        assert_eq!(d.server_id, Some(GW_IP));
        assert_eq!(d.yiaddr, Some(PEER_IP));
        assert_eq!(d.routers, vec![GW_IP]);
        assert_eq!(d.dns_servers, vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]);
        no_panic(&f, 32);
    }

    #[test]
    fn bounded_options() {
        // 1,000 pad-free junk options: only the first 64 are walked and nothing panics.
        let mut opts: Vec<(u8, &[u8])> = (0..1000).map(|_| (200u8, &b"x"[..])).collect();
        opts.push((53, &[5]));
        let b = dhcp_body(2, PEER, PEER_IP, &opts);
        assert_eq!(parse(&b).unwrap().msg_type, None);
        assert!(parse(&b[..239]).is_none());
    }
}
