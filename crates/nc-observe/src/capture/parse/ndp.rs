//! ICMPv6 Neighbor Discovery: RS (133), RA (134), NS (135), NA (136). At most 32 options walked; lists capped.
use std::net::Ipv6Addr;

use super::{be16, ipv6_at, mac_at};

const MAX_OPTIONS: usize = 32;
const MAX_LIST: usize = 8;

const OPT_SOURCE_LL: u8 = 1;
const OPT_TARGET_LL: u8 = 2;
const OPT_PREFIX: u8 = 3;
const OPT_RDNSS: u8 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NdpMsg {
    RouterSolicit {
        source_mac: Option<[u8; 6]>,
    },
    RouterAdvert {
        router_lifetime_s: u16,
        /// "2001:db8:1::/64"
        prefixes: Vec<String>,
        rdnss: Vec<Ipv6Addr>,
        source_mac: Option<[u8; 6]>,
    },
    NeighborSolicit {
        target: Ipv6Addr,
        source_mac: Option<[u8; 6]>,
    },
    NeighborAdvert {
        target: Ipv6Addr,
        target_mac: Option<[u8; 6]>,
    },
}

#[derive(Default)]
struct Opts {
    source_mac: Option<[u8; 6]>,
    target_mac: Option<[u8; 6]>,
    prefixes: Vec<String>,
    rdnss: Vec<Ipv6Addr>,
}

fn options(b: &[u8], mut pos: usize) -> Opts {
    let mut o = Opts::default();
    for _ in 0..MAX_OPTIONS {
        let (Some(&ty), Some(&len8)) = (b.get(pos), b.get(pos + 1)) else { break };
        let len = usize::from(len8) * 8;
        if len == 0 {
            break; // RFC 4861: length 0 is invalid; stop
        }
        let Some(v) = b.get(pos..pos + len) else { break };
        match ty {
            OPT_SOURCE_LL => o.source_mac = mac_at(v, 2),
            OPT_TARGET_LL => o.target_mac = mac_at(v, 2),
            OPT_PREFIX if len == 32 && o.prefixes.len() < MAX_LIST => {
                if let Some(p) = ipv6_at(v, 16) {
                    o.prefixes.push(format!("{p}/{}", v[2]));
                }
            }
            OPT_RDNSS if len >= 24 => {
                let mut at = 8;
                while at + 16 <= len && o.rdnss.len() < MAX_LIST {
                    if let Some(a) = ipv6_at(v, at) {
                        o.rdnss.push(a);
                    }
                    at += 16;
                }
            }
            _ => {}
        }
        pos += len;
    }
    o
}

/// Parse an ICMPv6 message (starting at the type byte). None for non-ND types.
pub fn parse(b: &[u8]) -> Option<NdpMsg> {
    let ty = *b.first()?;
    if *b.get(1)? != 0 {
        return None; // ND messages have code 0
    }
    Some(match ty {
        133 => {
            b.get(..8)?;
            NdpMsg::RouterSolicit { source_mac: options(b, 8).source_mac }
        }
        134 => {
            let router_lifetime_s = be16(b, 6)?;
            b.get(..16)?;
            let o = options(b, 16);
            NdpMsg::RouterAdvert { router_lifetime_s, prefixes: o.prefixes, rdnss: o.rdnss, source_mac: o.source_mac }
        }
        135 => NdpMsg::NeighborSolicit { target: ipv6_at(b, 8)?, source_mac: options(b, 24).source_mac },
        136 => NdpMsg::NeighborAdvert { target: ipv6_at(b, 8)?, target_mac: options(b, 24).target_mac },
        _ => return None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    pub fn ra_frame(src_mac: [u8; 6], src: Ipv6Addr, lifetime: u16) -> Vec<u8> {
        let mut icmp = vec![134, 0, 0, 0, 64, 0];
        icmp.extend_from_slice(&lifetime.to_be_bytes());
        icmp.extend_from_slice(&[0; 8]);
        // Source link-layer address.
        icmp.extend_from_slice(&[1, 1]);
        icmp.extend_from_slice(&src_mac);
        // Prefix information 2001:db8:1::/64.
        icmp.extend_from_slice(&[3, 4, 64, 0xC0]);
        icmp.extend_from_slice(&[0, 0, 0x1c, 0x20, 0, 0, 0x0e, 0x10, 0, 0, 0, 0]);
        icmp.extend_from_slice(&"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
        // RDNSS with two servers.
        icmp.extend_from_slice(&[25, 5, 0, 0, 0, 0, 0x07, 0x08]);
        icmp.extend_from_slice(&"2001:db8:1::1".parse::<Ipv6Addr>().unwrap().octets());
        icmp.extend_from_slice(&"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets());
        let ip = ipv6(src, "ff02::1".parse().unwrap(), 58, 255, &icmp);
        eth([0x33, 0x33, 0, 0, 0, 1], src_mac, 0x86DD, &ip)
    }

    /// Duplicate Address Detection: NS from :: for `tentative`, no source link-layer option.
    pub fn dad_frame(src_mac: [u8; 6], tentative: Ipv6Addr) -> Vec<u8> {
        let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&tentative.octets());
        let o = tentative.octets();
        let dst: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | u16::from(o[13]), u16::from_be_bytes([o[14], o[15]]));
        eth([0x33, 0x33, 0xff, o[13], o[14], o[15]], src_mac, 0x86DD, &ipv6(Ipv6Addr::UNSPECIFIED, dst, 58, 255, &ns))
    }

    #[test]
    fn neighbor_solicit_dad() {
        let tentative: Ipv6Addr = "2001:db8::3e22:fbff:fe01:203".parse().unwrap();
        let f = dad_frame(PEER, tentative);
        let p = parse_frame(&Frame { ts: chrono::Utc::now(), data: &f, orig_len: f.len() as u32 }, &local());
        assert_eq!(p.src_ip, Some(std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert_eq!(ndp_of(&f), NdpMsg::NeighborSolicit { target: tentative, source_mac: None });
        no_panic(&f, 43);
    }

    fn ndp_of(f: &[u8]) -> NdpMsg {
        let p = parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local());
        assert_eq!(p.protocol, "ipv6/icmpv6");
        match p.event {
            Some(Event::Ndp(n)) => n,
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn router_advert_prefix_rdnss() {
        let f = ra_frame(GW, "fe80::1".parse().unwrap(), 1800);
        match ndp_of(&f) {
            NdpMsg::RouterAdvert { router_lifetime_s, prefixes, rdnss, source_mac } => {
                assert_eq!(router_lifetime_s, 1800);
                assert_eq!(prefixes, vec!["2001:db8:1::/64".to_string()]);
                assert_eq!(rdnss.len(), 2);
                assert_eq!(rdnss[1], "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap());
                assert_eq!(source_mac, Some(GW));
            }
            n => panic!("{n:?}"),
        }
        no_panic(&f, 41);
    }

    #[test]
    fn neighbor_solicit_and_advert() {
        let target: Ipv6Addr = "fe80::abcd".parse().unwrap();
        let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&target.octets());
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&PEER);
        let f = eth(
            [0x33, 0x33, 0xff, 0, 0xab, 0xcd],
            PEER,
            0x86DD,
            &ipv6("fe80::2".parse().unwrap(), "ff02::1:ff00:abcd".parse().unwrap(), 58, 255, &ns),
        );
        assert_eq!(ndp_of(&f), NdpMsg::NeighborSolicit { target, source_mac: Some(PEER) });
        no_panic(&f, 42);

        let mut na = vec![136, 0, 0, 0, 0x60, 0, 0, 0];
        na.extend_from_slice(&target.octets());
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&PEER);
        assert_eq!(parse(&na), Some(NdpMsg::NeighborAdvert { target, target_mac: Some(PEER) }));
        // Zero-length option stops the walk.
        let mut bad = na.clone();
        bad[25] = 0;
        assert_eq!(parse(&bad), Some(NdpMsg::NeighborAdvert { target, target_mac: None }));
        // Echo request is not ND.
        assert_eq!(parse(&[128, 0, 0, 0, 0, 1, 0, 1]), None);
    }
}
