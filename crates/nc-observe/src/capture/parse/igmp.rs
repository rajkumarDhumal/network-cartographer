//! Multicast group membership reports: IGMPv1/v2/v3 (IPv4 protocol 2) and MLDv1/v2 (ICMPv6 131 / 143).
//! Only the group addresses a host *joins* are extracted (source lists are skipped). At most 32 group records are
//! walked and 16 groups kept per report. Leaves (IGMPv2 0x17, MLD 132) and "include nothing" records are ignored.
//! Solicited-node groups (ff02::1:ffxx:xxxx) are dropped: they only mirror the host's own addresses.
use std::net::{IpAddr, Ipv6Addr};

use super::{be16, ipv4_at, ipv6_at};

const MAX_RECORDS: usize = 32;
/// Max groups kept per report.
pub const MAX_GROUPS: usize = 16;

/// Groups joined, as announced in one membership report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McastReport {
    /// 1, 2 or 3 for IGMP; 1 or 2 for MLD.
    pub version: u8,
    pub groups: Vec<IpAddr>,
}

fn push(groups: &mut Vec<IpAddr>, g: IpAddr) {
    let ok = match g {
        IpAddr::V4(a) => a.is_multicast(),
        IpAddr::V6(a) => a.is_multicast() && !is_solicited_node(&a),
    };
    if ok && groups.len() < MAX_GROUPS && !groups.contains(&g) {
        groups.push(g);
    }
}

fn is_solicited_node(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    s[0] == 0xff02 && s[1..5] == [0, 0, 0, 0] && s[5] == 1 && s[6] >> 8 == 0xff
}

/// Is a v3/MLDv2 record a membership (as opposed to "include no sources", i.e. a leave or a non-member state)?
/// 1 MODE_IS_INCLUDE, 2 MODE_IS_EXCLUDE, 3 CHANGE_TO_INCLUDE, 4 CHANGE_TO_EXCLUDE, 5 ALLOW_NEW, 6 BLOCK_OLD.
fn is_join(rtype: u8, nsrc: usize) -> bool {
    match rtype {
        2 | 4 => true,
        1 | 3 | 5 => nsrc > 0,
        _ => false,
    }
}

/// Walk v3-style group records starting at `pos`; `addr_len` is 4 (IGMPv3) or 16 (MLDv2).
fn records(b: &[u8], mut pos: usize, count: usize, addr_len: usize, groups: &mut Vec<IpAddr>) {
    for _ in 0..count.min(MAX_RECORDS) {
        let (Some(&rtype), Some(&aux), Some(nsrc)) = (b.get(pos), b.get(pos + 1), be16(b, pos + 2)) else { return };
        let nsrc = usize::from(nsrc);
        let group = if addr_len == 4 { ipv4_at(b, pos + 4).map(IpAddr::V4) } else { ipv6_at(b, pos + 4).map(IpAddr::V6) };
        let Some(group) = group else { return };
        if is_join(rtype, nsrc) {
            push(groups, group);
        }
        pos += 4 + addr_len + nsrc * addr_len + usize::from(aux) * 4;
    }
}

/// IGMP message (starting at the type byte). None for queries, leaves and reports without a joined group.
pub fn parse_igmp(b: &[u8]) -> Option<McastReport> {
    let mut r = McastReport::default();
    match *b.first()? {
        0x12 | 0x16 => {
            r.version = if b[0] == 0x12 { 1 } else { 2 };
            push(&mut r.groups, IpAddr::V4(ipv4_at(b, 4)?));
        }
        0x22 => {
            r.version = 3;
            records(b, 8, usize::from(be16(b, 6)?), 4, &mut r.groups);
        }
        _ => return None,
    }
    (!r.groups.is_empty()).then_some(r)
}

/// MLD report (ICMPv6, starting at the type byte). None for other ICMPv6 types or reports without a joined group.
pub fn parse_mld(b: &[u8]) -> Option<McastReport> {
    let mut r = McastReport::default();
    match *b.first()? {
        131 => {
            r.version = 1;
            push(&mut r.groups, IpAddr::V6(ipv6_at(b, 8)?));
        }
        143 => {
            r.version = 2;
            records(b, 8, usize::from(be16(b, 6)?), 16, &mut r.groups);
        }
        _ => return None,
    }
    (!r.groups.is_empty()).then_some(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    fn event(f: &[u8]) -> Option<Event> {
        parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local()).event
    }

    /// IGMPv3 report from `src_mac`: SSDP group (EXCLUDE {}), mDNS group (CHANGE_TO_EXCLUDE), and a leave
    /// (CHANGE_TO_INCLUDE {}) of 239.1.2.3, plus a source-specific include of 232.1.1.1 with one source.
    pub fn igmpv3_frame(src_mac: [u8; 6], src: Ipv4Addr) -> Vec<u8> {
        let mut m = vec![0x22, 0, 0, 0, 0, 0, 0, 4];
        m.extend_from_slice(&[2, 0, 0, 0, 239, 255, 255, 250]);
        m.extend_from_slice(&[4, 0, 0, 0, 224, 0, 0, 251]);
        m.extend_from_slice(&[3, 0, 0, 0, 239, 1, 2, 3]);
        m.extend_from_slice(&[1, 1, 0, 1, 232, 1, 1, 1, 10, 0, 0, 1, 0xAA, 0xBB, 0xCC, 0xDD]);
        eth([1, 0, 0x5e, 0, 0, 0x16], src_mac, 0x0800, &ipv4(src, Ipv4Addr::new(224, 0, 0, 22), 2, 1, &m))
    }

    /// MLDv2 report from `src_mac` (with a hop-by-hop router-alert header): ff02::fb and a solicited-node group.
    pub fn mldv2_frame(src_mac: [u8; 6], src: Ipv6Addr) -> Vec<u8> {
        let mut m = vec![143, 0, 0, 0, 0, 0, 0, 2];
        m.extend_from_slice(&[4, 0, 0, 0]);
        m.extend_from_slice(&"ff02::fb".parse::<Ipv6Addr>().unwrap().octets());
        m.extend_from_slice(&[4, 0, 0, 0]);
        m.extend_from_slice(&"ff02::1:ff00:1234".parse::<Ipv6Addr>().unwrap().octets());
        let mut l4 = vec![58, 0, 5, 2, 0, 0, 1, 0]; // HBH: next ICMPv6, router alert, PadN
        l4.extend_from_slice(&m);
        eth([0x33, 0x33, 0, 0, 0, 0x16], src_mac, 0x86DD, &ipv6(src, "ff02::16".parse().unwrap(), 0, 1, &l4))
    }

    #[test]
    fn igmpv3_report_groups() {
        let f = igmpv3_frame(PEER, PEER_IP);
        match event(&f) {
            Some(Event::Mcast(r)) => {
                assert_eq!(r.version, 3);
                let g: Vec<String> = r.groups.iter().map(ToString::to_string).collect();
                assert_eq!(g, vec!["239.255.255.250", "224.0.0.251", "232.1.1.1"]);
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 61);
    }

    #[test]
    fn igmpv2_report_and_leave() {
        let r = parse_igmp(&[0x16, 0, 0, 0, 239, 255, 255, 250]).unwrap();
        assert_eq!((r.version, r.groups[0].to_string().as_str()), (2, "239.255.255.250"));
        assert!(parse_igmp(&[0x17, 0, 0, 0, 239, 255, 255, 250]).is_none());
        assert!(parse_igmp(&[0x11, 0, 0, 0, 0, 0, 0, 0]).is_none(), "query");
        // Huge record count with no records is bounded.
        assert!(parse_igmp(&[0x22, 0, 0, 0, 0, 0, 0xFF, 0xFF]).is_none());
    }

    #[test]
    fn mldv2_report_groups() {
        let f = mldv2_frame(PEER, "fe80::3e22:fbff:fe01:203".parse().unwrap());
        match event(&f) {
            Some(Event::Mcast(r)) => {
                assert_eq!(r.version, 2);
                assert_eq!(r.groups, vec![IpAddr::V6("ff02::fb".parse().unwrap())]);
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 62);
        let mut v1 = vec![131, 0, 0, 0, 0, 0, 0, 0];
        v1.extend_from_slice(&"ff02::c".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(parse_mld(&v1).unwrap().groups, vec![IpAddr::V6("ff02::c".parse().unwrap())]);
        assert!(parse_mld(&[132, 0, 0, 0]).is_none());
    }
}
