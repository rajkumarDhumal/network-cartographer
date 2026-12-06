//! NetBIOS Node Status (NBSTAT) queries to known hosts (UDP 137).
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use nc_model::{ProbeMethod, ServiceAnnouncement};

use super::{Collector, Outgoing, clean, exchange, push_unique, set_attr};
use crate::discovery::RateLimiter;

pub const NBNS_PORT: u16 = 137;
const TYPE_NBSTAT: u16 = 0x21;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NbName {
    /// Name with trailing spaces/NULs removed.
    pub name: String,
    /// 16th byte: 0x00 workstation / domain, 0x20 file server, 0x1D master browser, 0x1E browser election, ...
    pub suffix: u8,
    pub group: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NbStat {
    pub names: Vec<NbName>,
    /// Unit ID (MAC) following the name table, if present.
    pub mac: Option<[u8; 6]>,
}

/// NBSTAT query for the wildcard name "*".
pub fn nbstat_query(id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0F));
    }
    p.extend_from_slice(&[0, 0x00, 0x21, 0x00, 0x01]);
    p
}

/// Skip a (possibly compressed) name; returns the offset after it.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            msg.get(pos + 1)?;
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
    }
    None
}

/// Parse an NBSTAT response. A truncated name table yields the complete entries; `mac` is None if cut off.
pub fn parse_nbstat(msg: &[u8]) -> Option<NbStat> {
    let flags = u16::from_be_bytes([*msg.get(2)?, *msg.get(3)?]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([*msg.get(4)?, *msg.get(5)?]);
    let an = u16::from_be_bytes([*msg.get(6)?, *msg.get(7)?]);
    if an == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(msg, pos)? + 4;
    }
    let p = skip_name(msg, pos)?;
    let rtype = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]);
    if rtype != TYPE_NBSTAT {
        return None;
    }
    let rdlen = u16::from_be_bytes([*msg.get(p + 8)?, *msg.get(p + 9)?]) as usize;
    let rd = p + 10;
    // Some stacks miscount RDLENGTH; use what is actually there.
    let rdata = msg.get(rd..(rd + rdlen).min(msg.len()))?;
    let count = *rdata.first()? as usize;
    let mut names = Vec::new();
    for i in 0..count {
        let Some(e) = rdata.get(1 + i * 18..1 + i * 18 + 18) else { break };
        let raw: String = e[..15].iter().map(|&b| b as char).collect();
        let name = raw.trim_end_matches([' ', '\0']).to_string();
        names.push(NbName { name, suffix: e[15], group: e[16] & 0x80 != 0 });
    }
    let mac = rdata.get(1 + count * 18..1 + count * 18 + 6).map(|m| {
        let mut a = [0u8; 6];
        a.copy_from_slice(m);
        a
    });
    Some(NbStat { names, mac })
}

fn printable(n: &str) -> Option<String> {
    if n.chars().all(|c| c.is_ascii_graphic() || c == ' ') { clean(n) } else { None }
}

/// Fold a node-status result into an announcement.
pub fn apply_nbstat(ann: &mut ServiceAnnouncement, s: &NbStat) {
    let unique = |suffix: u8| s.names.iter().find(|n| !n.group && n.suffix == suffix).and_then(|n| printable(&n.name));
    if let Some(ws) = unique(0x00) {
        push_unique(&mut ann.names, &ws);
    }
    for n in s.names.iter().filter(|n| !n.group) {
        if let Some(name) = printable(&n.name) {
            push_unique(&mut ann.names, &name);
        }
    }
    let workgroup = [0x00u8, 0x1E].iter().find_map(|sfx| s.names.iter().find(|n| n.group && n.suffix == *sfx).and_then(|n| printable(&n.name)));
    if let Some(wg) = workgroup {
        set_attr(&mut ann.attributes, "workgroup", &wg);
    }
    let mut roles = Vec::new();
    if unique(0x00).is_some() {
        roles.push("workstation");
    }
    if unique(0x20).is_some() {
        roles.push("file_server");
    }
    if s.names.iter().any(|n| n.suffix == 0x1D) {
        roles.push("master_browser");
    }
    if s.names.iter().any(|n| n.group && n.suffix == 0x1C) {
        roles.push("domain_controller");
    }
    if !roles.is_empty() {
        set_attr(&mut ann.attributes, "nbns_roles", &roles.join(","));
    }
    if let Some(m) = s.mac
        && m != [0; 6]
    {
        let mac = m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
        set_attr(&mut ann.attributes, "nbns_mac", &mac);
    }
}

/// Unicast NBSTAT ("*") to each target (UDP 137, ephemeral source port). Replies from non-targets are ignored.
pub fn node_status(local: Ipv4Addr, targets: &[Ipv4Addr], limiter: &RateLimiter, wait: Duration) -> Vec<ServiceAnnouncement> {
    let targets: BTreeSet<Ipv4Addr> = targets.iter().copied().collect();
    let id = (super::pseudo_random() as u16) | 1;
    let q = nbstat_query(id);
    let initial: Outgoing = targets.iter().map(|ip| (q.clone(), SocketAddr::new((*ip).into(), NBNS_PORT))).collect();
    let mut collector = Collector::new(ProbeMethod::Nbns);
    exchange(local, limiter, wait, initial, |from, data| {
        if targets.contains(&from)
            && data.get(..2) == Some(&id.to_be_bytes()[..])
            && let Some(s) = parse_nbstat(data)
        {
            apply_nbstat(collector.entry(from), &s);
        }
        Outgoing::new()
    });
    collector.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, suffix: u8, flags: u16) -> Vec<u8> {
        let mut e = format!("{name:<15}").into_bytes();
        e.truncate(15);
        e.push(suffix);
        e.extend_from_slice(&flags.to_be_bytes());
        e
    }

    fn sample(mac: [u8; 6]) -> Vec<u8> {
        let mut m = vec![0x43, 0x21, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        m.push(0x20);
        m.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        m.push(0);
        m.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        let mut rd = vec![4u8];
        rd.extend(entry("DESKTOP-ABC", 0x20, 0x0400));
        rd.extend(entry("DESKTOP-ABC", 0x00, 0x0400));
        rd.extend(entry("WORKGROUP", 0x00, 0x8400));
        rd.extend(entry("WORKGROUP", 0x1E, 0x8400));
        rd.extend_from_slice(&mac);
        rd.extend_from_slice(&[0u8; 40]); // statistics
        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        m.extend(rd);
        m
    }

    #[test]
    fn parses_name_table_and_mac() {
        let s = parse_nbstat(&sample([0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC])).unwrap();
        assert_eq!(s.names.len(), 4);
        assert_eq!(s.names[2], NbName { name: "WORKGROUP".into(), suffix: 0, group: true });
        assert_eq!(s.mac, Some([0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC]));
        let mut ann = ServiceAnnouncement::default();
        apply_nbstat(&mut ann, &s);
        assert_eq!(ann.names, vec!["DESKTOP-ABC"]);
        assert_eq!(ann.attributes.get("workgroup").map(String::as_str), Some("WORKGROUP"));
        assert_eq!(ann.attributes.get("nbns_mac").map(String::as_str), Some("00:11:22:aa:bb:cc"));
        assert_eq!(ann.attributes.get("nbns_roles").map(String::as_str), Some("workstation,file_server"));
    }

    #[test]
    fn zero_mac_not_stored() {
        let s = parse_nbstat(&sample([0; 6])).unwrap();
        let mut ann = ServiceAnnouncement::default();
        apply_nbstat(&mut ann, &s);
        assert!(!ann.attributes.contains_key("nbns_mac"));
    }

    #[test]
    fn query_layout() {
        let q = nbstat_query(0x4321);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[13..15], b"CK");
        assert_eq!(&q[46..50], &[0, 0x21, 0, 1]);
        assert!(parse_nbstat(&q).is_none()); // a query, not a response
    }

    #[test]
    fn truncated_and_mutated_never_panic() {
        let full = sample([1, 2, 3, 4, 5, 6]);
        for i in 0..full.len() {
            if let Some(s) = parse_nbstat(&full[..i]) {
                assert!(s.names.len() <= 4);
            }
        }
        let mut seed: u32 = 7;
        for _ in 0..3000 {
            let mut m = full.clone();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let idx = (seed as usize >> 8) % m.len();
                m[idx] = (seed >> 20) as u8;
            }
            if let Some(s) = parse_nbstat(&m) {
                apply_nbstat(&mut ServiceAnnouncement::default(), &s);
            }
        }
        assert!(parse_nbstat(&[]).is_none());
        assert!(parse_nbstat(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0]).is_none());
    }
}
