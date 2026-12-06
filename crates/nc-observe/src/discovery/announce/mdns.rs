//! mDNS / DNS-SD enrichment: multicast browse (QU) and legacy-unicast queries to known hosts.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use nc_model::{ProbeMethod, ServiceAnnouncement};

use super::{Collector, Outgoing, exchange, push_unique, set_attr};
use crate::discovery::RateLimiter;

pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
/// DNS-SD service-type enumeration name (RFC 6763 section 9).
pub const SERVICES_META: &str = "_services._dns-sd._udp.local";

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_SRV: u16 = 33;

/// Follow-up caps (per responder for unicast, global for multicast).
const MAX_TYPES: usize = 20;
const MAX_INSTANCES: usize = 40;
const MAX_HOSTS: usize = 40;
/// DNS name limits / compression-loop guard.
const MAX_NAME_LEN: usize = 255;
const MAX_JUMPS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Ptr(String),
    Txt(Vec<String>),
    Srv { priority: u16, weight: u16, port: u16, target: String },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    /// Class with the mDNS cache-flush bit removed.
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<DnsQuestion>,
    /// Answer + authority + additional records, in wire order. A truncated message yields the records before
    /// the damage.
    pub records: Vec<DnsRecord>,
}

impl DnsMessage {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

/// Build a DNS query. `unicast_response` sets the mDNS QU bit. None if a label is empty or longer than 63 bytes.
pub fn build_query(id: u16, questions: &[(&str, u16)], unicast_response: bool) -> Option<Vec<u8>> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&u16::try_from(questions.len()).ok()?.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for (name, qtype) in questions {
        let mut total = 0;
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            total += label.len() + 1;
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        if total + 1 > MAX_NAME_LEN {
            return None;
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        let class: u16 = if unicast_response { 0x8001 } else { 0x0001 };
        p.extend_from_slice(&class.to_be_bytes());
    }
    Some(p)
}

/// Read a (possibly compressed) name at `pos`. Returns the dotted name and the offset just past it.
fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    let mut wire_len = 0usize;
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    let end = end.unwrap_or(pos + 1);
                    return Some((labels.join("."), end));
                }
                wire_len += len + 1;
                if wire_len > MAX_NAME_LEN {
                    return None;
                }
                let bytes = msg.get(pos + 1..pos + 1 + len)?;
                labels.push(String::from_utf8_lossy(bytes).into_owned());
                pos += 1 + len;
            }
            0xC0 => {
                let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                pos = ptr;
            }
            _ => return None, // 0x40 / 0x80 label types are reserved
        }
    }
}

fn be16(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

fn be32(msg: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?, *msg.get(pos + 2)?, *msg.get(pos + 3)?]))
}

fn parse_record(msg: &[u8], pos: usize) -> Option<(DnsRecord, usize)> {
    let (name, p) = read_name(msg, pos)?;
    let rtype = be16(msg, p)?;
    let class = be16(msg, p + 2)? & 0x7FFF;
    let ttl = be32(msg, p + 4)?;
    let rdlen = be16(msg, p + 8)? as usize;
    let rd = p + 10;
    let rdata = msg.get(rd..rd + rdlen)?;
    let data = match rtype {
        TYPE_A if rdlen == 4 => RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
        TYPE_PTR => RData::Ptr(read_name(msg, rd)?.0),
        TYPE_SRV if rdlen >= 7 => {
            RData::Srv { priority: be16(rdata, 0)?, weight: be16(rdata, 2)?, port: be16(rdata, 4)?, target: read_name(msg, rd + 6)?.0 }
        }
        TYPE_TXT => {
            let mut strs = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let l = rdata[i] as usize;
                let s = rdata.get(i + 1..i + 1 + l)?;
                if !s.is_empty() {
                    strs.push(String::from_utf8_lossy(s).into_owned());
                }
                i += 1 + l;
            }
            RData::Txt(strs)
        }
        _ => RData::Other,
    };
    Some((DnsRecord { name, rtype, class, ttl, data }, rd + rdlen))
}

/// Parse a DNS message. None if the header or question section is malformed; records stop at the first damaged one.
pub fn parse_dns_message(msg: &[u8]) -> Option<DnsMessage> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    let qd = be16(msg, 4)? as usize;
    let rr = be16(msg, 6)? as usize + be16(msg, 8)? as usize + be16(msg, 10)? as usize;
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (name, p) = read_name(msg, pos)?;
        let qtype = be16(msg, p)?;
        let qclass = be16(msg, p + 2)?;
        questions.push(DnsQuestion { name, qtype, qclass });
        pos = p + 4;
    }
    let mut records = Vec::new();
    for _ in 0..rr {
        match parse_record(msg, pos) {
            Some((r, next)) => {
                records.push(r);
                pos = next;
            }
            None => break,
        }
    }
    Some(DnsMessage { id, flags, questions, records })
}

/// Split "Instance Name._type._tcp.local" into ("Instance Name", "_type._tcp.local").
pub fn split_instance(name: &str) -> Option<(String, String)> {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    for i in 1..labels.len().saturating_sub(1) {
        let proto = labels[i + 1].to_ascii_lowercase();
        if labels[i].starts_with('_') && (proto == "_tcp" || proto == "_udp") {
            return Some((labels[..i].join("."), labels[i..].join(".")));
        }
    }
    None
}

/// "_ipp._tcp.local" style service-type name?
pub fn is_service_type(name: &str) -> bool {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    labels.len() >= 2 && labels[0].starts_with('_') && matches!(labels[1].to_ascii_lowercase().as_str(), "_tcp" | "_udp")
}

/// Display form of a service type: "_ipp._tcp.local" -> "_ipp._tcp".
pub fn service_label(name: &str) -> String {
    let n = name.trim_end_matches('.');
    match n.len().checked_sub(6).and_then(|i| Some((n.get(..i)?, n.get(i..)?))) {
        Some((head, tail)) if !head.is_empty() && tail.eq_ignore_ascii_case(".local") => head.to_string(),
        _ => n.to_string(),
    }
}

/// Map a TXT key to the attribute name to store, if whitelisted.
fn txt_attr_key(key: &str) -> Option<&'static str> {
    Some(match key {
        "model" | "md" => "model",
        "fn" => "friendly_name",
        "ty" => "printer_model",
        "product" => "product",
        "manufacturer" => "manufacturer",
        "deviceid" => "device_id",
        "ci" => "ci",
        "am" => "am",
        _ => return None,
    })
}

/// Store whitelisted TXT key/values as attributes.
pub fn apply_txt(attrs: &mut BTreeMap<String, String>, txt: &[String]) {
    for s in txt {
        let Some((k, v)) = s.split_once('=') else { continue };
        if let Some(attr) = txt_attr_key(&k.trim().to_ascii_lowercase()) {
            set_attr(attrs, attr, v);
        }
    }
}

/// Names learned from one message that may need follow-up queries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Followups {
    /// Service types from the `_services._dns-sd._udp.local` enumeration.
    pub types: Vec<String>,
    /// Instance names from PTR answers.
    pub instances: Vec<String>,
    /// Instances whose SRV record was seen.
    pub resolved_instances: Vec<String>,
    /// SRV target host names.
    pub hosts: Vec<String>,
    /// Host names whose A record (for the responder) was seen.
    pub resolved_hosts: Vec<String>,
}

/// Fold a response from `from` into `ann` and report names worth following up.
pub fn apply_message(ann: &mut ServiceAnnouncement, from: Ipv4Addr, msg: &DnsMessage) -> Followups {
    let mut f = Followups::default();
    for r in &msg.records {
        match &r.data {
            RData::Ptr(target) if r.name.eq_ignore_ascii_case(SERVICES_META) => {
                if is_service_type(target) {
                    push_unique(&mut ann.services, &service_label(target));
                    f.types.push(target.clone());
                }
            }
            RData::Ptr(target) if is_service_type(&r.name) => {
                push_unique(&mut ann.services, &service_label(&r.name));
                if let Some((inst, _)) = split_instance(target) {
                    push_unique(&mut ann.names, &inst);
                    f.instances.push(target.clone());
                }
            }
            RData::Srv { target, .. } => {
                if let Some((inst, ty)) = split_instance(&r.name) {
                    push_unique(&mut ann.names, &inst);
                    push_unique(&mut ann.services, &service_label(&ty));
                }
                f.resolved_instances.push(r.name.clone());
                if !target.is_empty() {
                    push_unique(&mut ann.names, target.trim_end_matches('.'));
                    f.hosts.push(target.clone());
                }
            }
            RData::Txt(strs) => apply_txt(&mut ann.attributes, strs),
            RData::A(addr) if *addr == from && !r.name.is_empty() => {
                push_unique(&mut ann.names, r.name.trim_end_matches('.'));
                f.resolved_hosts.push(r.name.clone());
            }
            _ => {}
        }
    }
    f
}

/// Follow-up bookkeeping (keyed by responder for unicast, by UNSPECIFIED for multicast).
#[derive(Default)]
struct Planner {
    asked: BTreeSet<(Ipv4Addr, u16, String)>,
    counts: BTreeMap<(Ipv4Addr, u16), usize>,
    resolved: BTreeSet<(Ipv4Addr, u16, String)>,
}

impl Planner {
    fn mark_resolved(&mut self, key: Ipv4Addr, kind: u16, name: &str) {
        self.resolved.insert((key, kind, name.to_ascii_lowercase()));
    }

    /// Should we ask `kind` about `name`? Records the decision.
    fn ask(&mut self, key: Ipv4Addr, kind: u16, name: &str, cap: usize) -> bool {
        let k = (key, kind, name.to_ascii_lowercase());
        if self.resolved.contains(&k) || self.asked.contains(&k) {
            return false;
        }
        let c = self.counts.entry((key, kind)).or_default();
        if *c >= cap {
            return false;
        }
        *c += 1;
        self.asked.insert(k);
        true
    }
}

fn run(
    local: Ipv4Addr,
    limiter: &RateLimiter,
    wait: Duration,
    initial: Outgoing,
    multicast: bool,
    accept: impl Fn(Ipv4Addr) -> bool,
) -> Vec<ServiceAnnouncement> {
    let mut collector = Collector::new(ProbeMethod::Mdns);
    let mut planner = Planner::default();
    let group = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP, MDNS_PORT));
    let id: u16 = if multicast { 0 } else { (super::pseudo_random() as u16) | 1 };
    exchange(local, limiter, wait, initial, |from, data| {
        let mut out = Outgoing::new();
        if !accept(from) {
            return out;
        }
        let Some(msg) = parse_dns_message(data) else { return out };
        if !msg.is_response() {
            return out;
        }
        let f = apply_message(collector.entry(from), from, &msg);
        let (key, dest) = if multicast { (Ipv4Addr::UNSPECIFIED, group) } else { (from, SocketAddr::new(from.into(), MDNS_PORT)) };
        for n in &f.resolved_instances {
            planner.mark_resolved(key, TYPE_SRV, n);
        }
        for n in &f.resolved_hosts {
            planner.mark_resolved(key, TYPE_A, n);
        }
        let mut push = |qs: &[(&str, u16)]| {
            if let Some(q) = build_query(id, qs, multicast) {
                out.push((q, dest));
            }
        };
        for t in &f.types {
            if planner.ask(key, TYPE_PTR, t, MAX_TYPES) {
                push(&[(t, TYPE_PTR)]);
            }
        }
        for i in &f.instances {
            if planner.ask(key, TYPE_SRV, i, MAX_INSTANCES) {
                push(&[(i, TYPE_SRV), (i, TYPE_TXT)]);
            }
        }
        for h in &f.hosts {
            if planner.ask(key, TYPE_A, h, MAX_HOSTS) {
                push(&[(h, TYPE_A)]);
            }
        }
        out
    });
    collector.finish()
}

/// Multicast DNS-SD browse (QU queries to 224.0.0.251:5353 from an ephemeral port), following up discovered
/// service types (PTR), instances (SRV+TXT) and hosts (A). Results are grouped by responder IP.
pub fn browse(local: Ipv4Addr, limiter: &RateLimiter, wait: Duration) -> Vec<ServiceAnnouncement> {
    let group = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP, MDNS_PORT));
    let Some(q) = build_query(0, &[(SERVICES_META, TYPE_PTR)], true) else { return Vec::new() };
    run(local, limiter, wait, vec![(q, group)], true, |_| true)
}

/// Legacy-unicast DNS-SD queries to `targets` (port 5353, ephemeral source port), with the same follow-ups sent
/// unicast to each responder. Replies from non-targets are ignored.
pub fn unicast(local: Ipv4Addr, targets: &[Ipv4Addr], limiter: &RateLimiter, wait: Duration) -> Vec<ServiceAnnouncement> {
    let targets: BTreeSet<Ipv4Addr> = targets.iter().copied().collect();
    let id = (super::pseudo_random() as u16) | 1;
    let Some(q) = build_query(id, &[(SERVICES_META, TYPE_PTR)], false) else { return Vec::new() };
    let initial = targets.iter().map(|ip| (q.clone(), SocketAddr::new((*ip).into(), MDNS_PORT))).collect();
    run(local, limiter, wait, initial, false, |ip| targets.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr_header(m: &mut Vec<u8>, rtype: u16, class: u16, rdlen: usize) {
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&class.to_be_bytes());
        m.extend_from_slice(&120u32.to_be_bytes());
        m.extend_from_slice(&(rdlen as u16).to_be_bytes());
    }

    /// Response: PTR _ipp._tcp.local -> Printer._ipp._tcp.local, plus SRV/TXT/A in additional, using compression.
    fn sample() -> Vec<u8> {
        let mut m = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 3];
        // offset 12: _ipp._tcp.local
        m.extend_from_slice(b"\x04_ipp\x04_tcp\x05local\x00");
        assert_eq!(m.len(), 29); // "_tcp" at 17, "local" at 22
        rr_header(&mut m, TYPE_PTR, 1, 10);
        // offset 39: Printer + ptr(12)
        assert_eq!(m.len(), 39);
        m.extend_from_slice(b"\x07Printer\xC0\x0C");
        // SRV: name ptr(39), cache-flush class, target prn + ptr(22) "local"
        m.extend_from_slice(&[0xC0, 39]);
        rr_header(&mut m, TYPE_SRV, 0x8001, 12);
        m.extend_from_slice(&[0, 0, 0, 0, 0x02, 0x77]);
        let prn = m.len();
        m.extend_from_slice(b"\x03prn\xC0\x16");
        // TXT
        let txt: &[&[u8]] = &[b"ty=HP LaserJet", b"md=M404", b"serial=XYZ123", b"fn=Office", b"flag"];
        let rdlen: usize = txt.iter().map(|s| s.len() + 1).sum();
        m.extend_from_slice(&[0xC0, 39]);
        rr_header(&mut m, TYPE_TXT, 0x8001, rdlen);
        for s in txt {
            m.push(s.len() as u8);
            m.extend_from_slice(s);
        }
        // A prn.local -> 192.168.1.50
        m.extend_from_slice(&[0xC0, prn as u8]);
        rr_header(&mut m, TYPE_A, 0x8001, 4);
        m.extend_from_slice(&[192, 168, 1, 50]);
        m
    }

    #[test]
    fn parses_compressed_response() {
        let msg = parse_dns_message(&sample()).unwrap();
        assert!(msg.is_response());
        assert_eq!(msg.records.len(), 4);
        assert_eq!(msg.records[0].data, RData::Ptr("Printer._ipp._tcp.local".into()));
        assert_eq!(msg.records[1].name, "Printer._ipp._tcp.local");
        assert_eq!(msg.records[1].class, 1);
        assert_eq!(msg.records[1].data, RData::Srv { priority: 0, weight: 0, port: 631, target: "prn.local".into() });
        match &msg.records[2].data {
            RData::Txt(t) => assert_eq!(t.len(), 5),
            other => panic!("{other:?}"),
        }
        assert_eq!(msg.records[3].name, "prn.local");
        assert_eq!(msg.records[3].data, RData::A(Ipv4Addr::new(192, 168, 1, 50)));
    }

    #[test]
    fn apply_builds_announcement() {
        let msg = parse_dns_message(&sample()).unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let mut ann = ServiceAnnouncement::default();
        let f = apply_message(&mut ann, ip, &msg);
        assert_eq!(ann.names, vec!["Printer", "prn.local"]);
        assert_eq!(ann.services, vec!["_ipp._tcp"]);
        assert_eq!(ann.attributes.get("model").map(String::as_str), Some("M404"));
        assert_eq!(ann.attributes.get("printer_model").map(String::as_str), Some("HP LaserJet"));
        assert_eq!(ann.attributes.get("friendly_name").map(String::as_str), Some("Office"));
        assert!(!ann.attributes.contains_key("serial"));
        assert_eq!(f.instances, vec!["Printer._ipp._tcp.local"]);
        assert_eq!(f.resolved_instances, vec!["Printer._ipp._tcp.local"]);
        assert_eq!(f.resolved_hosts, vec!["prn.local"]);
    }

    #[test]
    fn services_enumeration() {
        let mut m = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(b"\x09_services\x07_dns-sd\x04_udp\x05local\x00");
        let rd = b"\x08_airplay\x04_tcp\xC0\x23"; // "local" label at offset 35
        assert_eq!(&m[35..41], b"\x05local");
        rr_header(&mut m, TYPE_PTR, 1, rd.len());
        m.extend_from_slice(rd);
        let msg = parse_dns_message(&m).unwrap();
        let mut ann = ServiceAnnouncement::default();
        let f = apply_message(&mut ann, Ipv4Addr::new(10, 0, 0, 2), &msg);
        assert_eq!(f.types, vec!["_airplay._tcp.local"]);
        assert_eq!(ann.services, vec!["_airplay._tcp"]);
    }

    #[test]
    fn query_roundtrip() {
        let q = build_query(7, &[("Printer._ipp._tcp.local", TYPE_SRV), ("prn.local", TYPE_A)], true).unwrap();
        let msg = parse_dns_message(&q).unwrap();
        assert!(!msg.is_response());
        assert_eq!(msg.id, 7);
        assert_eq!(msg.questions[0], DnsQuestion { name: "Printer._ipp._tcp.local".into(), qtype: TYPE_SRV, qclass: 0x8001 });
        assert_eq!(msg.questions[1].name, "prn.local");
        assert!(build_query(0, &[(&"a".repeat(64), TYPE_A)], false).is_none());
        assert!(build_query(0, &[("a..b", TYPE_A)], false).is_none());
    }

    #[test]
    fn helpers() {
        assert_eq!(split_instance("My.Box._http._tcp.local"), Some(("My.Box".into(), "_http._tcp.local".into())));
        assert_eq!(split_instance("_http._tcp.local"), None);
        assert!(is_service_type("_ipp._TCP.local."));
        assert!(!is_service_type("host.local"));
        assert_eq!(service_label("_ipp._tcp.LOCAL."), "_ipp._tcp");
    }

    #[test]
    fn compression_loop_rejected() {
        // Question name is a pointer to itself.
        let m = [0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1];
        assert!(parse_dns_message(&m).is_none());
        // Two pointers pointing at each other.
        let m = [0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 14, 0xC0, 12, 0, 1, 0, 1];
        assert!(parse_dns_message(&m).is_none());
        // Reserved label type.
        let m = [0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 1, 0, 1];
        assert!(parse_dns_message(&m).is_none());
    }

    #[test]
    fn truncated_and_mutated_never_panic() {
        let full = sample();
        for i in 0..full.len() {
            let r = parse_dns_message(&full[..i]);
            if i < 12 {
                assert!(r.is_none());
            } else if let Some(m) = r {
                assert!(m.records.len() < 4);
            }
        }
        let mut seed: u32 = 0x1234_5678;
        for _ in 0..5000 {
            let mut m = full.clone();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let idx = (seed as usize >> 8) % m.len();
                m[idx] = (seed >> 24) as u8;
            }
            if let Some(msg) = parse_dns_message(&m) {
                let mut ann = ServiceAnnouncement::default();
                let _ = apply_message(&mut ann, Ipv4Addr::new(192, 168, 1, 50), &msg);
            }
        }
        // Huge counts with no data.
        assert!(parse_dns_message(&[0, 0, 0x84, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_none());
        let m = parse_dns_message(&[0, 0, 0x84, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        assert!(m.records.is_empty());
    }

    #[test]
    fn planner_caps_and_dedup() {
        let mut p = Planner::default();
        let k = Ipv4Addr::UNSPECIFIED;
        assert!(p.ask(k, TYPE_PTR, "_a._tcp.local", 2));
        assert!(!p.ask(k, TYPE_PTR, "_A._tcp.local", 2));
        assert!(p.ask(k, TYPE_PTR, "_b._tcp.local", 2));
        assert!(!p.ask(k, TYPE_PTR, "_c._tcp.local", 2));
        p.mark_resolved(k, TYPE_SRV, "x._a._tcp.local");
        assert!(!p.ask(k, TYPE_SRV, "x._a._tcp.local", 10));
    }

    #[test]
    fn cancelled_limiter_sends_nothing() {
        let l = RateLimiter::new(100, 10);
        l.cancel();
        let t = std::time::Instant::now();
        assert!(browse(Ipv4Addr::LOCALHOST, &l, Duration::from_secs(5)).is_empty());
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
