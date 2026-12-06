//! Compact, bounded DNS wire parsing for captured packets: unicast DNS, mDNS, LLMNR and NBNS.
//!
//! Only names, types, rcodes and A/AAAA/CNAME/PTR/SRV targets (and SRV ports) are extracted. For mDNS, TXT
//! strings are read but only keys in [`nc_model::TXT_KEYS`] survive, with values ≤ 128 chars that do not look like
//! hardware identifiers (see [`super::safe_value`]); everything else in TXT and all other rdata is skipped.
//! Limits: name ≤ 255 wire bytes, compression pointers must point backwards (so they cannot loop) and at most 16
//! jumps per name, ≤ 32 questions, ≤ 64 records, ≤ 16 answers / names / offers per list, ≤ 64 TXT strings per
//! record.
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{be16, clean_text, ipv4_at, ipv6_at, safe_value};
use crate::discovery::announce::mdns::{SERVICES_META, is_service_type, service_label, split_instance};

const MAX_NAME_WIRE: usize = 255;
const MAX_JUMPS: usize = 16;
const MAX_QUESTIONS: usize = 32;
const MAX_RECORDS: usize = 64;
const MAX_TXT_STRINGS: usize = 64;
/// Max TXT value length kept.
pub const MAX_TXT_VALUE: usize = 128;
/// Generic DNS-SD service enumeration, as a service type.
pub const SERVICES_META_TYPE: &str = "_services._dns-sd._udp";
/// Max answers per DNS message and max names per mDNS list.
pub const MAX_ANSWERS: usize = 16;

const T_A: u16 = 1;
const T_CNAME: u16 = 5;
const T_PTR: u16 = 12;
const T_TXT: u16 = 16;
const T_AAAA: u16 = 28;
const T_SRV: u16 = 33;

/// One plaintext DNS query or response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMsg {
    pub id: u16,
    pub response: bool,
    pub rcode: u8,
    /// First question, lowercased.
    pub qname: String,
    pub qtype: u16,
    /// Answer-section A/AAAA addresses and CNAME targets, in order, max 16.
    pub answers: Vec<String>,
}

/// Names announced in an mDNS response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsNames {
    /// Host names (owners of A/AAAA, SRV targets), e.g. "printer.local".
    pub hosts: Vec<String>,
    /// Service types, e.g. "_ipp._tcp".
    pub services: Vec<String>,
    /// Service instance names, e.g. "Office Printer".
    pub instances: Vec<String>,
    /// Services the sender offers (PTR/SRV/TXT grouped by instance), max 16.
    pub offers: Vec<MdnsOffer>,
    /// Addresses from A/AAAA records, max 16.
    pub addrs: Vec<IpAddr>,
}

/// One service announced in an mDNS response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsOffer {
    /// Lower-case service type without ".local", e.g. "_googlecast._tcp".
    pub service_type: String,
    /// Instance name ("Living Room TV"); None for a bare service-type enumeration answer.
    pub instance: Option<String>,
    /// SRV port.
    pub port: Option<u16>,
    /// SRV target host.
    pub host: Option<String>,
    /// Whitelisted TXT keys only (lower-case), filtered values.
    pub txt: BTreeMap<String, String>,
}

/// Service types asked for in an mDNS query (the sender *seeks* them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdnsQuery {
    /// Lower-case service types, e.g. "_googlecast._tcp", or [`SERVICES_META_TYPE`]; max 16, deduplicated.
    pub service_types: Vec<String>,
}

/// LLMNR question name. In a response the name belongs to the responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmnrName {
    pub name: String,
    pub response: bool,
}

/// NetBIOS name from an NBNS packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NbnsName {
    pub name: String,
    /// 16th byte (0x00 workstation, 0x20 server, 0x1c domain controllers, …).
    pub suffix: u8,
    /// 0 query, 5 registration, 6 release, 7 WACK, 8 refresh, 15 multi-homed registration.
    pub opcode: u8,
    pub response: bool,
}

impl NbnsName {
    /// The sender announces this name as its own (registration/refresh request, or a positive answer).
    pub fn is_self_announcement(&self) -> bool {
        matches!((self.opcode, self.response), (5 | 8 | 9 | 15, false) | (0, true))
    }
}

pub fn qtype_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return t.to_string(),
    }
    .to_string()
}

pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => return format!("RCODE{r}"),
    }
    .to_string()
}

#[derive(Debug)]
enum Rd {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// CNAME or PTR target.
    Name(String),
    /// SRV target and port.
    Srv(String, u16),
    /// Whitelisted TXT pairs (mDNS only).
    Txt(BTreeMap<String, String>),
    Other,
}

#[derive(Debug)]
struct Rec {
    answer: bool,
    name: String,
    rtype: u16,
    data: Rd,
}

#[derive(Debug)]
struct Raw {
    id: u16,
    flags: u16,
    /// Authority-section count (non-zero in mDNS probes).
    nscount: u16,
    questions: Vec<(String, u16)>,
    records: Vec<Rec>,
}

/// Read a possibly compressed name at `start`; returns the dotted name and the offset after it.
fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    let mut wire = 0usize;
    loop {
        let len = usize::from(*msg.get(pos)?);
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Some((out, end.unwrap_or(pos + 1)));
                }
                wire += len + 1;
                if wire > MAX_NAME_WIRE {
                    return None;
                }
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&clean_text(label, 63));
                pos += 1 + len;
            }
            0xC0 => {
                let ptr = ((len & 0x3F) << 8) | usize::from(*msg.get(pos + 1)?);
                // Backward-only pointers cannot loop; the jump cap bounds the work regardless.
                jumps += 1;
                if ptr >= pos || jumps > MAX_JUMPS {
                    return None;
                }
                end.get_or_insert(pos + 2);
                pos = ptr;
            }
            _ => return None,
        }
    }
}

/// Whitelisted TXT key/values from TXT rdata (first value per key wins).
fn parse_txt(rdata: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    for _ in 0..MAX_TXT_STRINGS {
        let Some(&len) = rdata.get(pos) else { break };
        let Some(s) = rdata.get(pos + 1..pos + 1 + usize::from(len)) else { break };
        pos += 1 + usize::from(len);
        let Some(eq) = s.iter().position(|c| *c == b'=') else { continue };
        let key = clean_text(&s[..eq], 32).to_ascii_lowercase();
        let Some(k) = nc_model::TXT_KEYS.iter().find(|k| **k == key) else { continue };
        if out.contains_key(*k) {
            continue;
        }
        let Some(v) = safe_value(&s[eq + 1..], MAX_TXT_VALUE) else { continue };
        // Admin URLs keep only host:port (paths can carry identifiers).
        let v = if *k == "adminurl" { super::url_host_port(&v) } else { Some(v) };
        if let Some(v) = v {
            out.insert((*k).to_string(), v);
        }
    }
    out
}

fn parse_raw(msg: &[u8], txt: bool) -> Option<Raw> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    let qd = usize::from(be16(msg, 4)?);
    let an = usize::from(be16(msg, 6)?);
    let nscount = be16(msg, 8)?;
    let rr = an + usize::from(nscount) + usize::from(be16(msg, 10)?);
    let mut pos = 12;
    let mut questions = Vec::new();
    let mut records = Vec::new();
    if qd > MAX_QUESTIONS {
        // Implausible: keep the first questions, skip the records.
        for _ in 0..MAX_QUESTIONS {
            let (name, p) = read_name(msg, pos)?;
            questions.push((name, be16(msg, p)?));
            pos = p + 4;
        }
        return Some(Raw { id, flags, nscount, questions, records });
    }
    for _ in 0..qd {
        let (name, p) = read_name(msg, pos)?;
        questions.push((name, be16(msg, p)?));
        pos = p + 4;
    }
    for i in 0..rr.min(MAX_RECORDS) {
        let Some((name, p)) = read_name(msg, pos) else { break };
        let (Some(rtype), Some(rdlen)) = (be16(msg, p), be16(msg, p + 8)) else { break };
        let rd = p + 10;
        let rdlen = usize::from(rdlen);
        let Some(rdata) = msg.get(rd..rd + rdlen) else { break };
        let data = match rtype {
            T_A if rdlen == 4 => ipv4_at(rdata, 0).map_or(Rd::Other, Rd::A),
            T_AAAA if rdlen == 16 => ipv6_at(rdata, 0).map_or(Rd::Other, Rd::Aaaa),
            T_CNAME | T_PTR => read_name(msg, rd).map_or(Rd::Other, |(n, _)| Rd::Name(n)),
            T_SRV if rdlen >= 7 => match (read_name(msg, rd + 6), be16(rdata, 4)) {
                (Some((n, _)), Some(port)) => Rd::Srv(n, port),
                _ => Rd::Other,
            },
            T_TXT if txt => Rd::Txt(parse_txt(rdata)),
            _ => Rd::Other,
        };
        records.push(Rec { answer: i < an, name, rtype, data });
        pos = rd + rdlen;
    }
    Some(Raw { id, flags, nscount, questions, records })
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !s.is_empty() && v.len() < MAX_ANSWERS && !v.iter().any(|x| x.eq_ignore_ascii_case(s)) {
        v.push(s.to_string());
    }
}

/// Unicast DNS (UDP/53 or one TCP/53 message). Needs at least one question.
pub fn parse_unicast(msg: &[u8]) -> Option<DnsMsg> {
    let raw = parse_raw(msg, false)?;
    let (qname, qtype) = raw.questions.first()?;
    let mut answers = Vec::new();
    for r in raw.records.iter().filter(|r| r.answer) {
        match (&r.data, r.rtype) {
            (Rd::A(a), _) => push_unique(&mut answers, &a.to_string()),
            (Rd::Aaaa(a), _) => push_unique(&mut answers, &a.to_string()),
            (Rd::Name(n), T_CNAME) => push_unique(&mut answers, &n.to_ascii_lowercase()),
            _ => {}
        }
    }
    Some(DnsMsg {
        id: raw.id,
        response: raw.flags & 0x8000 != 0,
        rcode: (raw.flags & 0x000F) as u8,
        qname: qname.to_ascii_lowercase(),
        qtype: *qtype,
        answers,
    })
}

/// Lower-case service type label ("_ipp._tcp") for a full mDNS name.
fn type_label(name: &str) -> String {
    service_label(name).to_ascii_lowercase()
}

/// Offer entry for `key` (full instance or type name, compared case-insensitively), created when absent and
/// there is room.
fn offer_entry<'a>(offers: &'a mut Vec<(String, MdnsOffer)>, key: &str, ty: &str) -> Option<&'a mut MdnsOffer> {
    let key = key.to_ascii_lowercase();
    let i = match offers.iter().position(|(k, _)| *k == key) {
        Some(i) => i,
        None if offers.len() < MAX_ANSWERS && !ty.is_empty() => {
            offers.push((key, MdnsOffer { service_type: ty.to_string(), ..Default::default() }));
            offers.len() - 1
        }
        None => return None,
    };
    offers.get_mut(i).map(|(_, o)| o)
}

fn push_addr(v: &mut Vec<IpAddr>, a: IpAddr) {
    if v.len() < MAX_ANSWERS && !v.contains(&a) {
        v.push(a);
    }
}

/// mDNS response: names, offered services and addresses announced. None for queries or when nothing useful is
/// present.
pub fn parse_mdns(msg: &[u8]) -> Option<MdnsNames> {
    let raw = parse_raw(msg, true)?;
    if raw.flags & 0x8000 == 0 {
        return None;
    }
    let mut n = MdnsNames::default();
    let mut offers: Vec<(String, MdnsOffer)> = Vec::new();
    for r in &raw.records {
        match &r.data {
            Rd::A(a) => {
                push_unique(&mut n.hosts, &r.name);
                push_addr(&mut n.addrs, IpAddr::V4(*a));
            }
            Rd::Aaaa(a) => {
                push_unique(&mut n.hosts, &r.name);
                push_addr(&mut n.addrs, IpAddr::V6(*a));
            }
            Rd::Name(target) if r.rtype == T_PTR => {
                if r.name.eq_ignore_ascii_case(SERVICES_META) {
                    push_unique(&mut n.services, &service_label(target));
                    if is_service_type(target) {
                        offer_entry(&mut offers, target, &type_label(target));
                    }
                } else if is_service_type(&r.name) {
                    push_unique(&mut n.services, &service_label(&r.name));
                    if let Some((inst, _)) = split_instance(target) {
                        push_unique(&mut n.instances, &inst);
                        if let Some(o) = offer_entry(&mut offers, target, &type_label(&r.name)) {
                            o.instance.get_or_insert(inst);
                        }
                    }
                } else if r.name.ends_with(".arpa") {
                    push_unique(&mut n.hosts, target);
                }
            }
            Rd::Srv(target, port) => {
                if let Some((inst, ty)) = split_instance(&r.name) {
                    push_unique(&mut n.instances, &inst);
                    push_unique(&mut n.services, &service_label(&ty));
                    if let Some(o) = offer_entry(&mut offers, &r.name, &type_label(&ty)) {
                        o.instance.get_or_insert(inst);
                        o.port = Some(*port);
                        if !target.is_empty() {
                            o.host = Some(target.clone());
                        }
                    }
                }
                push_unique(&mut n.hosts, target);
            }
            Rd::Txt(pairs) if !pairs.is_empty() => {
                if let Some((inst, ty)) = split_instance(&r.name)
                    && let Some(o) = offer_entry(&mut offers, &r.name, &type_label(&ty))
                {
                    o.instance.get_or_insert(inst);
                    for (k, v) in pairs {
                        o.txt.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
            _ => {}
        }
    }
    n.offers = offers.into_iter().map(|(_, o)| o).collect();
    (!n.hosts.is_empty() || !n.services.is_empty() || !n.instances.is_empty() || !n.offers.is_empty()).then_some(n)
}

/// The service type a query name asks about: a type ("_ipp._tcp.local"), a subtype
/// ("_printer._sub._http._tcp.local"), an instance ("X._ipp._tcp.local") or the DNS-SD enumeration.
fn sought_type(qname: &str) -> Option<String> {
    let q = qname.trim_end_matches('.');
    if q.eq_ignore_ascii_case(SERVICES_META) {
        return Some(SERVICES_META_TYPE.to_string());
    }
    let lower = q.to_ascii_lowercase();
    let q = match lower.find("._sub.") {
        Some(i) => lower.get(i + 6..)?,
        None => lower.as_str(),
    };
    if is_service_type(q) {
        return Some(type_label(q));
    }
    split_instance(q).map(|(_, ty)| type_label(&ty))
}

/// mDNS query: the service types asked for. None for responses, for probes (queries carrying proposed records in
/// the authority section: the sender is claiming names, not seeking) and for queries about host names only.
pub fn parse_mdns_query(msg: &[u8]) -> Option<MdnsQuery> {
    let raw = parse_raw(msg, false)?;
    if raw.flags & 0x8000 != 0 || raw.nscount > 0 {
        return None;
    }
    let mut q = MdnsQuery::default();
    for (name, _) in &raw.questions {
        if let Some(t) = sought_type(name) {
            push_unique(&mut q.service_types, &t);
        }
    }
    (!q.service_types.is_empty()).then_some(q)
}

/// LLMNR query/response name (first question).
pub fn parse_llmnr(msg: &[u8]) -> Option<LlmnrName> {
    let raw = parse_raw(msg, false)?;
    let (name, _) = raw.questions.into_iter().next()?;
    (!name.is_empty()).then_some(LlmnrName { name, response: raw.flags & 0x8000 != 0 })
}

/// NBNS packet: the first-level-encoded name at offset 12 (question, or the answer when there is no question).
pub fn parse_nbns(msg: &[u8]) -> Option<NbnsName> {
    let flags = be16(msg, 2)?;
    if *msg.get(12)? != 32 {
        return None;
    }
    let enc = msg.get(13..45)?;
    let mut raw = [0u8; 16];
    for (i, out) in raw.iter_mut().enumerate() {
        let hi = enc[2 * i].checked_sub(b'A').filter(|v| *v < 16)?;
        let lo = enc[2 * i + 1].checked_sub(b'A').filter(|v| *v < 16)?;
        *out = (hi << 4) | lo;
    }
    let name = clean_text(&raw[..15], 15);
    if name.is_empty() || name == "*" {
        return None;
    }
    Some(NbnsName { name, suffix: raw[15], opcode: ((flags >> 11) & 0x0F) as u8, response: flags & 0x8000 != 0 })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    fn event(f: &[u8]) -> Option<Event> {
        parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local()).event
    }

    fn txt_rdata(items: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        for s in items {
            v.push(s.len() as u8);
            v.extend_from_slice(s.as_bytes());
        }
        v
    }

    /// A Chromecast-style mDNS announcement: PTR, SRV (port 8009), TXT (whitelisted and not), A and two AAAA.
    pub fn mdns_announce() -> Vec<u8> {
        let inst = "Living Room TV._googlecast._tcp.local";
        let mut m = dns_header(0, 0x8400, 0, 3, 0, 3);
        m.extend_from_slice(&rr(&qname("_googlecast._tcp.local"), 12, 1, &qname(inst)));
        let mut srv = vec![0, 0, 0, 0, 0x1f, 0x49];
        srv.extend_from_slice(&qname("tv-living.local"));
        m.extend_from_slice(&rr(&qname(inst), 33, 0x8001, &srv));
        let txt = txt_rdata(&[
            "id=0123456789abcdef0123",
            "md=Chromecast Ultra",
            "FN=Living Room TV",
            "secret=hunter2",
            "rs=3c:22:fb:01:02:03",
            "note=serial 3c22fb010203abcd",
            "ve=05",
            "adminurl=http://tv-living.local:8008/setup/abc123def",
            "ty",
        ]);
        m.extend_from_slice(&rr(&qname(inst), 16, 0x8001, &txt));
        m.extend_from_slice(&rr(&qname("tv-living.local"), 1, 0x8001, &[192, 168, 1, 20]));
        m.extend_from_slice(&rr(&qname("tv-living.local"), 28, 0x8001, &"fe80::3e22:fbff:fe01:203".parse::<Ipv6Addr>().unwrap().octets()));
        m.extend_from_slice(&rr(&qname("tv-living.local"), 28, 0x8001, &"2001:db8::20".parse::<Ipv6Addr>().unwrap().octets()));
        m
    }

    /// An mDNS query for Google Cast, AirPlay (via a subtype), an instance and the DNS-SD meta type, plus a host.
    pub fn mdns_query() -> Vec<u8> {
        let mut m = dns_header(0, 0, 5, 0, 0, 0);
        for (n, t) in [
            ("_googlecast._tcp.local", 12u16),
            ("_universal._sub._airplay._tcp.local", 12),
            ("Kitchen._googlecast._tcp.local", 33),
            ("_services._dns-sd._udp.local", 12),
            ("somehost.local", 1),
        ] {
            m.extend_from_slice(&qname(n));
            m.extend_from_slice(&t.to_be_bytes());
            m.extend_from_slice(&[0x80, 1]); // QU bit
        }
        m
    }

    #[test]
    fn mdns_announcement_offers_txt_filtered_addresses() {
        let f = udp4_frame([1, 0, 0x5e, 0, 0, 0xfb], PEER, PEER_IP, "224.0.0.251".parse().unwrap(), 5353, 5353, &mdns_announce());
        let n = match event(&f) {
            Some(Event::Mdns(n)) => n,
            e => panic!("{e:?}"),
        };
        assert_eq!(n.offers.len(), 1);
        let o = &n.offers[0];
        assert_eq!(o.service_type, "_googlecast._tcp");
        assert_eq!(o.instance.as_deref(), Some("Living Room TV"));
        assert_eq!(o.port, Some(8009));
        assert_eq!(o.host.as_deref(), Some("tv-living.local"));
        let keys: Vec<&str> = o.txt.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["adminurl", "fn", "md", "ve"], "non-whitelisted keys and identifier-like values dropped");
        assert_eq!(o.txt["md"], "Chromecast Ultra");
        assert_eq!(o.txt["fn"], "Living Room TV");
        assert_eq!(o.txt["adminurl"], "tv-living.local:8008", "path dropped");
        assert_eq!(n.addrs.len(), 3);
        assert!(n.addrs.contains(&"2001:db8::20".parse::<IpAddr>().unwrap()));
        assert_eq!(n.services, vec!["_googlecast._tcp".to_string()]);
        assert!(n.hosts.contains(&"tv-living.local".to_string()));
        let dbg = format!("{n:?}");
        for leaked in ["hunter2", "3c:22:fb", "3c22fb010203", "0123456789abcdef", "abc123def", "secret"] {
            assert!(!dbg.contains(leaked), "{leaked} leaked: {dbg}");
        }
        no_panic(&f, 26);
        // Over IPv6 too.
        let f6 = eth(
            [0x33, 0x33, 0, 0, 0, 0xfb],
            PEER,
            0x86DD,
            &ipv6("fe80::3e22:fbff:fe01:203".parse().unwrap(), "ff02::fb".parse().unwrap(), 17, 255, &udp(5353, 5353, &mdns_announce())),
        );
        assert!(matches!(event(&f6), Some(Event::Mdns(_))));
        no_panic(&f6, 27);
    }

    #[test]
    fn mdns_query_seeks() {
        let f = udp4_frame([1, 0, 0x5e, 0, 0, 0xfb], PEER, PEER_IP, "224.0.0.251".parse().unwrap(), 5353, 5353, &mdns_query());
        match event(&f) {
            Some(Event::MdnsQuery(q)) => {
                assert_eq!(q.service_types, vec!["_googlecast._tcp".to_string(), "_airplay._tcp".to_string(), SERVICES_META_TYPE.to_string()])
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 28);
        // A probe (authority section present) is not a seek.
        let mut probe = dns_header(0, 0, 1, 0, 1, 0);
        probe.extend_from_slice(&qname("Kitchen._googlecast._tcp.local"));
        probe.extend_from_slice(&[0, 255, 0, 1]);
        probe.extend_from_slice(&rr(&[0xC0, 12], 33, 1, &[0, 0, 0, 0, 0x1f, 0x49, 0]));
        assert!(parse_mdns_query(&probe).is_none());
        // Host-name only queries and responses are not seeks.
        assert!(parse_mdns_query(&dns_query(0, "printer.local", 1)).is_none());
        assert!(parse_mdns_query(&mdns_announce()).is_none());
    }

    #[test]
    fn txt_values_screened() {
        let t = parse_txt(&txt_rdata(&[
            "model=AA-BB-CC-DD-EE-FF",
            "md=550e8400-e29b-41d4-a716-446655440000",
            "product=(HP LaserJet Pro M404)",
            "product=second wins never",
            "usb_mfg=HP",
            "am=AppleTV6,2",
        ]));
        assert_eq!(t.get("model"), None);
        assert_eq!(t.get("md"), None);
        assert_eq!(t["product"], "(HP LaserJet Pro M404)");
        assert_eq!(t["usb_mfg"], "HP");
        assert_eq!(t["am"], "AppleTV6,2");
        // A long value is trimmed; truncated rdata stops cleanly.
        let long = format!("note={}", "x".repeat(200));
        assert_eq!(parse_txt(&txt_rdata(&[&long]))["note"].len(), MAX_TXT_VALUE);
        assert!(parse_txt(&[20, b'm', b'd', b'=']).is_empty());
    }

    #[test]
    fn a_query_and_compressed_response() {
        let q = udp4_frame(GW, ME, MY_IP, GW_IP, 53000, 53, &dns_query(0x1234, "WWW.Example.com", 1));
        match event(&q) {
            Some(Event::Dns(m)) => {
                assert_eq!((m.id, m.response, m.qname.as_str(), m.qtype), (0x1234, false, "www.example.com", 1));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&q, 21);

        let r = dns_response_cname(0x1234, "www.example.com", "edge.cdn.net", "93.184.216.34".parse().unwrap());
        let rf = udp4_frame(ME, GW, GW_IP, MY_IP, 53, 53000, &r);
        match event(&rf) {
            Some(Event::Dns(m)) => {
                assert!(m.response);
                assert_eq!(m.rcode, 0);
                assert_eq!(m.answers, vec!["edge.cdn.net".to_string(), "93.184.216.34".to_string()]);
            }
            e => panic!("{e:?}"),
        }
        no_panic(&rf, 22);
    }

    #[test]
    fn aaaa_nxdomain_and_names() {
        let mut m = dns_header(9, 0x8183, 1, 1, 0, 0);
        m.extend_from_slice(&qname("v6.test"));
        m.extend_from_slice(&[0, 28, 0, 1]);
        m.extend_from_slice(&rr(&[0xC0, 12], 28, 1, &"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets()));
        let d = parse_unicast(&m).unwrap();
        assert_eq!((d.rcode, d.answers[0].as_str()), (3, "2001:db8::5"));
        assert_eq!((qtype_name(28), qtype_name(65), qtype_name(999)), ("AAAA".into(), "HTTPS".into(), "999".into()));
        assert_eq!((rcode_name(3), rcode_name(9)), ("NXDOMAIN".into(), "RCODE9".into()));
    }

    #[test]
    fn compression_loops_and_forward_pointers_rejected() {
        // Question name is a pointer to itself.
        let mut m = dns_header(1, 0, 1, 0, 0, 0);
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert!(parse_unicast(&m).is_none());
        // Pointer forward.
        let mut m = dns_header(1, 0, 1, 0, 0, 0);
        m.extend_from_slice(&[0xC0, 30, 0, 1, 0, 1]);
        assert!(parse_unicast(&m).is_none());
        // Huge counts with no data are bounded and harmless.
        let m = dns_header(1, 0x8000, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF);
        assert!(parse_unicast(&m).is_none());
    }

    #[test]
    fn mdns_response_ptr_srv_txt() {
        let mut m = dns_header(0, 0x8400, 0, 3, 0, 1);
        // PTR _ipp._tcp.local -> Office Printer._ipp._tcp.local
        let ptr_owner = qname("_ipp._tcp.local");
        let owner_off = m.len();
        let mut target = vec![14];
        target.extend_from_slice(b"Office Printer");
        target.extend_from_slice(&[0xC0, owner_off as u8]);
        m.extend_from_slice(&rr(&ptr_owner, 12, 1, &target));
        let inst_off = m.len() - target.len();
        // SRV instance -> printer.local
        let mut srv = vec![0, 0, 0, 0, 0x02, 0x77];
        srv.extend_from_slice(&qname("printer.local"));
        m.extend_from_slice(&rr(&[0xC0, inst_off as u8], 33, 0x8001, &srv));
        // TXT (skipped; never surfaced)
        m.extend_from_slice(&rr(&[0xC0, inst_off as u8], 16, 0x8001, b"\x09secret=42\x0Bty=Laserjet"));
        // Additional: A printer.local
        m.extend_from_slice(&rr(&qname("printer.local"), 1, 0x8001, &[192, 168, 1, 20]));
        let f = udp4_frame([1, 0, 0x5e, 0, 0, 0xfb], PEER, PEER_IP, "224.0.0.251".parse().unwrap(), 5353, 5353, &m);
        match event(&f) {
            Some(Event::Mdns(n)) => {
                assert_eq!(n.services, vec!["_ipp._tcp".to_string()]);
                assert_eq!(n.instances, vec!["Office Printer".to_string()]);
                assert_eq!(n.hosts, vec!["printer.local".to_string()]);
                let dbg = format!("{n:?}");
                assert!(!dbg.contains("secret"));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 23);
        // A query yields nothing.
        assert!(parse_mdns(&dns_query(0, "_ipp._tcp.local", 12)).is_none());
    }

    pub fn nb_encode(name: &str, suffix: u8) -> Vec<u8> {
        let mut raw = [b' '; 16];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        raw[15] = suffix;
        let mut v = vec![32];
        for b in raw {
            v.push(b'A' + (b >> 4));
            v.push(b'A' + (b & 0x0F));
        }
        v.push(0);
        v
    }

    #[test]
    fn nbns_registration() {
        // Opcode 5 (registration), RD, broadcast.
        let mut m = dns_header(0x8001, 0x2910, 1, 0, 0, 1);
        m.extend_from_slice(&nb_encode("DESKTOP-ABC", 0x00));
        m.extend_from_slice(&[0, 0x20, 0, 1]);
        m.extend_from_slice(&rr(&[0xC0, 12], 0x20, 1, &[0x60, 0, 192, 168, 1, 20]));
        let f = udp4_frame(BCAST, PEER, PEER_IP, "192.168.1.255".parse().unwrap(), 137, 137, &m);
        match event(&f) {
            Some(Event::Nbns(n)) => {
                assert_eq!((n.name.as_str(), n.suffix, n.opcode, n.response), ("DESKTOP-ABC", 0, 5, false));
                assert!(n.is_self_announcement());
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 24);
    }

    #[test]
    fn llmnr_query_and_response() {
        let q = dns_query(5, "fileserver", 1);
        let f = udp4_frame([1, 0, 0x5e, 0, 0, 0xfc], PEER, PEER_IP, "224.0.0.252".parse().unwrap(), 50000, 5355, &q);
        match event(&f) {
            Some(Event::Llmnr(n)) => assert_eq!((n.name.as_str(), n.response), ("fileserver", false)),
            e => panic!("{e:?}"),
        }
        no_panic(&f, 25);
    }
}
