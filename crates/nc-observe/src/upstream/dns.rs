//! Recursive-resolver identity and transparent DNS interception check (research note section 6 / 12.4).
//!
//! - `o-o.myaddr.l.google.com` TXT: Google's authoritative servers answer with the IP address of the recursive
//!   resolver that asked them (its egress), plus optionally an "edns0-client-subnet a.b.c.d/n" string.
//! - `whoami.ds.akahelp.net` TXT: Akamai answers with strings like "ns 192.0.2.53" (resolver egress) and
//!   "ecs 198.51.100.0/24/24" (client subnet; ignored here because it is the client, not the resolver).
//!
//! Interception rule ([`decide_interception`]): we compare the egress seen through each configured resolver
//! with the egress seen when sending the same query "directly" to 8.8.8.8.
//! - Suspected: a configured resolver other than 8.8.8.8/8.8.4.4 shows the SAME Google-reported egress as the
//!   direct query (something on the path answered for 8.8.8.8 using the same upstream), or the direct query
//!   returned an empty / non-IP answer while a configured path worked.
//! - None: the direct query's egress differs from every configured resolver's egress (Google answered itself).
//! - Unknown: the direct query failed / timed out, or there is no non-Google configured path to compare with.
//!
//! Caveat: a local resolver that simply forwards to Google Public DNS can legitimately share Google's egress
//! with the direct query; callers can cross-check the egress ASN (AS15169) before alarming the user.
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use nc_model::Interception;

use crate::discovery::announce::mdns::{RData, TYPE_TXT, build_query, parse_dns_message};
use crate::discovery::announce::pseudo_random;

pub const GOOGLE_MYADDR: &str = "o-o.myaddr.l.google.com";
pub const AKAMAI_WHOAMI: &str = "whoami.ds.akahelp.net";
pub const GOOGLE_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const GOOGLE_DNS_2: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
/// Max TXT strings kept per answer / max addresses kept per path.
const MAX_STRINGS: usize = 32;
const MAX_ADDRS: usize = 16;

/// Standard recursive query (class IN, RD set) for `name`/TXT. None for an invalid name.
pub fn build_txt_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = build_query(id, &[(name, TYPE_TXT)], false)?;
    q[2] |= 0x01; // RD
    Some(q)
}

/// Parse a response to the query `id`/`name`. Each TXT record becomes one string (its character-strings joined
/// with a space). Errors: not a matching response, or an rcode other than NOERROR/NXDOMAIN.
pub fn parse_txt_response(msg: &[u8], id: u16, name: &str) -> Option<Result<Vec<String>, u16>> {
    let m = parse_dns_message(msg)?;
    let name = name.trim_end_matches('.');
    if m.id != id || !m.is_response() || !m.questions.iter().any(|q| q.name.eq_ignore_ascii_case(name)) {
        return None;
    }
    let rcode = m.flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return Some(Err(rcode));
    }
    let out = m
        .records
        .iter()
        .filter_map(|r| match &r.data {
            RData::Txt(parts) if !parts.is_empty() => Some(parts.join(" ").chars().filter(|c| !c.is_control()).take(512).collect()),
            _ => None,
        })
        .take(MAX_STRINGS)
        .collect();
    Some(Ok(out))
}

/// TXT lookup of `name` via `server` (UDP 53). Retransmits once at half the timeout.
pub fn query_txt(server: Ipv4Addr, name: &str, timeout: Duration) -> io::Result<Vec<String>> {
    let id = pseudo_random() as u16;
    let q = build_txt_query(id, name).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid DNS name {name:?}")))?;
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    sock.connect(SocketAddrV4::new(server, 53))?;
    let start = Instant::now();
    let deadline = start + timeout;
    let mut retransmit_at = Some(start + timeout / 2);
    sock.send(&q)?;
    let mut buf = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no DNS answer from {server}")));
        }
        if let Some(at) = retransmit_at
            && now >= at
        {
            let _ = sock.send(&q);
            retransmit_at = None;
        }
        let until = retransmit_at.map_or(deadline, |at| at.min(deadline));
        sock.set_read_timeout(Some(until.saturating_duration_since(now).max(Duration::from_millis(1))))?;
        match sock.recv(&mut buf) {
            Ok(n) => match parse_txt_response(&buf[..n], id, name) {
                Some(Ok(v)) => return Ok(v),
                Some(Err(rcode)) => return Err(io::Error::other(format!("{server} answered with DNS error code {rcode}"))),
                None => {}
            },
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
}

fn push_addr(out: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if !out.contains(&ip) && out.len() < MAX_ADDRS {
        out.push(ip);
    }
}

/// Resolver egress from `o-o.myaddr.l.google.com` TXT strings: each string that is exactly an IPv4 address.
/// "edns0-client-subnet ..." strings (and IPv6 egress) are ignored.
pub fn google_egress(txt: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for s in txt {
        let s = s.trim();
        if s.to_ascii_lowercase().starts_with("edns0-client-subnet") {
            continue;
        }
        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            push_addr(&mut out, ip);
        }
    }
    out
}

/// Any IPv4 tokens in TXT strings (e.g. Akamai's "ns 192.0.2.53"), skipping client-subnet ("ecs" /
/// "edns0-client-subnet") strings, which describe the client rather than the resolver.
pub fn extract_ipv4_tokens(txt: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for s in txt {
        let first = s.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if first == "ecs" || first.starts_with("edns0-client-subnet") {
            continue;
        }
        for tok in s.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if let Ok(ip) = tok.trim_matches('.').parse::<Ipv4Addr>() {
                push_addr(&mut out, ip);
            }
        }
    }
    out
}

/// Pure interception decision. `via_google` holds, per configured resolver, the Google-reported egress
/// (`None` = the query failed). `direct` is the egress from asking 8.8.8.8 directly (`None` = failed/timed out).
/// See the module docs for the rule. Returns the verdict and plain-English evidence.
pub fn decide_interception(via_google: &[(Ipv4Addr, Option<Vec<Ipv4Addr>>)], direct: Option<&[Ipv4Addr]>) -> (Interception, Vec<String>) {
    let mut ev = Vec::new();
    let is_google = |r: &Ipv4Addr| *r == GOOGLE_DNS || *r == GOOGLE_DNS_2;
    let any_path_works = via_google.iter().any(|(_, e)| e.as_ref().is_some_and(|e| !e.is_empty()));
    let Some(direct) = direct else {
        ev.push("The test query sent directly to Google Public DNS (8.8.8.8) failed or timed out, so DNS interception could not be checked (outbound DNS to the internet may be blocked).".to_string());
        return (Interception::Unknown, ev);
    };
    if direct.is_empty() {
        if any_path_works {
            ev.push("A query sent directly to 8.8.8.8 got an answer that did not contain Google's resolver address, while the configured resolver answered normally; something on the network may be answering DNS on Google's behalf.".to_string());
            return (Interception::Suspected, ev);
        }
        ev.push("Neither the direct query to 8.8.8.8 nor the configured resolvers returned a usable resolver address.".to_string());
        return (Interception::Unknown, ev);
    }
    let direct_list = join(direct);
    let comparable: Vec<&(Ipv4Addr, Option<Vec<Ipv4Addr>>)> =
        via_google.iter().filter(|(r, e)| !is_google(r) && e.as_ref().is_some_and(|e| !e.is_empty())).collect();
    for (r, e) in &comparable {
        let e = e.as_deref().unwrap_or_default();
        if e.iter().any(|ip| direct.contains(ip)) {
            ev.push(format!(
                "Asking 8.8.8.8 directly reported resolver address {direct_list}, the same as asking the configured resolver {r} ({}). A transparent DNS proxy on the path likely answered instead of Google (or {r} forwards to Google Public DNS).",
                join(e)
            ));
            return (Interception::Suspected, ev);
        }
    }
    if comparable.is_empty() {
        ev.push(format!(
            "Asking 8.8.8.8 directly reported resolver address {direct_list}, but there was no working non-Google configured resolver to compare it with."
        ));
        return (Interception::Unknown, ev);
    }
    for (r, e) in &comparable {
        ev.push(format!(
            "Asking 8.8.8.8 directly reported resolver address {direct_list}, which differs from the configured resolver {r} ({}); Google answered the direct query itself, so no DNS interception was seen.",
            join(e.as_deref().unwrap_or_default())
        ));
    }
    (Interception::None, ev)
}

fn join(ips: &[Ipv4Addr]) -> String {
    ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolverProbe {
    /// Per configured resolver: egress IPs observed through it (Google + Akamai answers, de-duplicated).
    pub via_configured: Vec<(String, Vec<Ipv4Addr>)>,
    /// Egress reported when querying 8.8.8.8 directly.
    pub direct_google_egress: Vec<Ipv4Addr>,
    pub interception: Interception,
    pub evidence: Vec<String>,
}

/// Run the whoami lookups through every configured resolver and directly at 8.8.8.8, then decide on
/// interception (see module docs). Sends 2 queries per configured resolver plus 1 direct query.
pub fn probe_resolvers(configured: &[Ipv4Addr], timeout: Duration) -> ResolverProbe {
    let mut via_configured = Vec::new();
    let mut via_google = Vec::new();
    let mut evidence = Vec::new();
    for &r in configured {
        let mut egress = Vec::new();
        let g = match query_txt(r, GOOGLE_MYADDR, timeout) {
            Ok(txt) => {
                let e = google_egress(&txt);
                if e.is_empty() {
                    evidence.push(format!("Resolver {r} answered the Google whoami lookup without a resolver address."));
                } else {
                    evidence.push(format!("Google sees resolver {r} arriving from {}.", join(&e)));
                }
                egress.extend(e.iter().copied());
                Some(e)
            }
            Err(e) => {
                evidence.push(format!("Google whoami lookup through resolver {r} failed: {e}."));
                None
            }
        };
        via_google.push((r, g));
        match query_txt(r, AKAMAI_WHOAMI, timeout) {
            Ok(txt) => {
                let e = extract_ipv4_tokens(&txt);
                if !e.is_empty() {
                    evidence.push(format!("Akamai sees resolver {r} arriving from {}.", join(&e)));
                }
                for ip in e {
                    push_addr(&mut egress, ip);
                }
            }
            Err(e) => evidence.push(format!("Akamai whoami lookup through resolver {r} failed: {e}.")),
        }
        via_configured.push((r.to_string(), egress));
    }
    let direct = match query_txt(GOOGLE_DNS, GOOGLE_MYADDR, timeout) {
        Ok(txt) => Some(google_egress(&txt)),
        Err(e) => {
            evidence.push(format!("Direct query to 8.8.8.8 failed: {e}."));
            None
        }
    };
    let (interception, more) = decide_interception(&via_google, direct.as_deref());
    evidence.extend(more);
    ResolverProbe { via_configured, direct_google_egress: direct.unwrap_or_default(), interception, evidence }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn ip(x: &str) -> Ipv4Addr {
        x.parse().unwrap()
    }

    /// Response to `query` with TXT answers (each answer = list of character-strings), using name compression.
    fn response(query: &[u8], answers: &[&[&str]], rcode: u8) -> Vec<u8> {
        let mut m = query.to_vec();
        m[2] = 0x81;
        m[3] = 0x80 | rcode;
        m[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for a in answers {
            m.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
            let rd: Vec<u8> = a.iter().flat_map(|p| std::iter::once(p.len() as u8).chain(p.bytes())).collect();
            m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            m.extend_from_slice(&rd);
        }
        m
    }

    #[test]
    fn query_has_rd_and_class_in() {
        let q = build_txt_query(0xBEEF, GOOGLE_MYADDR).unwrap();
        assert_eq!(&q[..4], &[0xBE, 0xEF, 0x01, 0x00]);
        assert_eq!(&q[q.len() - 4..], &[0, 16, 0, 1]);
        assert!(build_txt_query(1, "a..b").is_none());
    }

    #[test]
    fn parses_txt_response() {
        let q = build_txt_query(7, GOOGLE_MYADDR).unwrap();
        let r = response(&q, &[&["172.253.1.5"], &["edns0-client-subnet 203.0.113.0/24"]], 0);
        let txt = parse_txt_response(&r, 7, GOOGLE_MYADDR).unwrap().unwrap();
        assert_eq!(txt, s(&["172.253.1.5", "edns0-client-subnet 203.0.113.0/24"]));
        assert_eq!(google_egress(&txt), vec![ip("172.253.1.5")]);
        assert!(parse_txt_response(&r, 8, GOOGLE_MYADDR).is_none()); // wrong id
        assert!(parse_txt_response(&r, 7, "other.example").is_none()); // wrong question
        assert!(parse_txt_response(&q, 7, GOOGLE_MYADDR).is_none()); // not a response
        assert_eq!(parse_txt_response(&response(&q, &[], 2), 7, GOOGLE_MYADDR), Some(Err(2)));
        assert_eq!(parse_txt_response(&response(&q, &[], 3), 7, GOOGLE_MYADDR), Some(Ok(vec![])));
        let aka = response(&q, &[&["ns", "192.0.2.53"], &["ecs", "198.51.100.0/24/24"]], 0);
        let txt = parse_txt_response(&aka, 7, GOOGLE_MYADDR).unwrap().unwrap();
        assert_eq!(txt, s(&["ns 192.0.2.53", "ecs 198.51.100.0/24/24"]));
        assert_eq!(extract_ipv4_tokens(&txt), vec![ip("192.0.2.53")]);
    }

    #[test]
    fn malformed_no_panic() {
        let q = build_txt_query(7, GOOGLE_MYADDR).unwrap();
        let r = response(&q, &[&["172.253.1.5"], &["ns", "1.2.3.4"]], 0);
        for i in 0..r.len() {
            let _ = parse_txt_response(&r[..i], 7, GOOGLE_MYADDR);
            for b in [0u8, 0xFF, 0xC0, 0x3F] {
                let mut m = r.clone();
                m[i] = b;
                let _ = parse_txt_response(&m, 7, GOOGLE_MYADDR);
            }
        }
    }

    #[test]
    fn egress_extraction() {
        assert_eq!(google_egress(&s(&[" 8.8.4.4 ", "2001:db8::1", "edns0-client-subnet 1.2.3.0/24", "junk"])), vec![ip("8.8.4.4")]);
        assert!(google_egress(&s(&[])).is_empty());
        assert_eq!(
            extract_ipv4_tokens(&s(&["ns 192.0.2.53", "ip=192.0.2.53;x", "ecs 1.2.3.0/24/24", "999.1.1.1", "v 1.2.3"])),
            vec![ip("192.0.2.53")]
        );
    }

    #[test]
    fn interception_decision() {
        let isp = ip("192.168.1.1");
        let isp_egress = vec![ip("203.0.113.53")];
        let google_egress = vec![ip("172.253.1.5")];
        // Google answered directly with its own egress: no interception.
        let (v, ev) = decide_interception(&[(isp, Some(isp_egress.clone()))], Some(&google_egress));
        assert_eq!(v, Interception::None);
        assert!(!ev.is_empty());
        // The "direct" query reports the ISP resolver's egress: a proxy answered.
        let (v, ev) = decide_interception(&[(isp, Some(isp_egress.clone()))], Some(&isp_egress));
        assert_eq!(v, Interception::Suspected);
        assert!(ev[0].contains("transparent DNS proxy"));
        // Direct query answered without an address while the configured path works.
        assert_eq!(decide_interception(&[(isp, Some(isp_egress.clone()))], Some(&[])).0, Interception::Suspected);
        // Direct query failed.
        assert_eq!(decide_interception(&[(isp, Some(isp_egress.clone()))], None).0, Interception::Unknown);
        // Only Google configured: nothing to compare.
        assert_eq!(decide_interception(&[(GOOGLE_DNS, Some(google_egress.clone()))], Some(&google_egress)).0, Interception::Unknown);
        // Configured path failed.
        assert_eq!(decide_interception(&[(isp, None)], Some(&google_egress)).0, Interception::Unknown);
        assert_eq!(decide_interception(&[], Some(&[])).0, Interception::Unknown);
    }
}
