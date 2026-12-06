//! Service-announcement enrichment: mDNS/DNS-SD, SSDP(+UPnP XML), WS-Discovery, NetBIOS (Phase 3, agent A).
//!
//! Contract (implemented in submodules; all blocking, std sockets bound to `local`, ephemeral ports):
//! - `mdns::browse(local, limiter, wait) -> Vec<ServiceAnnouncement>`
//! - `mdns::unicast(local, targets, limiter, wait) -> Vec<ServiceAnnouncement>`
//! - `ssdp::search(local, scope, limiter, wait) -> Vec<ServiceAnnouncement>` (fetches description XML only from in-scope LOCATIONs)
//! - `wsd::probe(local, limiter, wait) -> Vec<ServiceAnnouncement>`
//! - `nbns::node_status(local, targets, limiter, wait) -> Vec<ServiceAnnouncement>`
//!
//! Each send must call `limiter.acquire()` first and stop when it returns false.
//!
//! Every module keeps its wire-format parsers pure (`&[u8]`/`&str` in, plain structs out) and never panics on
//! malformed input; the I/O drivers share [`exchange`] below. Replies are collected until `wait` has elapsed
//! since the most recent send (or the limiter is cancelled).

pub mod mdns;
pub mod nbns;
pub mod ssdp;
pub mod wsd;

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use nc_model::{ProbeMethod, ServiceAnnouncement};

use super::RateLimiter;

/// Max entries kept in `names` / `services` per host.
const MAX_LIST: usize = 64;
/// Max characters kept per name / attribute value.
const MAX_VALUE: usize = 256;
/// Socket read timeout while idle.
const READ_TIMEOUT: Duration = Duration::from_millis(200);

/// Datagrams to send: (payload, destination).
pub(crate) type Outgoing = Vec<(Vec<u8>, SocketAddr)>;

/// Send `initial` (each send paced by `limiter`), then receive replies until `wait` has elapsed since the last send.
/// `on_reply(source, datagram)` may return follow-up datagrams, which are queued and sent the same way.
/// Stops immediately when the limiter is cancelled or its budget is exhausted.
pub(crate) fn exchange<F>(local: Ipv4Addr, limiter: &RateLimiter, wait: Duration, initial: Outgoing, mut on_reply: F)
where
    F: FnMut(Ipv4Addr, &[u8]) -> Outgoing,
{
    let sock = match UdpSocket::bind(SocketAddr::new(local.into(), 0)) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%local, error = %e, "announce: bind failed");
            return;
        }
    };
    // std has no IP_MULTICAST_IF; binding to the interface address selects the source address.
    let _ = sock.set_multicast_ttl_v4(1);
    let _ = sock.set_multicast_loop_v4(false);

    let mut pending: VecDeque<(Vec<u8>, SocketAddr)> = initial.into();
    let mut deadline = Instant::now() + wait;
    let mut buf = vec![0u8; 9000];
    loop {
        if limiter.is_cancelled() {
            break;
        }
        if let Some((payload, dest)) = pending.pop_front() {
            if !limiter.acquire() {
                break;
            }
            if let Err(e) = sock.send_to(&payload, dest) {
                tracing::debug!(%dest, error = %e, "announce: send failed");
            }
            deadline = Instant::now() + wait;
        }
        let now = Instant::now();
        if pending.is_empty() && now >= deadline {
            break;
        }
        let timeout = if pending.is_empty() { (deadline - now).min(READ_TIMEOUT) } else { Duration::from_millis(5) };
        let _ = sock.set_read_timeout(Some(timeout.max(Duration::from_millis(1))));
        // Errors (timeouts, WSAECONNRESET from ICMP port-unreachable, ...) are expected; just keep going.
        if let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) {
            let more = on_reply(*from.ip(), &buf[..n]);
            pending.extend(more);
        }
    }
}

/// Per-host accumulation of announcements.
pub(crate) struct Collector {
    method: ProbeMethod,
    by_ip: BTreeMap<Ipv4Addr, ServiceAnnouncement>,
}

impl Collector {
    pub(crate) fn new(method: ProbeMethod) -> Self {
        Self { method, by_ip: BTreeMap::new() }
    }

    pub(crate) fn entry(&mut self, ip: Ipv4Addr) -> &mut ServiceAnnouncement {
        let method = self.method;
        self.by_ip.entry(ip).or_insert_with(|| ServiceAnnouncement { ip: ip.to_string(), method: Some(method), ..Default::default() })
    }

    /// Hosts that announced anything, sorted by IP.
    pub(crate) fn finish(self) -> Vec<ServiceAnnouncement> {
        self.by_ip.into_values().filter(|a| !a.names.is_empty() || !a.services.is_empty() || !a.attributes.is_empty()).collect()
    }
}

/// Trim, drop control characters, cap length. None if nothing is left.
pub(crate) fn clean(v: &str) -> Option<String> {
    let s: String = v.chars().filter(|c| !c.is_control()).take(MAX_VALUE).collect();
    let s = s.trim();
    if s.is_empty() { None } else { Some(s.to_string()) }
}

/// Append a cleaned value unless already present (case-insensitive) or the list is full.
pub(crate) fn push_unique(list: &mut Vec<String>, v: &str) {
    let Some(v) = clean(v) else { return };
    if list.len() < MAX_LIST && !list.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
        list.push(v);
    }
}

/// Set an attribute if not already set (first value wins).
pub(crate) fn set_attr(attrs: &mut BTreeMap<String, String>, key: &str, v: &str) {
    if let Some(v) = clean(v) {
        attrs.entry(key.to_string()).or_insert(v);
    }
}

/// Inner content of every element whose local name (namespace prefix ignored) is `local`.
/// Minimal, non-validating; nested elements of the same name are not supported.
pub(crate) fn xml_elements<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(off) = xml.get(pos..).and_then(|s| s.find('<')) {
        let start = pos + off + 1;
        let rest = &xml[start..];
        let name_len = rest.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(rest.len());
        let qname = &rest[..name_len];
        let local_name = qname.rsplit(':').next().unwrap_or(qname);
        if qname.is_empty() || qname.starts_with(['?', '!']) || local_name != local {
            pos = start;
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let content_start = start + gt + 1;
        if rest[..gt].ends_with('/') {
            out.push("");
            pos = content_start;
            continue;
        }
        let close = format!("</{qname}");
        let mut search = content_start;
        let mut found = None;
        while let Some(c) = xml.get(search..).and_then(|s| s.find(&close)) {
            let at = search + c;
            let after = xml[at + close.len()..].trim_start();
            if after.starts_with('>') {
                found = Some(at);
                break;
            }
            search = at + close.len();
        }
        match found {
            Some(end) => {
                out.push(&xml[content_start..end]);
                pos = end + close.len();
            }
            None => pos = content_start,
        }
    }
    out
}

/// Text of the first element named `local` (entity-decoded, cleaned).
pub(crate) fn xml_text(xml: &str, local: &str) -> Option<String> {
    xml_elements(xml, local).into_iter().find_map(element_text)
}

fn element_text(inner: &str) -> Option<String> {
    let t = inner.trim();
    let raw = if let Some(cdata) = t.strip_prefix("<![CDATA[") {
        cdata.split("]]>").next().unwrap_or("").to_string()
    } else {
        xml_unescape(t.split('<').next().unwrap_or(""))
    };
    clean(&raw)
}

pub(crate) fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&")
}

/// Pseudo-unique id without a RNG dependency (time + counter + pid).
pub(crate) fn pseudo_random() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let mut x = nanos ^ (u64::from(std::process::id()) << 32) ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    // splitmix64 finaliser
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_elements_handles_prefixes_and_selfclosing() {
        let x = r#"<a:Root><b:Item x="1">one</b:Item><Item/><Items>no</Items><c:Item >two &amp; three</c:Item ></a:Root>"#;
        assert_eq!(xml_elements(x, "Item"), vec!["one", "", "two &amp; three"]);
        assert_eq!(xml_text(x, "Item").as_deref(), Some("one"));
        assert_eq!(xml_elements(x, "Items"), vec!["no"]);
        assert_eq!(xml_text("<x><![CDATA[a<b]]></x>", "x").as_deref(), Some("a<b"));
    }

    #[test]
    fn xml_malformed_no_panic() {
        for s in ["<", "<a", "<a>", "<a>text", "</a>", "<a/", "<<<>>>", "<a:b:c>x</a:b:c>", "<é>ü</é>", "<a>\u{1F600}</a"] {
            let _ = xml_elements(s, "a");
            let _ = xml_text(s, "a");
        }
        let full = "<r><a>1</a><b>é</b></r>";
        for i in 0..=full.len() {
            if let Some(p) = full.get(..i) {
                let _ = xml_text(p, "a");
            }
        }
    }

    #[test]
    fn push_unique_and_clean() {
        let mut v = vec![];
        push_unique(&mut v, " A ");
        push_unique(&mut v, "a");
        push_unique(&mut v, "\u{1}\u{2}");
        assert_eq!(v, vec!["A"]);
        assert_eq!(clean(&"x".repeat(1000)).map(|s| s.len()), Some(MAX_VALUE));
    }
}
