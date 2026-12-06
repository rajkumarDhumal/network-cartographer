//! SSDP M-SEARCH + UPnP device-description enrichment.
//!
//! Description XML is fetched only over plain HTTP from LOCATION URLs whose host is a literal private IPv4
//! address inside the job scope ([`location_allowed`]). Serial numbers are never stored.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use nc_model::{ProbeMethod, ServiceAnnouncement};

use super::{Collector, Outgoing, clean, exchange, push_unique, set_attr, xml_text};
use crate::discovery::scope::{Cidr, is_private_range};
use crate::discovery::{RateLimiter, Scope};

pub const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;
const MSEARCH: &str = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";

/// Max distinct LOCATION URLs fetched per search.
const MAX_FETCHES: usize = 16;
const MAX_BODY: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// Hard cap on one fetch (defends against trickling servers).
const FETCH_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpResponse {
    pub server: Option<String>,
    pub st: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
}

/// Parse an M-SEARCH response (or NOTIFY). None if it is not one or carries none of the headers of interest.
pub fn parse_ssdp_response(text: &str) -> Option<SsdpResponse> {
    let mut lines = text.lines();
    let first = lines.next()?.trim().to_ascii_uppercase();
    let ok = (first.starts_with("HTTP/1.") && first.split_whitespace().nth(1) == Some("200")) || first.starts_with("NOTIFY ");
    if !ok {
        return None;
    }
    let mut r = SsdpResponse::default();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = clean(v);
        let slot = match k.trim().to_ascii_lowercase().as_str() {
            "server" => &mut r.server,
            "st" | "nt" => &mut r.st,
            "usn" => &mut r.usn,
            "location" => &mut r.location,
            _ => continue,
        };
        if slot.is_none() {
            *slot = v;
        }
    }
    if r == SsdpResponse::default() { None } else { Some(r) }
}

/// Split a plain-HTTP URL with a literal IPv4 host into (ip, port, path). None for anything else
/// (https, host names, IPv6, userinfo, bad ports, control characters / spaces in the path).
pub fn parse_http_url(url: &str) -> Option<(Ipv4Addr, u16, String)> {
    let url = url.trim();
    if !url.get(..7)?.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = url.get(7..)?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(auth_end);
    if authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 80),
    };
    if port == 0 {
        return None;
    }
    let ip: Ipv4Addr = host.parse().ok()?;
    let path = path.split('#').next().unwrap_or("");
    if path.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return None;
    }
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Some((ip, port, path))
}

/// May we fetch this LOCATION? Only plain HTTP to a literal private IPv4 address inside `scope`.
pub fn location_allowed(url: &str, scope: &Scope) -> bool {
    match parse_http_url(url) {
        Some((ip, _, _)) => scope.contains(ip) && is_private_range(&Cidr { net: ip, len: 32 }),
        None => false,
    }
}

/// Body of an HTTP/1.x 200 response (dechunked if needed). None for other statuses or garbage.
pub fn parse_http_response(raw: &[u8]) -> Option<String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = &raw[split + 4..];
    let mut lines = head.lines();
    let status = lines.next()?;
    if !status.to_ascii_uppercase().starts_with("HTTP/1.") || status.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"))
    });
    let body = if chunked { dechunk(body) } else { body.to_vec() };
    Some(String::from_utf8_lossy(&body).into_owned())
}

/// Decode a chunked body; stops at the terminating chunk or at the first malformed/truncated chunk.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = b.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&b[..eol]);
        let Ok(size) = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16) else { break };
        if size == 0 {
            break;
        }
        b = &b[eol + 2..];
        let take = size.min(b.len());
        out.extend_from_slice(&b[..take]);
        if take < size || b.len() < size + 2 {
            break;
        }
        b = &b[size + 2..];
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpnpDescription {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
    pub udn: Option<String>,
    pub device_type: Option<String>,
}

/// Extract root-device fields (first occurrence of each tag). serialNumber is deliberately not extracted.
pub fn parse_upnp_description(xml: &str) -> UpnpDescription {
    UpnpDescription {
        friendly_name: xml_text(xml, "friendlyName"),
        manufacturer: xml_text(xml, "manufacturer"),
        model_name: xml_text(xml, "modelName"),
        model_number: xml_text(xml, "modelNumber"),
        model_description: xml_text(xml, "modelDescription"),
        udn: xml_text(xml, "UDN"),
        device_type: xml_text(xml, "deviceType"),
    }
}

pub fn apply_response(ann: &mut ServiceAnnouncement, r: &SsdpResponse) {
    if let Some(st) = &r.st
        && !st.to_ascii_lowercase().starts_with("uuid:")
    {
        push_unique(&mut ann.services, st);
    }
    if let Some(s) = &r.server {
        set_attr(&mut ann.attributes, "server", s);
    }
    if let Some(u) = &r.usn {
        set_attr(&mut ann.attributes, "usn", u);
    }
}

pub fn apply_description(ann: &mut ServiceAnnouncement, d: &UpnpDescription) {
    let a = &mut ann.attributes;
    let fields = [
        ("friendly_name", &d.friendly_name),
        ("manufacturer", &d.manufacturer),
        ("model", &d.model_name),
        ("model_number", &d.model_number),
        ("model_description", &d.model_description),
        ("udn", &d.udn),
        ("device_type", &d.device_type),
    ];
    for (k, v) in fields {
        if let Some(v) = v {
            set_attr(a, k, v);
        }
    }
    if let Some(n) = &d.friendly_name {
        push_unique(&mut ann.names, n);
    }
    if let Some(t) = &d.device_type {
        push_unique(&mut ann.services, t);
    }
}

fn http_get(ip: Ipv4Addr, port: u16, path: &str) -> Option<String> {
    let addr = SocketAddr::new(ip.into(), port);
    let mut s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).ok()?;
    s.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    s.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    let host = if port == 80 { ip.to_string() } else { format!("{ip}:{port}") };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetworkCartographer/0.1 UPnP/1.1\r\nAccept: text/xml, application/xml, */*\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).ok()?;
    let start = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    while raw.len() < MAX_BODY && start.elapsed() < FETCH_DEADLINE {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n.min(MAX_BODY - raw.len())]),
        }
    }
    parse_http_response(&raw)
}

/// SSDP M-SEARCH ssdp:all (MX 2) from an ephemeral port; replies from outside `scope` are ignored. Afterwards
/// fetches each distinct in-scope LOCATION (max 16, each paced by the limiter) and merges the device description
/// into the announcement of the LOCATION host.
pub fn search(local: Ipv4Addr, scope: &Scope, limiter: &RateLimiter, wait: Duration) -> Vec<ServiceAnnouncement> {
    let mut collector = Collector::new(ProbeMethod::Ssdp);
    let mut locations: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    let dest = SocketAddr::V4(SocketAddrV4::new(SSDP_GROUP, SSDP_PORT));
    exchange(local, limiter, wait, vec![(MSEARCH.as_bytes().to_vec(), dest)], |from, data| {
        if scope.contains(from)
            && let Some(r) = parse_ssdp_response(&String::from_utf8_lossy(data))
        {
            apply_response(collector.entry(from), &r);
            if let Some(loc) = r.location
                && locations.len() < MAX_FETCHES
            {
                locations.entry(loc).or_insert(from);
            }
        }
        Outgoing::new()
    });
    for loc in locations.keys() {
        if !location_allowed(loc, scope) {
            tracing::debug!(location = %loc, "ssdp: LOCATION not fetched (out of scope / not plain HTTP to private IPv4)");
            continue;
        }
        let Some((ip, port, path)) = parse_http_url(loc) else { continue };
        if !limiter.acquire() {
            break;
        }
        match http_get(ip, port, &path) {
            Some(xml) => apply_description(collector.entry(ip), &parse_upnp_description(&xml)),
            None => tracing::debug!(location = %loc, "ssdp: description fetch failed"),
        }
    }
    collector.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &str = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLocation: http://192.168.1.1:49152/rootDesc.xml\r\nserver: Linux/4.4 UPnP/1.0 MiniUPnPd/2.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:abcd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
  <friendlyName>Living Room TV &amp; Sound</friendlyName>
  <manufacturer>Acme</manufacturer>
  <modelName>TV-9000</modelName>
  <modelNumber>9000X</modelNumber>
  <modelDescription>Smart TV</modelDescription>
  <serialNumber>SN-SECRET-42</serialNumber>
  <UDN>uuid:1234-5678</UDN>
  <deviceList><device><deviceType>urn:x:device:Sub:1</deviceType><friendlyName>Sub</friendlyName></device></deviceList>
 </device>
</root>"#;

    fn scope() -> Scope {
        Scope { cidrs: vec![Cidr::parse("192.168.1.0/24").unwrap()], exclude: vec!["192.168.1.10".parse().unwrap()] }
    }

    #[test]
    fn parses_response_case_insensitively() {
        let r = parse_ssdp_response(RESPONSE).unwrap();
        assert_eq!(r.location.as_deref(), Some("http://192.168.1.1:49152/rootDesc.xml"));
        assert_eq!(r.server.as_deref(), Some("Linux/4.4 UPnP/1.0 MiniUPnPd/2.1"));
        assert_eq!(r.st.as_deref(), Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1"));
        assert!(r.usn.unwrap().starts_with("uuid:abcd"));
        let mut ann = ServiceAnnouncement::default();
        apply_response(&mut ann, &parse_ssdp_response(RESPONSE).unwrap());
        assert_eq!(ann.services, vec!["urn:schemas-upnp-org:device:InternetGatewayDevice:1"]);
        assert!(ann.attributes.contains_key("server") && ann.attributes.contains_key("usn"));
    }

    #[test]
    fn rejects_non_responses() {
        assert!(parse_ssdp_response("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n").is_none());
        assert!(parse_ssdp_response("HTTP/1.1 404 Not Found\r\nST: x\r\n\r\n").is_none());
        assert!(parse_ssdp_response("HTTP/1.1 200 OK\r\n\r\n").is_none());
        assert!(parse_ssdp_response("").is_none());
        for i in 0..RESPONSE.len() {
            let _ = parse_ssdp_response(&RESPONSE[..i]);
        }
    }

    #[test]
    fn parses_description_without_serial() {
        let d = parse_upnp_description(DESC);
        assert_eq!(d.friendly_name.as_deref(), Some("Living Room TV & Sound"));
        assert_eq!(d.manufacturer.as_deref(), Some("Acme"));
        assert_eq!(d.model_name.as_deref(), Some("TV-9000"));
        assert_eq!(d.model_number.as_deref(), Some("9000X"));
        assert_eq!(d.model_description.as_deref(), Some("Smart TV"));
        assert_eq!(d.udn.as_deref(), Some("uuid:1234-5678"));
        assert_eq!(d.device_type.as_deref(), Some("urn:schemas-upnp-org:device:MediaRenderer:1"));
        let mut ann = ServiceAnnouncement::default();
        apply_description(&mut ann, &d);
        assert_eq!(ann.attributes.get("model").map(String::as_str), Some("TV-9000"));
        assert!(!ann.attributes.values().any(|v| v.contains("SN-SECRET")));
        assert_eq!(ann.names, vec!["Living Room TV & Sound"]);
        for i in 0..DESC.len() {
            let _ = parse_upnp_description(&DESC[..i]);
        }
        assert_eq!(parse_upnp_description("garbage <<"), UpnpDescription::default());
    }

    #[test]
    fn location_scope_rules() {
        let s = scope();
        assert!(location_allowed("http://192.168.1.1:49152/rootDesc.xml", &s));
        assert!(location_allowed("HTTP://192.168.1.20/", &s));
        assert!(location_allowed("http://192.168.1.20", &s));
        assert!(!location_allowed("https://192.168.1.1/desc.xml", &s));
        assert!(!location_allowed("http://192.168.2.1/desc.xml", &s)); // out of scope
        assert!(!location_allowed("http://192.168.1.10/desc.xml", &s)); // excluded
        assert!(!location_allowed("http://router.local/desc.xml", &s)); // host name
        assert!(!location_allowed("http://user@192.168.1.1/", &s));
        assert!(!location_allowed("http://[fe80::1]/", &s));
        assert!(!location_allowed("http://192.168.1.1:0/", &s));
        assert!(!location_allowed("http://192.168.1.1:99999/", &s));
        assert!(!location_allowed("http://192.168.1.1/a b", &s));
        assert!(!location_allowed("http://192.168.1.1/a\r\nX: y", &s));
        assert!(!location_allowed("ftp://192.168.1.1/", &s));
        assert!(!location_allowed("", &s));
        assert!(!location_allowed("httpé://192.168.1.1/", &s));
        assert!(!location_allowed("http://192.168.1.1/é", &s));
        // A (misconfigured) public scope still never allows public addresses.
        let public = Scope { cidrs: vec![Cidr::parse("8.8.8.0/24").unwrap()], exclude: vec![] };
        assert!(!location_allowed("http://8.8.8.8/desc.xml", &public));
        assert_eq!(parse_http_url("http://10.0.0.1:8080?x=1"), Some((Ipv4Addr::new(10, 0, 0, 1), 8080, "/?x=1".into())));
    }

    #[test]
    fn http_response_parsing() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<root/>";
        assert_eq!(parse_http_response(plain).as_deref(), Some("<root/>"));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<roo\r\n3;x=y\r\nt/>\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked).as_deref(), Some("<root/>"));
        assert!(parse_http_response(b"HTTP/1.1 302 Found\r\nLocation: x\r\n\r\n").is_none());
        assert!(parse_http_response(b"garbage").is_none());
        for i in 0..chunked.len() {
            let _ = parse_http_response(&chunked[..i]);
        }
        assert_eq!(dechunk(b"ffffffff\r\nab"), b"ab");
        assert!(dechunk(b"zz\r\n").is_empty());
    }
}
