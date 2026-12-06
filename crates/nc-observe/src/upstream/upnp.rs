//! UPnP IGD: ask the gateway for its WAN (external) IP address via SOAP `GetExternalIPAddress`.
//!
//! Discovery is an SSDP M-SEARCH from an ephemeral port. Description XML and the SOAP control URL are only
//! contacted over plain HTTP at literal private IPv4 addresses inside the job scope
//! ([`ssdp::location_allowed`]); responses are capped exactly like the SSDP enrichment fetches.
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use crate::discovery::announce::ssdp::{self, SSDP_GROUP, SSDP_PORT};
use crate::discovery::announce::{Outgoing, exchange, xml_elements, xml_text};
use crate::discovery::{RateLimiter, Scope};

/// Search targets for an Internet Gateway Device.
pub const SEARCH_TARGETS: [&str; 3] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
];

/// Max distinct LOCATION URLs tried.
const MAX_LOCATIONS: usize = 8;
const MAX_BODY: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const FETCH_DEADLINE: Duration = Duration::from_secs(5);

fn msearch(st: &str) -> Vec<u8> {
    format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n").into_bytes()
}

/// serviceType values are copied into an HTTP header and the SOAP body: allow only URN-ish characters.
fn safe_service_type(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'.' | b'_'))
}

/// Resolve `rel` against `base` (an absolute http(s) URL). None if `base` has no scheme/authority.
pub fn resolve_url(base: &str, rel: &str) -> Option<String> {
    let rel = rel.trim();
    let lower = rel.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(rel.to_string());
    }
    let base = base.trim();
    let scheme_end = base.find("://")? + 3;
    let after = base.get(scheme_end..)?;
    let auth_len = after.find(['/', '?', '#']).unwrap_or(after.len());
    let origin = base.get(..scheme_end + auth_len)?;
    if auth_len == 0 {
        return None;
    }
    if rel.starts_with('/') {
        return Some(format!("{origin}{rel}"));
    }
    let path = after.get(auth_len..)?;
    let path = path.split(['?', '#']).next().unwrap_or("");
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    Some(format!("{origin}{dir}{rel}"))
}

/// Find the WAN connection service (WANIPConnection preferred over WANPPPConnection) in a device description
/// and return (absolute control URL, serviceType). The control URL is resolved against `<URLBase>` if present,
/// else against `location`. The returned URL is NOT validated; callers must check it before connecting.
pub fn find_wan_control_url(desc_xml: &str, location: &str) -> Option<(String, String)> {
    let base = xml_text(desc_xml, "URLBase").unwrap_or_else(|| location.to_string());
    let mut ppp = None;
    for svc in xml_elements(desc_xml, "service") {
        let Some(st) = xml_text(svc, "serviceType") else { continue };
        let is_ip = st.contains("WANIPConnection");
        if !(is_ip || st.contains("WANPPPConnection")) || !safe_service_type(&st) {
            continue;
        }
        let Some(ctl) = xml_text(svc, "controlURL") else { continue };
        let Some(url) = resolve_url(&base, &ctl) else { continue };
        if is_ip {
            return Some((url, st));
        }
        if ppp.is_none() {
            ppp = Some((url, st));
        }
    }
    ppp
}

/// `NewExternalIPAddress` from a GetExternalIPAddress SOAP response. None for faults, garbage, or 0.0.0.0
/// (what many gateways report while the WAN link is down).
pub fn parse_external_ip(soap_xml: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = xml_text(soap_xml, "NewExternalIPAddress")?.trim().parse().ok()?;
    (!ip.is_unspecified()).then_some(ip)
}

/// SOAP request for GetExternalIPAddress on `service_type` (must already be validated as safe).
pub fn build_soap_request(ip: Ipv4Addr, port: u16, path: &str, service_type: &str) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"></u:GetExternalIPAddress></s:Body></s:Envelope>\r\n"
    );
    let host = if port == 80 { ip.to_string() } else { format!("{ip}:{port}") };
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetworkCartographer/0.1 UPnP/1.1\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPACTION: \"{service_type}#GetExternalIPAddress\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// One HTTP/1.1 exchange with the same caps as the SSDP description fetch; body of a 200 response.
fn http_exchange(ip: Ipv4Addr, port: u16, request: &[u8]) -> Option<String> {
    let addr = SocketAddr::new(ip.into(), port);
    let mut s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).ok()?;
    s.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    s.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    s.write_all(request).ok()?;
    let start = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    while raw.len() < MAX_BODY && start.elapsed() < FETCH_DEADLINE {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n.min(MAX_BODY - raw.len())]),
        }
    }
    ssdp::parse_http_response(&raw)
}

fn http_get(ip: Ipv4Addr, port: u16, path: &str) -> Option<String> {
    let host = if port == 80 { ip.to_string() } else { format!("{ip}:{port}") };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetworkCartographer/0.1 UPnP/1.1\r\nAccept: text/xml, application/xml, */*\r\nConnection: close\r\n\r\n"
    );
    http_exchange(ip, port, req.as_bytes())
}

/// SSDP-search for an IGD from `local`, then query each in-scope gateway's WAN connection service for its
/// external IPv4 address. Every datagram / HTTP request is paced by `limiter`. Returns the first address found.
pub fn wan_ip(local: Ipv4Addr, scope: &Scope, limiter: &RateLimiter, wait: Duration) -> Option<String> {
    let dest = SocketAddr::V4(SocketAddrV4::new(SSDP_GROUP, SSDP_PORT));
    let initial: Outgoing = SEARCH_TARGETS.iter().map(|st| (msearch(st), dest)).collect();
    let mut locations: BTreeSet<String> = BTreeSet::new();
    exchange(local, limiter, wait, initial, |from, data| {
        if scope.contains(from)
            && let Some(r) = ssdp::parse_ssdp_response(&String::from_utf8_lossy(data))
            && let Some(loc) = r.location
            && locations.len() < MAX_LOCATIONS
        {
            locations.insert(loc);
        }
        Outgoing::new()
    });
    for loc in &locations {
        if limiter.is_cancelled() {
            break;
        }
        if !ssdp::location_allowed(loc, scope) {
            tracing::debug!(location = %loc, "upnp: LOCATION not fetched (out of scope / not plain HTTP to private IPv4)");
            continue;
        }
        let Some((ip, port, path)) = ssdp::parse_http_url(loc) else { continue };
        if !limiter.acquire() {
            break;
        }
        let Some(desc) = http_get(ip, port, &path) else {
            tracing::debug!(location = %loc, "upnp: description fetch failed");
            continue;
        };
        let Some((control, service_type)) = find_wan_control_url(&desc, loc) else {
            tracing::debug!(location = %loc, "upnp: no WAN connection service");
            continue;
        };
        if !ssdp::location_allowed(&control, scope) {
            tracing::debug!(control = %control, "upnp: control URL not allowed");
            continue;
        }
        let Some((cip, cport, cpath)) = ssdp::parse_http_url(&control) else { continue };
        if !limiter.acquire() {
            break;
        }
        match http_exchange(cip, cport, &build_soap_request(cip, cport, &cpath, &service_type)) {
            Some(body) => {
                if let Some(ip) = parse_external_ip(&body) {
                    return Some(ip.to_string());
                }
                tracing::debug!(control = %control, "upnp: GetExternalIPAddress gave no usable address");
            }
            None => tracing::debug!(control = %control, "upnp: GetExternalIPAddress failed"),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::scope::Cidr;

    const LOC: &str = "http://192.168.1.1:49152/rootDesc.xml";

    const IGD: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <serviceList><service>
   <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
   <controlURL>/ctl/L3F</controlURL>
  </service></serviceList>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>ctl/PPP</controlURL>
     </service>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
      <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
      <controlURL>/ctl/IPConn</controlURL>
     </service>
    </serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>"#;

    const SOAP_OK: &str = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>
<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewExternalIPAddress>100.72.14.3</NewExternalIPAddress>
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#;

    #[test]
    fn finds_wan_ip_service_preferred() {
        let (url, st) = find_wan_control_url(IGD, LOC).unwrap();
        assert_eq!(url, "http://192.168.1.1:49152/ctl/IPConn");
        assert_eq!(st, "urn:schemas-upnp-org:service:WANIPConnection:2");
    }

    #[test]
    fn ppp_fallback_relative_and_urlbase() {
        let ppp_only = IGD.replace("WANIPConnection:2", "Other:1");
        let (url, st) = find_wan_control_url(&ppp_only, LOC).unwrap();
        assert_eq!(url, "http://192.168.1.1:49152/ctl/PPP");
        assert!(st.contains("WANPPPConnection"));
        let with_base = IGD.replace("<device>", "<URLBase>http://192.168.1.254:5000/</URLBase><device>");
        assert_eq!(find_wan_control_url(&with_base, LOC).unwrap().0, "http://192.168.1.254:5000/ctl/IPConn");
        assert!(find_wan_control_url("<root><service><serviceType>x</serviceType></service></root>", LOC).is_none());
        // Header-injection attempt in serviceType is refused.
        let evil = IGD.replace("WANIPConnection:2", "WANIPConnection:2\r\nX-Evil: 1");
        assert!(find_wan_control_url(&evil, LOC).unwrap().1.contains("WANPPP"));
    }

    #[test]
    fn url_resolution() {
        assert_eq!(resolve_url("http://10.0.0.1:80/a/b.xml", "c").as_deref(), Some("http://10.0.0.1:80/a/c"));
        assert_eq!(resolve_url("http://10.0.0.1", "c").as_deref(), Some("http://10.0.0.1/c"));
        assert_eq!(resolve_url("http://10.0.0.1/x?y=/z", "/c").as_deref(), Some("http://10.0.0.1/c"));
        assert_eq!(resolve_url("x", "http://10.0.0.2/c").as_deref(), Some("http://10.0.0.2/c"));
        assert!(resolve_url("not a url", "c").is_none());
        assert!(resolve_url("http://", "c").is_none());
    }

    #[test]
    fn parses_external_ip() {
        assert_eq!(parse_external_ip(SOAP_OK), Some(Ipv4Addr::new(100, 72, 14, 3)));
        assert!(parse_external_ip(&SOAP_OK.replace("100.72.14.3", "0.0.0.0")).is_none());
        assert!(parse_external_ip(&SOAP_OK.replace("100.72.14.3", "")).is_none());
        let fault = r#"<s:Envelope><s:Body><s:Fault><faultcode>s:Client</faultcode><detail><UPnPError><errorCode>501</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert!(parse_external_ip(fault).is_none());
    }

    #[test]
    fn malformed_no_panic() {
        for i in 0..=IGD.len() {
            if let Some(p) = IGD.get(..i) {
                let _ = find_wan_control_url(p, LOC);
            }
        }
        for i in 0..=SOAP_OK.len() {
            if let Some(p) = SOAP_OK.get(..i) {
                let _ = parse_external_ip(p);
            }
        }
        for s in ["", "<", "<service>", "<service><controlURL>", "<<<>>>"] {
            let _ = find_wan_control_url(s, "");
            let _ = parse_external_ip(s);
        }
    }

    #[test]
    fn soap_request_shape() {
        let r = String::from_utf8(build_soap_request(
            Ipv4Addr::new(192, 168, 1, 1),
            5000,
            "/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
        ))
        .unwrap();
        assert!(r.starts_with("POST /ctl/IPConn HTTP/1.1\r\nHost: 192.168.1.1:5000\r\n"));
        assert!(r.contains("SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress\"\r\n"));
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert_eq!(msearch(SEARCH_TARGETS[0]).windows(4).filter(|w| w == b"\r\n\r\n").count(), 1);
    }

    #[test]
    fn control_url_must_stay_in_scope() {
        let scope = Scope { cidrs: vec![Cidr::parse("192.168.1.0/24").unwrap()], exclude: vec![] };
        let public = IGD.replace("/ctl/IPConn", "http://8.8.8.8/ctl");
        let (url, _) = find_wan_control_url(&public, LOC).unwrap();
        assert!(!ssdp::location_allowed(&url, &scope));
        let (url, _) = find_wan_control_url(IGD, LOC).unwrap();
        assert!(ssdp::location_allowed(&url, &scope));
    }
}
