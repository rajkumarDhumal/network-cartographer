//! WS-Discovery Probe (multicast 239.255.255.250:3702) and ProbeMatches parsing.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use nc_model::{ProbeMethod, ServiceAnnouncement};

use super::{Collector, Outgoing, clean, exchange, push_unique, set_attr, xml_elements, xml_text};
use crate::discovery::RateLimiter;

pub const WSD_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const WSD_PORT: u16 = 3702;
const MAX_TOKENS: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsdProbeMatch {
    /// QName tokens from `<Types>` (e.g. "wsdp:Device", "pub:Computer").
    pub types: Vec<String>,
    /// Transport addresses from `<XAddrs>`.
    pub xaddrs: Vec<String>,
    /// `<EndpointReference><Address>` (usually "urn:uuid:...").
    pub endpoint: Option<String>,
}

/// Probe SOAP envelope with the given MessageID uuid.
pub fn probe_message(uuid: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:{uuid}</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"#
    )
}

fn new_uuid() -> String {
    let a = super::pseudo_random();
    let b = super::pseudo_random();
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        (a >> 32) as u32,
        (a >> 16) as u16,
        a as u16 & 0x0FFF,
        ((b >> 48) as u16 & 0x3FFF) | 0x8000,
        b & 0xFFFF_FFFF_FFFF
    )
}

fn tokens(s: Option<String>) -> Vec<String> {
    s.map(|t| t.split_whitespace().take(MAX_TOKENS).filter_map(clean).collect()).unwrap_or_default()
}

/// Parse every `<ProbeMatch>` in a ProbeMatches message (namespace prefixes ignored).
pub fn parse_wsd_probe_match(xml: &str) -> Vec<WsdProbeMatch> {
    xml_elements(xml, "ProbeMatch")
        .into_iter()
        .map(|m| WsdProbeMatch {
            types: tokens(xml_text(m, "Types")),
            xaddrs: tokens(xml_text(m, "XAddrs")),
            endpoint: xml_elements(m, "EndpointReference").into_iter().find_map(|e| xml_text(e, "Address")),
        })
        .filter(|m| *m != WsdProbeMatch::default())
        .collect()
}

pub fn apply_match(ann: &mut ServiceAnnouncement, m: &WsdProbeMatch) {
    for t in &m.types {
        push_unique(&mut ann.services, t);
    }
    if !m.xaddrs.is_empty() {
        set_attr(&mut ann.attributes, "xaddrs", &m.xaddrs.join(" "));
    }
    if let Some(e) = &m.endpoint {
        set_attr(&mut ann.attributes, "endpoint", e);
    }
}

/// Multicast WS-Discovery Probe from an ephemeral port; collects ProbeMatches grouped by responder IP.
pub fn probe(local: Ipv4Addr, limiter: &RateLimiter, wait: Duration) -> Vec<ServiceAnnouncement> {
    let mut collector = Collector::new(ProbeMethod::Wsd);
    let dest = SocketAddr::V4(SocketAddrV4::new(WSD_GROUP, WSD_PORT));
    let msg = probe_message(&new_uuid()).into_bytes();
    exchange(local, limiter, wait, vec![(msg, dest)], |from, data| {
        for m in parse_wsd_probe_match(&String::from_utf8_lossy(data)) {
            apply_match(collector.entry(from), &m);
        }
        Outgoing::new()
    });
    collector.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATCHES: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">
<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action><wsa:RelatesTo>urn:uuid:0f5d</wsa:RelatesTo></soap:Header>
<soap:Body><wsd:ProbeMatches>
 <wsd:ProbeMatch>
  <wsa:EndpointReference><wsa:Address>urn:uuid:aaaa-bbbb</wsa:Address></wsa:EndpointReference>
  <wsd:Types>wsdp:Device pub:Computer</wsd:Types>
  <wsd:XAddrs>http://192.168.1.20:5357/aaaa-bbbb/</wsd:XAddrs>
  <wsd:MetadataVersion>2</wsd:MetadataVersion>
 </wsd:ProbeMatch>
 <wsd:ProbeMatch>
  <wsa:EndpointReference><wsa:Address>urn:uuid:cccc</wsa:Address></wsa:EndpointReference>
  <wsd:Types>wsdp:Device wprt:PrintDeviceType</wsd:Types>
 </wsd:ProbeMatch>
</wsd:ProbeMatches></soap:Body></soap:Envelope>"#;

    #[test]
    fn parses_probe_matches() {
        let m = parse_wsd_probe_match(MATCHES);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].types, vec!["wsdp:Device", "pub:Computer"]);
        assert_eq!(m[0].xaddrs, vec!["http://192.168.1.20:5357/aaaa-bbbb/"]);
        assert_eq!(m[0].endpoint.as_deref(), Some("urn:uuid:aaaa-bbbb"));
        assert!(m[1].xaddrs.is_empty());
        let mut ann = ServiceAnnouncement::default();
        for x in &m {
            apply_match(&mut ann, x);
        }
        assert_eq!(ann.services, vec!["wsdp:Device", "pub:Computer", "wprt:PrintDeviceType"]);
        assert_eq!(ann.attributes.get("endpoint").map(String::as_str), Some("urn:uuid:aaaa-bbbb"));
        assert!(ann.attributes.contains_key("xaddrs"));
    }

    #[test]
    fn malformed_no_panic() {
        for i in 0..MATCHES.len() {
            if let Some(p) = MATCHES.get(..i) {
                let r = parse_wsd_probe_match(p);
                assert!(r.len() <= 2);
            }
        }
        assert!(parse_wsd_probe_match("").is_empty());
        assert!(parse_wsd_probe_match("<ProbeMatch>").is_empty());
        assert!(parse_wsd_probe_match("<ProbeMatch></ProbeMatch>").is_empty());
        assert!(probe_message(&new_uuid()).contains("<wsd:Probe/>"));
        assert_eq!(new_uuid().len(), 36);
    }
}
