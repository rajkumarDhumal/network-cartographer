//! WS-Discovery (UDP 3702) SOAP-over-UDP: only the action (Hello / Bye / Probe / ProbeMatches / Resolve /
//! ResolveMatches) and the `<Types>` QNames are extracted. No XML library: a bounded, non-validating scan of the
//! first 4 KiB. Endpoint references, XAddrs (URLs with device UUIDs) and scopes are never read out.
//! Limits: ≤ 4096 bytes scanned, ≤ 4 `<Types>` elements, ≤ 8 types, each ≤ 64 chars of `[A-Za-z0-9:_.-]`.
use super::clean_text;
use crate::discovery::announce::xml_elements;

const MAX_SCAN: usize = 4096;
const MAX_TYPES_ELEMS: usize = 4;
/// Max types kept per message.
pub const MAX_TYPES: usize = 8;
const MAX_TYPE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsdKind {
    Hello,
    Bye,
    Probe,
    ProbeMatches,
    Resolve,
    ResolveMatches,
}

impl WsdKind {
    /// The sender announces what it is (offer).
    pub fn is_offer(self) -> bool {
        matches!(self, Self::Hello | Self::ProbeMatches | Self::ResolveMatches)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsdMsg {
    pub kind: WsdKind,
    /// Type QNames as written ("wsdp:Device", "pub:Computer", "wprt:PrintDeviceType", …).
    pub types: Vec<String>,
}

fn type_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= MAX_TYPE_LEN && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '-'))
}

/// Parse a WS-Discovery datagram. None when it is not a recognised WS-Discovery action.
pub fn parse(b: &[u8]) -> Option<WsdMsg> {
    let b = b.get(..b.len().min(MAX_SCAN))?;
    let xml = String::from_utf8_lossy(b);
    let action = xml_elements(&xml, "Action").into_iter().next()?;
    let action = clean_text(action.as_bytes(), 256);
    let kind = match action.rsplit('/').next()? {
        "Hello" => WsdKind::Hello,
        "Bye" => WsdKind::Bye,
        "Probe" => WsdKind::Probe,
        "ProbeMatches" => WsdKind::ProbeMatches,
        "Resolve" => WsdKind::Resolve,
        "ResolveMatches" => WsdKind::ResolveMatches,
        _ => return None,
    };
    let mut types: Vec<String> = Vec::new();
    for el in xml_elements(&xml, "Types").into_iter().take(MAX_TYPES_ELEMS) {
        for t in el.split_whitespace() {
            if types.len() < MAX_TYPES && type_ok(t) && !types.iter().any(|x| x == t) {
                types.push(t.to_string());
            }
        }
    }
    Some(WsdMsg { kind, types })
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    pub const HELLO: &str = r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action><wsa:MessageID>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:MessageID></soap:Header><soap:Body><wsd:Hello><wsa:EndpointReference><wsa:Address>urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</wsa:Address></wsa:EndpointReference><wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:XAddrs>http://192.168.1.30:5357/aaaaaaaa-bbbb/</wsd:XAddrs><wsd:MetadataVersion>2</wsd:MetadataVersion></wsd:Hello></soap:Body></soap:Envelope>"#;

    const PROBE: &str = r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"><soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:0000</wsa:MessageID></soap:Header><soap:Body><wsd:Probe><wsd:Types>wprt:PrintDeviceType</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>"#;

    fn frame(xml: &str) -> Vec<u8> {
        udp4_frame([1, 0, 0x5e, 0x7f, 0xff, 0xfa], PEER, PEER_IP, "239.255.255.250".parse().unwrap(), 3702, 3702, xml.as_bytes())
    }

    #[test]
    fn hello_offer_types_only() {
        let f = frame(HELLO);
        match parse_frame(&Frame { ts: chrono::Utc::now(), data: &f, orig_len: f.len() as u32 }, &local()).event {
            Some(Event::Wsd(m)) => {
                assert_eq!(m.kind, WsdKind::Hello);
                assert!(m.kind.is_offer());
                assert_eq!(m.types, vec!["wsdp:Device".to_string(), "pub:Computer".to_string()]);
                let dbg = format!("{m:?}");
                assert!(!dbg.contains("aaaaaaaa") && !dbg.contains("5357"));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 71);
    }

    #[test]
    fn probe_seek_and_garbage() {
        let m = parse(PROBE.as_bytes()).unwrap();
        assert_eq!((m.kind, m.types.clone()), (WsdKind::Probe, vec!["wprt:PrintDeviceType".to_string()]));
        no_panic(&frame(PROBE), 72);
        assert!(parse(b"<Action>urn:x/Unknown</Action>").is_none());
        assert!(parse(b"not xml at all").is_none());
        let m = parse(b"<a:Action>x/Hello</a:Action><Types>ok:Type bad<script> \x01evil</Types>").unwrap();
        assert_eq!(m.types, vec!["ok:Type".to_string()]);
        // Unterminated elements and deep junk are bounded.
        let junk = "<Types>".repeat(2000);
        assert!(parse(junk.as_bytes()).is_none());
    }
}
