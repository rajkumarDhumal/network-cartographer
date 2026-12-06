//! SSDP NOTIFY / search responses / M-SEARCH. Only USN, SERVER, LOCATION, NT, NTS and ST are extracted (each
//! ≤ 256 chars); LOCATION is additionally reduced to host:port for output. Every other header is ignored.
use super::{clean_text, url_host_port};

/// Scanned prefix of the datagram.
const MAX_SCAN: usize = 1500;
const MAX_LINES: usize = 32;
const MAX_VALUE: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpNotify {
    pub usn: Option<String>,
    pub server: Option<String>,
    /// Full LOCATION header as sent (kept for compatibility; output uses [`Self::location_host`]).
    pub location: Option<String>,
    /// LOCATION reduced to "host:port" (no path).
    pub location_host: Option<String>,
    /// NOTIFY: notification type ("upnp:rootdevice", "urn:schemas-upnp-org:device:MediaRenderer:1", …).
    pub nt: Option<String>,
    /// NOTIFY: "ssdp:alive", "ssdp:byebye", "ssdp:update".
    pub nts: Option<String>,
    /// Search response: search target.
    pub st: Option<String>,
    /// An "HTTP/1.x 200" search response (false for NOTIFY).
    pub response: bool,
}

impl SsdpNotify {
    /// The service type the sender offers: NT for an alive/update NOTIFY, ST for a search response. None for
    /// byebye, missing types and "uuid:" targets (those are device identifiers, not service types).
    pub fn offered_type(&self) -> Option<&str> {
        let t = if self.response {
            self.st.as_deref()
        } else {
            if self.nts.as_deref().is_some_and(|n| n.eq_ignore_ascii_case("ssdp:byebye")) {
                return None;
            }
            self.nt.as_deref()
        }?;
        service_type_ok(t).then_some(t)
    }

    /// Port of the LOCATION URL.
    pub fn location_port(&self) -> Option<u16> {
        self.location_host.as_deref()?.rsplit(':').next()?.parse().ok()
    }
}

/// An M-SEARCH: the sender *seeks* `st`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpSearch {
    /// Search target ("ssdp:all", "urn:dial-multiscreen-org:service:dial:1", …).
    pub st: String,
}

/// A usable service type (not empty, not a "uuid:" device identifier).
fn service_type_ok(t: &str) -> bool {
    !t.is_empty() && !t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("uuid:"))
}

/// (upper-case header name, cleaned value).
type Header = (Vec<u8>, String);

/// Upper-cased start line, and the header lines after it.
fn headers(b: &[u8]) -> Option<(Vec<u8>, Vec<Header>)> {
    let b = b.get(..b.len().min(MAX_SCAN))?;
    let mut lines = b.split(|c| *c == b'\n');
    let first = lines.next()?.to_ascii_uppercase();
    let mut out = Vec::new();
    for line in lines.take(MAX_LINES) {
        let Some(colon) = line.iter().position(|c| *c == b':') else { continue };
        let (k, v) = line.split_at(colon);
        let value = clean_text(&v[1..], MAX_VALUE);
        if !value.is_empty() {
            out.push((k.trim_ascii().to_ascii_uppercase(), value));
        }
    }
    Some((first, out))
}

/// Parse a NOTIFY or "HTTP/1.1 200" SSDP datagram. None for M-SEARCH or when no field is present.
pub fn parse(b: &[u8]) -> Option<SsdpNotify> {
    let (first, hs) = headers(b)?;
    let response = first.starts_with(b"HTTP/1.1 200") || first.starts_with(b"HTTP/1.0 200");
    if !(first.starts_with(b"NOTIFY ") || response) {
        return None;
    }
    let mut n = SsdpNotify::default();
    for (k, v) in hs {
        let slot = match k.as_slice() {
            b"USN" => &mut n.usn,
            b"SERVER" => &mut n.server,
            b"LOCATION" => &mut n.location,
            b"NT" => &mut n.nt,
            b"NTS" => &mut n.nts,
            b"ST" => &mut n.st,
            _ => continue,
        };
        *slot = Some(v);
    }
    n.location_host = n.location.as_deref().and_then(url_host_port);
    if n == SsdpNotify::default() {
        return None;
    }
    n.response = response;
    Some(n)
}

/// Parse an M-SEARCH. None for other messages or when ST is missing or a "uuid:" target.
pub fn parse_search(b: &[u8]) -> Option<SsdpSearch> {
    let (first, hs) = headers(b)?;
    if !first.starts_with(b"M-SEARCH ") {
        return None;
    }
    let st = hs.into_iter().find(|(k, _)| k.as_slice() == b"ST").map(|(_, v)| v)?;
    service_type_ok(&st).then_some(SsdpSearch { st })
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::{Event, parse_frame};
    use super::*;
    use crate::capture::Frame;

    const SSDP_MAC: [u8; 6] = [1, 0, 0x5e, 0x7f, 0xff, 0xfa];

    fn event(f: &[u8]) -> Option<Event> {
        parse_frame(&Frame { ts: chrono::Utc::now(), data: f, orig_len: f.len() as u32 }, &local()).event
    }

    fn mcast(msg: &[u8]) -> Vec<u8> {
        udp4_frame(SSDP_MAC, PEER, PEER_IP, "239.255.255.250".parse().unwrap(), 1900, 1900, msg)
    }

    #[test]
    fn notify_fields_only() {
        let msg = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.20:8080/desc.xml\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nSERVER: Linux/4.9 UPnP/1.0 Roku/12\r\nUSN: uuid:abcd::upnp:rootdevice\r\nX-SECRET: hunter2\r\n\r\n";
        let f = udp4_frame([1, 0, 0x5e, 0x7f, 0xff, 0xfa], PEER, PEER_IP, "239.255.255.250".parse().unwrap(), 1900, 1900, msg);
        let p = parse_frame(&Frame { ts: chrono::Utc::now(), data: &f, orig_len: f.len() as u32 }, &local());
        match p.event {
            Some(Event::Ssdp(n)) => {
                assert_eq!(n.location.as_deref(), Some("http://192.168.1.20:8080/desc.xml"));
                assert_eq!(n.server.as_deref(), Some("Linux/4.9 UPnP/1.0 Roku/12"));
                assert_eq!(n.usn.as_deref(), Some("uuid:abcd::upnp:rootdevice"));
                assert!(!format!("{n:?}").contains("hunter2"));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 51);
        assert!(parse(b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n").is_none());
    }

    #[test]
    fn notify_alive_offer_and_byebye() {
        let msg = b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.20:49152/desc/abc123.xml\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nNTS: ssdp:alive\r\nSERVER: Linux/4.9 UPnP/1.0 Roku/12\r\n\r\n";
        let f = mcast(msg);
        match event(&f) {
            Some(Event::Ssdp(n)) => {
                assert!(!n.response);
                assert_eq!(n.offered_type(), Some("urn:schemas-upnp-org:device:MediaRenderer:1"));
                assert_eq!(n.location_host.as_deref(), Some("192.168.1.20:49152"));
                assert_eq!(n.location_port(), Some(49152));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 52);
        let bye = parse(b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\n\r\n").unwrap();
        assert_eq!(bye.offered_type(), None);
        let uuid = parse(b"NOTIFY * HTTP/1.1\r\nNT: uuid:1234\r\nNTS: ssdp:alive\r\n\r\n").unwrap();
        assert_eq!(uuid.offered_type(), None);
    }

    #[test]
    fn msearch_seek() {
        let f = mcast(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n");
        match event(&f) {
            Some(Event::SsdpSearch(s)) => assert_eq!(s.st, "urn:dial-multiscreen-org:service:dial:1"),
            e => panic!("{e:?}"),
        }
        no_panic(&f, 53);
        assert_eq!(parse_search(b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n").unwrap().st, "ssdp:all");
        assert!(parse_search(b"M-SEARCH * HTTP/1.1\r\nMX: 1\r\n\r\n").is_none());
        assert!(parse_search(b"NOTIFY * HTTP/1.1\r\nST: x\r\n\r\n").is_none());
    }

    #[test]
    fn search_response_offer() {
        let msg = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\nSERVER: Linux UPnP/1.0 MiniUPnPd/2.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:x::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        let f = udp4_frame(ME, GW, GW_IP, MY_IP, 1900, 50000, msg);
        match event(&f) {
            Some(Event::Ssdp(n)) => {
                assert!(n.response);
                assert_eq!(n.offered_type(), Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1"));
                assert_eq!(n.location_host.as_deref(), Some("192.168.1.1:1900"));
            }
            e => panic!("{e:?}"),
        }
        no_panic(&f, 54);
    }
}
