//! Minimal HTTP/1.x (and RTSP/1.0) response parsing for the landing-page check. Pure functions.
//!
//! We only read what the server volunteers to a plain `GET /`: status, `Server`, `Location`, the
//! `<title>` and whether a password field / 401 / 403 is present. No redirects are followed.

use super::banner::clean_text;

/// Maximum response bytes read for one landing page.
pub const MAX_HTTP_BYTES: usize = 64 * 1024;

/// The exact request sent. `Connection: close` so the server ends the response with EOF.
pub fn build_get(host: &str) -> String {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: network-cartographer/0.1\r\nConnection: close\r\n\r\n")
}

/// The RTSP request sent to cameras (no stream is opened, no credentials are sent).
pub const RTSP_OPTIONS: &[u8] = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpMeta {
    pub status: u16,
    /// The status line, cleaned (useful as a banner for RTSP).
    pub status_line: String,
    pub server: Option<String>,
    pub location: Option<String>,
    pub title: Option<String>,
    /// 401/403 or a password input on the landing page.
    pub auth_required: bool,
}

/// Find `needle` in `hay` starting at `from`.
pub fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

/// Split at the blank line ending the headers: (head, body). `None` if headers are incomplete.
fn split_head(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let crlf = find(raw, b"\r\n\r\n", 0).map(|p| (p, p + 4));
    let lf = find(raw, b"\n\n", 0).map(|p| (p, p + 2));
    let (end, body) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    Some((&raw[..end], &raw[body..]))
}

struct Head {
    status: u16,
    status_line: String,
    headers: Vec<(String, String)>,
}

fn parse_head(head: &[u8]) -> Option<Head> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first = lines.next()?.trim();
    let mut parts = first.split_whitespace();
    let proto = parts.next()?;
    if !(proto.starts_with("HTTP/") || proto.starts_with("RTSP/")) {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    if !(100..=999).contains(&status) {
        return None;
    }
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    Some(Head { status, status_line: clean_text(first, 256), headers })
}

fn header<'a>(h: &'a Head, name: &str) -> Option<&'a str> {
    h.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn is_chunked(h: &Head) -> bool {
    header(h, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

/// True once a full response has arrived (so we can stop reading before EOF).
pub fn http_complete(raw: &[u8]) -> bool {
    let Some((head, body)) = split_head(raw) else { return false };
    let Some(h) = parse_head(head) else { return true }; // not HTTP: nothing more to wait for
    if matches!(h.status, 100..=199 | 204 | 304) {
        return true;
    }
    if is_chunked(&h) {
        return body.ends_with(b"0\r\n\r\n") || body.ends_with(b"0\n\n");
    }
    match header(&h, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        Some(cl) => body.len() >= cl,
        None => false,
    }
}

/// Decode a chunked body (best effort). `None` if it does not look chunked.
pub fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let eol = find(body, b"\n", i)?;
        let line = String::from_utf8_lossy(&body[i..eol]);
        let size_str = line.trim().split(';').next().unwrap_or("").trim().to_string();
        let size = usize::from_str_radix(&size_str, 16).ok()?;
        let start = eol + 1;
        if size == 0 {
            return Some(out);
        }
        let end = start.checked_add(size)?;
        if end > body.len() {
            // Truncated final chunk: keep what we have.
            out.extend_from_slice(&body[start.min(body.len())..]);
            return Some(out);
        }
        out.extend_from_slice(&body[start..end]);
        i = end;
        // Skip the CRLF after the chunk data.
        while i < body.len() && (body[i] == b'\r' || body[i] == b'\n') {
            i += 1;
        }
        if i >= body.len() {
            return Some(out);
        }
    }
}

/// Decode the handful of HTML entities that commonly appear in titles.
pub fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.char_indices().take(12).find(|(_, c)| *c == ';').map(|(i, _)| i);
        let decoded = semi.and_then(|semi| {
            let name = &after[..semi];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => {
                    if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                    } else if let Some(dec) = name.strip_prefix('#') {
                        dec.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        None
                    }
                }
            };
            c.map(|c| (c, semi))
        });
        match decoded {
            Some((c, semi)) => {
                out.push(c);
                rest = &after[semi + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Extract the first `<title>` (case-insensitive), entity-decoded, whitespace-collapsed, ≤ 256 chars.
pub fn extract_title(body: &[u8]) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    let open = loop {
        let p = find(&lower, b"<title", from)?;
        match lower.get(p + 6) {
            Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => break p,
            _ => from = p + 6,
        }
    };
    let start = find(&lower, b">", open)? + 1;
    let end = find(&lower, b"</title", start).or_else(|| find(&lower, b"<", start)).unwrap_or(lower.len()).min(start + 4096);
    let end = end.min(body.len());
    if start > end {
        return None;
    }
    let text = String::from_utf8_lossy(&body[start..end]);
    let t = clean_text(&decode_entities(&text), 256);
    (!t.is_empty()).then_some(t)
}

/// A password input on the page means a login form.
pub fn has_password_field(body: &[u8]) -> bool {
    let lower = body.to_ascii_lowercase();
    [&b"type=\"password\""[..], b"type=password", b"type='password'"].iter().any(|n| find(&lower, n, 0).is_some())
}

/// Parse a (possibly truncated) HTTP or RTSP response. `None` if there is no valid status line.
pub fn parse_http_response(raw: &[u8]) -> Option<HttpMeta> {
    let (head, body) = split_head(raw).unwrap_or((raw, &[]));
    let h = parse_head(head)?;
    let body: Vec<u8> = if is_chunked(&h) { dechunk(body).unwrap_or_else(|| body.to_vec()) } else { body.to_vec() };
    let clean = |v: &str| Some(clean_text(v, 256)).filter(|s| !s.is_empty());
    Some(HttpMeta {
        status: h.status,
        status_line: h.status_line.clone(),
        server: header(&h, "server").and_then(clean),
        location: header(&h, "location").and_then(clean),
        title: extract_title(&body),
        auth_required: matches!(h.status, 401 | 403) || has_password_field(&body),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: &[u8] = b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nContent-Type: text/html\r\nContent-Length: 120\r\n\r\n<html><HEAD><TiTlE>\n  Wi-Fi Router &amp; Gateway &#8211; Login </title></head><body><input type=\"password\" name=p></body></html>";

    #[test]
    fn request_format() {
        assert_eq!(
            build_get("192.168.1.1"),
            "GET / HTTP/1.1\r\nHost: 192.168.1.1\r\nUser-Agent: network-cartographer/0.1\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn parses_router_page() {
        let m = parse_http_response(ROUTER).unwrap();
        assert_eq!(m.status, 200);
        assert_eq!(m.server.as_deref(), Some("lighttpd/1.4.59"));
        assert_eq!(m.title.as_deref(), Some("Wi-Fi Router & Gateway \u{2013} Login"));
        assert!(m.auth_required);
        assert_eq!(m.location, None);
    }

    #[test]
    fn unauthorized_and_redirect() {
        let m = parse_http_response(b"HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n").unwrap();
        assert!(m.auth_required);
        assert_eq!(m.title, None);
        let m = parse_http_response(b"HTTP/1.1 302 Found\nlocation:  https://192.168.1.1/login.html \n\n").unwrap();
        assert_eq!(m.status, 302);
        assert_eq!(m.location.as_deref(), Some("https://192.168.1.1/login.html"));
        assert!(!m.auth_required);
    }

    #[test]
    fn rtsp_server_header() {
        let m = parse_http_response(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hipcam RealServer/V1.0\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n").unwrap();
        assert_eq!(m.server.as_deref(), Some("Hipcam RealServer/V1.0"));
        assert_eq!(m.status_line, "RTSP/1.0 200 OK");
    }

    #[test]
    fn not_http() {
        assert_eq!(parse_http_response(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(parse_http_response(b"HTTP/1.1 abc\r\n\r\n"), None);
        assert_eq!(parse_http_response(b""), None);
    }

    #[test]
    fn chunked_body_title() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n<title\r\n9\r\n>Setup</t\r\n5\r\nitle>\r\n0\r\n\r\n";
        assert!(http_complete(raw));
        assert_eq!(parse_http_response(raw).unwrap().title.as_deref(), Some("Setup"));
    }

    #[test]
    fn completeness() {
        assert!(!http_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345"));
        assert!(http_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345"));
        assert!(!http_complete(b"HTTP/1.1 200 OK\r\n\r\nabc"));
        assert!(!http_complete(b"HTTP/1.1 200 OK\r\nServer: x"));
        assert!(http_complete(b"HTTP/1.1 304 Not Modified\r\n\r\n"));
    }

    #[test]
    fn title_variants() {
        assert_eq!(extract_title(b"<title lang=en>A</title>").as_deref(), Some("A"));
        assert_eq!(extract_title(b"<titles>x</titles><title>B</title>").as_deref(), Some("B"));
        assert_eq!(extract_title(b"<title>Unclosed title<body>").as_deref(), Some("Unclosed title"));
        assert_eq!(extract_title(b"<title></title>"), None);
        assert_eq!(extract_title(b"<title"), None);
        assert_eq!(extract_title(&[b"<title>".as_slice(), &"x".repeat(5000).into_bytes()].concat()).unwrap().len(), 256);
    }

    #[test]
    fn entities() {
        assert_eq!(decode_entities("a &lt;b&gt; &quot;c&quot; &#39;d&#x27; &bogus; & e&nbsp;f"), "a <b> \"c\" 'd' &bogus; & e f");
        assert_eq!(decode_entities("&#xD800;&"), "&#xD800;&");
    }

    #[test]
    fn password_variants() {
        assert!(has_password_field(b"<INPUT TYPE=PASSWORD>"));
        assert!(has_password_field(b"<input type='password'>"));
        assert!(!has_password_field(b"<input type=\"text\">"));
    }

    #[test]
    fn truncation_and_garbage_never_panic() {
        for n in 0..=ROUTER.len() {
            let _ = parse_http_response(&ROUTER[..n]);
            let _ = http_complete(&ROUTER[..n]);
        }
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n<title>x";
        for n in 0..=chunked.len() {
            let _ = parse_http_response(&chunked[..n]);
        }
        let mut x: u64 = 0x1234_5678_9ABC_DEF1;
        let alphabet = b"HTTP/1.0 200<title>&#;x\r\n:chunked0123456789abcdef";
        for len in 0..600usize {
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if x.is_multiple_of(3) { (x >> 16) as u8 } else { alphabet[(x as usize >> 3) % alphabet.len()] }
                })
                .collect();
            let _ = parse_http_response(&buf);
            let _ = http_complete(&buf);
            let _ = dechunk(&buf);
            let _ = decode_entities(&String::from_utf8_lossy(&buf));
        }
    }
}
