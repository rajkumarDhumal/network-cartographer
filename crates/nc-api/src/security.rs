//! Local API protection (plan §14): bearer token + Host/Origin checks against DNS rebinding and CSRF.
//!
//! Threat model: doc/security/threat_model.md. In short:
//! - `Host` must be a loopback name (a DNS-rebound page sends its own host name).
//! - `Origin`, when present, must be one of ours; a cross-site, state-changing request without `Origin` is refused too.
//! - The bearer token is accepted from `Authorization`; `?token=` only on the SSE stream (EventSource can't set headers).
//! - Declared request bodies above [`MAX_BODY_BYTES`] are refused before any handler runs (axum's 2 MiB extractor
//!   limit still covers chunked bodies).
//! - No CORS headers are ever emitted, so browsers block cross-origin reads.
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::problem::Problem;

/// Largest request body accepted (by `Content-Length`). Real API bodies are a few KiB.
pub const MAX_BODY_BYTES: u64 = 1 << 20;

/// True if a `Host` header value names this machine's loopback interface (any port).
pub fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        // IPv6 literal: "[::1]" or "[::1]:7878".
        match rest.split_once(']') {
            Some((addr, tail)) if tail.is_empty() || tail.strip_prefix(':').is_some_and(is_port) => return addr == "::1",
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((h, port)) if is_port(port) => h,
            Some(_) => return false,
            None => host,
        }
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_safe_method(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Pure decision for [`host_origin_guard`]: `Err` carries the refusal.
pub fn check_request(method: &Method, headers: &HeaderMap, allowed_origins: &[String]) -> Result<(), Problem> {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if !is_loopback_host(host) {
        return Err(Problem::forbidden_origin("host is not loopback".into()));
    }
    match headers.get(header::ORIGIN) {
        Some(origin) => {
            let ok = origin.to_str().is_ok_and(|o| allowed_origins.iter().any(|a| a == o));
            if !ok {
                return Err(Problem::forbidden_origin("origin not allowed".into()));
            }
        }
        None => {
            // Browsers always send Origin on cross-origin POST/PUT/DELETE; Fetch Metadata is a second net.
            let cross_site = headers.get("sec-fetch-site").is_some_and(|v| v.as_bytes() == b"cross-site");
            if cross_site && !is_safe_method(method) {
                return Err(Problem::forbidden_origin("cross-site request".into()));
            }
        }
    }
    if let Some(len) = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok())
        && len > MAX_BODY_BYTES
    {
        return Err(Problem::new(StatusCode::PAYLOAD_TOO_LARGE, "payload-too-large", "Request body too large", None));
    }
    Ok(())
}

fn harden(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

/// Host header must be a loopback name; Origin (if present) must be one of the allowed origins.
pub async fn host_origin_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    match check_request(req.method(), req.headers(), &state.allowed_origins) {
        Ok(()) => harden(next.run(req).await),
        Err(p) => harden(p.into_response()),
    }
}

/// Stateless loopback-`Host` guard for routes outside the API (the static UI, whose index.html carries the
/// token): without it a DNS-rebound page could read the token. Layer it with `middleware::from_fn`.
pub async fn loopback_host_guard(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if is_loopback_host(host) { next.run(req).await } else { Problem::forbidden_origin("host is not loopback".into()).into_response() }
}

/// The only route that may carry the token in the query string (EventSource cannot set headers).
fn query_token_allowed(path: &str) -> bool {
    path == "/events" || path == "/api/v1/events"
}

/// Pure token extraction: header first; `?token=` only for the event stream.
pub fn presented_token<'a>(path: &str, query: Option<&'a str>, headers: &'a HeaderMap) -> Option<&'a str> {
    let from_header = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if from_header.is_some() {
        return from_header;
    }
    if !query_token_allowed(path) {
        return None;
    }
    query.and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")))
}

/// Bearer token in `Authorization`, or `?token=` on `/events` only.
pub async fn require_token(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let ok =
        presented_token(req.uri().path(), req.uri().query(), req.headers()).is_some_and(|t| constant_time_eq(t.as_bytes(), state.token.as_bytes()));
    if ok { next.run(req).await } else { Problem::unauthorized().into_response() }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn loopback_hosts() {
        for ok in ["127.0.0.1", "127.0.0.1:7878", "localhost", "LOCALHOST:5173", "[::1]", "[::1]:7878"] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:7878",
            "localhost.evil.example",
            "127.0.0.1.nip.io",
            "127.0.0.2",
            "0.0.0.0:7878",
            "192.168.1.10:7878",
            "[::2]:7878",
            "[::1]x",
            "127.0.0.1:78x",
            "127.0.0.1:7878:1",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    #[test]
    fn query_token_only_on_events() {
        let h = HeaderMap::new();
        assert_eq!(presented_token("/events", Some("token=abc"), &h), Some("abc"));
        assert_eq!(presented_token("/api/v1/events", Some("x=1&token=abc"), &h), Some("abc"));
        assert_eq!(presented_token("/system/status", Some("token=abc"), &h), None);
        assert_eq!(presented_token("/discovery/stop", Some("token=abc"), &h), None);
        assert_eq!(presented_token("/events", Some("xtoken=abc"), &h), None);
    }
}
