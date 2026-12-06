//! Read-only service metadata checks: banners, HTTP, TLS certificate, SMBv1 negotiate (Phase 6, agent C).
//!
//! Detection only (plan §14, M12): we read what a service volunteers on connect or to a plain
//! `GET /`, plus one SMB1 NEGOTIATE. No credentials, default passwords, exploit payloads or fuzzing.
//!
//! Rate limiting: every TCP connect and every application payload we send (HTTP request, TLS
//! handshake, SMB negotiate, RTSP OPTIONS) first calls [`RateLimiter::acquire`]. Reads poll the
//! limiter's cancel flag so the kill switch stops a check within ~100 ms.
//!
//! `ServiceCheck::error` convention (relied on by `nc-engine::security`):
//! - `"connect: ..."` – the TCP connection failed: the port is not known to be open.
//! - `"skipped: ..."` – cancelled or out of budget before connecting: nothing observed.
//! - anything else – the port accepted a connection; a later step failed.

pub mod banner;
pub mod http;
pub mod smb;
pub mod tls;

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use chrono::Utc;
use nc_model::ServiceCheck;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::discovery::RateLimiter;

/// Socket read slice: how often a blocked read re-checks the deadline and the cancel flag.
const READ_SLICE: Duration = Duration::from_millis(100);
/// After a banner starts arriving, stop once the service has been quiet this long.
const BANNER_IDLE: Duration = Duration::from_millis(300);
const MAX_BANNER_BYTES: usize = 1024;

/// Map a TCP port to the check performed on it.
pub fn service_for_port(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        80 | 8080 | 8008 | 5000 => "http",
        443 | 8443 => "https",
        445 | 139 => "smb",
        3389 => "rdp",
        5900 => "vnc",
        554 => "rtsp",
        _ => "other",
    }
}

/// Run the read-only check for one open port. Blocking; never panics; failures land in `error`.
pub fn check_service(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter) -> ServiceCheck {
    let service = service_for_port(port);
    let mut c = ServiceCheck {
        ip: ip.to_string(),
        port,
        service: service.to_string(),
        at: Utc::now(),
        banner: None,
        http_status: None,
        http_title: None,
        http_server: None,
        http_auth_required: None,
        tls: None,
        smb1_accepted: None,
        error: None,
    };
    let timeout = timeout.max(Duration::from_millis(200));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut work = c.clone();
        let r = match service {
            "http" => check_http(ip, port, timeout, limiter, &mut work),
            "https" => check_https(ip, port, timeout, limiter, &mut work),
            "smb" => check_smb(ip, port, timeout, limiter, &mut work),
            "rdp" => connect(ip, port, timeout, limiter).map(drop),
            "rtsp" => check_rtsp(ip, port, timeout, limiter, &mut work),
            _ => check_banner(ip, port, timeout, limiter, &mut work),
        };
        (work, r)
    }));
    match result {
        Ok((work, r)) => {
            c = work;
            if let Err(e) = r {
                c.error = Some(banner::clean_text(&e, 256));
            }
        }
        Err(_) => c.error = Some("internal: check panicked".into()),
    }
    c
}

fn connect(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter) -> Result<TcpStream, String> {
    if !limiter.acquire() {
        return Err("skipped: cancelled or probe budget exhausted".into());
    }
    let s = TcpStream::connect_timeout(&SocketAddr::new(ip.into(), port), timeout).map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(READ_SLICE)).map_err(|e| format!("socket: {e}"))?;
    s.set_write_timeout(Some(timeout)).map_err(|e| format!("socket: {e}"))?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// Gate an application-level send on the limiter.
fn gate(limiter: &RateLimiter) -> Result<(), String> {
    if limiter.acquire() { Ok(()) } else { Err("cancelled: stopped before sending".into()) }
}

struct ReadEnd {
    buf: Vec<u8>,
    err: Option<std::io::Error>,
    cancelled: bool,
    /// The peer closed the connection (read returned 0 / TLS EOF).
    eof: bool,
}

/// Read until `max` bytes, EOF, `done(buf)`, the deadline, idle (if set, after data started) or cancel.
fn read_until(
    r: &mut impl Read,
    max: usize,
    deadline: Instant,
    idle: Option<Duration>,
    limiter: &RateLimiter,
    done: impl Fn(&[u8]) -> bool,
) -> ReadEnd {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut last_data = Instant::now();
    let mut eof = false;
    loop {
        if limiter.is_cancelled() {
            return ReadEnd { buf, err: None, cancelled: true, eof };
        }
        let now = Instant::now();
        if now >= deadline || buf.len() >= max {
            break;
        }
        if let Some(idle) = idle
            && !buf.is_empty()
            && now.duration_since(last_data) >= idle
        {
            break;
        }
        let want = (max - buf.len()).min(chunk.len());
        match r.read(&mut chunk[..want]) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                last_data = Instant::now();
                if done(&buf) {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            // TLS peers often close without close_notify: treat as a normal end.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                eof = true;
                break;
            }
            Err(e) => return ReadEnd { buf, err: Some(e), cancelled: false, eof },
        }
    }
    ReadEnd { buf, err: None, cancelled: false, eof }
}

fn read_error(end: &ReadEnd) -> Option<String> {
    if end.cancelled {
        return Some("cancelled: stopped while reading".into());
    }
    end.err.as_ref().filter(|_| end.buf.is_empty()).map(|e| format!("read: {e}"))
}

fn check_banner(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter, c: &mut ServiceCheck) -> Result<(), String> {
    let mut s = connect(ip, port, timeout, limiter)?;
    let end = read_until(&mut s, MAX_BANNER_BYTES, Instant::now() + timeout, Some(BANNER_IDLE), limiter, |_| false);
    c.banner = banner::clean_banner(&end.buf);
    read_error(&end).map_or(Ok(()), Err)
}

fn apply_http(raw: &[u8], c: &mut ServiceCheck) -> Result<(), String> {
    let Some(m) = http::parse_http_response(raw) else {
        c.banner = banner::clean_banner(raw);
        return Err(if raw.is_empty() { "http: no response".into() } else { "http: response is not HTTP".into() });
    };
    c.http_status = Some(m.status);
    c.http_server = m.server;
    c.http_title = m.title;
    c.http_auth_required = Some(m.auth_required);
    if (300..400).contains(&m.status)
        && let Some(loc) = m.location
    {
        c.banner = Some(banner::clean_text(&format!("redirect: {loc}"), banner::MAX_BANNER_CHARS));
    }
    Ok(())
}

fn check_http(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter, c: &mut ServiceCheck) -> Result<(), String> {
    let mut s = connect(ip, port, timeout, limiter)?;
    gate(limiter)?;
    s.write_all(http::build_get(&ip.to_string()).as_bytes()).map_err(|e| format!("write: {e}"))?;
    let end = read_until(&mut s, http::MAX_HTTP_BYTES, Instant::now() + timeout, None, limiter, http::http_complete);
    if let Some(e) = read_error(&end) {
        return Err(e);
    }
    apply_http(&end.buf, c)
}

fn check_https(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter, c: &mut ServiceCheck) -> Result<(), String> {
    let sock = connect(ip, port, timeout, limiter)?;
    let config = tls::client_config()?;
    gate(limiter)?;
    // An IP ServerName means rustls sends no SNI extension.
    let conn = ClientConnection::new(config, ServerName::IpAddress(std::net::IpAddr::V4(ip).into())).map_err(|e| format!("tls: {e}"))?;
    let mut t = StreamOwned::new(conn, sock);
    let deadline = Instant::now() + timeout;
    while t.conn.is_handshaking() {
        if limiter.is_cancelled() {
            return Err("cancelled: stopped during TLS handshake".into());
        }
        if Instant::now() >= deadline {
            return Err("tls: handshake timed out".into());
        }
        match t.conn.complete_io(&mut t.sock) {
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(e) => return Err(format!("tls: {e}")),
        }
    }
    let leaf = t.conn.peer_certificates().and_then(|certs| certs.first()).map(|d| tls::cert_info_from_der(d.as_ref()));
    let cert_err = match leaf {
        Some(Ok(info)) => {
            c.tls = Some(info);
            None
        }
        Some(Err(e)) => Some(e),
        None => Some("tls: server sent no certificate".to_string()),
    };
    gate(limiter)?;
    t.write_all(http::build_get(&ip.to_string()).as_bytes()).and_then(|_| t.flush()).map_err(|e| format!("write: {e}"))?;
    let end = read_until(&mut t, http::MAX_HTTP_BYTES, Instant::now() + timeout, None, limiter, http::http_complete);
    let http_result = match read_error(&end) {
        Some(e) => Err(e),
        None => apply_http(&end.buf, c),
    };
    match (cert_err, http_result) {
        (Some(e), _) => Err(e),
        (None, r) => r,
    }
}

fn check_smb(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter, c: &mut ServiceCheck) -> Result<(), String> {
    let mut s = connect(ip, port, timeout, limiter)?;
    if port != 445 {
        // NetBIOS-over-TCP (139) needs a session request first; we only negotiate over direct TCP 445.
        return Ok(());
    }
    gate(limiter)?;
    if let Err(e) = s.write_all(&smb::SMB1_NEGOTIATE) {
        if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe) {
            c.smb1_accepted = Some(false);
            c.banner = Some("SMB1 negotiate: connection closed by server".into());
            return Ok(());
        }
        return Err(format!("write: {e}"));
    }
    let end = read_until(&mut s, 64 * 1024, Instant::now() + timeout, None, limiter, smb::nb_complete);
    if end.cancelled {
        return Err("cancelled: stopped while reading".into());
    }
    if end.buf.is_empty() {
        // A server with SMB1 disabled typically closes or resets the connection after this packet.
        let reset =
            end.err.as_ref().is_some_and(|e| matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe));
        if end.eof || reset {
            c.smb1_accepted = Some(false);
            c.banner = Some("SMB1 negotiate: connection closed by server".into());
            return Ok(());
        }
        return Err(match end.err {
            Some(e) => format!("read: {e}"),
            None => "smb: no response to negotiate".into(),
        });
    }
    let decoded = smb::decode_negotiate_response(&end.buf);
    c.smb1_accepted = smb::smb1_accepted(decoded);
    c.banner = Some(match decoded {
        smb::SmbNegotiate::Smb1 { status: 0, dialect_index: Some(0) } => "SMB1 negotiate: NT LM 0.12 accepted".to_string(),
        smb::SmbNegotiate::Smb1 { status, dialect_index } => format!("SMB1 negotiate refused (status 0x{status:08X}, dialect {dialect_index:?})"),
        smb::SmbNegotiate::Smb2 => "SMB1 negotiate answered with SMB2".to_string(),
        smb::SmbNegotiate::NotSmb => return Err("smb: response is not SMB".into()),
    });
    Ok(())
}

fn check_rtsp(ip: Ipv4Addr, port: u16, timeout: Duration, limiter: &RateLimiter, c: &mut ServiceCheck) -> Result<(), String> {
    let mut s = connect(ip, port, timeout, limiter)?;
    gate(limiter)?;
    s.write_all(http::RTSP_OPTIONS).map_err(|e| format!("write: {e}"))?;
    let end = read_until(&mut s, 8 * 1024, Instant::now() + timeout, None, limiter, |b| http::find(b, b"\r\n\r\n", 0).is_some());
    if let Some(m) = http::parse_http_response(&end.buf) {
        c.http_server = m.server;
        c.banner = Some(m.status_line);
    }
    // The port is open either way; an unanswered OPTIONS is not an error worth reporting.
    if end.cancelled { Err("cancelled: stopped while reading".into()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn port_map() {
        for (p, s) in [
            (21, "ftp"),
            (22, "ssh"),
            (23, "telnet"),
            (80, "http"),
            (8080, "http"),
            (8008, "http"),
            (5000, "http"),
            (443, "https"),
            (8443, "https"),
            (445, "smb"),
            (139, "smb"),
            (3389, "rdp"),
            (5900, "vnc"),
            (554, "rtsp"),
            (53, "other"),
            (0, "other"),
        ] {
            assert_eq!(service_for_port(p), s, "port {p}");
        }
    }

    // Loopback only (no external network): the read loop and error conventions.
    #[test]
    fn banner_read_on_loopback() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(b"220 test FTP ready\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(600));
        });
        let lim = RateLimiter::new(1000, 10);
        let mut c = check_service(Ipv4Addr::LOCALHOST, port, Duration::from_secs(2), &lim);
        h.join().unwrap();
        assert_eq!(c.service, "other");
        assert_eq!(c.banner.take().as_deref(), Some("220 test FTP ready"));
        assert_eq!(c.error, None);
    }

    #[test]
    fn budget_exhausted_is_skipped() {
        let lim = RateLimiter::new(1000, 0);
        let c = check_service(Ipv4Addr::LOCALHOST, 9, Duration::from_millis(200), &lim);
        assert!(c.error.unwrap().starts_with("skipped:"));
    }

    #[test]
    fn cancelled_is_skipped() {
        let lim = RateLimiter::new(1000, 10);
        lim.cancel();
        let c = check_service(Ipv4Addr::LOCALHOST, 80, Duration::from_millis(200), &lim);
        assert!(c.error.unwrap().starts_with("skipped:"));
    }

    /// Live, read-only check of the owner's gateway (authorized probe tier). Run with
    /// `cargo test -p nc-observe -- --ignored --nocapture live_gateway_service_checks`.
    #[test]
    #[ignore]
    fn live_gateway_service_checks() {
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let lim = RateLimiter::new(5, 50);
        for port in [80u16, 443, 53] {
            let c = check_service(gw, port, Duration::from_secs(3), &lim);
            if port == 53 && c.error.as_deref().is_some_and(|e| e.starts_with("connect:")) {
                println!("{gw}:53 not open over TCP: {:?}", c.error);
                continue;
            }
            println!("---- {gw}:{port} ({})", c.service);
            println!("  status={:?} server={:?} title={:?} auth={:?}", c.http_status, c.http_server, c.http_title, c.http_auth_required);
            println!("  banner={:?} smb1={:?} error={:?}", c.banner, c.smb1_accepted, c.error);
            if let Some(t) = &c.tls {
                println!("  tls subject={:?} issuer={:?}", t.subject, t.issuer);
                println!(
                    "  tls valid {} .. {} self_signed={} key={:?} sig={:?} san={:?}",
                    t.not_before, t.not_after, t.self_signed, t.key, t.signature_algorithm, t.san
                );
            }
        }
        println!("probes used: {}", lim.sent());
    }
}
