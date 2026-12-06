//! Phase 11 live probing primitives:
//! - a single TTL-limited ICMP echo with reply TTL (IcmpSendEcho2, unprivileged);
//! - a reverse-DNS PTR lookup via a configured resolver.
//!
//! Rate limiting and scope checks belong to the caller (the server's enterprise manager).
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use nc_model::{ProbeReply, ReplyKind};
use windows_sys::Win32::NetworkManagement::IpHelper::{IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2};

use crate::discovery::announce::mdns::{RData, TYPE_PTR, build_query, parse_dns_message};
use crate::discovery::announce::pseudo_random;
use crate::discovery::icmp::ReplyBuf;

const IP_SUCCESS: u32 = 0;
const IP_DEST_NET_UNREACHABLE: u32 = 11002;
const IP_DEST_HOST_UNREACHABLE: u32 = 11003;
const IP_DEST_PROT_UNREACHABLE: u32 = 11004;
const IP_DEST_PORT_UNREACHABLE: u32 = 11005;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

/// Owns one ICMP handle. Not `Sync`; use one per thread.
pub struct IcmpProber {
    h: *mut core::ffi::c_void,
}

// SAFETY: an ICMP handle is a kernel handle with no thread affinity, so moving it to another thread is sound.
// The type stays !Sync (raw pointer field), so it is never used from two threads at once.
unsafe impl Send for IcmpProber {}

impl IcmpProber {
    pub fn new() -> io::Result<Self> {
        // SAFETY: no arguments; the result is checked (NULL / INVALID_HANDLE_VALUE) and closed in Drop.
        let h = unsafe { IcmpCreateFile() };
        if h.is_null() || h as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { h })
    }

    /// One TTL-limited echo to `dst`. `None` = no answer within `timeout_ms`.
    pub fn probe(&self, dst: Ipv4Addr, ttl: u8, timeout_ms: u32) -> Option<ProbeReply> {
        let payload = [0x6eu8; 32];
        let mut reply = ReplyBuf::new(payload.len());
        let info = IP_OPTION_INFORMATION { Ttl: ttl.max(1), Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
        let t0 = Instant::now();
        // SAFETY: `self.h` is a live ICMP handle (closed only in Drop); synchronous call; request/reply buffers and
        // `info` are live locals whose lengths are passed exactly.
        let n = unsafe {
            IcmpSendEcho2(
                self.h,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                u32::from_ne_bytes(dst.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                &info,
                reply.as_mut_ptr(),
                reply.len_bytes(),
                timeout_ms,
            )
        };
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if n == 0 {
            return None;
        }
        let r = reply.first_reply();
        let kind = match r.Status {
            IP_SUCCESS => ReplyKind::EchoReply,
            IP_TTL_EXPIRED_TRANSIT => ReplyKind::TimeExceeded,
            IP_DEST_NET_UNREACHABLE | IP_DEST_HOST_UNREACHABLE | IP_DEST_PROT_UNREACHABLE | IP_DEST_PORT_UNREACHABLE => ReplyKind::Unreachable,
            _ => return None,
        };
        let rtt = if r.RoundTripTime > 0 { f64::from(r.RoundTripTime) } else { ms };
        Some(ProbeReply {
            kind,
            from: Ipv4Addr::from(r.Address.to_ne_bytes()).to_string(),
            rtt_ms: (rtt * 10.0).round() / 10.0,
            reply_ttl: (kind == ReplyKind::EchoReply).then_some(r.Options.Ttl),
            ip_id: None,
        })
    }
}

impl Drop for IcmpProber {
    fn drop(&mut self) {
        // SAFETY: valid handle from new(); Drop runs once, so it is closed exactly once.
        unsafe { IcmpCloseHandle(self.h) };
    }
}

/// "d.c.b.a.in-addr.arpa" for a.b.c.d.
pub fn arpa_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

/// PTR lookup of `ip` via `server` (UDP 53, RD set, one retransmit). `Ok(None)` = no PTR (NXDOMAIN or empty).
pub fn reverse_lookup(server: Ipv4Addr, ip: Ipv4Addr, timeout: Duration) -> io::Result<Option<String>> {
    let name = arpa_name(ip);
    let id = pseudo_random() as u16;
    let mut q = build_query(id, &[(name.as_str(), TYPE_PTR)], false).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad name"))?;
    q[2] |= 0x01;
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
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no DNS answer"));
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
            Ok(n) => {
                let Some(m) = parse_dns_message(&buf[..n]) else { continue };
                if m.id != id || !m.is_response() {
                    continue;
                }
                let rcode = m.flags & 0x000F;
                if rcode == 3 {
                    return Ok(None);
                }
                if rcode != 0 {
                    return Err(io::Error::other(format!("DNS error code {rcode}")));
                }
                let ptr = m.records.iter().find_map(|r| match &r.data {
                    RData::Ptr(t) if r.name.eq_ignore_ascii_case(&name) => {
                        Some(t.trim_end_matches('.').chars().filter(|c| !c.is_control()).take(253).collect())
                    }
                    _ => None,
                });
                return Ok(ptr);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arpa() {
        assert_eq!(arpa_name(Ipv4Addr::new(10, 1, 20, 7)), "7.20.1.10.in-addr.arpa");
    }
}
