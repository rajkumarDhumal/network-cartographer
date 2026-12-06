//! Unprivileged ICMP-echo TTL traceroute via IcmpSendEcho2 (Phase 0 S3 verified).
//! Produces an interface-level path; anonymous hops stay `None` ("*").
use std::net::Ipv4Addr;
use std::time::Instant;

use chrono::Utc;
use nc_model::{Hop, Traceroute, classify_ipv4};
use windows_sys::Win32::NetworkManagement::IpHelper::{IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2};

use crate::discovery::RateLimiter;
use crate::discovery::icmp::ReplyBuf;

const IP_SUCCESS: u32 = 0;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

/// One TTL-limited echo: (responder, status, wall-clock RTT ms). `h` must be a live handle from IcmpCreateFile.
fn probe(h: *mut core::ffi::c_void, dst: Ipv4Addr, ttl: u8, timeout_ms: u32) -> Option<(Ipv4Addr, u32, f64)> {
    let payload = [0x6eu8; 32];
    let mut reply = ReplyBuf::new(payload.len());
    let info = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
    let t0 = Instant::now();
    // SAFETY: valid ICMP handle (caller); synchronous call; request/reply buffers and `info` are live locals whose
    // lengths are passed exactly.
    let n = unsafe {
        IcmpSendEcho2(
            h,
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
    Some((Ipv4Addr::from(r.Address.to_ne_bytes()), r.Status, ms))
}

/// Trace to `dst` (max `max_hops`, `per_hop` probes). Stops at the destination or on cancellation.
pub fn traceroute(dst: Ipv4Addr, max_hops: u8, per_hop: u8, limiter: &RateLimiter) -> Traceroute {
    let mut hops = vec![];
    let mut reached = false;
    // SAFETY: no arguments; the result is checked (NULL / INVALID_HANDLE_VALUE) and closed below.
    let h = unsafe { IcmpCreateFile() };
    if !h.is_null() && h as isize != -1 {
        'outer: for ttl in 1..=max_hops {
            let mut responder: Option<Ipv4Addr> = None;
            let mut rtts = vec![];
            for _ in 0..per_hop {
                if !limiter.acquire() {
                    break 'outer;
                }
                if let Some((from, status, ms)) = probe(h, dst, ttl, 1500)
                    && (status == IP_SUCCESS || status == IP_TTL_EXPIRED_TRANSIT)
                {
                    responder.get_or_insert(from);
                    rtts.push((ms * 10.0).round() / 10.0);
                    if status == IP_SUCCESS {
                        reached = true;
                    }
                }
            }
            hops.push(Hop {
                ttl,
                responder: responder.map(|r| r.to_string()),
                rtt_ms: rtts,
                class: responder.map(classify_ipv4),
                asn: None,
                reverse_dns: None,
            });
            if reached {
                break;
            }
        }
        // SAFETY: handle from IcmpCreateFile.
        unsafe { IcmpCloseHandle(h) };
    }
    // Trailing all-anonymous hops after the last responder carry no information.
    while hops.last().is_some_and(|h: &Hop| h.responder.is_none()) && !reached {
        hops.pop();
    }
    Traceroute { target: dst.to_string(), at: Utc::now(), hops, reached, method: "icmp_echo_ttl".into() }
}
