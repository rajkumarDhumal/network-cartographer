//! ARP-population sweep via SendARP (unprivileged; Phase 0 S4). Discover tier.
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;
use nc_model::{ProbeMethod, ProbeOutcome, ProbeResult};
use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

use super::RateLimiter;
use crate::mac_str;

/// Resolve each target with an ARP request; calls `on_result` for every target (reply or timeout).
/// Work is spread over `threads` blocking threads; pacing and cancellation come from `limiter`.
pub fn sweep(local: Ipv4Addr, targets: &[Ipv4Addr], limiter: &RateLimiter, threads: usize, on_result: &(dyn Fn(ProbeResult) + Sync)) {
    let queue = Mutex::new(targets.to_vec());
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, 64) {
            s.spawn(|| {
                loop {
                    let Some(ip) = queue.lock().expect("queue").pop() else { break };
                    if !limiter.acquire() {
                        break;
                    }
                    let mut mac = [0u8; 8];
                    let mut len = 8u32;
                    let t0 = Instant::now();
                    // SAFETY: valid output buffers for the call; addresses in network byte order.
                    let rc = unsafe { SendARP(u32::from_ne_bytes(ip.octets()), u32::from_ne_bytes(local.octets()), mac.as_mut_ptr() as _, &mut len) };
                    let ok = rc == 0 && len >= 6 && mac[..6].iter().any(|b| *b != 0);
                    on_result(ProbeResult {
                        target: ip.to_string(),
                        method: ProbeMethod::Arp,
                        outcome: if ok { ProbeOutcome::Reply } else { ProbeOutcome::Timeout },
                        mac: ok.then(|| mac_str(&mac[..6])),
                        rtt_us: ok.then(|| t0.elapsed().as_micros() as u64),
                        ttl: None,
                        port: None,
                        at: Utc::now(),
                    });
                }
            });
        }
    });
}
