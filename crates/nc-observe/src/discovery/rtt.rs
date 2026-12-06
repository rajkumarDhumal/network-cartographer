//! RTT profile of one LAN device for the wired-vs-wireless classifier (plan Phase 9b).
//!
//! Interleaves ICMP echoes: gateway, device, gateway, device, ... `spacing_ms` apart, so both legs see the same
//! Wi-Fi conditions on this computer's own link and differencing removes them. **Load:** 2·n tiny echoes
//! (n = 20 by default → 40 packets over ~2 s per device), through the caller's rate limiter.
use std::net::Ipv4Addr;
use std::time::Duration;

use chrono::Utc;
use nc_model::RttProfile;

use super::RateLimiter;

pub const DEFAULT_ECHOES: u32 = 20;
pub const DEFAULT_SPACING_MS: u32 = 50;
const TIMEOUT_MS: u32 = 1_000;

/// Blocking. Off Windows returns an all-lost profile.
pub fn profile(device: Ipv4Addr, gateway: Ipv4Addr, n: u32, spacing_ms: u32, limiter: &RateLimiter) -> RttProfile {
    let at = Utc::now();
    let mut dev = Vec::with_capacity(n as usize);
    let mut gw = Vec::with_capacity(n as usize);
    for _ in 0..n {
        // Budget exhausted or cancelled: stop early (the profile is shorter, never over budget).
        if !limiter.acquire() {
            break;
        }
        gw.push(echo_ms(gateway));
        if !limiter.acquire() {
            gw.pop();
            break;
        }
        dev.push(echo_ms(device));
        std::thread::sleep(Duration::from_millis(u64::from(spacing_ms)));
    }
    RttProfile { at, ip: device.to_string(), device_id: None, spacing_ms, device_rtt_ms: dev, gateway_rtt_ms: gw }
}

#[cfg(windows)]
fn echo_ms(dst: Ipv4Addr) -> Option<f64> {
    let (o, rtt_us, _) = super::icmp::echo(dst, 64, TIMEOUT_MS);
    (o == nc_model::ProbeOutcome::Reply).then_some(()).and(rtt_us).map(|us| us as f64 / 1000.0)
}

#[cfg(not(windows))]
fn echo_ms(_dst: Ipv4Addr) -> Option<f64> {
    let _ = TIMEOUT_MS;
    None
}
