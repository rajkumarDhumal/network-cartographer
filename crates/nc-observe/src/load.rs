//! Bufferbloat load sensor: gateway + first-hop pinger and adapter byte counters (Phase 9, agent L).
//!
//! Signal (validated in spike X3): per-second minimum of RTT(first ISP hop) − RTT(gateway). When the household
//! internet link saturates, the upstream queue grows and the difference rises from ~0.5 ms to tens or hundreds
//! of ms, while the gateway (Wi-Fi) RTT stays put. This computer's own adapter throughput is reported alongside
//! so the detector (`nc_engine::load`) can tell "our traffic" from "other devices".
//!
//! **Network load:** each [`LoadProbe::sample_second`] sends 4 ICMP echoes (2 to the gateway, 2 to the hop,
//! 32-byte payload each), i.e. 4 tiny packets per second in total. [`first_hop`] sends 2 echoes once.
//! Pinging the first ISP hop is an internet diagnostic: callers must check the user's consent.
use std::net::Ipv4Addr;

use chrono::Utc;
use nc_model::LoadSample;

use crate::discovery::RateLimiter;

/// Per-echo timeout.
pub const ECHO_TIMEOUT_MS: u32 = 800;
/// Echoes per target per sample.
pub const ECHOES_PER_TARGET: usize = 2;
/// Spacing between the two probe rounds inside one sample.
pub const ROUND_SPACING_MS: u64 = 500;

/// One-second sampler of the queueing signal and own throughput. Blocking: run on a dedicated thread.
pub struct LoadProbe {
    gateway: Ipv4Addr,
    hop: Ipv4Addr,
    if_index: u32,
    /// Previous (in, out) octet counters and when they were read.
    prev: Option<(u64, u64, std::time::Instant)>,
}

impl LoadProbe {
    pub fn new(gateway: Ipv4Addr, hop: Ipv4Addr, if_index: u32) -> Self {
        Self { gateway, hop, if_index, prev: None }
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub fn hop(&self) -> Ipv4Addr {
        self.hop
    }

    /// Take one sample. Blocks for about 1 s (up to ~1.3 s when echoes time out).
    ///
    /// Two rounds 500 ms apart; each round sends one echo to the gateway and one to the hop concurrently
    /// (so both see the same Wi-Fi conditions). `gateway_rtt_ms`/`hop_rtt_ms` are the minimum RTT of each target
    /// over the second; `queue_ms = min(hop) − min(gateway)` (clamped at 0) when both answered at least once.
    /// `own_rx_bps`/`own_tx_bps` are adapter byte rates since the previous call (0 on the first call or if the
    /// counters can't be read).
    pub fn sample_second(&mut self) -> LoadSample {
        let at = Utc::now();
        let start = std::time::Instant::now();
        let (gw, hop) = self.ping_rounds(start);
        let (own_rx_bps, own_tx_bps) = self.own_rates();
        // Pace the call to ~1 s.
        if let Some(left) = std::time::Duration::from_millis(1000).checked_sub(start.elapsed()) {
            std::thread::sleep(left);
        }
        let queue_ms = match (gw, hop) {
            (Some(g), Some(h)) => Some(round3((h - g).max(0.0))),
            _ => None,
        };
        LoadSample { at, gateway_rtt_ms: gw.map(round3), hop_rtt_ms: hop.map(round3), queue_ms, own_rx_bps, own_tx_bps }
    }

    #[cfg(windows)]
    fn ping_rounds(&self, start: std::time::Instant) -> (Option<f64>, Option<f64>) {
        use crate::discovery::icmp::echo;
        use nc_model::ProbeOutcome;

        let one = |dst: Ipv4Addr| {
            let (o, rtt_us, _) = echo(dst, 64, ECHO_TIMEOUT_MS);
            if o == ProbeOutcome::Reply { rtt_us.map(|us| us as f64 / 1000.0) } else { None }
        };
        let mut gw: Option<f64> = None;
        let mut hop: Option<f64> = None;
        for round in 0..ECHOES_PER_TARGET as u64 {
            let due = start + std::time::Duration::from_millis(round * ROUND_SPACING_MS);
            if let Some(d) = due.checked_duration_since(std::time::Instant::now()) {
                std::thread::sleep(d);
            }
            let (g, h) = std::thread::scope(|s| {
                let tg = s.spawn(|| one(self.gateway));
                let th = s.spawn(|| one(self.hop));
                (tg.join().ok().flatten(), th.join().ok().flatten())
            });
            gw = min_opt(gw, g);
            hop = min_opt(hop, h);
        }
        (gw, hop)
    }

    #[cfg(not(windows))]
    fn ping_rounds(&self, _start: std::time::Instant) -> (Option<f64>, Option<f64>) {
        (None, None)
    }

    fn own_rates(&mut self) -> (u64, u64) {
        let Some((rx, tx)) = if_octets(self.if_index) else {
            self.prev = None;
            return (0, 0);
        };
        let now = std::time::Instant::now();
        let rates = match self.prev {
            Some((prx, ptx, t)) => {
                let dt = now.duration_since(t).as_secs_f64();
                if dt > 0.0 {
                    // Counter reset (adapter restart) → saturating_sub gives 0 for that second.
                    ((rx.saturating_sub(prx) as f64 / dt) as u64, (tx.saturating_sub(ptx) as f64 / dt) as u64)
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        self.prev = Some((rx, tx, now));
        rates
    }
}

fn min_opt(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Adapter (InOctets, OutOctets) via GetIfEntry2.
#[cfg(windows)]
fn if_octets(if_index: u32) -> Option<(u64, u64)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    // SAFETY: MIB_IF_ROW2 is plain old data; zeroed is a valid initial state. GetIfEntry2 reads InterfaceIndex
    // (InterfaceLuid zero) and fills the row.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceIndex = if_index;
        if GetIfEntry2(&mut row) == 0 { Some((row.InOctets, row.OutOctets)) } else { None }
    }
}

#[cfg(not(windows))]
fn if_octets(_if_index: u32) -> Option<(u64, u64)> {
    None
}

/// Discover the first hop beyond the gateway: the responder to a TTL=2 echo towards 8.8.8.8.
///
/// Reuses the traceroute helper with `max_hops = 2`, one probe per hop (so 2 echoes: TTL 1 and TTL 2, each
/// through `limiter`). Returns the TTL=2 responder if it answered and is not `gateway`; that is usually the
/// ISP's first router (private, CGNAT or public — no class is required). Returns None when the hop is
/// anonymous, equals the gateway, or off Windows. Behind a double NAT the result is the upstream router.
pub fn first_hop(gateway: Ipv4Addr, limiter: &RateLimiter) -> Option<Ipv4Addr> {
    #[cfg(windows)]
    {
        let tr = crate::upstream::trace::traceroute(Ipv4Addr::new(8, 8, 8, 8), 2, 1, limiter);
        tr.hops.iter().find(|h| h.ttl == 2).and_then(|h| h.responder.as_deref()).and_then(|r| r.parse::<Ipv4Addr>().ok()).filter(|r| *r != gateway)
    }
    #[cfg(not(windows))]
    {
        let _ = (gateway, limiter);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_of_options() {
        assert_eq!(min_opt(None, None), None);
        assert_eq!(min_opt(Some(2.0), None), Some(2.0));
        assert_eq!(min_opt(None, Some(1.0)), Some(1.0));
        assert_eq!(min_opt(Some(2.0), Some(1.0)), Some(1.0));
    }

    /// Live check against the owner's network (gateway 192.168.1.1, first ISP hop 10.174.0.1). 20 s, 4 pps.
    /// Run: cargo test -p nc-observe load::tests::live_load_probe -- --ignored --nocapture
    #[test]
    #[ignore]
    #[cfg(windows)]
    fn live_load_probe() {
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let hop = Ipv4Addr::new(10, 174, 0, 1);
        let if_index = crate::host::egress_if_index().expect("egress interface");
        let limiter = RateLimiter::new(2, 4);
        println!("first_hop discovered: {:?}", first_hop(gw, &limiter));
        let mut p = LoadProbe::new(gw, hop, if_index);
        let mut q = vec![];
        let mut rx = vec![];
        let mut tx = vec![];
        for i in 0..20 {
            let s = p.sample_second();
            println!(
                "{i:2} gw {:?} hop {:?} queue {:?} ms | own rx {} B/s tx {} B/s",
                s.gateway_rtt_ms, s.hop_rtt_ms, s.queue_ms, s.own_rx_bps, s.own_tx_bps
            );
            if let Some(v) = s.queue_ms {
                q.push(v);
            }
            if i > 0 {
                rx.push(s.own_rx_bps);
                tx.push(s.own_tx_bps);
            }
        }
        q.sort_by(f64::total_cmp);
        let pct = |p: f64| q[((q.len() - 1) as f64 * p).round() as usize];
        let mean = |v: &[u64]| v.iter().sum::<u64>() / v.len().max(1) as u64;
        println!(
            "queue_ms n={} median {:.3} p95 {:.3} max {:.3} | own rx mean {} B/s ({:.3} Mbit/s), tx mean {} B/s ({:.3} Mbit/s)",
            q.len(),
            pct(0.5),
            pct(0.95),
            pct(1.0),
            mean(&rx),
            mean(&rx) as f64 * 8.0 / 1e6,
            mean(&tx),
            mean(&tx) as f64 * 8.0 / 1e6
        );
        assert!(!q.is_empty(), "no queue samples");
    }
}
