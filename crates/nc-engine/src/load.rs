//! Household link-load detector (plan Phase 9; spike X3).
//!
//! Input: one [`LoadSample`] per second from `nc_observe::load::LoadProbe`. Signal: `queue_ms`, the per-second
//! minimum of RTT(first ISP hop) − RTT(gateway), which sits at ~0.5 ms on an idle link and jumps by tens or
//! hundreds of ms when the internet link is saturated. Rule validated in X3 (0 false alarms over ~15 quiet min):
//! alarm when the signal exceeds a long-horizon low baseline + max(3×MAD, 2 ms) for ≥ 3 s. The long (20 min)
//! p10 baseline keeps a multi-minute event from absorbing itself (the 60 s baseline in the spike did).
//!
//! The detector measures *saturation*, not bytes: moderate traffic is mostly invisible. Attribution compares the
//! event against this computer's own adapter throughput.
use std::collections::VecDeque;

use chrono::{DateTime, Duration, Utc};
use nc_model::{LoadAttribution, LoadEvent, LoadSample, LoadWindow};

pub const ALGORITHM: (&str, &str) = ("load-queue", "0.2.0");

#[derive(Debug, Clone)]
pub struct LoadConfig {
    /// Baseline horizon (seconds of non-event samples kept).
    pub baseline_window_s: i64,
    /// Samples needed before alarms are possible.
    pub min_baseline_samples: usize,
    /// Baseline percentile (0..1).
    pub baseline_percentile: f64,
    pub mad_k: f64,
    pub floor_ms: f64,
    /// Consecutive over-threshold seconds to start an event.
    pub start_after: u32,
    /// Consecutive under-threshold seconds to end it.
    pub end_after: u32,
    /// Own throughput (rx+tx, bytes/s) above which this computer is considered able to saturate the link.
    pub own_busy_bps: u64,
    /// Own throughput below which this computer is considered quiet.
    pub own_quiet_bps: u64,
}

impl Default for LoadConfig {
    fn default() -> Self {
        Self {
            baseline_window_s: 20 * 60,
            min_baseline_samples: 60,
            // 0.1.0 used p10: on the live network the quiet level was 1.3–1.75 ms but p10 0.08 ms, so ordinary
            // 3 ms blips alarmed. The median (the spike's rule) tracks the quiet level; event samples never enter it.
            baseline_percentile: 0.5,
            mad_k: 3.0,
            floor_ms: 2.0,
            start_after: 5,
            end_after: 10,
            own_busy_bps: 2_500_000, // 20 Mbit/s
            own_quiet_bps: 250_000,  // 2 Mbit/s
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LoadUpdate {
    Started(LoadEvent),
    Ended(LoadEvent),
}

struct Active {
    start: DateTime<Utc>,
    queue: Vec<f64>,
    own: Vec<u64>,
    lost: u32,
    below: u32,
    baseline: f64,
    threshold: f64,
}

pub struct LoadDetector {
    cfg: LoadConfig,
    /// Non-event queue samples within the baseline horizon.
    history: VecDeque<(DateTime<Utc>, f64)>,
    above: u32,
    /// Samples over the threshold before the event was confirmed (they belong to it).
    pending: Vec<(DateTime<Utc>, f64, u64)>,
    active: Option<Active>,
}

impl LoadDetector {
    pub fn new(cfg: LoadConfig) -> Self {
        Self { cfg, history: VecDeque::new(), above: 0, pending: vec![], active: None }
    }

    pub fn active(&self) -> bool {
        self.active.is_some()
    }

    /// (baseline, threshold) in ms once enough samples exist.
    pub fn threshold(&self) -> Option<(f64, f64)> {
        if self.history.len() < self.cfg.min_baseline_samples {
            return None;
        }
        let mut v: Vec<f64> = self.history.iter().map(|x| x.1).collect();
        v.sort_by(f64::total_cmp);
        let base = percentile(&v, self.cfg.baseline_percentile);
        let med = percentile(&v, 0.5);
        let mut dev: Vec<f64> = v.iter().map(|x| (x - med).abs()).collect();
        dev.sort_by(f64::total_cmp);
        let mad = percentile(&dev, 0.5);
        Some((base, base + (self.cfg.mad_k * mad).max(self.cfg.floor_ms)))
    }

    pub fn push(&mut self, s: &LoadSample) -> Vec<LoadUpdate> {
        let own = s.own_rx_bps + s.own_tx_bps;
        let mut out = vec![];
        let th = self.threshold();

        if let Some(a) = self.active.as_mut() {
            match s.queue_ms {
                Some(q) if q > a.threshold => {
                    a.queue.push(q);
                    a.own.push(own);
                    a.below = 0;
                }
                Some(q) => {
                    a.queue.push(q);
                    a.own.push(own);
                    a.below += 1;
                }
                // A lost hop probe during saturation is itself a congestion sign: keep the event open.
                None => {
                    a.lost += 1;
                    a.own.push(own);
                }
            }
            if a.below >= self.cfg.end_after {
                let a = self.active.take().expect("active");
                // End = first of the quiet seconds.
                let end = s.at - Duration::seconds(i64::from(a.below) - 1);
                out.push(LoadUpdate::Ended(self.event(&a, Some(end))));
            }
            return out;
        }

        let Some(q) = s.queue_ms else { return out };
        match th {
            Some((base, t)) if q > t => {
                self.above += 1;
                self.pending.push((s.at, q, own));
                if self.above >= self.cfg.start_after {
                    let start = self.pending[0].0;
                    let a = Active {
                        start,
                        queue: self.pending.iter().map(|p| p.1).collect(),
                        own: self.pending.iter().map(|p| p.2).collect(),
                        lost: 0,
                        below: 0,
                        baseline: base,
                        threshold: t,
                    };
                    self.pending.clear();
                    self.above = 0;
                    out.push(LoadUpdate::Started(self.event(&a, None)));
                    self.active = Some(a);
                }
            }
            _ => {
                // Short blips go back into the baseline.
                for (at, pq, _) in self.pending.drain(..) {
                    self.history.push_back((at, pq));
                }
                self.above = 0;
                self.history.push_back((s.at, q));
            }
        }
        let horizon = s.at - Duration::seconds(self.cfg.baseline_window_s);
        while self.history.front().is_some_and(|(t, _)| *t < horizon) {
            self.history.pop_front();
        }
        out
    }

    fn event(&self, a: &Active, end: Option<DateTime<Utc>>) -> LoadEvent {
        let mut q = a.queue.clone();
        q.sort_by(f64::total_cmp);
        let peak = q.last().copied().unwrap_or(0.0);
        let median = if q.is_empty() { 0.0 } else { percentile(&q, 0.5) };
        let own_mean = if a.own.is_empty() { 0 } else { a.own.iter().sum::<u64>() / a.own.len() as u64 };
        let (attribution, mut confidence) = if own_mean >= self.cfg.own_busy_bps {
            (LoadAttribution::ThisComputer, 0.85)
        } else if own_mean <= self.cfg.own_quiet_bps {
            (LoadAttribution::OtherDevices, 0.75)
        } else {
            (LoadAttribution::Mixed, 0.5)
        };
        let n = a.queue.len() as u32 + a.lost;
        if n > 0 && a.lost * 2 > n {
            confidence *= 0.7; // mostly lost probes: could be ICMP deprioritisation or a route change
        }
        let mut evidence = vec![
            format!("upstream queue rose above {:.1} ms (baseline {:.2} ms, rule max(3×MAD, 2 ms))", a.threshold, a.baseline),
            format!("peak {peak:.1} ms, median {median:.1} ms over {} s; {} hop probes lost", a.queue.len(), a.lost),
            format!("this computer moved {:.1} Mbit/s on average meanwhile", own_mean as f64 * 8.0 / 1e6),
        ];
        evidence.push(match attribution {
            LoadAttribution::ThisComputer => "this computer's own transfer can explain the load".into(),
            LoadAttribution::OtherDevices => "this computer was nearly idle: other devices loaded the link".into(),
            LoadAttribution::Mixed => "this computer was busy but probably not enough to saturate the link alone".into(),
        });
        evidence.push(format!("{} {}", ALGORITHM.0, ALGORITHM.1));
        LoadEvent {
            start: a.start,
            end,
            peak_queue_ms: round2(peak),
            median_queue_ms: round2(median),
            baseline_ms: round2(a.baseline),
            attribution,
            confidence,
            evidence,
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Aggregate one window of samples. None for an empty window.
pub fn aggregate_window(hop: &str, samples: &[LoadSample]) -> Option<LoadWindow> {
    let first = samples.first()?;
    let last = samples.last()?;
    let mut q: Vec<f64> = samples.iter().filter_map(|s| s.queue_ms).collect();
    q.sort_by(f64::total_cmp);
    let n = samples.len() as u64;
    let opt = |p: f64| (!q.is_empty()).then(|| round2(percentile(&q, p)));
    Some(LoadWindow {
        start: first.at,
        end: last.at,
        hop: hop.to_string(),
        samples: samples.len() as u32,
        lost: samples.iter().filter(|s| s.queue_ms.is_none()).count() as u32,
        queue_median_ms: opt(0.5),
        queue_p95_ms: opt(0.95),
        queue_max_ms: opt(1.0),
        own_rx_mean_bps: samples.iter().map(|s| s.own_rx_bps).sum::<u64>() / n,
        own_tx_mean_bps: samples.iter().map(|s| s.own_tx_bps).sum::<u64>() / n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: i64, q: Option<f64>, own: u64) -> LoadSample {
        LoadSample {
            at: DateTime::from_timestamp(1_700_000_000 + t, 0).unwrap(),
            gateway_rtt_ms: Some(2.0),
            hop_rtt_ms: q.map(|q| q + 2.0),
            queue_ms: q,
            own_rx_bps: own,
            own_tx_bps: 0,
        }
    }

    /// Quiet noise around 0.5 ms with sub-3 ms blips (like X3 run 1).
    fn quiet(t: i64) -> Option<f64> {
        Some(if t % 97 == 0 { 2.4 } else { 0.4 + (t % 7) as f64 * 0.05 })
    }

    #[test]
    fn quiet_link_raises_nothing() {
        let mut d = LoadDetector::new(LoadConfig::default());
        let ups: Vec<_> = (0..1800).flat_map(|t| d.push(&s(t, quiet(t), 1000))).collect();
        assert!(ups.is_empty(), "{ups:?}");
    }

    #[test]
    fn saturation_by_others_is_detected_and_ends() {
        let mut d = LoadDetector::new(LoadConfig::default());
        let mut ups = vec![];
        for t in 0..300 {
            ups.extend(d.push(&s(t, quiet(t), 1000)));
        }
        // 4 minutes of saturation (like X3's launcher event) with this computer idle.
        for t in 300..540 {
            ups.extend(d.push(&s(t, if t % 9 == 0 { None } else { Some(250.0 + (t % 50) as f64) }, 2000)));
        }
        for t in 540..600 {
            ups.extend(d.push(&s(t, quiet(t), 1000)));
        }
        assert_eq!(ups.len(), 2, "{ups:?}");
        let LoadUpdate::Started(st) = &ups[0] else { panic!() };
        assert_eq!(st.start, s(300, None, 0).at);
        let LoadUpdate::Ended(e) = &ups[1] else { panic!() };
        assert_eq!(e.attribution, LoadAttribution::OtherDevices);
        assert!(e.peak_queue_ms >= 290.0 && e.end.is_some());
        assert_eq!(e.end.unwrap(), s(540, None, 0).at);
    }

    #[test]
    fn own_download_is_attributed_to_this_computer() {
        let mut d = LoadDetector::new(LoadConfig::default());
        let mut ups = vec![];
        for t in 0..120 {
            ups.extend(d.push(&s(t, quiet(t), 1000)));
        }
        for t in 120..150 {
            ups.extend(d.push(&s(t, Some(9.0), 12_000_000)));
        }
        for t in 150..200 {
            ups.extend(d.push(&s(t, quiet(t), 1000)));
        }
        let LoadUpdate::Ended(e) = ups.last().unwrap() else { panic!() };
        assert_eq!(e.attribution, LoadAttribution::ThisComputer);
    }

    /// Live profile of 2026-12-06 (load-queue 0.1.0 false alarm): quiet level 1.3–1.75 ms, p95 ~3.1 ms,
    /// short blips up to ~6 ms, with this computer moving ~2–3 Mbit/s.
    #[test]
    fn live_noise_profile_raises_nothing() {
        let mut d = LoadDetector::new(LoadConfig::default());
        let q = |t: i64| {
            let base = 1.0 + ((t * 37) % 11) as f64 * 0.1; // 1.0–2.0
            Some(match t % 41 {
                0 => 6.1,
                1 | 2 => 3.1,
                _ => base,
            })
        };
        let ups: Vec<_> = (0..1800).flat_map(|t| d.push(&s(t, q(t), 350_000))).collect();
        assert!(ups.is_empty(), "{ups:?}");
    }

    #[test]
    fn no_alarm_before_baseline() {
        let mut d = LoadDetector::new(LoadConfig::default());
        let ups: Vec<_> = (0..30).flat_map(|t| d.push(&s(t, Some(100.0), 0))).collect();
        assert!(ups.is_empty());
    }

    #[test]
    fn window_aggregate() {
        let v: Vec<_> = (0..60).map(|t| s(t, if t == 5 { None } else { Some(t as f64) }, 100)).collect();
        let w = aggregate_window("10.0.0.1", &v).unwrap();
        assert_eq!((w.samples, w.lost), (60, 1));
        assert_eq!(w.queue_max_ms, Some(59.0));
        assert_eq!(w.own_rx_mean_bps, 100);
    }
}
