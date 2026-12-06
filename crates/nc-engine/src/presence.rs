//! Presence inference from the connected AP's beacons (plan Phase 9; spikes X4 + X5).
//!
//! Observed input: [`RadioSample`]s every ~2 s (BSS Load station count + TIM AIDs). Inferred output:
//! join/leave events, their attribution to known devices by timing, and a device-count estimate with the
//! devices we cannot see.
//!
//! Pitfalls carried from the targeted literature check:
//! - BSS Load is per radio and optional; the count includes this computer.
//! - TIM lists only *sleeping* stations with buffered frames, so it undercounts; an AID is not a MAC, and APs
//!   reuse AIDs. AIDs are only a hint next to the count.
//! - The entry may hold a probe response instead of a beacon (no TIM) and IE data is untrusted.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use nc_model::{DeviceCount, Epistemic, PresenceEvent, PresenceEventKind, RadioSample, RadioWindow, StationChange};

pub const ALGORITHM: (&str, &str) = ("presence-bssload", "0.3.0");

#[derive(Debug, Clone)]
pub struct PresenceConfig {
    /// A new station count must hold for this many consecutive fresh samples (debounce).
    pub confirm_samples: u32,
    /// Samples older than this (host age) are ignored.
    pub max_age_ms: i64,
    /// A leave followed by a join back to the same count within this gap is a Rejoin.
    pub rejoin_gap_s: i64,
    /// An AID first seen within this many seconds before a join is reported as possibly the new station.
    pub aid_window_s: i64,
    /// A confirmed change is held this long; if the count returns to its old value meanwhile, both changes are
    /// dropped as a glitch (short associations, failed logins, roaming bounces). Lab (0.1.0): nearly all false
    /// events were such short up/down pairs.
    pub hold_s: i64,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self { confirm_samples: 2, max_age_ms: 5_000, rejoin_gap_s: 90, aid_window_s: 180, hold_s: 12 }
    }
}

pub struct PresenceTracker {
    cfg: PresenceConfig,
    bssid: Option<String>,
    count: Option<u16>,
    candidate: Option<(u16, u32, DateTime<Utc>)>,
    /// AID → (first seen, last seen).
    aids: BTreeMap<u16, (DateTime<Utc>, DateTime<Utc>)>,
    last_leave: Option<(DateTime<Utc>, u16, u16)>,
    /// Confirmed event in its hold period: (event, count before it, last_leave before it).
    held: Option<(PresenceEvent, u16, Option<(DateTime<Utc>, u16, u16)>)>,
}

impl PresenceTracker {
    pub fn new(cfg: PresenceConfig) -> Self {
        Self { cfg, bssid: None, count: None, candidate: None, aids: BTreeMap::new(), last_leave: None, held: None }
    }

    /// Current confirmed station count on the connected BSS.
    pub fn stations(&self) -> Option<u16> {
        self.count
    }

    pub fn push(&mut self, s: &RadioSample) -> Vec<PresenceEvent> {
        if s.age_ms > self.cfg.max_age_ms {
            return vec![];
        }
        // Roaming to another BSS restarts the tracker: counts of different radios are not comparable.
        if self.bssid.as_deref() != Some(s.bssid.as_str()) {
            *self = Self::new(self.cfg.clone());
            self.bssid = Some(s.bssid.clone());
        }
        // APs reuse AIDs: an AID that reappears after being absent longer than the hint window is treated as new
        // (otherwise a reused AID keeps its old first-seen time and is never reported around a join).
        let gap = Duration::seconds(self.cfg.aid_window_s);
        for &a in &s.tim_aids {
            self.aids
                .entry(a)
                .and_modify(|e| {
                    if s.at - e.1 > gap {
                        e.0 = s.at;
                    }
                    e.1 = s.at;
                })
                .or_insert((s.at, s.at));
        }
        let mut out = vec![];
        if self.held.as_ref().is_some_and(|(ev, _, _)| s.at - ev.at >= Duration::seconds(self.cfg.hold_s))
            && let Some((ev, _, _)) = self.held.take()
        {
            out.push(ev);
        }
        let Some(n) = s.stations else { return out };
        let Some(cur) = self.count else {
            self.count = Some(n);
            return out;
        };
        if n == cur {
            self.candidate = None;
            return out;
        }
        let (c, k, first) = match self.candidate {
            Some((c, k, t)) if c == n => (c, k + 1, t),
            _ => (n, 1, s.at),
        };
        if k < self.cfg.confirm_samples {
            self.candidate = Some((c, k, first));
            return out;
        }
        self.candidate = None;
        self.count = Some(n);
        if let Some((ev, before, prior_leave)) = self.held.take() {
            if n == before {
                // Back to the old count within the hold: a glitch, drop both changes.
                self.last_leave = prior_leave;
                return out;
            }
            out.push(ev);
        }
        let prior_leave = self.last_leave;
        let ev = self.event(first, cur, n, &s.bssid);
        self.held = Some((ev, cur, prior_leave));
        out
    }

    /// Release a held event (end of stream / monitor stop).
    pub fn flush(&mut self) -> Option<PresenceEvent> {
        self.held.take().map(|(ev, _, _)| ev)
    }

    fn event(&mut self, at: DateTime<Utc>, before: u16, after: u16, bssid: &str) -> PresenceEvent {
        let w = Duration::seconds(self.cfg.aid_window_s);
        let mut evidence = vec![format!(
            "BSS Load station count of the connected access point changed {before} → {after}, held for ≥ {} reads",
            self.cfg.confirm_samples
        )];
        // Base 0.7 (lab: unattributed events were right ~65 % of the time); supporting sightings raise it.
        let (mut kind, mut confidence) = if after > before { (PresenceEventKind::Join, 0.7) } else { (PresenceEventKind::Leave, 0.7) };
        let mut aids_added = vec![];
        let mut aids_removed = vec![];
        if kind == PresenceEventKind::Join {
            aids_added = self.aids.iter().filter(|(_, (f, _))| *f >= at - w).map(|(a, _)| *a).collect();
            if let Some((lt, lb, la)) = self.last_leave
                && at - lt <= Duration::seconds(self.cfg.rejoin_gap_s)
                && la == before
                && lb == after
            {
                kind = PresenceEventKind::Rejoin;
                confidence = 0.6;
                evidence.push(format!(
                    "the count fell {lb} → {la} only {} s earlier and is back: likely one device reconnecting or rotating its MAC",
                    (at - lt).num_seconds()
                ));
            }
        } else {
            // Regular sleepers that went quiet recently are candidates for the station that left.
            aids_removed =
                self.aids.iter().filter(|(_, (f, l))| *l < at && *l >= at - w && *l - *f >= Duration::seconds(30)).map(|(a, _)| *a).collect();
            self.last_leave = Some((at, before, after));
        }
        if !aids_added.is_empty() {
            evidence.push(format!("TIM association IDs first seen around the change: {aids_added:?} (AIDs are not device identities)"));
        }
        if !aids_removed.is_empty() {
            evidence.push(format!("TIM association IDs that recently stopped appearing: {aids_removed:?} (hint only)"));
        }
        evidence.push(format!("{} {}", ALGORITHM.0, ALGORITHM.1));
        PresenceEvent {
            at,
            kind,
            bssid: bssid.to_string(),
            stations_before: before,
            stations_after: after,
            aids_added,
            aids_removed,
            device_id: None,
            mac: None,
            hostname: None,
            epistemic: Epistemic::Inferred,
            confidence,
            evidence,
        }
    }
}

/// Aggregate the samples of one window (all from the same BSS; others are skipped). None when empty.
pub fn aggregate_window(samples: &[RadioSample]) -> Option<RadioWindow> {
    let first = samples.first()?;
    let v: Vec<&RadioSample> = samples.iter().filter(|s| s.bssid == first.bssid).collect();
    let st: Vec<u16> = v.iter().filter_map(|s| s.stations).collect();
    let ut: Vec<f32> = v.iter().filter_map(|s| s.utilization_pct).collect();
    let mut aid_activity = BTreeMap::new();
    for s in &v {
        for a in &s.tim_aids {
            *aid_activity.entry(*a).or_insert(0u32) += 1;
        }
    }
    let mut changes = vec![];
    let mut prev: Option<u16> = None;
    for s in &v {
        if let Some(n) = s.stations {
            if let Some(p) = prev
                && p != n
            {
                changes.push(StationChange { at: s.at, from: p, to: n });
            }
            prev = Some(n);
        }
    }
    Some(RadioWindow {
        start: first.at,
        end: v.last().map(|s| s.at).unwrap_or(first.at),
        bssid: first.bssid.clone(),
        samples: v.len() as u32,
        stations_last: st.last().copied(),
        stations_min: st.iter().min().copied(),
        stations_max: st.iter().max().copied(),
        utilization_mean: (!ut.is_empty()).then(|| ((ut.iter().sum::<f32>() / ut.len() as f32) * 10.0).round() / 10.0),
        utilization_max: ut.iter().copied().reduce(f32::max),
        aid_activity,
        tim_samples: v.iter().filter(|s| s.tim_present).count() as u32,
        changes,
    })
}

/// A device sighting from passive capture or active discovery, used to attribute presence events.
#[derive(Debug, Clone, PartialEq)]
pub struct Sighting {
    pub at: DateTime<Utc>,
    pub device_id: Option<String>,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    /// true = the device (re)appeared here (DHCP request, first ARP/mDNS after absence);
    /// false = this was the device's last sighting before it went silent.
    pub appeared: bool,
    pub source: String,
}

/// Attribute an event to a device by timing: a join to a device that appeared within −30 s … +120 s,
/// a leave to a device whose last sighting was within −15 min … +30 s. Ambiguity lowers confidence.
pub fn attribute(ev: &mut PresenceEvent, sightings: &[Sighting]) {
    let (lo, hi, appeared) = match ev.kind {
        PresenceEventKind::Join | PresenceEventKind::Rejoin => (Duration::seconds(-30), Duration::seconds(120), true),
        PresenceEventKind::Leave => (Duration::minutes(-15), Duration::seconds(30), false),
    };
    let mut cands: Vec<&Sighting> = sightings.iter().filter(|s| s.appeared == appeared && s.at - ev.at >= lo && s.at - ev.at <= hi).collect();
    // One candidate per device (closest sighting).
    cands.sort_by_key(|s| (s.at - ev.at).num_milliseconds().abs());
    let mut seen = BTreeSet::new();
    cands.retain(|s| seen.insert(s.device_id.clone().or_else(|| s.mac.clone())));
    let Some(best) = cands.first() else { return };
    let dt = (best.at - ev.at).num_seconds();
    ev.device_id = best.device_id.clone();
    ev.mac = best.mac.clone();
    ev.hostname = best.hostname.clone();
    // Lab: single-candidate attributions were right 87 % of the time, several-candidate ones 62 %.
    ev.confidence = (ev.confidence * if cands.len() == 1 { 1.25 } else { 0.9 }).min(0.95);
    let who = best.hostname.clone().or_else(|| best.mac.clone()).unwrap_or_else(|| "a device".into());
    ev.evidence.push(format!(
        "{who} was {} {}{dt} s from the change ({}); {} candidate(s)",
        if appeared { "seen arriving" } else { "last seen" },
        if dt >= 0 { "+" } else { "" },
        best.source,
        cands.len()
    ));
}

/// z for a two-sided 90 % interval.
const Z90: f64 = 1.644_853_6;

/// Bias-corrected Chao2 (incidence data over `m` sweep rounds) with a log-normal 90 % interval (Chao 1987).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Chao {
    /// Distinct devices seen in the sweep rounds.
    pub s_obs: f64,
    pub q1: f64,
    pub q2: f64,
    /// Estimated devices missed by every round (point, 90 % low, 90 % high).
    pub f0: f64,
    pub f0_low: f64,
    pub f0_high: f64,
}

/// Chao2 over sweep rounds (None with fewer than two rounds). Bias-corrected form
/// f0 = ((m−1)/m)·Q1(Q1−1)/(2(Q2+1)); variance from Chao (1987) with Q2+1; log-normal interval
/// f0/C … f0·C, C = exp(z·sqrt(ln(1 + var/f0²))). With Q1 ≤ 1 the estimate is 0 and the high end uses the
/// variance of a single possible miss (a device seen once is evidence that others were seen zero times).
pub fn chao2(sweep_rounds: &[BTreeSet<String>]) -> Option<Chao> {
    let m = sweep_rounds.len();
    if m < 2 {
        return None;
    }
    let mut freq: BTreeMap<&String, u32> = BTreeMap::new();
    for r in sweep_rounds {
        for k in r {
            *freq.entry(k).or_insert(0) += 1;
        }
    }
    let s_obs = freq.len() as f64;
    let q1 = freq.values().filter(|&&c| c == 1).count() as f64;
    let q2 = freq.values().filter(|&&c| c == 2).count() as f64;
    let a = (m as f64 - 1.0) / m as f64;
    let f0 = a * q1 * (q1 - 1.0).max(0.0) / (2.0 * (q2 + 1.0));
    let r = q1 / (q2 + 1.0);
    let var = (q2 + 1.0) * (a / 2.0 * r * r + a * a * r.powi(3) + a * a / 4.0 * r.powi(4));
    let (f0_low, f0_high) = if f0 > 1e-9 {
        let c = (Z90 * (1.0 + var / (f0 * f0)).ln().sqrt()).exp();
        (f0 / c, f0 * c)
    } else {
        // No doubletons-vs-singletons signal: allow up to ~z·sqrt(var) misses (var ≈ a·Q1/2·… collapses to
        // a/2 per singleton).
        (0.0, Z90 * var.sqrt())
    };
    Some(Chao { s_obs, q1, q2, f0, f0_low, f0_high })
}

/// Device count: associated stations (Observed) vs devices seen (Observed), plus a Chao2 estimate of devices
/// that hide from every sweep round (Inferred). Same as [`device_count_with_media`] without medium estimates.
///
/// `associated` = sum of BSS Load station counts of the owner's AP radios (includes this computer).
/// `seen_recently` excludes this computer and the gateway. `sweep_rounds` = device keys seen per round.
pub fn device_count(
    at: DateTime<Utc>,
    associated: Option<u32>,
    seen_recently: u32,
    passive_only: u32,
    sweep_rounds: &[BTreeSet<String>],
) -> DeviceCount {
    device_count_with_media(at, associated, seen_recently, passive_only, sweep_rounds, &[])
}

/// Device count with an optional wired-vs-wireless estimate for the seen devices (`seen_p_wireless`: one
/// P(Wi-Fi) per seen device that has a medium estimate; may be empty or partial).
///
/// Model (0.3.0): total = this computer + other LAN devices N. Every Wi-Fi station of the owner's AP is in the
/// BSS Load sum `a`, so N = (a − 1) + W with W the devices not on the AP (wired / other radios).
/// - Without media: N is estimated from the sweeps, N̂ = max(s, S_rounds + f0) with the Chao2 90 % interval for
///   f0, floored by a − 1 when BSS Load is known (lab 0.2.0: `a + s + hidden` over-covered at 100 %; the earlier
///   max-based bound under-covered at 82 %).
/// - With media: W ≈ Σ P(wired) over seen devices (Poisson-binomial; unknown devices take the structural wired
///   share), interval μ ± z·σ, plus the Chao high end for devices nobody has seen.
pub fn device_count_with_media(
    at: DateTime<Utc>,
    associated: Option<u32>,
    seen_recently: u32,
    passive_only: u32,
    sweep_rounds: &[BTreeSet<String>],
    seen_p_wireless: &[f64],
) -> DeviceCount {
    let mut evidence = vec![];
    let mut method = vec![];
    let s = f64::from(seen_recently);
    let chao = chao2(sweep_rounds);
    if let Some(c) = &chao {
        method.push("chao1");
        evidence.push(format!(
            "{} sweep rounds: {} devices seen, {} seen once, {} twice → Chao2 ≈ {:.1} missed by every round (90 %: {:.1}–{:.1})",
            sweep_rounds.len(),
            c.s_obs,
            c.q1,
            c.q2,
            c.f0,
            c.f0_low,
            c.f0_high
        ));
    }
    // Other devices N (excluding this computer): sweep-based point and 90 % interval.
    let sweep_n = chao.map(|c| (s.max(c.s_obs + c.f0), s.max(c.s_obs + c.f0_low), s.max(c.s_obs + c.f0_high)));
    let mut unseen = None;
    let (mut low, mut high) = (None, None);
    if let Some(a) = associated {
        method.insert(0, "bss_load");
        let others = f64::from(a.saturating_sub(1));
        let (n_pt, n_lo, n_hi) = sweep_n.unwrap_or((s, s, s + 1.0));
        let (n_pt, n_lo, n_hi) = (n_pt.max(others), n_lo.max(others), n_hi.max(others));
        let media: Vec<f64> = seen_p_wireless.iter().map(|p| p.clamp(0.0, 1.0)).take(seen_recently as usize).collect();
        if media.is_empty() {
            low = Some(n_lo.floor() as u32 + 1);
            high = Some(n_hi.ceil() as u32 + 1);
        } else {
            method.push("media");
            let wired_share = if n_pt > 0.0 { ((n_pt - others) / n_pt).clamp(0.0, 1.0) } else { 0.0 };
            let n_unknown = s - media.len() as f64;
            let mu = media.iter().map(|p| 1.0 - p).sum::<f64>() + n_unknown * wired_share;
            let var = media.iter().map(|p| p * (1.0 - p)).sum::<f64>() + n_unknown * wired_share * (1.0 - wired_share);
            let sd = var.sqrt();
            // Devices nobody has seen are mostly sleepy Wi-Fi stations already in `a`; the high end keeps the
            // sweep interval's excess over the seen count for wired devices that never answered.
            let unseen_hi = if chao.is_some() { (n_hi - s).max(0.0) * wired_share } else { 0.0 };
            let w_lo = (mu - Z90 * sd).max(0.0).max(s - others).min(s);
            let w_hi = (mu + Z90 * sd).min(s) + unseen_hi;
            low = Some(f64::from(a) as u32 + w_lo.floor() as u32);
            high = Some(f64::from(a) as u32 + w_hi.ceil() as u32);
            evidence.push(format!(
                "medium estimates for {} of {} seen devices: ≈ {:.1} wired (90 %: {:.0}–{:.0})",
                media.len(),
                seen_recently,
                mu,
                w_lo.floor(),
                w_hi.ceil()
            ));
        }
        // Unseen Wi-Fi stations: AP stations beyond the seen devices (lab: lower MAE than the sweep estimate).
        let u = (others - s).max(0.0) as u32;
        unseen = Some(u);
        evidence.push(format!(
            "the access point reports {a} associated stations (incl. this computer); {seen_recently} other devices answered or were heard in 15 min"
        ));
        if s > others {
            evidence.push("more devices seen than Wi-Fi stations: some are wired or on another radio".into());
        } else if u > 0 {
            evidence.push(format!("≈ {u} station(s) on Wi-Fi are silent to every probe and to passive listening"));
        }
    } else if let Some((n_pt, n_lo, n_hi)) = sweep_n {
        unseen = Some((n_pt.round() - s).max(0.0) as u32);
        low = Some(n_lo.floor() as u32 + 1);
        high = Some(n_hi.ceil() as u32 + 1);
        evidence.push("the access point does not send BSS Load: count from sweeps only".into());
    }
    if let (Some(l), Some(h)) = (low, high) {
        let l = l.max(seen_recently + 1).max(associated.unwrap_or(0));
        low = Some(l);
        high = Some(h.max(l));
    }
    if passive_only > 0 {
        evidence.push(format!("{passive_only} device(s) were only heard passively"));
    }
    DeviceCount {
        at,
        associated,
        seen_recently,
        passive_only,
        unseen_estimate: unseen,
        total_low: low,
        total_high: high,
        method: if method.is_empty() { "none".into() } else { method.join("+") },
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs(t: i64, n: Option<u16>, aids: &[u16]) -> RadioSample {
        RadioSample {
            at: DateTime::from_timestamp(1_700_000_000 + t, 0).unwrap(),
            bssid: "20:0c:86:00:00:01".into(),
            channel: 153,
            stations: n,
            utilization_pct: Some(5.0),
            tim_aids: aids.to_vec(),
            tim_present: true,
            dtim_period: Some(1),
            multicast_buffered: false,
            age_ms: 20,
        }
    }

    #[test]
    fn single_blip_is_debounced() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        for (i, n) in [4, 4, 5, 4, 4].iter().enumerate() {
            ev.extend(p.push(&rs(i as i64 * 2, Some(*n), &[])));
        }
        assert!(ev.is_empty());
    }

    #[test]
    fn leave_then_join() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        let seq = [(0, 4, &[2u16, 5][..]), (60, 4, &[5]), (62, 3, &[]), (64, 3, &[]), (600, 4, &[7]), (602, 4, &[])];
        for (t, n, a) in seq {
            ev.extend(p.push(&rs(t, Some(n), a)));
        }
        ev.extend(p.flush());
        assert_eq!(ev.len(), 2);
        assert_eq!((ev[0].kind, ev[0].stations_before, ev[0].stations_after), (PresenceEventKind::Leave, 4, 3));
        assert_eq!(ev[0].at, rs(62, None, &[]).at);
        assert_eq!(ev[0].aids_removed, vec![5]);
        assert_eq!(ev[1].kind, PresenceEventKind::Join);
        assert_eq!(ev[1].aids_added, vec![7]);
        assert_eq!(ev[1].epistemic, Epistemic::Inferred);
    }

    #[test]
    fn reused_aid_counts_as_added() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        // AID 5 leaves at 62 s; the AP hands AID 5 to the next station that joins at 600 s.
        let seq = [(0, 4, &[5u16][..]), (60, 4, &[5]), (62, 3, &[]), (64, 3, &[]), (600, 4, &[5]), (602, 4, &[])];
        for (t, n, a) in seq {
            ev.extend(p.push(&rs(t, Some(n), a)));
        }
        ev.extend(p.flush());
        assert_eq!(ev[1].kind, PresenceEventKind::Join);
        assert_eq!(ev[1].aids_added, vec![5]);
    }

    #[test]
    fn quick_leave_join_is_rejoin() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        for (t, n) in [(0, 4), (2, 3), (4, 3), (40, 4), (42, 4)] {
            ev.extend(p.push(&rs(t, Some(n), &[])));
        }
        ev.extend(p.flush());
        assert_eq!(ev[1].kind, PresenceEventKind::Rejoin);
    }

    /// A short association (up for 3 reads, then back) is held and dropped; a real change is released after the hold.
    #[test]
    fn short_association_is_dropped_and_real_change_released() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        for (t, n) in [(0, 4), (2, 5), (4, 5), (6, 5), (8, 4), (10, 4), (12, 4), (30, 4)] {
            ev.extend(p.push(&rs(t, Some(n), &[])));
        }
        assert!(ev.is_empty(), "{ev:?}");
        for (t, n) in [(40, 3), (42, 3), (50, 3), (56, 3)] {
            ev.extend(p.push(&rs(t, Some(n), &[])));
        }
        assert_eq!(ev.len(), 1);
        assert_eq!((ev[0].kind, ev[0].at), (PresenceEventKind::Leave, rs(40, None, &[]).at));
    }

    #[test]
    fn stale_and_roam() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut s = rs(0, Some(4), &[]);
        assert!(p.push(&s).is_empty());
        s.age_ms = 60_000;
        s.stations = Some(1);
        assert!(p.push(&s).is_empty());
        assert_eq!(p.stations(), Some(4));
        let mut other = rs(4, Some(9), &[]);
        other.bssid = "20:0c:86:00:00:02".into();
        assert!(p.push(&other).is_empty());
        assert_eq!(p.stations(), Some(9));
    }

    #[test]
    fn window_aggregates() {
        let v = vec![rs(0, Some(4), &[2]), rs(2, Some(4), &[2, 4]), rs(4, Some(3), &[]), rs(6, None, &[])];
        let w = aggregate_window(&v).unwrap();
        assert_eq!((w.samples, w.stations_min, w.stations_max, w.stations_last), (4, Some(3), Some(4), Some(3)));
        assert_eq!(w.aid_activity[&2], 2);
        assert_eq!(w.changes.len(), 1);
    }

    #[test]
    fn attribution_by_timing() {
        let mut p = PresenceTracker::new(PresenceConfig::default());
        let mut ev = vec![];
        for (t, n) in [(0, 3), (100, 4), (102, 4)] {
            ev.extend(p.push(&rs(t, Some(n), &[])));
        }
        ev.extend(p.flush());
        let mut e = ev.remove(0);
        let sight = |t: i64, id: &str, appeared: bool| Sighting {
            at: DateTime::from_timestamp(1_700_000_000 + t, 0).unwrap(),
            device_id: Some(id.into()),
            mac: None,
            hostname: Some(format!("{id}-host")),
            appeared,
            source: "dhcp".into(),
        };
        attribute(&mut e, &[sight(110, "phone", true), sight(500, "tv", true), sight(90, "old", false)]);
        assert_eq!(e.device_id.as_deref(), Some("phone"));
        assert!((e.confidence - 0.875).abs() < 1e-9);
    }

    #[test]
    fn count_with_hidden_devices() {
        let r = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let c = device_count(Utc::now(), Some(5), 2, 1, &[r(&["a", "b"]), r(&["a", "c"]), r(&["a", "b"])]);
        assert_eq!(c.unseen_estimate, Some(2));
        assert_eq!(c.total_low, Some(5));
        // Q1 = 1 (c), Q2 = 1 (b): bias-corrected Chao2 f0 = 0, high end ≈ 0.89 → N ≤ 3.9 < 4 AP stations: total 5.
        assert_eq!(c.total_high, Some(5));
        assert_eq!(c.method, "bss_load+chao1");
        let none = device_count(Utc::now(), None, 3, 0, &[]);
        assert_eq!(none.method, "none");
    }

    #[test]
    fn chao2_hand_computed() {
        let r = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        // m = 4; a seen 4×, b and c once, d twice → Q1 = 2, Q2 = 1, A = 3/4.
        let rounds = [r(&["a", "b", "d"]), r(&["a", "c", "d"]), r(&["a"]), r(&["a"])];
        let c = chao2(&rounds).unwrap();
        assert_eq!((c.s_obs, c.q1, c.q2), (4.0, 2.0, 1.0));
        // f0 = 0.75·2·1/(2·2) = 0.375
        assert!((c.f0 - 0.375).abs() < 1e-12);
        assert!(c.f0_low < c.f0 && c.f0_high > c.f0);
        assert!(chao2(&rounds[..1]).is_none());
    }

    #[test]
    fn sweeps_only_interval_contains_seen() {
        let r = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let rounds = [r(&["a", "b"]), r(&["a", "c"]), r(&["a", "d"]), r(&["a", "e"])];
        let c = device_count(Utc::now(), None, 5, 0, &rounds);
        // Q1 = 4, Q2 = 0 → f0 = 0.75·4·3/2 = 4.5 → total ≈ 1 + 5 + 4.5
        assert_eq!(c.unseen_estimate, Some(5));
        let (lo, hi) = (c.total_low.unwrap(), c.total_high.unwrap());
        assert!((6..=10).contains(&lo) && hi > 10, "{lo}–{hi}");
    }

    #[test]
    fn media_narrow_the_wired_share() {
        // 5 AP stations (incl. this computer), 6 seen: at least 2 are wired; media say 3 wired.
        let c = device_count_with_media(Utc::now(), Some(5), 6, 0, &[], &[0.05, 0.05, 0.05, 0.95, 0.95, 0.95]);
        assert_eq!(c.method, "bss_load+media");
        let (lo, hi) = (c.total_low.unwrap(), c.total_high.unwrap());
        assert!(lo <= 8 && hi >= 8 && hi - lo <= 2, "{lo}–{hi}");
        assert!(lo >= 7);
    }
}
