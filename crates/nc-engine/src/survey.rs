//! Walk-survey analysis (Phase 12 optional workstream). Pure, deterministic functions over recorded spots:
//! - per-room verdicts;
//! - the inferred zone map: fingerprint clustering, a 2D layout of the clusters, and wall estimates;
//! - the grid heatmap.
//!
//! A zone map is a layout of how areas relate, never a floor plan. Neighbours' networks are used only as
//! anonymous landmarks (their keys are salted hashes); only the owner's network gets verdicts.
//!
//! Methods (all Inferred):
//! - **Spot verdict**: own-network RSSI thresholds (`VerdictConfig`), demoted one level when the gateway RTT
//!   median exceeds `rtt_slow_ms`, capped at Weak when loss exceeds `loss_weak`, Dead when (nearly) every ping
//!   was lost or the laptop was not connected.
//! - **Coverage RSSI of a spot** ([`spot_own_rssi`]): the strongest own BSS heard (any band); the link RSSI
//!   only when no own BSS was heard. This is what the network offers at the spot. The connected link's RSSI
//!   jumps by 6–9 dB with band steering (5 vs 2.4 GHz), and a sticky laptop can stay on a far access point;
//!   both cases get their own advice instead.
//! - **Room verdict**: spots grouped by label (unlabelled spots by zone); the verdict is the spot verdict of
//!   the group's median coverage RSSI with the median gateway RTT and loss (a disconnected spot counts as
//!   [`DISCONNECTED_DBM`]; the group is Dead when more than half its spots were disconnected).
//! - **Fingerprints**: one vector per spot over the union of BSS keys (own and foreign), missing = `missing_dbm`.
//!   Distance = RMS dB difference over keys heard by at least one of the pair (per-key difference clipped at
//!   `clip_db`), requiring `min_common` keys heard by both; otherwise [`FAR_DB`]. A key heard by one spot only
//!   is skipped when it is weaker than `one_sided_floor_dbm` there or was heard in under half that spot's scans
//!   (flicker at the detection floor is not evidence of distance).
//! - **Clustering**: agglomerative, average linkage (UPGMA, monotone). Automatic cut (when
//!   `merge_threshold_db` is None) at `nn_factor × median nearest-neighbour distance + nn_offset_db` (0.8 × NN plus
//!   4 dB), clamped to [`min_threshold_db`, `max_threshold_db`] = [5, 16] dB. Rationale: a spot's nearest
//!   neighbour is almost always in its own room, so the median NN distance measures this survey's within-room
//!   spread (typically 3–6 dB RMS, more with noisy scans), and a wall adds roughly another 4 dB. Silhouette and
//!   fixed cuts were compared in the lab: silhouette under-split (≈ 0.55 zones per room, ARI ≈ 0.35–0.5); a
//!   fixed cut is good only at one noise level. The silhouette of the chosen cut is reported as a quality hint.
//! - **Layout**: classical MDS (Jacobi eigen-decomposition) of the zone-centroid distances, refined by SMACOF
//!   stress majorisation; normalised stress-1 is reported. Centred; signs fixed so the router zone has x ≤ 0
//!   and y ≤ 0.
//! - **Walls**: the router's own BSSes (own keys strongest in the router zone) lose
//!   `drop = RSSI(router zone) − RSSI(zone)`. A log-distance model explains `10·n·log10(d_eff / d_ref)` of it,
//!   with `d_eff = √(d² + d_ref²)`, `d_ref` = `router_ref_m` (how far router-zone spots typically are from the
//!   router) and `d` the zone distance in metres: from spot grid positions when both zones have them (× unit),
//!   otherwise layout distance × a scale that maps the median nearest-neighbour zone distance to `room_pitch_m`
//!   (adjacent rooms ≈ 4 m apart). walls = max(0, (drop − model) / wall_db(band)), averaged over the router's
//!   BSSes heard in the zone (2.4 GHz ones preferred), rounded to 0.5. Rough by construction (lab: mean
//!   absolute error ≈ 1.1–1.6 equivalent drywall walls on one floor, mostly from shadowing the model cannot
//!   tell from walls): one brick wall ≈ two drywall walls, and a floor (≈ 4–5 walls) reads ≈ 2–3 walls low,
//!   because the floor also stretches the layout and the distance term explains part of it away. A lower
//!   exponent (2.5) removes some of that floor bias but over-counts walls on a single floor.
//! - **Heatmap**: inverse-distance weighting (p = 2) of per-spot own RSSI on cell centres; cells farther than
//!   [`HEATMAP_RADIUS_M`] (in metres when the unit is known, else grid units) from every spot are `None`. When
//!   rooms are sketched and the cell's room has spots of its own, spots in other rooms get 1/10 of the weight
//!   (a wall's worth of blending at most).
use std::collections::{BTreeMap, BTreeSet};

use nc_model::{
    CoverageVerdict, Epistemic, Heatmap, LinkReading, RoomVerdict, SketchRoom, SurveyAnalysis, SurveyMode, SurveySpot, WalkSurvey, WifiBand, Zone,
    ZoneLink, ZoneMap,
};

pub const ALGORITHM: (&str, &str) = ("walk-survey", "0.1.0");

/// Distance assigned to two spots with fewer than `min_common` shared BSSes (dB RMS).
pub const FAR_DB: f64 = 40.0;
/// Heatmap radius: cells farther than this from any spot are left empty (metres when `unit_m` is known, else
/// grid units).
pub const HEATMAP_RADIUS_M: f64 = 4.0;
/// Default heatmap cell size (grid units).
pub const HEATMAP_CELL: f64 = 1.0;
/// Weight factor for spots in a different sketched room than the cell (when the cell's room has spots).
pub const CROSS_ROOM_WEIGHT: f64 = 0.1;

#[derive(Debug, Clone, PartialEq)]
pub struct VerdictConfig {
    /// RSSI thresholds (dBm): ≥ good, ≥ usable, ≥ weak, else dead.
    pub good_dbm: f64,
    pub usable_dbm: f64,
    pub weak_dbm: f64,
    /// Gateway RTT above this (ms, median) demotes one level; loss above `loss_weak` → at most Weak.
    pub rtt_slow_ms: f64,
    pub loss_weak: f64,
}

impl Default for VerdictConfig {
    fn default() -> Self {
        Self { good_dbm: -60.0, usable_dbm: -70.0, weak_dbm: -80.0, rtt_slow_ms: 30.0, loss_weak: 0.2 }
    }
}

/// Loss at or above this fraction means nothing gets through: Dead.
pub const LOSS_DEAD: f64 = 0.9;
/// RSSI used for a disconnected spot in room aggregates (dBm).
pub const DISCONNECTED_DBM: f64 = -95.0;

#[derive(Debug, Clone, PartialEq)]
pub struct ZoneConfig {
    /// Minimum BSSes in common for two spots to be comparable.
    pub min_common: usize,
    /// RSSI assigned to a BSS a spot did not hear (dBm), for fingerprint distance.
    pub missing_dbm: f64,
    /// A BSS heard by only one of two spots, weaker than this there (dBm), is ignored by the fingerprint
    /// distance: near the detection floor, not hearing it is not evidence of distance.
    pub one_sided_floor_dbm: f64,
    /// Agglomerative merge threshold on fingerprint distance (dB RMS); None = choose automatically.
    pub merge_threshold_db: Option<f64>,
    /// Path-loss wall attenuation (dB per wall) at 2.4 / 5 GHz.
    pub wall_db_24: f64,
    pub wall_db_5: f64,
    /// Free-space path-loss exponent used for the distance part (indoor ~2.5–3.5).
    pub path_loss_exponent: f64,
    /// Automatic cut: merges below this are always taken (dB RMS).
    pub min_threshold_db: f64,
    /// Automatic cut: merges above this are never taken (dB RMS).
    pub max_threshold_db: f64,
    /// Automatic cut: threshold = this × median nearest-neighbour spot distance (then clamped).
    pub nn_factor: f64,
    /// Automatic cut: added to the scaled nearest-neighbour distance (dB): roughly one wall.
    pub nn_offset_db: f64,
    /// Per-key difference clip in the fingerprint distance (dB).
    pub clip_db: f64,
    /// Typical centre distance of adjacent rooms (m), used to scale the relative layout for wall estimates.
    pub room_pitch_m: f64,
    /// Typical distance of router-zone spots from the router (m).
    pub router_ref_m: f64,
    /// Metres per grid unit when spot positions are used for distances (default 1).
    pub unit_m: Option<f64>,
    /// The owner's statement of the router's room, if any: a zone carrying this label becomes the router zone.
    pub router_hint: Option<String>,
}

impl Default for ZoneConfig {
    fn default() -> Self {
        Self {
            min_common: 3,
            missing_dbm: -95.0,
            one_sided_floor_dbm: -88.0,
            merge_threshold_db: None,
            wall_db_24: 4.0,
            wall_db_5: 6.0,
            path_loss_exponent: 3.0,
            min_threshold_db: 5.0,
            max_threshold_db: 16.0,
            nn_factor: 0.8,
            nn_offset_db: 4.0,
            clip_db: 30.0,
            room_pitch_m: 4.0,
            router_ref_m: 2.0,
            unit_m: None,
            router_hint: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

/// Median (mean of the middle two for even n); None when empty. NaNs are ignored.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { 0.5 * (v[n / 2 - 1] + v[n / 2]) })
}

fn round_to(x: f64, step: f64) -> f64 {
    (x / step).round() * step
}

fn r2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn label_of(s: &SurveySpot) -> Option<&str> {
    s.room.as_deref().map(str::trim).filter(|r| !r.is_empty())
}

fn band_name(b: WifiBand) -> &'static str {
    match b {
        WifiBand::Ghz2_4 => "2.4 GHz",
        WifiBand::Ghz5 => "5 GHz",
        WifiBand::Ghz6 => "6 GHz",
        WifiBand::Unknown => "unknown band",
    }
}

/// The spot's own-network coverage RSSI: the strongest own BSS heard (any band); the connected link's RSSI
/// when no own BSS was heard; None when neither exists.
pub fn spot_own_rssi(s: &SurveySpot) -> Option<f64> {
    let heard = s.heard.iter().filter(|h| h.own && h.seen > 0 && h.rssi_dbm.is_finite()).map(|h| h.rssi_dbm).max_by(f64::total_cmp);
    let link = s.link.rssi_dbm.filter(|_| s.link.connected_bssid.is_some());
    match (heard, link) {
        (Some(h), Some(l)) => Some(h.max(l)),
        (h, l) => h.or(l),
    }
}

fn wall_db(cfg: &ZoneConfig, band: WifiBand) -> f64 {
    match band {
        WifiBand::Ghz2_4 | WifiBand::Unknown => cfg.wall_db_24,
        WifiBand::Ghz5 | WifiBand::Ghz6 => cfg.wall_db_5,
    }
}

// ---------------------------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------------------------

fn demote(v: CoverageVerdict) -> CoverageVerdict {
    match v {
        CoverageVerdict::Good => CoverageVerdict::Usable,
        CoverageVerdict::Usable => CoverageVerdict::Weak,
        CoverageVerdict::Weak | CoverageVerdict::Dead => CoverageVerdict::Dead,
    }
}

/// Verdict from an RSSI alone.
pub fn rssi_verdict(rssi: f64, cfg: &VerdictConfig) -> CoverageVerdict {
    if rssi >= cfg.good_dbm {
        CoverageVerdict::Good
    } else if rssi >= cfg.usable_dbm {
        CoverageVerdict::Usable
    } else if rssi >= cfg.weak_dbm {
        CoverageVerdict::Weak
    } else {
        CoverageVerdict::Dead
    }
}

/// Verdict for one link reading (one spot).
/// - Not connected → Dead.
/// - RSSI thresholds; an unknown RSSI on a connected link starts at Usable.
/// - Gateway RTT median > `rtt_slow_ms` demotes one level.
/// - Loss > `loss_weak` caps at Weak; loss ≥ [`LOSS_DEAD`] → Dead.
pub fn spot_verdict(link: &LinkReading, cfg: &VerdictConfig) -> CoverageVerdict {
    if link.connected_bssid.is_none() {
        return CoverageVerdict::Dead;
    }
    let mut v = link.rssi_dbm.map_or(CoverageVerdict::Usable, |r| rssi_verdict(r, cfg));
    if link.gw_rtt_ms.is_some_and(|r| r > cfg.rtt_slow_ms) {
        v = demote(v);
    }
    if let Some(l) = link.gw_loss {
        if l >= LOSS_DEAD {
            v = CoverageVerdict::Dead;
        } else if l > cfg.loss_weak {
            v = v.max(CoverageVerdict::Weak);
        }
    }
    v
}

/// Median aggregates of a group of spots.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupAggregate {
    pub spots: u32,
    pub connected: u32,
    /// The aggregated link the verdict is computed from.
    pub link: LinkReading,
    /// Min / max effective RSSI over spots (disconnected = [`DISCONNECTED_DBM`]).
    pub rssi_range: Option<(f64, f64)>,
    /// Per band: median over spots of the strongest own BSS heard on that band (missing → `missing_dbm`), and
    /// the number of spots that heard it.
    pub own_bands: BTreeMap<u8, (WifiBand, f64, u32)>,
    /// Distinct connected BSSIDs; any spot that roamed.
    pub bssids: BTreeSet<String>,
    pub roamed: bool,
    /// Median of the strongest own BSS heard per spot.
    pub best_heard: Option<f64>,
    /// Median RSSI of the connected link (what the laptop actually used).
    pub link_rssi: Option<f64>,
}

fn band_rank(b: WifiBand) -> u8 {
    match b {
        WifiBand::Ghz2_4 => 0,
        WifiBand::Ghz5 => 1,
        WifiBand::Ghz6 => 2,
        WifiBand::Unknown => 3,
    }
}

/// Aggregate a group of spots (median link, per-band own RSSI).
pub fn aggregate(spots: &[&SurveySpot], missing_dbm: f64) -> GroupAggregate {
    let n = spots.len() as u32;
    let connected: Vec<&&SurveySpot> = spots.iter().filter(|s| s.link.connected_bssid.is_some()).collect();
    let eff: Vec<f64> =
        spots.iter().filter_map(|s| if s.link.connected_bssid.is_some() { spot_own_rssi(s) } else { Some(DISCONNECTED_DBM) }).collect();
    let med = |f: &dyn Fn(&SurveySpot) -> Option<f64>| median(&connected.iter().filter_map(|s| f(s)).collect::<Vec<_>>());
    let is_conn = !connected.is_empty() && 2 * connected.len() as u32 >= n.max(1) && 2 * (n - connected.len() as u32) <= n;
    let mut bssids = BTreeSet::new();
    for s in &connected {
        if let Some(b) = &s.link.connected_bssid {
            bssids.insert(b.clone());
        }
    }
    // Band of the most common connected BSSID.
    let band = {
        let mut c: BTreeMap<u8, (WifiBand, u32)> = BTreeMap::new();
        for s in &connected {
            if let Some(b) = s.link.band {
                c.entry(band_rank(b)).or_insert((b, 0)).1 += 1;
            }
        }
        c.values().max_by_key(|(_, k)| *k).map(|(b, _)| *b)
    };
    let link = LinkReading {
        connected_bssid: if is_conn { bssids.iter().next().cloned() } else { None },
        band,
        channel: None,
        rssi_dbm: median(&eff),
        rx_rate_mbps: med(&|s| s.link.rx_rate_mbps),
        tx_rate_mbps: med(&|s| s.link.tx_rate_mbps),
        gw_rtt_ms: med(&|s| s.link.gw_rtt_ms),
        gw_rtt_p90_ms: med(&|s| s.link.gw_rtt_p90_ms),
        gw_loss: med(&|s| s.link.gw_loss),
        roamed: spots.iter().any(|s| s.link.roamed),
    };
    let rssi_range = if eff.is_empty() {
        None
    } else {
        Some((eff.iter().copied().fold(f64::INFINITY, f64::min), eff.iter().copied().fold(f64::NEG_INFINITY, f64::max)))
    };
    let mut own_bands: BTreeMap<u8, (WifiBand, f64, u32)> = BTreeMap::new();
    let bands: BTreeSet<u8> = spots.iter().flat_map(|s| s.heard.iter().filter(|h| h.own).map(|h| band_rank(h.band))).collect();
    for br in bands {
        let mut vals = vec![];
        let mut heard = 0;
        let mut band = WifiBand::Unknown;
        for s in spots {
            let best = s
                .heard
                .iter()
                .filter(|h| h.own && h.seen > 0 && band_rank(h.band) == br)
                .map(|h| (h.band, h.rssi_dbm))
                .max_by(|a, b| a.1.total_cmp(&b.1));
            match best {
                Some((b, r)) => {
                    band = b;
                    heard += 1;
                    vals.push(r);
                }
                None => vals.push(missing_dbm),
            }
        }
        if let Some(m) = median(&vals) {
            own_bands.insert(br, (band, m, heard));
        }
    }
    let best_heard = median(
        &spots.iter().filter_map(|s| s.heard.iter().filter(|h| h.own && h.seen > 0).map(|h| h.rssi_dbm).max_by(f64::total_cmp)).collect::<Vec<_>>(),
    );
    let link_rssi = med(&|s| s.link.rssi_dbm);
    GroupAggregate {
        spots: n,
        connected: connected.len() as u32,
        link,
        rssi_range,
        own_bands,
        bssids,
        roamed: spots.iter().any(|s| s.link.roamed),
        best_heard,
        link_rssi,
    }
}

/// Best band for the owner's network: the highest band (6 > 5 > 2.4 GHz) whose median RSSI is at least
/// `usable_dbm`; otherwise the band with the strongest median.
pub fn best_band(agg: &GroupAggregate, cfg: &VerdictConfig) -> Option<(WifiBand, f64)> {
    let usable: Option<&(WifiBand, f64, u32)> =
        agg.own_bands.values().filter(|(b, r, _)| *b != WifiBand::Unknown && *r >= cfg.usable_dbm).max_by_key(|(b, _, _)| band_rank(*b));
    usable.or_else(|| agg.own_bands.values().max_by(|a, b| a.1.total_cmp(&b.1))).map(|(b, r, _)| (*b, *r))
}

struct Group {
    name: String,
    idx: Vec<usize>,
}

fn verdict_word(v: CoverageVerdict) -> &'static str {
    match v {
        CoverageVerdict::Good => "good",
        CoverageVerdict::Usable => "usable",
        CoverageVerdict::Weak => "weak",
        CoverageVerdict::Dead => "dead",
    }
}

/// Per-room verdicts. Spots are grouped by room label; unlabelled spots go to their zone ("zone:<n>") when
/// a zone map is given. Each room gets advice lines and evidence.
pub fn room_verdicts(spots: &[SurveySpot], zones: Option<&ZoneMap>, cfg: &VerdictConfig) -> Vec<RoomVerdict> {
    let missing = ZoneConfig::default().missing_dbm;
    let zone_of: BTreeMap<&str, &str> =
        zones.map(|z| z.zones.iter().flat_map(|zn| zn.spot_ids.iter().map(move |s| (s.as_str(), zn.id.as_str()))).collect()).unwrap_or_default();
    // Groups in first-appearance order.
    let mut groups: Vec<Group> = vec![];
    for (i, s) in spots.iter().enumerate() {
        let name = match label_of(s) {
            Some(l) => l.to_string(),
            None => match zone_of.get(s.id.as_str()) {
                Some(z) => (*z).to_string(),
                None => "unlabelled".to_string(),
            },
        };
        match groups.iter_mut().find(|g| g.name == name) {
            Some(g) => g.idx.push(i),
            None => groups.push(Group { name, idx: vec![i] }),
        }
    }
    if groups.is_empty() {
        return vec![];
    }
    let aggs: Vec<GroupAggregate> = groups.iter().map(|g| aggregate(&g.idx.iter().map(|&i| &spots[i]).collect::<Vec<_>>(), missing)).collect();
    // Group fingerprints (for the "strongest direction" advice) and distances.
    let zcfg = ZoneConfig::default();
    let gfps: Vec<BTreeMap<String, f64>> =
        groups.iter().map(|g| centroid(&g.idx.iter().map(|&i| fingerprint(&spots[i])).collect::<Vec<_>>(), zcfg.missing_dbm)).collect();
    // Router room: the zone map's router zone (its label, or the group holding most of its spots), else the
    // strongest group.
    let strength = |a: &GroupAggregate| a.link.rssi_dbm.unwrap_or(f64::NEG_INFINITY);
    let mut router_g: Option<usize> = None;
    if let Some(zm) = zones
        && let Some(rz) = zm.router_zone.as_ref().and_then(|id| zm.zones.iter().find(|z| &z.id == id))
    {
        let set: BTreeSet<&str> = rz.spot_ids.iter().map(String::as_str).collect();
        router_g = groups
            .iter()
            .enumerate()
            .map(|(gi, g)| (gi, g.idx.iter().filter(|&&i| set.contains(spots[i].id.as_str())).count()))
            .filter(|(_, c)| *c > 0)
            .max_by(|a, b| a.1.cmp(&b.1).then(strength(&aggs[a.0]).total_cmp(&strength(&aggs[b.0]))))
            .map(|(gi, _)| gi);
    }
    if router_g.is_none() {
        router_g = (0..groups.len()).max_by(|&a, &b| strength(&aggs[a]).total_cmp(&strength(&aggs[b])).then(b.cmp(&a)));
    }
    let router_name = router_g.map(|g| groups[g].name.clone()).unwrap_or_else(|| "the router's room".into());
    let mut out = vec![];
    for (gi, g) in groups.iter().enumerate() {
        let agg = &aggs[gi];
        let verdict = spot_verdict(&agg.link, cfg);
        let bb = best_band(agg, cfg);
        let mut advice = vec![];
        let mut evidence = vec![];
        // Evidence.
        evidence.push(match (agg.link.rssi_dbm, agg.rssi_range) {
            (Some(r), Some((lo, hi))) if agg.spots > 1 => {
                format!("{} spots; median coverage RSSI (strongest own access point heard) {r:.0} dBm (range {lo:.0} … {hi:.0})", agg.spots)
            }
            (Some(r), _) => format!("{} spot; coverage RSSI {r:.0} dBm", agg.spots),
            _ => format!("{} spot(s); no RSSI", agg.spots),
        });
        if agg.connected < agg.spots {
            evidence.push(format!("not connected at {} of {} spots", agg.spots - agg.connected, agg.spots));
        }
        if let Some(l) = agg.link_rssi {
            evidence.push(format!("connected link RSSI median {l:.0} dBm"));
        }
        let bands: Vec<String> =
            agg.own_bands.values().map(|(b, r, h)| format!("{} {r:.0} dBm (heard at {h}/{})", band_name(*b), agg.spots)).collect();
        if !bands.is_empty() {
            evidence.push(format!("own network by band (median): {}", bands.join("; ")));
        }
        match (agg.link.gw_rtt_ms, agg.link.gw_loss) {
            (Some(r), Some(l)) => evidence.push(format!("gateway RTT median {r:.1} ms, loss {:.0} %", 100.0 * l)),
            (Some(r), None) => evidence.push(format!("gateway RTT median {r:.1} ms")),
            (None, Some(l)) => evidence.push(format!("gateway loss {:.0} %", 100.0 * l)),
            _ => {}
        }
        if let Some(rx) = agg.link.rx_rate_mbps {
            evidence.push(format!("link rate median {rx:.0} Mbit/s"));
        }
        if !agg.bssids.is_empty() {
            evidence.push(format!("connected to {} access point radio(s)", agg.bssids.len()));
        }
        // Advice.
        let is_router = router_g == Some(gi);
        if matches!(verdict, CoverageVerdict::Weak | CoverageVerdict::Dead) {
            if verdict == CoverageVerdict::Dead {
                advice.push("No usable connection here: devices will drop out or fail to connect".into());
            }
            if is_router {
                advice
                    .push("Weak even in the router's area: check where the router sits (cabinet, floor, behind a TV) and nearby interference".into());
            } else {
                // Strongest direction: the most similar group (fingerprint) with a clearly better signal.
                let me = strength(agg);
                let dir = (0..groups.len())
                    .filter(|&o| o != gi && strength(&aggs[o]) >= me + 6.0)
                    .map(|o| (o, fingerprint_distance(&gfps[gi], &gfps[o], &zcfg)))
                    .min_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)))
                    .map(|(o, _)| o);
                match dir {
                    Some(o) if Some(o) != router_g => advice.push(format!(
                        "{}: consider moving the router towards {} or adding a mesh node between {} and here",
                        if verdict == CoverageVerdict::Dead { "Dead" } else { "Weak" },
                        groups[o].name,
                        router_name
                    )),
                    _ => advice.push(format!(
                        "{}: consider moving the router closer to here or adding a mesh node between {} and here",
                        if verdict == CoverageVerdict::Dead { "Dead" } else { "Weak" },
                        router_name
                    )),
                }
            }
        }
        let b24 = agg.own_bands.get(&band_rank(WifiBand::Ghz2_4)).map(|x| x.1);
        let b5 = agg.own_bands.get(&band_rank(WifiBand::Ghz5)).map(|x| x.1);
        if let Some(r24) = b24
            && r24 >= cfg.usable_dbm
            && b5.is_none_or(|r5| r5 < cfg.usable_dbm)
            && verdict != CoverageVerdict::Dead
        {
            advice.push("5 GHz fades here but 2.4 GHz still reaches: fine for browsing, slower for video".into());
        }
        if agg.roamed || agg.bssids.len() > 1 {
            advice.push("Laptop roamed between access points here: this is the edge between two access points' areas".into());
        }
        if let (Some(best), Some(link)) = (agg.best_heard, agg.link_rssi)
            && agg.connected * 2 > agg.spots
            && best >= link + 8.0
        {
            advice.push(format!(
                "The laptop stayed on a weaker access point here ({:.0} dB below the strongest one heard): devices that roam better will do better",
                best - link
            ));
        }
        if agg.link.gw_rtt_ms.is_some_and(|r| r > cfg.rtt_slow_ms) {
            advice.push("Replies from the router are slow here: video calls may stutter".into());
        }
        if agg.link.gw_loss.is_some_and(|l| l > cfg.loss_weak && l < LOSS_DEAD) {
            advice.push("Some pings to the router were lost: expect drop-outs".into());
        }
        if let Some((lo, hi)) = agg.rssi_range
            && hi - lo >= 15.0
            && agg.spots >= 2
        {
            advice.push(format!("Signal varies a lot inside this room ({:.0} dB between spots): some corners are much weaker", hi - lo));
        }
        if advice.is_empty() {
            advice.push(match verdict {
                CoverageVerdict::Good => "Strong signal: fine for video calls, streaming and large downloads".into(),
                CoverageVerdict::Usable => "Works for browsing and calls; large downloads and 4K video may be slower".into(),
                _ => format!("Coverage looks {}", verdict_word(verdict)),
            });
        }
        // Walls: from the zone holding most of this group's spots.
        let walls_estimate = zones.and_then(|zm| {
            let counts = zm.zones.iter().map(|z| (z, g.idx.iter().filter(|&&i| z.spot_ids.contains(&spots[i].id)).count()));
            counts.filter(|(_, c)| *c > 0).max_by(|a, b| a.1.cmp(&b.1).then(b.0.id.cmp(&a.0.id))).and_then(|(z, _)| z.walls_estimate)
        });
        if let Some(w) = walls_estimate {
            evidence.push(format!("≈ {w} wall(s) between here and the router (rough, path-loss model)"));
        }
        out.push(RoomVerdict {
            room: g.name.clone(),
            spots: agg.spots,
            verdict,
            rssi_dbm: agg.link.rssi_dbm.map(r2),
            rx_rate_mbps: agg.link.rx_rate_mbps.map(r2),
            gw_rtt_ms: agg.link.gw_rtt_ms.map(r2),
            gw_loss: agg.link.gw_loss.map(|x| (x * 1e4).round() / 1e4),
            best_band: bb.map(|b| b.0),
            walls_estimate,
            advice,
            epistemic: Epistemic::Inferred,
            evidence,
        });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Fingerprints and clustering
// ---------------------------------------------------------------------------------------------

/// A spot's fingerprint: key → median RSSI over the BSSes it heard (own and anonymised foreign).
pub fn fingerprint(s: &SurveySpot) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    for h in s.heard.iter().filter(|h| h.seen > 0 && h.rssi_dbm.is_finite()) {
        let e = m.entry(h.key.clone()).or_insert(f64::NEG_INFINITY);
        if h.rssi_dbm > *e {
            *e = h.rssi_dbm;
        }
    }
    m
}

/// Keys a spot heard in fewer than half of its scans (every reading of the key): BSSes flickering at the
/// detection floor.
pub fn unreliable_keys(s: &SurveySpot) -> BTreeSet<String> {
    let mut reliable = BTreeSet::new();
    let mut all = BTreeSet::new();
    for h in s.heard.iter().filter(|h| h.seen > 0 && h.rssi_dbm.is_finite()) {
        all.insert(h.key.clone());
        if h.scans == 0 || 2 * h.seen >= h.scans {
            reliable.insert(h.key.clone());
        }
    }
    all.difference(&reliable).cloned().collect()
}

/// RMS dB difference over keys heard by at least one of the two (missing = `missing_dbm`, per-key difference
/// clipped at `clip_db`); [`FAR_DB`] when fewer than `min_common` keys are heard by both.
///
/// A key heard by only one spot, below `one_sided_floor_dbm` there, is left out: near the detection floor a
/// BSS comes and goes from scan to scan, so its absence at the other spot says nothing about distance. (Two
/// spots at the same desk can differ by ten such BSSes, which at `missing_dbm` alone split them into zones.)
pub fn fingerprint_distance(a: &BTreeMap<String, f64>, b: &BTreeMap<String, f64>, cfg: &ZoneConfig) -> f64 {
    fingerprint_distance_rel(a, b, &BTreeSet::new(), &BTreeSet::new(), cfg)
}

/// [`fingerprint_distance`], also leaving out a key heard by one spot only when that spot heard it in fewer
/// than half its scans (`unreliable_a` / `unreliable_b`, from [`unreliable_keys`]).
pub fn fingerprint_distance_rel(
    a: &BTreeMap<String, f64>,
    b: &BTreeMap<String, f64>,
    unreliable_a: &BTreeSet<String>,
    unreliable_b: &BTreeSet<String>,
    cfg: &ZoneConfig,
) -> f64 {
    let common = a.keys().filter(|k| b.contains_key(*k)).count();
    if common < cfg.min_common.max(1) {
        return FAR_DB;
    }
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let (mut sum, mut n) = (0.0, 0usize);
    for k in &keys {
        let (x, y) = match (a.get(*k).copied(), b.get(*k).copied()) {
            (Some(x), Some(y)) => (x, y),
            (Some(v), None) if v < cfg.one_sided_floor_dbm || unreliable_a.contains(*k) => continue,
            (None, Some(v)) if v < cfg.one_sided_floor_dbm || unreliable_b.contains(*k) => continue,
            (x, y) => (x.unwrap_or(cfg.missing_dbm), y.unwrap_or(cfg.missing_dbm)),
        };
        let d = (x.max(cfg.missing_dbm) - y.max(cfg.missing_dbm)).abs().min(cfg.clip_db);
        sum += d * d;
        n += 1;
    }
    (sum / n.max(1) as f64).sqrt().min(FAR_DB)
}

/// Centroid fingerprint of a group: per key, the median over the group (missing = `missing_dbm`); keys whose
/// median is at the floor are dropped.
pub fn centroid(fps: &[BTreeMap<String, f64>], missing_dbm: f64) -> BTreeMap<String, f64> {
    let keys: BTreeSet<&String> = fps.iter().flat_map(|f| f.keys()).collect();
    let mut out = BTreeMap::new();
    for k in keys {
        let v: Vec<f64> = fps.iter().map(|f| f.get(k).copied().unwrap_or(missing_dbm)).collect();
        if let Some(m) = median(&v)
            && m > missing_dbm + 1e-9
        {
            out.insert(k.clone(), m);
        }
    }
    out
}

/// One agglomerative merge: clusters `a` and `b` (indices into the running cluster list) at `height`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Merge {
    pub a: usize,
    pub b: usize,
    pub height: f64,
}

/// Average-linkage (UPGMA) agglomerative clustering on a full distance matrix. Returns the merges in order;
/// cluster ids are the item indices, and a merged cluster keeps the smaller id. Ties break by lowest ids.
pub fn upgma(d: &[Vec<f64>]) -> Vec<Merge> {
    let n = d.len();
    let mut c: Vec<Vec<f64>> = d.to_vec();
    let mut size = vec![1usize; n];
    let mut active: Vec<bool> = vec![true; n];
    let mut merges = vec![];
    for _ in 1..n {
        let mut best = (usize::MAX, usize::MAX, f64::INFINITY);
        for i in 0..n {
            if !active[i] {
                continue;
            }
            for j in (i + 1)..n {
                if active[j] && c[i][j] < best.2 {
                    best = (i, j, c[i][j]);
                }
            }
        }
        let (i, j, h) = best;
        if i == usize::MAX {
            break;
        }
        for k in 0..n {
            if active[k] && k != i && k != j {
                let v = (size[i] as f64 * c[i][k] + size[j] as f64 * c[j][k]) / (size[i] + size[j]) as f64;
                c[i][k] = v;
                c[k][i] = v;
            }
        }
        size[i] += size[j];
        active[j] = false;
        merges.push(Merge { a: i, b: j, height: h });
    }
    merges
}

/// Labels after applying the first `m` merges, renumbered 0.. in order of first item.
pub fn labels_after(n: usize, merges: &[Merge], m: usize) -> Vec<usize> {
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(p: &mut [usize], x: usize) -> usize {
        let mut r = x;
        while p[r] != r {
            r = p[r];
        }
        let mut y = x;
        while p[y] != r {
            let nx = p[y];
            p[y] = r;
            y = nx;
        }
        r
    }
    for mg in merges.iter().take(m) {
        let (ra, rb) = (find(&mut parent, mg.a), find(&mut parent, mg.b));
        if ra != rb {
            parent[rb.max(ra)] = ra.min(rb);
        }
    }
    let mut map: BTreeMap<usize, usize> = BTreeMap::new();
    (0..n)
        .map(|i| {
            let r = find(&mut parent, i);
            let next = map.len();
            *map.entry(r).or_insert(next)
        })
        .collect()
}

/// Mean silhouette of a labelling (singletons score 0); 0 when there is one cluster or none.
pub fn silhouette(d: &[Vec<f64>], labels: &[usize]) -> f64 {
    let n = labels.len();
    let k = labels.iter().copied().max().map_or(0, |m| m + 1);
    if n < 2 || k < 2 {
        return 0.0;
    }
    let mut sizes = vec![0usize; k];
    for &l in labels {
        sizes[l] += 1;
    }
    let mut total = 0.0;
    for i in 0..n {
        if sizes[labels[i]] <= 1 {
            continue;
        }
        let mut sums = vec![0.0; k];
        for j in 0..n {
            if j != i {
                sums[labels[j]] += d[i][j];
            }
        }
        let a = sums[labels[i]] / (sizes[labels[i]] - 1) as f64;
        let b = (0..k).filter(|&c| c != labels[i] && sizes[c] > 0).map(|c| sums[c] / sizes[c] as f64).fold(f64::INFINITY, f64::min);
        let s = if a.max(b) > 0.0 { (b - a) / a.max(b) } else { 0.0 };
        total += s;
    }
    total / n as f64
}

/// Result of cutting the dendrogram.
#[derive(Debug, Clone, PartialEq)]
pub struct Cut {
    pub labels: Vec<usize>,
    /// The threshold used (dB RMS): merges at or below it were taken.
    pub threshold_db: f64,
    pub silhouette: f64,
    /// True when chosen automatically.
    pub auto: bool,
}

/// Cut the dendrogram: at the fixed `merge_threshold_db`, or at [`auto_threshold`] (see the module docs).
pub fn cut(d: &[Vec<f64>], cfg: &ZoneConfig) -> Cut {
    let n = d.len();
    let merges = upgma(d);
    if let Some(t) = cfg.merge_threshold_db {
        let m = merges.iter().take_while(|mg| mg.height <= t).count();
        let labels = labels_after(n, &merges, m);
        return Cut { silhouette: silhouette(d, &labels), labels, threshold_db: t, auto: false };
    }
    let t = auto_threshold(d, cfg);
    let m = merges.iter().take_while(|mg| mg.height <= t).count();
    let labels = labels_after(n, &merges, m);
    Cut { silhouette: silhouette(d, &labels), labels, threshold_db: t, auto: true }
}

/// Automatic merge threshold: `nn_factor` × the median nearest-neighbour distance (a spot's nearest neighbour
/// is almost always in its own room, so this measures within-room spread from the data itself), clamped to
/// [`min_threshold_db`, `max_threshold_db`].
pub fn auto_threshold(d: &[Vec<f64>], cfg: &ZoneConfig) -> f64 {
    let n = d.len();
    let nn: Vec<f64> = (0..n).filter_map(|i| (0..n).filter(|&j| j != i).map(|j| d[i][j]).min_by(f64::total_cmp)).collect();
    let base = median(&nn).unwrap_or(cfg.min_threshold_db);
    (cfg.nn_factor * base + cfg.nn_offset_db).clamp(cfg.min_threshold_db, cfg.max_threshold_db.max(cfg.min_threshold_db))
}

// ---------------------------------------------------------------------------------------------
// Layout: classical MDS + SMACOF
// ---------------------------------------------------------------------------------------------

/// Eigen-decomposition of a symmetric matrix by cyclic Jacobi rotations: (eigenvalues, eigenvectors as
/// columns), sorted by decreasing eigenvalue.
pub fn jacobi_eigen(a: &[Vec<f64>]) -> (Vec<f64>, Vec<Vec<f64>>) {
    let n = a.len();
    let mut m: Vec<Vec<f64>> = a.to_vec();
    let mut v: Vec<Vec<f64>> = (0..n).map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect()).collect();
    for _sweep in 0..100 {
        let off: f64 = (0..n).flat_map(|i| (0..n).filter(move |&j| j != i).map(move |j| (i, j))).map(|(i, j)| m[i][j] * m[i][j]).sum();
        if off < 1e-20 {
            break;
        }
        for p in 0..n {
            for q in (p + 1)..n {
                if m[p][q].abs() < 1e-300 {
                    continue;
                }
                let theta = (m[q][q] - m[p][p]) / (2.0 * m[p][q]);
                let t = theta.signum() / (theta.abs() + (theta * theta + 1.0).sqrt());
                let t = if theta == 0.0 { 1.0 } else { t };
                let c = 1.0 / (t * t + 1.0).sqrt();
                let s = t * c;
                for row in m.iter_mut() {
                    let (mkp, mkq) = (row[p], row[q]);
                    row[p] = c * mkp - s * mkq;
                    row[q] = s * mkp + c * mkq;
                }
                for k in 0..n {
                    let (mpk, mqk) = (m[p][k], m[q][k]);
                    m[p][k] = c * mpk - s * mqk;
                    m[q][k] = s * mpk + c * mqk;
                }
                for row in v.iter_mut() {
                    let (vkp, vkq) = (row[p], row[q]);
                    row[p] = c * vkp - s * vkq;
                    row[q] = s * vkp + c * vkq;
                }
            }
        }
    }
    let mut idx: Vec<usize> = (0..n).collect();
    idx.sort_by(|&x, &y| m[y][y].total_cmp(&m[x][x]).then(x.cmp(&y)));
    let vals = idx.iter().map(|&i| m[i][i]).collect();
    let vecs = (0..n).map(|r| idx.iter().map(|&i| v[r][i]).collect()).collect();
    (vals, vecs)
}

/// Classical (Torgerson) MDS to 2D.
pub fn classical_mds(d: &[Vec<f64>]) -> Vec<[f64; 2]> {
    let n = d.len();
    if n == 0 {
        return vec![];
    }
    if n == 1 {
        return vec![[0.0, 0.0]];
    }
    let d2: Vec<Vec<f64>> = d.iter().map(|r| r.iter().map(|x| x * x).collect()).collect();
    let rm: Vec<f64> = d2.iter().map(|r| r.iter().sum::<f64>() / n as f64).collect();
    let gm = rm.iter().sum::<f64>() / n as f64;
    let b: Vec<Vec<f64>> = (0..n).map(|i| (0..n).map(|j| -0.5 * (d2[i][j] - rm[i] - rm[j] + gm)).collect()).collect();
    let (vals, vecs) = jacobi_eigen(&b);
    (0..n)
        .map(|i| {
            let c = |k: usize| if k < n { vecs[i][k] * vals[k].max(0.0).sqrt() } else { 0.0 };
            // Deterministic sign: make each axis' largest-magnitude coordinate positive.
            [c(0), c(1)]
        })
        .collect::<Vec<_>>()
}

fn dist2(a: [f64; 2], b: [f64; 2]) -> f64 {
    ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2)).sqrt()
}

/// Normalised stress-1: √(Σ (‖xᵢ−xⱼ‖ − δᵢⱼ)² / Σ δᵢⱼ²).
pub fn stress(d: &[Vec<f64>], x: &[[f64; 2]]) -> f64 {
    let n = d.len();
    let (mut num, mut den) = (0.0, 0.0);
    for i in 0..n {
        for j in (i + 1)..n {
            num += (dist2(x[i], x[j]) - d[i][j]).powi(2);
            den += d[i][j] * d[i][j];
        }
    }
    if den > 0.0 { (num / den).sqrt() } else { 0.0 }
}

/// SMACOF stress majorisation (unweighted Guttman transform) from `init`.
pub fn smacof(d: &[Vec<f64>], init: &[[f64; 2]], iterations: usize) -> Vec<[f64; 2]> {
    let n = d.len();
    let mut x = init.to_vec();
    if n < 3 {
        return x;
    }
    let mut last = stress(d, &x);
    for _ in 0..iterations {
        let mut nx = vec![[0.0, 0.0]; n];
        for i in 0..n {
            for j in 0..n {
                if i == j {
                    continue;
                }
                let dij = dist2(x[i], x[j]);
                let bij = if dij > 1e-12 { d[i][j] / dij } else { 0.0 };
                nx[i][0] += bij * (x[i][0] - x[j][0]);
                nx[i][1] += bij * (x[i][1] - x[j][1]);
            }
            nx[i][0] /= n as f64;
            nx[i][1] /= n as f64;
        }
        // Guttman transform as above computes (1/n) B(X) X for centred X.
        let s = stress(d, &nx);
        x = nx;
        if (last - s).abs() < 1e-9 {
            break;
        }
        last = s;
    }
    x
}

/// 2D layout of a distance matrix: classical MDS, then SMACOF; centred. Returns positions and stress-1.
pub fn layout(d: &[Vec<f64>]) -> (Vec<[f64; 2]>, f64) {
    let n = d.len();
    match n {
        0 => (vec![], 0.0),
        1 => (vec![[0.0, 0.0]], 0.0),
        2 => (vec![[-0.5 * d[0][1], 0.0], [0.5 * d[0][1], 0.0]], 0.0),
        _ => {
            let init = classical_mds(d);
            let s0 = stress(d, &init);
            let refined = smacof(d, &init, 300);
            let s1 = stress(d, &refined);
            let mut x = if s1 <= s0 { refined } else { init };
            let cx = x.iter().map(|p| p[0]).sum::<f64>() / n as f64;
            let cy = x.iter().map(|p| p[1]).sum::<f64>() / n as f64;
            for p in &mut x {
                p[0] -= cx;
                p[1] -= cy;
            }
            let s = stress(d, &x);
            (x, s)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Zone map
// ---------------------------------------------------------------------------------------------

/// Pairwise fingerprint distance matrix over spots.
pub fn distance_matrix(fps: &[BTreeMap<String, f64>], cfg: &ZoneConfig) -> Vec<Vec<f64>> {
    let n = fps.len();
    let mut d = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let v = fingerprint_distance(&fps[i], &fps[j], cfg);
            d[i][j] = v;
            d[j][i] = v;
        }
    }
    d
}

/// Pairwise spot distance matrix ([`fingerprint_distance_rel`]: keys a spot heard in under half its scans and
/// nobody else heard are ignored).
pub fn spot_distance_matrix(spots: &[SurveySpot], cfg: &ZoneConfig) -> Vec<Vec<f64>> {
    let fps: Vec<BTreeMap<String, f64>> = spots.iter().map(fingerprint).collect();
    let unrel: Vec<BTreeSet<String>> = spots.iter().map(unreliable_keys).collect();
    let n = fps.len();
    let mut d = vec![vec![0.0; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let v = fingerprint_distance_rel(&fps[i], &fps[j], &unrel[i], &unrel[j], cfg);
            d[i][j] = v;
            d[j][i] = v;
        }
    }
    d
}

fn majority_label(spots: &[&SurveySpot]) -> (Option<String>, BTreeMap<String, u32>) {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for s in spots {
        if let Some(l) = label_of(s) {
            *counts.entry(l.to_string()).or_insert(0) += 1;
        }
    }
    let label = counts.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(k, _)| k.clone());
    (label, counts)
}

fn positions_centre(spots: &[&SurveySpot]) -> Option<[f64; 2]> {
    let placed: Vec<[f64; 2]> = spots.iter().filter_map(|s| Some([s.x?, s.y?])).collect();
    if placed.is_empty() || placed.len() * 2 < spots.len() {
        return None;
    }
    let n = placed.len() as f64;
    Some([placed.iter().map(|p| p[0]).sum::<f64>() / n, placed.iter().map(|p| p[1]).sum::<f64>() / n])
}

/// Inferred zone map from the spots' fingerprints (own and anonymised foreign BSSes):
/// - clustering into zones;
/// - a 2D layout by classical MDS or stress majorisation on zone distances;
/// - the zone closest to the router;
/// - wall estimates from the extra loss beyond the distance model.
///
/// Needs ≥ 3 spots; returns `None` otherwise.
pub fn zone_map(spots: &[SurveySpot], cfg: &ZoneConfig) -> Option<ZoneMap> {
    if spots.len() < 3 {
        return None;
    }
    let fps: Vec<BTreeMap<String, f64>> = spots.iter().map(fingerprint).collect();
    let d = spot_distance_matrix(spots, cfg);
    let c = cut(&d, cfg);
    let k = c.labels.iter().copied().max().map_or(0, |m| m + 1);
    let members: Vec<Vec<usize>> = (0..k).map(|z| (0..spots.len()).filter(|&i| c.labels[i] == z).collect()).collect();
    let zfps: Vec<BTreeMap<String, f64>> =
        members.iter().map(|m| centroid(&m.iter().map(|&i| fps[i].clone()).collect::<Vec<_>>(), cfg.missing_dbm)).collect();
    let mut zd = vec![vec![0.0; k]; k];
    for a in 0..k {
        for b in (a + 1)..k {
            // Zone distance: centroid fingerprints; fall back to the mean spot distance if centroids lost keys.
            let mut v = fingerprint_distance(&zfps[a], &zfps[b], cfg);
            if v >= FAR_DB {
                let mut s = 0.0;
                for &i in &members[a] {
                    for &j in &members[b] {
                        s += d[i][j];
                    }
                }
                v = s / (members[a].len() * members[b].len()) as f64;
            }
            zd[a][b] = v;
            zd[b][a] = v;
        }
    }
    let (mut pos, st) = layout(&zd);
    let zspots: Vec<Vec<&SurveySpot>> = members.iter().map(|m| m.iter().map(|&i| &spots[i]).collect()).collect();
    let zrssi: Vec<Option<f64>> = zspots.iter().map(|ss| median(&ss.iter().filter_map(|s| spot_own_rssi(s)).collect::<Vec<_>>())).collect();
    let labels: Vec<(Option<String>, BTreeMap<String, u32>)> = zspots.iter().map(|ss| majority_label(ss)).collect();
    // Router zone: the owner's hint if a zone carries that label, else the strongest own RSSI.
    let hinted = cfg.router_hint.as_deref().map(str::trim).filter(|h| !h.is_empty()).and_then(|h| {
        (0..k)
            .filter_map(|z| labels[z].1.iter().find(|(l, _)| l.eq_ignore_ascii_case(h)).map(|(_, c)| (z, *c)))
            .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
            .map(|(z, _)| z)
    });
    let strongest =
        (0..k).filter(|&z| zrssi[z].is_some()).max_by(|&a, &b| zrssi[a].unwrap_or(-200.0).total_cmp(&zrssi[b].unwrap_or(-200.0)).then(b.cmp(&a)));
    let router = hinted.or(strongest);
    // Deterministic orientation: router zone at x ≤ 0, y ≤ 0.
    if let Some(r) = router {
        if pos[r][0] > 1e-9 {
            pos.iter_mut().for_each(|p| p[0] = -p[0]);
        }
        if pos[r][1] > 1e-9 {
            pos.iter_mut().for_each(|p| p[1] = -p[1]);
        }
    }
    // Metric distances between zones (m): from grid positions if available, else scaled layout.
    let unit = cfg.unit_m.unwrap_or(1.0).max(1e-6);
    let centres: Vec<Option<[f64; 2]>> = zspots.iter().map(|ss| positions_centre(ss)).collect();
    let nn: Vec<f64> = (0..k).filter_map(|a| (0..k).filter(|&b| b != a).map(|b| dist2(pos[a], pos[b])).min_by(f64::total_cmp)).collect();
    let scale = median(&nn).filter(|m| *m > 1e-9).map_or(1.0, |m| cfg.room_pitch_m / m);
    let metres = |a: usize, b: usize| -> f64 {
        match (centres[a], centres[b]) {
            (Some(pa), Some(pb)) => dist2(pa, pb) * unit,
            _ => dist2(pos[a], pos[b]) * scale,
        }
    };
    // Own keys and their bands.
    let mut own_band: BTreeMap<String, WifiBand> = BTreeMap::new();
    for s in spots {
        for h in s.heard.iter().filter(|h| h.own) {
            own_band.entry(h.key.clone()).or_insert(h.band);
        }
    }
    let val = |z: usize, key: &str| zfps[z].get(key).copied();
    // Source zone per own key: where it is strongest.
    let src: BTreeMap<&String, usize> = own_band
        .keys()
        .filter_map(|key| {
            (0..k).filter_map(|z| val(z, key).map(|v| (z, v))).max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0))).map(|(z, _)| (key, z))
        })
        .collect();
    let n_pl = cfg.path_loss_exponent;
    let refm = cfg.router_ref_m.max(0.1);
    let model = |dm: f64| 10.0 * n_pl * ((dm * dm + refm * refm).sqrt() / refm).log10();
    let mut walls: Vec<Option<f64>> = vec![None; k];
    if let Some(r) = router {
        let rkeys: Vec<&String> = src.iter().filter(|(_, z)| **z == r).map(|(key, _)| *key).collect();
        for z in 0..k {
            if z == r {
                walls[z] = Some(0.0);
                continue;
            }
            // Router BSSes heard in the zone, 2.4 GHz preferred (it carries further, so fewer floor-clipped
            // readings); if none was heard, all of them at `missing_dbm` (a lower bound).
            let heard: Vec<&String> = rkeys.iter().filter(|key| val(z, key).is_some()).copied().collect();
            let heard24: Vec<&String> = heard.iter().filter(|key| own_band[**key] == WifiBand::Ghz2_4).copied().collect();
            let use_keys: Vec<&String> = if !heard24.is_empty() {
                heard24
            } else if heard.is_empty() {
                rkeys.clone()
            } else {
                heard
            };
            let est: Vec<f64> = use_keys
                .iter()
                .filter_map(|key| {
                    let rr = val(r, key)?;
                    let rz = val(z, key).unwrap_or(cfg.missing_dbm);
                    Some((rr - rz - model(metres(r, z))) / wall_db(cfg, own_band[*key]))
                })
                .collect();
            walls[z] = match est.is_empty() {
                false => Some(round_to((est.iter().sum::<f64>() / est.len() as f64).max(0.0), 0.5)),
                // No router BSS keys at all: fall back on the zones' own RSSI.
                true => match (zrssi[r], zrssi[z]) {
                    (Some(a), Some(b)) => Some(round_to(((a - b - model(metres(r, z))) / cfg.wall_db_24).max(0.0), 0.5)),
                    _ => None,
                },
            };
        }
    }
    // Links: each zone's minimum-spanning-tree edges plus its two nearest neighbours (by fingerprint distance).
    let mut link_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    if k >= 2 {
        let mut in_tree = vec![false; k];
        in_tree[0] = true;
        for _ in 1..k {
            let mut best = (usize::MAX, usize::MAX, f64::INFINITY);
            for a in (0..k).filter(|&a| in_tree[a]) {
                for b in (0..k).filter(|&b| !in_tree[b]) {
                    if zd[a][b] < best.2 {
                        best = (a, b, zd[a][b]);
                    }
                }
            }
            if best.0 == usize::MAX {
                break;
            }
            in_tree[best.1] = true;
            link_pairs.insert((best.0.min(best.1), best.0.max(best.1)));
        }
        for (a, row) in zd.iter().enumerate() {
            let mut o: Vec<usize> = (0..k).filter(|&b| b != a).collect();
            o.sort_by(|&x, &y| row[x].total_cmp(&row[y]).then(x.cmp(&y)));
            for &b in o.iter().take(2) {
                link_pairs.insert((a.min(b), a.max(b)));
            }
        }
    }
    let links: Vec<ZoneLink> = link_pairs
        .iter()
        .map(|&(a, b)| {
            // Per own key with its source clearly on one side of the pair: the drop from the near zone to the far
            // zone beyond the distance model; median over such keys.
            let dab = metres(a, b);
            let est: Vec<f64> = src
                .iter()
                .filter_map(|(key, &s)| {
                    let (da, db) = (metres(s, a), metres(s, b));
                    if (da - db).abs() < 0.5 * dab {
                        return None;
                    }
                    let (near, far, dn, df) = if da <= db { (a, b, da, db) } else { (b, a, db, da) };
                    let vn = val(near, key)?;
                    let vf = val(far, key).unwrap_or(cfg.missing_dbm);
                    Some((vn - vf - (model(df) - model(dn))) / wall_db(cfg, own_band[*key]))
                })
                .collect();
            ZoneLink {
                a: format!("zone:{}", a + 1),
                b: format!("zone:{}", b + 1),
                distance: r2(zd[a][b]),
                walls_estimate: median(&est).map(|w| round_to(w.max(0.0), 0.5)),
            }
        })
        .collect();
    let vcfg = VerdictConfig::default();
    let zones: Vec<Zone> = (0..k)
        .map(|z| {
            let agg = aggregate(&zspots[z], cfg.missing_dbm);
            Zone {
                id: format!("zone:{}", z + 1),
                label: labels[z].0.clone(),
                spot_ids: zspots[z].iter().map(|s| s.id.clone()).collect(),
                x: r2(pos[z][0]),
                y: r2(pos[z][1]),
                verdict: spot_verdict(&agg.link, &vcfg),
                rssi_dbm: zrssi[z].map(r2),
                walls_estimate: walls[z],
                labels: labels[z].1.clone(),
                epistemic: Epistemic::Inferred,
            }
        })
        .collect();
    let mut notes = vec![
        "Relative layout, not a floor plan: positions come from Wi-Fi fingerprint similarity, so only nearness and rough direction mean anything."
            .to_string(),
        "Neighbours' networks are used only as anonymous signal landmarks; they are never identified or shown.".to_string(),
        format!(
            "{} zone(s) from {} spots; zones split at {:.1} dB RMS fingerprint difference ({}; silhouette {:.2}).",
            k,
            spots.len(),
            c.threshold_db,
            if c.auto { "chosen automatically" } else { "fixed" },
            c.silhouette
        ),
        "Wall counts are rough (path-loss model, ±1 wall): a brick wall counts as about two, a floor as three to five.".to_string(),
    ];
    for z in &zones {
        if z.labels.len() >= 2 {
            let mut names: Vec<(&String, &u32)> = z.labels.iter().collect();
            names.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            let total: u32 = z.labels.values().sum();
            let main = *names[0].1;
            if names.len() >= 2 && *names[1].1 >= 2.max(total / 4) {
                notes.push(format!(
                    "{} looks like one open space ({}): no wall between them, or very similar signal.",
                    names.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(" + "),
                    z.id
                ));
            } else if main < total {
                notes.push(format!(
                    "{}: mostly {} ({} of {} spots); the other label(s) may be a mislabel or a doorway spot.",
                    z.id, names[0].0, main, total
                ));
            }
        }
    }
    let mut label_zones: BTreeMap<&String, Vec<&str>> = BTreeMap::new();
    for z in &zones {
        for (l, cnt) in &z.labels {
            if *cnt >= 2 {
                label_zones.entry(l).or_default().push(z.id.as_str());
            }
        }
    }
    for (l, zs) in label_zones {
        if zs.len() >= 2 {
            notes.push(format!("{l} spans {} zones ({}): a large or L-shaped room, or a wall or door inside it.", zs.len(), zs.join(", ")));
        }
    }
    if hinted.is_some() {
        notes.push("Router zone taken from where you said the router is.".into());
    } else if router.is_some() {
        notes.push("Router zone = strongest own-network signal (with a mesh node, it may be the node instead).".into());
    }
    Some(ZoneMap {
        zones,
        links,
        router_zone: router.map(|r| format!("zone:{}", r + 1)),
        stress: if k >= 3 { Some((st * 1e4).round() / 1e4) } else { None },
        epistemic: Epistemic::Inferred,
        notes,
    })
}

// ---------------------------------------------------------------------------------------------
// Heatmap
// ---------------------------------------------------------------------------------------------

fn room_at(rooms: &[SketchRoom], x: f64, y: f64) -> Option<&str> {
    rooms.iter().find(|r| x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h).map(|r| r.name.as_str())
}

/// Inverse-distance-weighted own-network RSSI on the survey grid (spots with x and y only).
/// Returns `None` when fewer than 3 placed spots exist.
pub fn heatmap(survey: &WalkSurvey, spots: &[SurveySpot], cell: f64) -> Option<Heatmap> {
    let pts: Vec<(f64, f64, f64)> =
        spots.iter().filter_map(|s| Some((s.x?, s.y?, spot_own_rssi(s)?))).filter(|p| p.0.is_finite() && p.1.is_finite()).collect();
    if pts.len() < 3 {
        return None;
    }
    let cell = if cell.is_finite() && cell > 0.0 { cell } else { HEATMAP_CELL };
    let gw = survey.grid_w.filter(|v| *v > 0.0).unwrap_or(20.0);
    let gh = survey.grid_h.filter(|v| *v > 0.0).unwrap_or(15.0);
    let cols = ((gw / cell).ceil() as u32).clamp(1, 400);
    let rows = ((gh / cell).ceil() as u32).clamp(1, 400);
    let radius = match survey.unit_m.filter(|u| *u > 0.0) {
        Some(u) => HEATMAP_RADIUS_M / u,
        None => HEATMAP_RADIUS_M,
    };
    let rooms = &survey.rooms;
    let pt_room: Vec<Option<&str>> = pts.iter().map(|p| room_at(rooms, p.0, p.1)).collect();
    let rooms_with_spots: BTreeSet<&str> = pt_room.iter().flatten().copied().collect();
    let mut out = Vec::with_capacity((cols * rows) as usize);
    for r in 0..rows {
        for c in 0..cols {
            let (cx, cy) = ((f64::from(c) + 0.5) * cell, (f64::from(r) + 0.5) * cell);
            let croom = room_at(rooms, cx, cy).filter(|n| rooms_with_spots.contains(n));
            let mut near = false;
            let (mut ws, mut vs) = (0.0, 0.0);
            let mut exact = None;
            for (i, p) in pts.iter().enumerate() {
                let dd = ((p.0 - cx).powi(2) + (p.1 - cy).powi(2)).sqrt();
                if dd <= radius {
                    near = true;
                }
                if dd < 1e-9 {
                    exact = Some(p.2);
                    break;
                }
                let mut w = 1.0 / (dd * dd);
                if let Some(cr) = croom
                    && pt_room[i] != Some(cr)
                {
                    w *= CROSS_ROOM_WEIGHT;
                }
                ws += w;
                vs += w * p.2;
            }
            out.push(match exact {
                Some(v) => Some(r2(v)),
                None if near && ws > 0.0 => Some(r2(vs / ws)),
                None => None,
            });
        }
    }
    let unit = if survey.unit_m.is_some() { " m" } else { " grid units" };
    Some(Heatmap {
        cols,
        rows,
        cell,
        rssi_dbm: out,
        method: format!(
            "idw p=2, radius {radius:.1}{unit}{}",
            if rooms.is_empty() { String::new() } else { format!("; spots in other sketched rooms weighted ×{CROSS_ROOM_WEIGHT}") }
        ),
        epistemic: Epistemic::Inferred,
    })
}

// ---------------------------------------------------------------------------------------------
// Full analysis
// ---------------------------------------------------------------------------------------------

/// The full analysis: zones (≥ 3 spots), room verdicts, heatmap (grid mode), summary lines and notes.
pub fn analyse(survey: &WalkSurvey, spots: &[SurveySpot]) -> SurveyAnalysis {
    // Unlabelled placed spots take the name of the sketched room they fall in.
    let labelled: Vec<SurveySpot> = spots
        .iter()
        .map(|s| {
            let mut s = s.clone();
            if label_of(&s).is_none()
                && let (Some(x), Some(y)) = (s.x, s.y)
                && let Some(n) = room_at(&survey.rooms, x, y)
            {
                s.room = Some(n.to_string());
            }
            s
        })
        .collect();
    let zcfg = ZoneConfig { router_hint: survey.router_room.clone(), unit_m: survey.unit_m, ..ZoneConfig::default() };
    let vcfg = VerdictConfig::default();
    let zones = zone_map(&labelled, &zcfg);
    let rooms = room_verdicts(&labelled, zones.as_ref(), &vcfg);
    let placed = spots.iter().filter(|s| s.x.is_some() && s.y.is_some()).count();
    let heatmap = if survey.mode == SurveyMode::GridSketch || placed >= 3 { heatmap(survey, spots, HEATMAP_CELL) } else { None };
    let mut summary = vec![];
    let count = |v: CoverageVerdict| rooms.iter().filter(|r| r.verdict == v).count();
    if !rooms.is_empty() {
        let (g, u, w, d) = (count(CoverageVerdict::Good), count(CoverageVerdict::Usable), count(CoverageVerdict::Weak), count(CoverageVerdict::Dead));
        summary.push(format!("{} room(s): {g} good, {u} usable, {w} weak, {d} dead.", rooms.len()));
        let bad: Vec<&str> = rooms.iter().filter(|r| r.verdict >= CoverageVerdict::Weak).map(|r| r.room.as_str()).collect();
        if bad.is_empty() {
            summary.push("Every surveyed room has usable coverage or better.".into());
        } else {
            summary.push(format!("{} of {} rooms weak or dead: {}.", bad.len(), rooms.len(), bad.join(", ")));
        }
    } else {
        summary.push("No spots recorded yet.".into());
    }
    if let Some(zm) = &zones
        && let Some(rz) = zm.router_zone.as_ref().and_then(|id| zm.zones.iter().find(|z| &z.id == id))
    {
        let name = rz.label.clone().unwrap_or_else(|| rz.id.clone());
        summary.push(format!("{name} looks nearest the router (strongest own signal)."));
        if let Some(said) = survey.router_room.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !rz.labels.keys().any(|l| l.eq_ignore_ascii_case(said))
        {
            summary.push(format!("You placed the router in {said}, but the strongest signal is in {name}."));
        }
        if zm.zones.len() >= 3 {
            let r = (rz.x * rz.x + rz.y * rz.y).sqrt();
            let maxr = zm.zones.iter().map(|z| (z.x * z.x + z.y * z.y).sqrt()).fold(0.0, f64::max);
            if maxr > 0.0 && r >= 0.6 * maxr {
                summary.push("The router appears to sit towards one end of the home: far rooms get the weakest signal.".into());
            } else {
                summary.push("The router appears fairly central.".into());
            }
        }
    }
    let mut notes = vec![
        "Readings per spot are Observed; room verdicts, zones, wall counts and the heatmap between spots are Inferred.".to_string(),
        format!(
            "Verdict thresholds: good ≥ {} dBm, usable ≥ {}, weak ≥ {}, else dead; gateway RTT > {} ms demotes one level; loss > {:.0} % caps at weak.",
            vcfg.good_dbm,
            vcfg.usable_dbm,
            vcfg.weak_dbm,
            vcfg.rtt_slow_ms,
            100.0 * vcfg.loss_weak
        ),
    ];
    if zones.is_none() && !spots.is_empty() {
        notes.push("Record at least 3 spots for a zone map.".into());
    }
    if heatmap.is_some() {
        notes.push("Heatmap: inverse-distance weighting between spots (p = 2); cells too far from any spot are left blank.".into());
    }
    SurveyAnalysis { survey: survey.clone(), spots: spots.to_vec(), rooms, zones, heatmap, summary, notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use nc_model::HeardBss;

    fn link(rssi: Option<f64>, rtt: Option<f64>, loss: Option<f64>) -> LinkReading {
        LinkReading {
            connected_bssid: rssi.map(|_| "aa:bb:cc:00:00:01".to_string()),
            band: Some(WifiBand::Ghz5),
            channel: Some(36),
            rssi_dbm: rssi,
            rx_rate_mbps: Some(400.0),
            tx_rate_mbps: Some(300.0),
            gw_rtt_ms: rtt,
            gw_rtt_p90_ms: rtt.map(|r| r * 2.0),
            gw_loss: loss,
            roamed: false,
        }
    }

    fn hb(key: &str, own: bool, band: WifiBand, rssi: f64) -> HeardBss {
        HeardBss { key: key.into(), own, band, channel: if band == WifiBand::Ghz2_4 { 6 } else { 36 }, rssi_dbm: rssi, seen: 4, scans: 4 }
    }

    fn spot(id: &str, room: Option<&str>, xy: Option<(f64, f64)>, l: LinkReading, heard: Vec<HeardBss>) -> SurveySpot {
        SurveySpot {
            id: id.into(),
            survey_id: "s".into(),
            at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            room: room.map(str::to_string),
            x: xy.map(|p| p.0),
            y: xy.map(|p| p.1),
            note: None,
            link: l,
            heard,
            duration_s: 8.0,
            epistemic: Epistemic::Observed,
        }
    }

    fn survey(mode: SurveyMode) -> WalkSurvey {
        WalkSurvey {
            id: "s".into(),
            network_id: "n".into(),
            name: "t".into(),
            mode,
            started_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            finished_at: None,
            grid_w: Some(10.0),
            grid_h: Some(6.0),
            unit_m: Some(1.0),
            rooms: vec![],
            router_room: None,
            router_x: None,
            router_y: None,
        }
    }

    /// Deterministic pseudo-noise in [-1, 1].
    fn jitter(i: usize, k: usize) -> f64 {
        let h = (i as u64 * 2_654_435_761 + k as u64 * 40_503 + 17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((h >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
    }

    /// Three rooms in a row (A has the router), 4 spots each, 8 landmarks with room-specific signatures.
    fn three_rooms() -> Vec<SurveySpot> {
        let rooms = [("Lounge", 0.0), ("Kitchen", 1.0), ("Bedroom", 2.0)];
        let mut out = vec![];
        for (ri, (name, pos)) in rooms.iter().enumerate() {
            for s in 0..4 {
                let i = ri * 4 + s;
                let own24 = -40.0 - 18.0 * pos + 2.0 * jitter(i, 0);
                let own5 = -46.0 - 18.0 * pos + 2.0 * jitter(i, 1);
                let mut heard = vec![hb("aa:bb:cc:00:00:01", true, WifiBand::Ghz2_4, own24), hb("aa:bb:cc:00:00:02", true, WifiBand::Ghz5, own5)];
                for k in 0..8 {
                    // Landmark k sits near room k % 3.
                    let d = (k % 3) as f64 - pos;
                    heard.push(hb(&format!("nb:{k:08x}"), false, WifiBand::Ghz2_4, -55.0 - 12.0 * d.abs() + 2.0 * jitter(i, k + 2)));
                }
                let l = link(Some(own5.max(own24 - 5.0)), Some(3.0), Some(0.0));
                out.push(spot(&format!("s{i}"), Some(name), Some((1.0 + 3.0 * pos + s as f64 * 0.5, 2.0)), l, heard));
            }
        }
        out
    }

    #[test]
    fn survey_verdict_thresholds() {
        let c = VerdictConfig::default();
        assert_eq!(spot_verdict(&link(Some(-55.0), Some(3.0), Some(0.0)), &c), CoverageVerdict::Good);
        assert_eq!(spot_verdict(&link(Some(-60.0), None, None), &c), CoverageVerdict::Good);
        assert_eq!(spot_verdict(&link(Some(-65.0), None, None), &c), CoverageVerdict::Usable);
        assert_eq!(spot_verdict(&link(Some(-75.0), None, None), &c), CoverageVerdict::Weak);
        assert_eq!(spot_verdict(&link(Some(-85.0), None, None), &c), CoverageVerdict::Dead);
        // Disconnected.
        assert_eq!(spot_verdict(&link(None, None, None), &c), CoverageVerdict::Dead);
        // RTT demotes one level.
        assert_eq!(spot_verdict(&link(Some(-55.0), Some(45.0), Some(0.0)), &c), CoverageVerdict::Usable);
        assert_eq!(spot_verdict(&link(Some(-75.0), Some(45.0), Some(0.0)), &c), CoverageVerdict::Dead);
        // Loss caps at weak; total loss is dead.
        assert_eq!(spot_verdict(&link(Some(-50.0), Some(3.0), Some(0.4)), &c), CoverageVerdict::Weak);
        assert_eq!(spot_verdict(&link(Some(-50.0), Some(3.0), Some(1.0)), &c), CoverageVerdict::Dead);
        // Connected without RSSI starts at usable.
        let mut l = link(Some(-50.0), None, None);
        l.rssi_dbm = None;
        assert_eq!(spot_verdict(&l, &c), CoverageVerdict::Usable);
    }

    #[test]
    fn survey_room_grouping_and_advice() {
        let mut spots = three_rooms();
        // An unlabelled spot is grouped by its zone.
        let mut extra = spots[1].clone();
        extra.id = "u1".into();
        extra.room = None;
        spots.push(extra);
        let zm = zone_map(&spots, &ZoneConfig::default()).expect("zones");
        let rv = room_verdicts(&spots, Some(&zm), &VerdictConfig::default());
        let names: Vec<&str> = rv.iter().map(|r| r.room.as_str()).collect();
        assert_eq!(&names[..3], &["Lounge", "Kitchen", "Bedroom"]);
        assert!(names[3].starts_with("zone:"), "{names:?}");
        assert!(rv.iter().all(|r| r.epistemic == Epistemic::Inferred && !r.evidence.is_empty() && !r.advice.is_empty()));
        assert_eq!(rv[0].verdict, CoverageVerdict::Good);
        assert_eq!(rv[0].spots, 4);
        // The far room is weak or dead and gets the mesh advice naming the router's room.
        let far = &rv[2];
        assert!(far.verdict >= CoverageVerdict::Weak, "{far:?}");
        assert!(far.advice.iter().any(|a| a.contains("mesh node between Lounge and here")), "{:?}", far.advice);
        assert!(far.walls_estimate.is_some());
        // Without zones, unlabelled spots form one "unlabelled" group.
        let rv2 = room_verdicts(&spots, None, &VerdictConfig::default());
        assert!(rv2.iter().any(|r| r.room == "unlabelled"));
    }

    #[test]
    fn survey_band_and_roam_advice() {
        let mk = |id: &str, r24: f64, r5: Option<f64>, roamed: bool| {
            let mut heard = vec![hb("aa:bb:cc:00:00:01", true, WifiBand::Ghz2_4, r24)];
            if let Some(r) = r5 {
                heard.push(hb("aa:bb:cc:00:00:02", true, WifiBand::Ghz5, r));
            }
            let mut l = link(Some(r24), Some(4.0), Some(0.0));
            l.band = Some(WifiBand::Ghz2_4);
            l.roamed = roamed;
            spot(id, Some("Study"), None, l, heard)
        };
        let spots = vec![mk("a", -64.0, Some(-79.0), false), mk("b", -66.0, None, true)];
        let rv = room_verdicts(&spots, None, &VerdictConfig::default());
        assert_eq!(rv.len(), 1);
        assert_eq!(rv[0].verdict, CoverageVerdict::Usable);
        assert_eq!(rv[0].best_band, Some(WifiBand::Ghz2_4));
        assert!(rv[0].advice.iter().any(|a| a.starts_with("5 GHz fades here but 2.4 GHz still reaches")), "{:?}", rv[0].advice);
        assert!(rv[0].advice.iter().any(|a| a.starts_with("Laptop roamed")));
        // Majority disconnected → dead.
        let mut d1 = mk("c", -85.0, None, false);
        d1.link = link(None, None, None);
        let mut d2 = d1.clone();
        d2.id = "d".into();
        let rv = room_verdicts(&[d1, d2, mk("e", -70.0, None, false)], None, &VerdictConfig::default());
        assert_eq!(rv[0].verdict, CoverageVerdict::Dead);
    }

    #[test]
    fn survey_clustering_recovers_rooms() {
        let spots = three_rooms();
        let zm = zone_map(&spots, &ZoneConfig::default()).expect("zones");
        assert_eq!(zm.zones.len(), 3, "{:?}", zm.notes);
        for z in &zm.zones {
            assert_eq!(z.labels.len(), 1, "{:?}", z.labels);
            assert_eq!(z.spot_ids.len(), 4);
            assert_eq!(z.epistemic, Epistemic::Inferred);
        }
        assert_eq!(zm.router_zone.as_deref(), Some("zone:1"));
        assert_eq!(zm.zones[0].label.as_deref(), Some("Lounge"));
        assert_eq!(zm.zones[0].walls_estimate, Some(0.0));
        // Walls grow away from the router; the layout puts Kitchen between Lounge and Bedroom.
        let w1 = zm.zones[1].walls_estimate.unwrap();
        let w2 = zm.zones[2].walls_estimate.unwrap();
        assert!(w2 >= w1, "{w1} {w2}");
        let d = |a: &Zone, b: &Zone| (a.x - b.x).hypot(a.y - b.y);
        assert!(d(&zm.zones[0], &zm.zones[2]) > d(&zm.zones[0], &zm.zones[1]));
        assert!(zm.stress.is_some());
        assert!(!zm.links.is_empty());
        assert!(zm.notes.iter().any(|n| n.contains("not a floor plan")));
        // Fewer than 3 spots: no map.
        assert!(zone_map(&spots[..2], &ZoneConfig::default()).is_none());
        // A fixed huge threshold merges everything; "two labels, one zone" is noted.
        let one = zone_map(&spots, &ZoneConfig { merge_threshold_db: Some(1000.0), ..ZoneConfig::default() }).unwrap();
        assert_eq!(one.zones.len(), 1);
        assert_eq!(one.zones[0].labels.len(), 3);
        assert!(one.notes.iter().any(|n| n.contains("one open space")));
    }

    #[test]
    fn survey_fingerprint_distance_rules() {
        let cfg = ZoneConfig::default();
        let a: BTreeMap<String, f64> = [("k1", -50.0), ("k2", -60.0), ("k3", -70.0)].iter().map(|(k, v)| ((*k).to_string(), *v)).collect();
        let mut b = a.clone();
        assert_eq!(fingerprint_distance(&a, &b, &cfg), 0.0);
        b.insert("k1".into(), -56.0);
        // RMS over 3 keys of (6, 0, 0).
        assert!((fingerprint_distance(&a, &b, &cfg) - (36.0f64 / 3.0).sqrt()).abs() < 1e-9);
        // Too few common keys → far.
        let c: BTreeMap<String, f64> = [("k1", -50.0), ("x", -60.0)].iter().map(|(k, v)| ((*k).to_string(), *v)).collect();
        assert_eq!(fingerprint_distance(&a, &c, &cfg), FAR_DB);
    }

    /// First live test: three spots at one desk, one scan hearing 23 BSSes and the others 13. The ten extra BSSes
    /// are all weak: five at the detection floor (heard in most scans), five a little stronger but heard in only
    /// one scan of four. They must not split the desk into two zones.
    #[test]
    fn survey_same_desk_extra_weak_bsses_stay_one_zone() {
        let common: Vec<(String, f64)> = (0..13).map(|k| (format!("nb:{k:08x}"), -48.0 - 3.0 * k as f64)).collect();
        let mk = |i: usize, extra: bool| {
            let mut heard: Vec<HeardBss> =
                common.iter().enumerate().map(|(k, (key, v))| hb(key, k < 2, WifiBand::Ghz2_4, v + 1.5 * jitter(i, k))).collect();
            if extra {
                for k in 0..5 {
                    let mut h = hb(&format!("floor:{k:08x}"), false, WifiBand::Ghz2_4, -88.5 - k as f64 * 0.75);
                    h.seen = 3;
                    heard.push(h);
                    let mut h = hb(&format!("flicker:{k:08x}"), false, WifiBand::Ghz2_4, -82.0 - k as f64 * 0.75);
                    h.seen = 1;
                    heard.push(h);
                }
            }
            spot(&format!("d{i}"), Some("Desk"), None, link(Some(-48.0), Some(3.0), Some(0.0)), heard)
        };
        let spots = vec![mk(0, true), mk(1, false), mk(2, false)];
        assert_eq!(spots[0].heard.len(), 23);
        assert_eq!(spots[1].heard.len(), 13);
        assert_eq!(unreliable_keys(&spots[0]).len(), 5);
        let cfg = ZoneConfig::default();
        let d = spot_distance_matrix(&spots, &cfg);
        assert!(d[0][1] < cfg.min_threshold_db && d[0][2] < cfg.min_threshold_db, "{d:?}");
        let zm = zone_map(&spots, &cfg).expect("zones");
        assert_eq!(zm.zones.len(), 1, "{:?}", zm.notes);
        // The old rule (every one-sided key at `missing_dbm`) put the spots further apart than any automatic
        // merge threshold can reach with two tight spots (0.8 × ~1.5 dB + 4 dB).
        let fps: Vec<_> = spots.iter().map(fingerprint).collect();
        let old = ZoneConfig { one_sided_floor_dbm: f64::NEG_INFINITY, ..ZoneConfig::default() };
        let d_old = fingerprint_distance(&fps[0], &fps[1], &old);
        assert!(d_old > auto_threshold(&d, &cfg), "old distance {d_old}");
        // A strong BSS heard at one spot only still counts.
        let mut strong = fps[1].clone();
        strong.insert("loud".into(), -55.0);
        assert!(fingerprint_distance(&fps[1], &strong, &cfg) > 5.0);
    }

    #[test]
    fn survey_mds_recovers_known_configuration() {
        // A 3-4-5 right triangle plus a fourth point: exactly embeddable in 2D.
        let pts = [[0.0, 0.0], [3.0, 0.0], [0.0, 4.0], [3.0, 4.0]];
        let d: Vec<Vec<f64>> = pts.iter().map(|p| pts.iter().map(|q| dist2(*p, *q)).collect()).collect();
        let (x, s) = layout(&d);
        assert!(s < 1e-6, "stress {s}");
        for i in 0..4 {
            for j in 0..4 {
                assert!((dist2(x[i], x[j]) - d[i][j]).abs() < 1e-6);
            }
        }
        // Jacobi on a diagonalisable 2×2.
        let (vals, _) = jacobi_eigen(&[vec![2.0, 1.0], vec![1.0, 2.0]]);
        assert!((vals[0] - 3.0).abs() < 1e-9 && (vals[1] - 1.0).abs() < 1e-9);
        // Non-Euclidean distances give positive stress that SMACOF does not increase.
        let mut d2 = d.clone();
        d2[0][3] = 9.0;
        d2[3][0] = 9.0;
        let init = classical_mds(&d2);
        let refined = smacof(&d2, &init, 300);
        assert!(stress(&d2, &refined) <= stress(&d2, &init) + 1e-12);
        assert!(stress(&d2, &refined) > 0.0);
    }

    #[test]
    fn survey_upgma_and_silhouette() {
        // Two tight pairs far apart.
        let d = vec![vec![0.0, 1.0, 10.0, 10.0], vec![1.0, 0.0, 10.0, 10.0], vec![10.0, 10.0, 0.0, 1.0], vec![10.0, 10.0, 1.0, 0.0]];
        let m = upgma(&d);
        assert_eq!(m.len(), 3);
        assert!(m.windows(2).all(|w| w[0].height <= w[1].height));
        let l = labels_after(4, &m, 2);
        assert_eq!(l, vec![0, 0, 1, 1]);
        assert!(silhouette(&d, &l) > 0.8);
        assert_eq!(silhouette(&d, &[0, 0, 0, 0]), 0.0);
        let c = cut(&d, &ZoneConfig { min_threshold_db: 0.5, ..ZoneConfig::default() });
        assert_eq!(c.labels, vec![0, 0, 1, 1]);
        assert!(c.threshold_db > 1.0 && c.threshold_db < 10.0);
    }

    #[test]
    fn survey_heatmap_idw_and_radius() {
        let mut sv = survey(SurveyMode::GridSketch);
        sv.grid_w = Some(20.0);
        sv.grid_h = Some(4.0);
        let mk = |id: &str, x: f64, y: f64, r: f64| spot(id, None, Some((x, y)), link(Some(r), None, None), vec![]);
        let spots = vec![mk("a", 0.5, 0.5, -50.0), mk("b", 2.5, 0.5, -70.0), mk("c", 0.5, 2.5, -60.0)];
        let h = heatmap(&sv, &spots, 1.0).unwrap();
        assert_eq!((h.cols, h.rows), (20, 4));
        assert_eq!(h.rssi_dbm.len(), 80);
        assert_eq!(h.epistemic, Epistemic::Inferred);
        // Cell centres on spots take the spot value.
        assert_eq!(h.rssi_dbm[0], Some(-50.0));
        assert_eq!(h.rssi_dbm[2], Some(-70.0));
        // Midway between a and b (and farther from c): between their values.
        let v = h.rssi_dbm[1].unwrap();
        assert!(v > -70.0 && v < -50.0);
        // Beyond the 4 m radius: empty.
        assert_eq!(h.rssi_dbm[19], None);
        assert!(h.method.contains("idw p=2"));
        // Fewer than 3 placed spots: none.
        assert!(heatmap(&sv, &spots[..2], 1.0).is_none());
        // Sketched rooms limit blending across the boundary.
        let mut sv2 = sv.clone();
        sv2.rooms =
            vec![SketchRoom { name: "A".into(), x: 0.0, y: 0.0, w: 2.0, h: 4.0 }, SketchRoom { name: "B".into(), x: 2.0, y: 0.0, w: 18.0, h: 4.0 }];
        let h2 = heatmap(&sv2, &spots, 1.0).unwrap();
        // Cell (1, 0) is in room A with spots a and c: pulled less towards b's −70.
        assert!(h2.rssi_dbm[1].unwrap() > v);
    }

    #[test]
    fn survey_analyse_is_deterministic_and_summarises() {
        let mut sv = survey(SurveyMode::RoomLabels);
        sv.router_room = Some("Lounge".into());
        let spots = three_rooms();
        let a = analyse(&sv, &spots);
        let b = analyse(&sv, &spots);
        assert_eq!(a, b);
        assert_eq!(a.rooms.len(), 3);
        assert!(a.zones.is_some());
        // Spots have positions → heatmap even in room-label mode.
        assert!(a.heatmap.is_some());
        assert!(a.summary.iter().any(|s| s.contains("room(s):")));
        assert!(a.summary.iter().any(|s| s.contains("Lounge looks nearest the router")), "{:?}", a.summary);
        assert!(a.summary.iter().any(|s| s.contains("one end")), "{:?}", a.summary);
        // Router hint pointing elsewhere picks the hinted zone and the summary flags the mismatch only if no
        // zone carries the label.
        sv.router_room = Some("Garage".into());
        let c = analyse(&sv, &spots);
        assert!(c.summary.iter().any(|s| s.contains("You placed the router in Garage")));
        // Grid mode: unlabelled spots take the sketched room's name.
        let mut g = survey(SurveyMode::GridSketch);
        g.rooms = vec![SketchRoom { name: "Left".into(), x: 0.0, y: 0.0, w: 5.0, h: 6.0 }];
        let mut sp = three_rooms();
        for s in &mut sp {
            s.room = None;
        }
        let ga = analyse(&g, &sp);
        assert!(ga.rooms.iter().any(|r| r.room == "Left"));
        assert!(ga.rooms.iter().any(|r| r.room.starts_with("zone:")));
        // Empty survey.
        let e = analyse(&g, &[]);
        assert!(e.rooms.is_empty() && e.zones.is_none() && e.heatmap.is_none());
    }
}
