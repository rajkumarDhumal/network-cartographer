//! Walk-survey manager (Phase 12 optional workstream). The owner starts a survey, then records spots. Each
//! spot does the following:
//! - takes 1–7 ordinary Wi-Fi scans (the same request the Windows Wi-Fi flyout makes);
//! - reads the connected link (RSSI, rates);
//! - sends a few echo requests to the owner's own default gateway.
//!
//! Neighbouring networks are kept only as keyed hashes ("nb:…"), so their BSSIDs are never stored. Analysis
//! is done by `nc_engine::survey` on every read.
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::survey::{SurveyControl, SurveyCtlError};
use nc_model::{
    Epistemic, HeardBss, InterfaceSnapshot, LinkReading, Method, ObservationEnvelope, PrivacyClass, ProbeOutcome, RecordSpot, Source, StartSurvey,
    SurveyAnalysis, SurveyMode, SurveySpot, WalkSurvey, WifiBand, WifiSurvey, survey_kinds,
};
use nc_store::Store;
use serde_json::json;
use tracing::warn;
use ulid::Ulid;

const DEFAULT_SECONDS: f64 = 8.0;
const DEFAULT_PINGS: u32 = 5;
const MAX_PINGS: u32 = 10;
/// One WLAN scan blocks for up to ~4 s.
const SCAN_SECONDS: f64 = 4.0;

pub struct SurveyManager {
    store: Store,
    observer: Ulid,
    /// Secret for hashing neighbours' BSSIDs (the local API token: stable across restarts, never exported).
    secret: String,
    busy: Mutex<bool>,
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 })
}

fn quantile(v: &mut [f64], q: f64) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let i = ((v.len() - 1) as f64 * q).round() as usize;
    Some(v[i.min(v.len() - 1)])
}

fn band_of_channel(ch: u32) -> WifiBand {
    if ch <= 14 { WifiBand::Ghz2_4 } else { WifiBand::Ghz5 }
}

/// Builds the heard-BSS list and link reading from raw samples. Pure; unit-tested.
pub fn summarise(
    scans: &[WifiSurvey],
    links: &[InterfaceSnapshot],
    pings: &[Option<f64>],
    survey_id: &str,
    secret: &str,
) -> (LinkReading, Vec<HeardBss>) {
    let wl: Vec<&nc_model::WlanInfo> = links.iter().filter_map(|s| s.wlan.as_ref()).collect();
    let connected: Vec<String> = wl.iter().filter_map(|w| w.bssid.clone()).map(|b| b.to_ascii_lowercase()).collect();
    let own_ssid: Option<String> = wl.iter().find_map(|w| w.ssid.clone());
    let roamed = connected.iter().collect::<BTreeSet<_>>().len() > 1;

    // Per key: (own, band, channel, rssi samples).
    let mut acc: BTreeMap<String, (bool, WifiBand, u32, Vec<f64>)> = BTreeMap::new();
    for s in scans {
        for e in &s.entries {
            let bssid = e.bssid.to_ascii_lowercase();
            let own = connected.contains(&bssid) || (own_ssid.is_some() && e.ssid == own_ssid);
            let key = if own {
                bssid
            } else {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                (secret, survey_id, &bssid).hash(&mut h);
                format!("nb:{:08x}", h.finish() as u32)
            };
            let ent = acc.entry(key).or_insert((own, e.band, e.channel, vec![]));
            ent.3.push(f64::from(e.rssi_dbm));
        }
    }
    let scans_n = scans.len() as u32;
    let heard: Vec<HeardBss> = acc
        .into_iter()
        .map(|(key, (own, band, channel, mut r))| {
            let seen = r.len() as u32;
            HeardBss { key, own, band, channel, rssi_dbm: median(&mut r).unwrap_or(-100.0), seen: seen.min(scans_n.max(1)), scans: scans_n }
        })
        .collect();

    let mut rssi: Vec<f64> = wl.iter().filter_map(|w| w.rssi_dbm).map(f64::from).collect();
    let mut rx: Vec<f64> = wl.iter().filter_map(|w| w.rx_rate_kbps).map(|k| f64::from(k) / 1000.0).collect();
    let mut tx: Vec<f64> = wl.iter().filter_map(|w| w.tx_rate_kbps).map(|k| f64::from(k) / 1000.0).collect();
    let channel = wl.iter().rev().find_map(|w| w.channel);
    let mut rtts: Vec<f64> = pings.iter().flatten().copied().collect();
    let gw_loss = (!pings.is_empty()).then(|| pings.iter().filter(|p| p.is_none()).count() as f64 / pings.len() as f64);
    let link = LinkReading {
        connected_bssid: connected.last().cloned(),
        band: channel.map(band_of_channel),
        channel,
        rssi_dbm: median(&mut rssi),
        rx_rate_mbps: median(&mut rx),
        tx_rate_mbps: median(&mut tx),
        gw_rtt_ms: median(&mut rtts.clone()),
        gw_rtt_p90_ms: quantile(&mut rtts, 0.9),
        gw_loss,
        roamed,
    };
    (link, heard)
}

impl SurveyManager {
    pub fn new(store: Store, observer: Ulid, secret: String) -> Arc<Self> {
        Arc::new(Self { store, observer, secret, busy: Mutex::new(false) })
    }

    async fn session_for(&self, net: Ulid) -> Result<Ulid, String> {
        if let Some(s) = self.store.current_session(self.observer).await.map_err(|e| e.to_string())?
            && s.network_id.as_deref() == Some(net.to_string().as_str())
            && let Ok(id) = s.id.parse::<Ulid>()
        {
            return Ok(id);
        }
        self.store.latest_session_for_network(net).await.map_err(|e| e.to_string())?.ok_or_else(|| "No session for this network.".into())
    }

    async fn put(&self, net: Ulid, kind: &str, method: Method, payload: serde_json::Value) -> Result<(), String> {
        let session = self.session_for(net).await?;
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-server/survey".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            method,
            kind,
            payload,
            PrivacyClass::Normal,
        );
        self.store.insert_observations(&[env]).await.map(|_| ()).map_err(|e| e.to_string())
    }

    async fn surveys(&self, net: Ulid) -> Result<Vec<WalkSurvey>, String> {
        let since = DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default();
        let rows: Vec<(DateTime<Utc>, WalkSurvey)> =
            self.store.network_payloads_since(net, survey_kinds::WALK_SURVEY, since, 10_000).await.map_err(|e| e.to_string())?;
        // Ascending time: the latest record per id wins (start, then finish).
        let mut by_id: BTreeMap<String, WalkSurvey> = BTreeMap::new();
        for (_, w) in rows {
            by_id.insert(w.id.clone(), w);
        }
        let mut v: Vec<WalkSurvey> = by_id.into_values().collect();
        v.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        Ok(v)
    }

    async fn survey(&self, net: Ulid, id: &str) -> Result<WalkSurvey, SurveyCtlError> {
        self.surveys(net)
            .await
            .map_err(SurveyCtlError::Other)?
            .into_iter()
            .find(|w| w.id == id)
            .ok_or_else(|| SurveyCtlError::NotFound(id.to_string()))
    }

    async fn spots(&self, net: Ulid, survey: &WalkSurvey) -> Result<Vec<SurveySpot>, String> {
        let since = survey.started_at - chrono::Duration::minutes(1);
        let spots: Vec<(DateTime<Utc>, SurveySpot)> =
            self.store.network_payloads_since(net, survey_kinds::SURVEY_SPOT, since, 20_000).await.map_err(|e| e.to_string())?;
        let dels: Vec<(DateTime<Utc>, serde_json::Value)> =
            self.store.network_payloads_since(net, survey_kinds::SURVEY_SPOT_DELETED, since, 20_000).await.map_err(|e| e.to_string())?;
        let gone: BTreeSet<String> = dels
            .into_iter()
            .filter(|(_, v)| v.get("survey_id").and_then(|x| x.as_str()) == Some(survey.id.as_str()))
            .filter_map(|(_, v)| v.get("spot_id").and_then(|x| x.as_str()).map(str::to_string))
            .collect();
        Ok(spots.into_iter().map(|(_, s)| s).filter(|s| s.survey_id == survey.id && !gone.contains(&s.id)).collect())
    }
}

/// Collects one spot: scans, link snapshots and gateway pings. Blocking (about `seconds`).
fn collect(seconds: f64, pings: u32) -> Result<(Vec<WifiSurvey>, Vec<InterfaceSnapshot>, Vec<Option<f64>>, f64), String> {
    let t0 = Instant::now();
    let first = nc_observe::host::egress_snapshot().ok_or("No network connection.")?;
    if first.wlan.is_none() {
        return Err("This computer is not connected over Wi-Fi.".into());
    }
    let gateway: Option<Ipv4Addr> = first.gateways.iter().find_map(|g| g.parse().ok());
    let n_scans = ((seconds / SCAN_SECONDS).round() as usize).clamp(1, 7);
    let mut scans = vec![];
    let mut links = vec![first];
    let mut rtts = vec![];
    let per_scan_pings = pings.div_ceil(n_scans as u32).max(u32::from(pings > 0));
    for _ in 0..n_scans {
        if let Some(s) = nc_observe::host::wifi_survey() {
            scans.push(s);
        }
        if let Some(s) = nc_observe::host::egress_snapshot() {
            links.push(s);
        }
        if let Some(gw) = gateway {
            for _ in 0..per_scan_pings {
                if rtts.len() as u32 >= pings {
                    break;
                }
                let (outcome, rtt_us, _) = nc_observe::discovery::icmp::echo(gw, 64, 1000);
                rtts.push(if outcome == ProbeOutcome::Reply { rtt_us.map(|u| u as f64 / 1000.0) } else { None });
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    // Pad to the requested duration with link samples (cheap).
    while t0.elapsed().as_secs_f64() + 0.5 < seconds {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(s) = nc_observe::host::egress_snapshot() {
            links.push(s);
        }
    }
    if scans.is_empty() {
        return Err("Wi-Fi scan unavailable (location permission off, or the adapter refused).".into());
    }
    Ok((scans, links, rtts, t0.elapsed().as_secs_f64()))
}

impl SurveyControl for SurveyManager {
    fn list(&self, network: Ulid) -> BoxFuture<'_, Result<Vec<WalkSurvey>, String>> {
        async move { self.surveys(network).await }.boxed()
    }

    fn start(&self, network: Ulid, req: StartSurvey) -> BoxFuture<'_, Result<WalkSurvey, SurveyCtlError>> {
        async move {
            let mode = req.mode.unwrap_or(SurveyMode::RoomLabels);
            let grid = mode == SurveyMode::GridSketch;
            for v in [req.grid_w, req.grid_h, req.unit_m].into_iter().flatten() {
                if !(v.is_finite() && v > 0.0 && v <= 500.0) {
                    return Err(SurveyCtlError::BadRequest("Grid size and unit must be between 0 and 500.".into()));
                }
            }
            let now = Utc::now();
            let w = WalkSurvey {
                id: Ulid::generate().to_string(),
                network_id: network.to_string(),
                name: req.name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| format!("Walk survey {}", now.format("%Y-%m-%d %H:%M"))),
                mode,
                started_at: now,
                finished_at: None,
                grid_w: req.grid_w.or(grid.then_some(20.0)),
                grid_h: req.grid_h.or(grid.then_some(15.0)),
                unit_m: req.unit_m,
                rooms: req.rooms,
                router_room: req.router_room,
                router_x: req.router_x,
                router_y: req.router_y,
            };
            self.put(
                network,
                survey_kinds::WALK_SURVEY,
                Method::UserAssertion,
                serde_json::to_value(&w).map_err(|e| SurveyCtlError::Other(e.to_string()))?,
            )
            .await
            .map_err(SurveyCtlError::Other)?;
            Ok(w)
        }
        .boxed()
    }

    fn analysis(&self, network: Ulid, id: String) -> BoxFuture<'_, Result<SurveyAnalysis, SurveyCtlError>> {
        async move {
            let w = self.survey(network, &id).await?;
            let spots = self.spots(network, &w).await.map_err(SurveyCtlError::Other)?;
            tokio::task::spawn_blocking(move || nc_engine::survey::analyse(&w, &spots)).await.map_err(|e| SurveyCtlError::Other(e.to_string()))
        }
        .boxed()
    }

    fn record(&self, network: Ulid, id: String, req: RecordSpot) -> BoxFuture<'_, Result<SurveySpot, SurveyCtlError>> {
        async move {
            let w = self.survey(network, &id).await?;
            if w.finished_at.is_some() {
                return Err(SurveyCtlError::BadRequest("This survey is finished.".into()));
            }
            {
                let mut b = self.busy.lock().expect("busy");
                if *b {
                    return Err(SurveyCtlError::Busy);
                }
                *b = true;
            }
            let seconds = req.seconds.unwrap_or(DEFAULT_SECONDS).clamp(3.0, 30.0);
            let pings = req.pings.unwrap_or(DEFAULT_PINGS).min(MAX_PINGS);
            let res = tokio::task::spawn_blocking(move || collect(seconds, pings)).await;
            *self.busy.lock().expect("busy") = false;
            let (scans, links, rtts, took) = res.map_err(|e| SurveyCtlError::Other(e.to_string()))?.map_err(SurveyCtlError::WifiUnavailable)?;
            let (link, heard) = summarise(&scans, &links, &rtts, &w.id, &self.secret);
            let spot = SurveySpot {
                id: Ulid::generate().to_string(),
                survey_id: w.id.clone(),
                at: Utc::now(),
                room: req.room.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()),
                x: req.x.filter(|v| v.is_finite()),
                y: req.y.filter(|v| v.is_finite()),
                note: req.note.filter(|n| !n.trim().is_empty()),
                link,
                heard,
                duration_s: (took * 10.0).round() / 10.0,
                epistemic: Epistemic::Observed,
            };
            if let Err(e) = self.put(network, survey_kinds::SURVEY_SPOT, Method::Api, serde_json::to_value(&spot).unwrap_or_default()).await {
                warn!("storing survey spot failed: {e}");
                return Err(SurveyCtlError::Other(e));
            }
            Ok(spot)
        }
        .boxed()
    }

    fn delete_spot(&self, network: Ulid, id: String, spot: String) -> BoxFuture<'_, Result<(), SurveyCtlError>> {
        async move {
            let w = self.survey(network, &id).await?;
            let spots = self.spots(network, &w).await.map_err(SurveyCtlError::Other)?;
            if !spots.iter().any(|s| s.id == spot) {
                return Err(SurveyCtlError::NotFound(spot));
            }
            self.put(network, survey_kinds::SURVEY_SPOT_DELETED, Method::UserAssertion, json!({ "survey_id": id, "spot_id": spot }))
                .await
                .map_err(SurveyCtlError::Other)
        }
        .boxed()
    }

    fn finish(&self, network: Ulid, id: String) -> BoxFuture<'_, Result<WalkSurvey, SurveyCtlError>> {
        async move {
            let mut w = self.survey(network, &id).await?;
            if w.finished_at.is_none() {
                w.finished_at = Some(Utc::now());
                self.put(network, survey_kinds::WALK_SURVEY, Method::UserAssertion, serde_json::to_value(&w).unwrap_or_default())
                    .await
                    .map_err(SurveyCtlError::Other)?;
            }
            Ok(w)
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_model::{BssEntry, FirewallProfile, SecurityMode, WlanInfo};

    fn entry(bssid: &str, ssid: &str, rssi: i32, ch: u32) -> BssEntry {
        BssEntry {
            bssid: bssid.into(),
            ssid: Some(ssid.into()),
            rssi_dbm: rssi,
            link_quality: 50,
            channel: ch,
            band: band_of_channel(ch),
            center_freq_mhz: 0,
            channel_width_mhz: None,
            phy: "ax".into(),
            security: SecurityMode::Wpa2Personal,
            ciphers: vec![],
            akms: vec![],
            pmf: None,
            wps: false,
            bss_load: None,
            vendor_ouis: vec![],
            beacon_interval_tu: 100,
            connected: false,
        }
    }

    fn scan(entries: Vec<BssEntry>) -> WifiSurvey {
        WifiSurvey { at: Utc::now(), interface: "Wi-Fi".into(), connected_bssid: None, entries, notes: vec![] }
    }

    fn snap(bssid: &str, rssi: i32) -> InterfaceSnapshot {
        InterfaceSnapshot {
            observed_at: Utc::now(),
            interface: "Wi-Fi".into(),
            description: String::new(),
            if_type: 71,
            mac: None,
            mac_randomized: false,
            ipv4: vec![],
            ipv6: vec![],
            gateways: vec!["192.168.1.1".into()],
            dns: vec![],
            category: FirewallProfile::Private,
            wlan: Some(WlanInfo {
                ssid: Some("home".into()),
                bssid: Some(bssid.into()),
                rssi_dbm: Some(rssi),
                signal_quality: None,
                channel: Some(36),
                rx_rate_kbps: Some(400_000),
                tx_rate_kbps: Some(300_000),
                phy: None,
                bss_load: None,
            }),
        }
    }

    #[test]
    fn summarise_hashes_neighbours_and_keeps_own() {
        let scans = vec![
            scan(vec![entry("AA:AA:AA:AA:AA:01", "home", -50, 36), entry("bb:bb:bb:bb:bb:01", "neighbour", -80, 6)]),
            scan(vec![entry("aa:aa:aa:aa:aa:01", "home", -54, 36), entry("aa:aa:aa:aa:aa:02", "home", -70, 1)]),
        ];
        let links = vec![snap("aa:aa:aa:aa:aa:01", -52)];
        let (_, heard) = summarise(&scans, &links, &[], "s1", "secret");
        let own: Vec<&HeardBss> = heard.iter().filter(|h| h.own).collect();
        assert_eq!(own.len(), 2, "both own BSSes (connected + same SSID)");
        let a = heard.iter().find(|h| h.key == "aa:aa:aa:aa:aa:01").unwrap();
        assert_eq!((a.rssi_dbm, a.seen, a.scans), (-52.0, 2, 2));
        let nb: Vec<&HeardBss> = heard.iter().filter(|h| !h.own).collect();
        assert_eq!(nb.len(), 1);
        assert!(nb[0].key.starts_with("nb:") && !nb[0].key.contains("bb:bb"), "neighbour BSSID never stored");
        // Stable within a survey, different across surveys.
        let (_, again) = summarise(&scans, &links, &[], "s1", "secret");
        let (_, other) = summarise(&scans, &links, &[], "s2", "secret");
        assert_eq!(again.iter().find(|h| !h.own).unwrap().key, nb[0].key);
        assert_ne!(other.iter().find(|h| !h.own).unwrap().key, nb[0].key);
    }

    #[test]
    fn summarise_link_and_pings() {
        let links = vec![snap("aa:aa:aa:aa:aa:01", -55), snap("aa:aa:aa:aa:aa:01", -57), snap("aa:aa:aa:aa:aa:01", -53)];
        let pings = vec![Some(2.0), Some(3.0), None, Some(4.0)];
        let (link, heard) = summarise(&[], &links, &pings, "s1", "secret");
        assert!(heard.is_empty());
        assert_eq!(link.rssi_dbm, Some(-55.0));
        assert_eq!(link.rx_rate_mbps, Some(400.0));
        assert_eq!(link.gw_rtt_ms, Some(3.0));
        assert_eq!(link.gw_loss, Some(0.25));
        assert_eq!(link.band, Some(WifiBand::Ghz5));
        assert!(!link.roamed);
    }

    #[test]
    fn summarise_detects_roam() {
        let links = vec![snap("aa:aa:aa:aa:aa:01", -60), snap("aa:aa:aa:aa:aa:02", -58)];
        let (link, _) = summarise(&[], &links, &[], "s1", "k");
        assert!(link.roamed);
        assert_eq!(link.gw_loss, None);
    }
}
