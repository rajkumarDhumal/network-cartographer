//! History manager (plan Phase 10): series from stored minute windows, online change detection with an alert
//! budget, session compare, and self-scored predictions (structural now, temporal after two weeks).
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::history::HistoryControl;
use nc_engine::timeseries::{AlertBudgeter, ChangeDetector, Context, DetectorConfig, Sample, SeriesModel};
use nc_model::{
    ChangeEvent, ChangeList, DhcpObservation, InterfaceSnapshot, LoadWindow, Method, Neighbor, ObservationEnvelope, Prediction, PredictionKind,
    PredictionReport, PrivacyClass, ProbeOutcome, ProbeResult, RadioWindow, SeriesInfo, SessionDiff, Source, TimeSeries, UpstreamReport,
    discovery_kinds, history_kinds, kinds, presence_kinds, series, traffic_kinds, upstream_kinds,
};
use nc_store::Store;
use serde::Deserialize;
use tokio::sync::broadcast;
use tracing::{info, warn};
use ulid::Ulid;

/// Alerts per network per day (plan: false-alarm budget).
const ALERTS_PER_DAY: u32 = 5;
/// Own traffic above this (bytes/s) marks queue changes as "own_traffic".
const OWN_BUSY_BPS: u64 = 2_500_000;
/// History kept for series and temporal models.
const MAX_HISTORY_DAYS: i64 = 60;

struct SeriesDef {
    key: &'static str,
    title: &'static str,
    unit: &'static str,
    model: SeriesModel,
}

const SERIES: &[SeriesDef] = &[
    SeriesDef { key: series::QUEUE_MS, title: "Internet link queueing delay", unit: "ms", model: SeriesModel::LogLevel },
    SeriesDef { key: series::HOP_LOSS, title: "First ISP hop probe loss", unit: "fraction", model: SeriesModel::Rate },
    SeriesDef { key: series::STATIONS, title: "Devices on the access point", unit: "stations", model: SeriesModel::Level },
    SeriesDef { key: series::UTILIZATION, title: "Wi-Fi channel utilisation", unit: "%", model: SeriesModel::Level },
    SeriesDef { key: series::OWN_BYTES, title: "This computer's traffic", unit: "bytes/min", model: SeriesModel::LogLevel },
];

fn def(key: &str) -> Option<&'static SeriesDef> {
    SERIES.iter().find(|d| d.key == key)
}

/// One minute of one series, with the context the detectors need.
#[derive(Clone)]
struct Point {
    at: DateTime<Utc>,
    sample: Sample,
    value: f64,
    ctx: Context,
}

struct NetState {
    detectors: BTreeMap<String, ChangeDetector>,
    budget: AlertBudgeter,
    /// Last window start processed per source kind.
    last_load: Option<DateTime<Utc>>,
    last_radio: Option<DateTime<Utc>>,
    prev_bssid: Option<String>,
    last_devices_check: DateTime<Utc>,
    last_predictions: Option<DateTime<Utc>>,
    stored_ids: BTreeSet<String>,
}

pub struct HistoryManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    nets: Mutex<HashMap<Ulid, NetState>>,
    me: std::sync::Weak<HistoryManager>,
}

#[derive(Deserialize)]
struct NeighborTable {
    items: Vec<Neighbor>,
}

impl HistoryManager {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self { store, observer, events, nets: Mutex::new(HashMap::new()), me: me.clone() })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    async fn store_obs(&self, net: Ulid, kind: &str, method: Method, payload: serde_json::Value) {
        let Ok(Some(session)) = self.store.latest_session_for_network(net).await else { return };
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-engine/history".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            method,
            kind,
            payload,
            PrivacyClass::Behavioural,
        );
        if let Err(e) = self.store.insert_observations(&[env]).await {
            warn!("storing {kind} failed: {e}");
        }
    }

    /// Minute points of every series since `since`, from the stored load and radio windows.
    async fn points(&self, net: Ulid, since: DateTime<Utc>) -> Result<BTreeMap<&'static str, Vec<Point>>, String> {
        let e = |x: nc_store::StoreError| x.to_string();
        let load: Vec<LoadWindow> = self
            .store
            .network_payloads_since(net, presence_kinds::LOAD_WINDOW, since, 200_000)
            .await
            .map_err(e)?
            .into_iter()
            .map(|(_, w)| w)
            .collect();
        let radio: Vec<RadioWindow> = self
            .store
            .network_payloads_since(net, presence_kinds::RADIO_WINDOW, since, 200_000)
            .await
            .map_err(e)?
            .into_iter()
            .map(|(_, w)| w)
            .collect();
        Ok(Self::to_points(&load, &radio, None).0)
    }

    /// Convert windows into series points. Roaming = the connected BSSID changed since the previous radio window.
    fn to_points(load: &[LoadWindow], radio: &[RadioWindow], mut prev_bssid: Option<String>) -> (BTreeMap<&'static str, Vec<Point>>, Option<String>) {
        let mut out: BTreeMap<&'static str, Vec<Point>> = BTreeMap::new();
        let mut roam_minutes: BTreeSet<i64> = BTreeSet::new();
        for w in radio {
            let roaming = prev_bssid.as_ref().is_some_and(|b| *b != w.bssid);
            if roaming {
                // The minute of the roam and the next one.
                roam_minutes.insert(w.start.timestamp() / 60);
                roam_minutes.insert(w.start.timestamp() / 60 + 1);
            }
            prev_bssid = Some(w.bssid.clone());
            let ctx = Context { roaming, own_traffic_busy: false };
            if let Some(s) = w.stations_last {
                out.entry(series::STATIONS).or_default().push(Point { at: w.start, sample: Sample::Value(f64::from(s)), value: f64::from(s), ctx });
            }
            if let Some(u) = w.utilization_mean {
                out.entry(series::UTILIZATION).or_default().push(Point {
                    at: w.start,
                    sample: Sample::Value(f64::from(u)),
                    value: f64::from(u),
                    ctx,
                });
            }
        }
        for w in load {
            let own = w.own_rx_mean_bps + w.own_tx_mean_bps;
            let ctx = Context { roaming: roam_minutes.contains(&(w.start.timestamp() / 60)), own_traffic_busy: own >= OWN_BUSY_BPS };
            if let Some(q) = w.queue_median_ms {
                out.entry(series::QUEUE_MS).or_default().push(Point { at: w.start, sample: Sample::Value(q), value: q, ctx });
            }
            if w.samples > 0 {
                let frac = f64::from(w.lost) / f64::from(w.samples);
                out.entry(series::HOP_LOSS).or_default().push(Point {
                    at: w.start,
                    sample: Sample::Counts { k: w.lost, n: w.samples },
                    value: frac,
                    ctx,
                });
            }
            let bytes = own as f64 * f64::from(w.samples);
            out.entry(series::OWN_BYTES).or_default().push(Point { at: w.start, sample: Sample::Value(bytes), value: bytes, ctx });
        }
        for v in out.values_mut() {
            v.sort_by_key(|p| p.at);
        }
        (out, prev_bssid)
    }

    async fn stored_change_ids(&self, net: Ulid) -> BTreeSet<String> {
        self.store
            .network_payloads_since::<ChangeEvent>(net, history_kinds::CHANGE_EVENT, Utc::now() - Duration::days(7), 50_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, e)| e.id)
            .collect()
    }

    /// One detection pass for a network. On the first pass the detectors are warmed on the last 24 h; events
    /// found then are stored (if new) but not alerted.
    async fn tick(&self, net: Ulid) {
        let now = Utc::now();
        let first = !self.nets.lock().expect("nets").contains_key(&net);
        if first {
            let ids = self.stored_change_ids(net).await;
            let detectors = SERIES.iter().map(|d| (d.key.to_string(), ChangeDetector::new(d.key, d.model, DetectorConfig::default()))).collect();
            self.nets.lock().expect("nets").insert(
                net,
                NetState {
                    detectors,
                    budget: AlertBudgeter::new(ALERTS_PER_DAY),
                    last_load: None,
                    last_radio: None,
                    prev_bssid: None,
                    last_devices_check: now - Duration::hours(24),
                    last_predictions: None,
                    stored_ids: ids,
                },
            );
        }
        let (since_load, since_radio, prev_bssid, dev_since) = {
            let nets = self.nets.lock().expect("nets");
            let s = &nets[&net];
            let d = now - Duration::hours(24);
            (
                s.last_load.map(|t| t + Duration::seconds(1)).unwrap_or(d),
                s.last_radio.map(|t| t + Duration::seconds(1)).unwrap_or(d),
                s.prev_bssid.clone(),
                s.last_devices_check,
            )
        };
        let load: Vec<LoadWindow> = self
            .store
            .network_payloads_since(net, presence_kinds::LOAD_WINDOW, since_load, 5_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, w)| w)
            .filter(|w: &LoadWindow| w.start >= since_load)
            .collect();
        let radio: Vec<RadioWindow> = self
            .store
            .network_payloads_since(net, presence_kinds::RADIO_WINDOW, since_radio, 5_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, w)| w)
            .filter(|w: &RadioWindow| w.start >= since_radio)
            .collect();
        let (pts, bssid) = Self::to_points(&load, &radio, prev_bssid);

        let mut new_events: Vec<ChangeEvent> = vec![];
        {
            let mut nets = self.nets.lock().expect("nets");
            let s = nets.get_mut(&net).expect("state");
            if let Some(w) = load.iter().map(|w| w.start).max() {
                s.last_load = Some(w);
            }
            if let Some(w) = radio.iter().map(|w| w.start).max() {
                s.last_radio = Some(w);
            }
            s.prev_bssid = bssid;
            for (key, v) in &pts {
                let Some(d) = s.detectors.get_mut(*key) else { continue };
                for p in v {
                    new_events.extend(d.push(p.at, p.sample, p.ctx));
                }
            }
        }
        // Device appearances / disappearances.
        let devices = self.store.list_devices(Some(net), None).await.unwrap_or_default();
        new_events.extend(nc_engine::history::appearance_events(&devices, dev_since, now));
        self.nets.lock().expect("nets").get_mut(&net).expect("state").last_devices_check = now;

        for mut ev in new_events {
            let fresh = {
                let mut nets = self.nets.lock().expect("nets");
                let s = nets.get_mut(&net).expect("state");
                if !s.stored_ids.insert(ev.id.clone()) {
                    continue;
                }
                // Alert only live detections (not the warm-up backfill or old changes).
                let live = !first && now - ev.detected_at < Duration::minutes(10);
                if live {
                    s.budget.apply(&mut ev);
                }
                live && ev.suppressed.is_none()
            };
            self.store_obs(net, history_kinds::CHANGE_EVENT, Method::Api, serde_json::to_value(&ev).unwrap_or_default()).await;
            if fresh {
                info!(series = %ev.series, direction = ?ev.direction, "change detected");
                self.emit("change.detected", serde_json::to_value(&ev).unwrap_or_default());
            }
        }

        // Predictions: refresh and score every 10 minutes.
        let due = self.nets.lock().expect("nets").get(&net).and_then(|s| s.last_predictions).is_none_or(|t| now - t >= Duration::minutes(10));
        if due {
            if let Err(e) = self.refresh_predictions(net).await {
                warn!("predictions: {e}");
            }
            if let Some(s) = self.nets.lock().expect("nets").get_mut(&net) {
                s.last_predictions = Some(now);
            }
        }
    }

    async fn stored_predictions(&self, net: Ulid) -> Result<(Vec<Prediction>, BTreeMap<String, Prediction>), String> {
        let since = Utc::now() - Duration::days(MAX_HISTORY_DAYS * 2);
        let e = |x: nc_store::StoreError| x.to_string();
        let made: Vec<Prediction> =
            self.store.network_payloads_since(net, history_kinds::PREDICTION, since, 100_000).await.map_err(e)?.into_iter().map(|(_, p)| p).collect();
        let scored: BTreeMap<String, Prediction> = self
            .store
            .network_payloads_since::<Prediction>(net, history_kinds::PREDICTION_SCORE, since, 100_000)
            .await
            .map_err(e)?
            .into_iter()
            .map(|(_, p)| (p.id.clone(), p))
            .collect();
        Ok((made, scored))
    }

    /// Hourly means of a series over the stored history.
    async fn hourly(&self, net: Ulid, key: &str) -> Result<Vec<(DateTime<Utc>, f64)>, String> {
        let now = Utc::now();
        let since = now - Duration::days(MAX_HISTORY_DAYS);
        let pts = self.points(net, since).await?;
        let raw: Vec<(DateTime<Utc>, f64)> = pts.get(key).map(|v| v.iter().map(|p| (p.at, p.value)).collect()).unwrap_or_default();
        Ok(nc_engine::timeseries::rollup(&raw, since, now, 3600).into_iter().map(|r| (r.start, r.mean)).collect())
    }

    /// Make today's structural predictions and next-day temporal forecasts (once), and score what has resolved.
    async fn refresh_predictions(&self, net: Ulid) -> Result<(), String> {
        let now = Utc::now();
        let e = |x: nc_store::StoreError| x.to_string();
        let (made, scored) = self.stored_predictions(net).await?;
        let made_ids: BTreeSet<String> = made.iter().map(|p| p.id.clone()).collect();
        let devices = self.store.list_devices(Some(net), None).await.map_err(e)?;
        let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.map_err(e)?;
        let dhcp: Vec<DhcpObservation> = self
            .store
            .network_payloads_since(net, traffic_kinds::DHCP_OBSERVATION, now - Duration::days(30), 20_000)
            .await
            .map_err(e)?
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        let mut new_preds = nc_engine::predict::structural(&devices, snap.as_ref(), &dhcp, now);
        for key in [series::QUEUE_MS, series::STATIONS] {
            let h = self.hourly(net, key).await?;
            new_preds.extend(nc_engine::timeseries::temporal_predictions(key, &h, now, 24));
        }
        for p in new_preds.into_iter().filter(|p| !made_ids.contains(&p.id)) {
            self.store_obs(net, history_kinds::PREDICTION, Method::Api, serde_json::to_value(&p).unwrap_or_default()).await;
        }
        // Score resolvable predictions.
        let mut hourly_cache: BTreeMap<String, Vec<(DateTime<Utc>, f64)>> = BTreeMap::new();
        for p in made.iter().filter(|p| !scored.contains_key(&p.id)) {
            let s = match p.kind {
                PredictionKind::Structural => nc_engine::predict::score(p, &devices, now),
                PredictionKind::Temporal => {
                    if p.resolves_at.is_none_or(|t| t > now) {
                        continue;
                    }
                    let (key, hour) = match p.target.split_once('@') {
                        Some((k, h)) => (k.to_string(), DateTime::parse_from_rfc3339(h).ok().map(|d| d.with_timezone(&Utc))),
                        None => continue,
                    };
                    let Some(hour) = hour else { continue };
                    if !hourly_cache.contains_key(&key) {
                        hourly_cache.insert(key.clone(), self.hourly(net, &key).await?);
                    }
                    let h = &hourly_cache[&key];
                    let Some(obs) = h.iter().find(|(t, _)| *t == hour).map(|(_, v)| *v) else { continue };
                    let before: Vec<(DateTime<Utc>, f64)> = h.iter().filter(|(t, _)| *t < hour).cloned().collect();
                    let base = nc_engine::timeseries::seasonal_naive(&before, hour);
                    Some(nc_engine::timeseries::score_temporal(p, obs, base))
                }
            };
            if let Some(s) = s {
                self.store_obs(net, history_kinds::PREDICTION_SCORE, Method::Api, serde_json::to_value(&s).unwrap_or_default()).await;
                self.emit("prediction.scored", serde_json::to_value(&s).unwrap_or_default());
            }
        }
        Ok(())
    }

    /// Devices and config of one session, mapped to the current inventory.
    async fn session_view(&self, id: Ulid) -> Result<Option<nc_engine::history::SessionView>, String> {
        let e = |x: nc_store::StoreError| x.to_string();
        let Some(s) = self.store.session(id).await.map_err(e)? else { return Ok(None) };
        let net = s.network_id.as_deref().and_then(|n| n.parse::<Ulid>().ok());
        let inventory = match net {
            Some(n) => self.store.list_devices(Some(n), None).await.map_err(e)?,
            None => vec![],
        };
        let probes: Vec<ProbeResult> =
            self.store.payloads(id, discovery_kinds::PROBE_RESULT, 100_000).await.map_err(e)?.into_iter().map(|(_, p)| p).collect();
        let neigh: Vec<NeighborTable> = self.store.payloads(id, kinds::NEIGHBOR_TABLE, 1_000).await.map_err(e)?.into_iter().map(|(_, t)| t).collect();
        let mut seen: BTreeMap<String, Option<String>> = BTreeMap::new(); // ip → mac
        for p in probes.iter().filter(|p| p.outcome == ProbeOutcome::Reply) {
            seen.entry(p.target.clone()).or_insert(p.mac.clone());
        }
        for n in neigh.iter().flat_map(|t| t.items.iter()) {
            if n.mac.is_some() && !n.ip.contains(':') && n.state != "unreachable" {
                seen.entry(n.ip.clone()).or_insert(n.mac.clone());
            }
        }
        let mut devices: BTreeMap<String, nc_engine::history::DeviceState> = BTreeMap::new();
        for (ip, mac) in seen {
            let d = inventory.iter().find(|d| mac.is_some() && d.mac.as_deref().map(str::to_lowercase) == mac.as_deref().map(str::to_lowercase));
            let d = d.or_else(|| inventory.iter().find(|d| d.current_ip.as_deref() == Some(ip.as_str())));
            let Some(d) = d else { continue };
            devices.entry(d.id.clone()).or_insert_with(|| nc_engine::history::DeviceState {
                device_id: d.id.clone(),
                label: d.display_name.clone(),
                ip: Some(ip.clone()),
                mac: mac.clone().or(d.mac.clone()),
                names: d.names.clone(),
                services: d.services.clone(),
                class: d.fingerprint.as_ref().and_then(|f| serde_json::to_value(f.class).ok()).and_then(|v| v.as_str().map(str::to_owned)),
            });
        }
        let mut config = BTreeMap::new();
        if let Some((_, snap)) = self.store.payloads::<InterfaceSnapshot>(id, kinds::INTERFACE_SNAPSHOT, 1).await.map_err(e)?.pop() {
            if let Some(g) = snap.gateways.first() {
                config.insert("gateway".into(), g.clone());
            }
            config.insert("dns".into(), snap.dns.join(", "));
            if let Some(w) = &snap.wlan {
                if let Some(x) = &w.ssid {
                    config.insert("ssid".into(), x.clone());
                }
                if let Some(x) = &w.bssid {
                    config.insert("bssid".into(), x.clone());
                }
            }
        }
        if let Some((_, up)) = self.store.payloads::<UpstreamReport>(id, upstream_kinds::UPSTREAM_REPORT, 1).await.map_err(e)?.pop() {
            if let Some(p) = &up.public_ip {
                config.insert("public_ip".into(), p.ip.clone());
            }
            config.insert("nat".into(), serde_json::to_value(up.nat.verdict).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default());
        }
        Ok(Some(nc_engine::history::SessionView { id: s.id.clone(), started_at: s.started_at, devices: devices.into_values().collect(), config }))
    }
}

/// Background detection loop: every minute, for the network(s) with recent monitor data.
pub async fn run_loop(m: Arc<HistoryManager>) {
    let mut tick = tokio::time::interval(StdDuration::from_secs(60));
    loop {
        tick.tick().await;
        let Ok(Some(net)) = m.store.latest_network().await else { continue };
        m.tick(net).await;
    }
}

impl HistoryControl for HistoryManager {
    fn series_list(&self, network: Ulid) -> BoxFuture<'_, Result<Vec<SeriesInfo>, String>> {
        async move {
            let pts = self.points(network, Utc::now() - Duration::days(MAX_HISTORY_DAYS)).await?;
            Ok(SERIES
                .iter()
                .filter_map(|d| {
                    let v = pts.get(d.key)?;
                    Some(SeriesInfo {
                        key: d.key.into(),
                        title: d.title.into(),
                        unit: d.unit.into(),
                        resolution_s: 60,
                        first: v.first().map(|p| p.at),
                        last: v.last().map(|p| p.at),
                        points: v.len() as u64,
                    })
                })
                .collect())
        }
        .boxed()
    }

    fn series(&self, network: Ulid, key: String, hours: i64, resolution_s: u32) -> BoxFuture<'_, Result<Option<TimeSeries>, String>> {
        async move {
            let Some(d) = def(&key) else { return Ok(None) };
            let end = Utc::now();
            let start = end - Duration::hours(hours);
            // Baseline needs weeks of history even for a short view.
            let pts = self.points(network, end - Duration::days(MAX_HISTORY_DAYS)).await?;
            let all: Vec<(DateTime<Utc>, f64)> = pts.get(d.key).map(|v| v.iter().map(|p| (p.at, p.value)).collect()).unwrap_or_default();
            let view: Vec<(DateTime<Utc>, f64)> = all.iter().filter(|(t, _)| *t >= start).cloned().collect();
            let points = nc_engine::timeseries::rollup(&view, start, end, resolution_s);
            let how = nc_engine::timeseries::hour_of_week(&all, 3.0);
            let mut notes = vec![];
            let baseline = if how.weeks() >= 1.0 {
                points
                    .iter()
                    .filter_map(|p| how.band(p.start).map(|(median, low, high)| nc_model::BaselinePoint { start: p.start, median, low, high }))
                    .collect()
            } else {
                notes.push(format!("The hour-of-week baseline needs a week of data ({:.1} days so far).", how.weeks() * 7.0));
                vec![]
            };
            if points.is_empty() {
                notes.push("No data in this period: start the presence monitor (it also runs the load sensor).".into());
            }
            Ok(Some(TimeSeries { key: d.key.into(), title: d.title.into(), unit: d.unit.into(), resolution_s, points, baseline, notes }))
        }
        .boxed()
    }

    fn changes(&self, network: Ulid, hours: i64) -> BoxFuture<'_, Result<ChangeList, String>> {
        async move {
            let since = Utc::now() - Duration::hours(hours);
            let mut events: Vec<ChangeEvent> = self
                .store
                .network_payloads_since(network, history_kinds::CHANGE_EVENT, since - Duration::hours(1), 20_000)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(_, e)| e)
                .filter(|e: &ChangeEvent| e.at >= since)
                .collect();
            events.sort_by_key(|e| std::cmp::Reverse(e.at));
            let budget = match self.nets.lock().expect("nets").get(&network) {
                Some(s) => s.budget.budget(Utc::now()),
                None => AlertBudgeter::new(ALERTS_PER_DAY).budget(Utc::now()),
            };
            Ok(ChangeList { events, budget })
        }
        .boxed()
    }

    fn compare(&self, a: Ulid, b: Ulid) -> BoxFuture<'_, Result<Option<SessionDiff>, String>> {
        async move {
            let (Some(va), Some(vb)) = (self.session_view(a).await?, self.session_view(b).await?) else { return Ok(None) };
            let mut d = nc_engine::history::diff(&va, &vb);
            d.notes.push("Names, services and classes are the devices' current values; per-session IPs and MACs come from that session's probes and neighbour tables.".into());
            Ok(Some(d))
        }
        .boxed()
    }

    fn predictions(&self, network: Ulid) -> BoxFuture<'_, Result<PredictionReport, String>> {
        async move {
            let me = self.me.upgrade().ok_or("shutting down")?;
            me.refresh_predictions(network).await?;
            let now = Utc::now();
            let (made, scored) = self.stored_predictions(network).await?;
            let merged: Vec<Prediction> = made.into_iter().map(|p| scored.get(&p.id).cloned().unwrap_or(p)).collect();
            let track_record = nc_engine::predict::track_record(&merged);
            // Structural: latest per target. Temporal: the next 24 h plus the last 24 h (scored).
            let mut latest: BTreeMap<String, Prediction> = BTreeMap::new();
            for p in merged.iter().filter(|p| p.kind == PredictionKind::Structural) {
                let keep = latest.get(&p.target).is_none_or(|q| q.made_at <= p.made_at);
                if keep {
                    latest.insert(p.target.clone(), p.clone());
                }
            }
            let mut temporal: Vec<Prediction> = merged
                .iter()
                .filter(|p| p.kind == PredictionKind::Temporal && p.resolves_at.is_some_and(|t| t >= now - Duration::hours(24) && t <= now + Duration::hours(25)))
                .cloned()
                .collect();
            temporal.sort_by_key(|p| p.resolves_at);
            let first = self.store.first_network_observation_at(network, presence_kinds::RADIO_WINDOW).await.map_err(|e| e.to_string())?;
            let history_days = first.map(|f| (now - f).num_minutes() as f64 / 1440.0).unwrap_or(0.0);
            let mut notes = vec!["Every prediction is stored when made and scored when its outcome is known; scores are compared with a simple baseline.".into()];
            if history_days < 14.0 {
                notes.push(format!("Temporal forecasts are hidden until two weeks of history exist ({history_days:.1} days so far) and they beat the seasonal-naive baseline."));
            }
            Ok(PredictionReport { network_id: network.to_string(), at: now, structural: latest.into_values().collect(), temporal, track_record, history_days, notes })
        }
        .boxed()
    }
}
