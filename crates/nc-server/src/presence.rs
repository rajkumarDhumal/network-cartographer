//! Presence / device-count / household-load monitor (plan Phase 9).
//!
//! Two blocking threads feed one async consumer:
//! - **radio** (always, when started): reads the connected AP's latest beacon every 2 s (BSS Load + TIM).
//!   No scan, nothing transmitted.
//! - **load** (only with the `external_lookups` consent, since it pings the first ISP hop): 4 tiny ICMP echoes
//!   per second to the gateway and the first hop, plus this computer's adapter counters.
//!
//! Stored (aggregated, owner-only): one radio window and one load window per minute, presence events (after a
//! 2-minute attribution delay, so the device's DHCP request can arrive), and finished load events.
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::presence::{PresenceControl, PresenceCtlError};
use nc_engine::load::{LoadConfig, LoadDetector, LoadUpdate};
use nc_engine::presence::{PresenceConfig, PresenceTracker, Sighting};
use nc_model::{
    DeviceCount, DhcpObservation, InterfaceSnapshot, LoadEvent, LoadSample, LoadWindow, Method, MonitorStatus, ObservationEnvelope, PresenceEvent,
    PresenceSummary, PrivacyClass, ProbeMethod, RadioSample, RadioWindow, Source, kinds, presence_kinds, traffic_kinds,
};
use nc_store::Store;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

use crate::netwatch::NetRx;
use crate::supervisor::{Supervised, persist_intent};

const RADIO_INTERVAL_MS: u32 = 2_000;
/// Presence events wait this long before attribution, so DHCP/ARP sightings of an arriving device exist.
const ATTRIBUTION_DELAY_S: i64 = 120;
/// A sibling radio's BSS Load counts towards "associated" only when its entry is this fresh.
const SIBLING_MAX_AGE_MS: i64 = 120_000;

/// Radio reads further apart than this (sleep, a stalled WLAN service) restart the presence tracker, so the
/// count before and after the gap is never reported as a join/leave.
const RADIO_GAP_S: i64 = 30;
/// Consecutive "not associated" reads before the radio thread reopens its WLAN handle (adapter replaced).
const REOPEN_AFTER_EMPTY_READS: u32 = 15;
/// At most this many notes are kept in the status.
const MAX_NOTES: usize = 8;

#[derive(Default)]
struct State {
    radio_running: bool,
    load_running: bool,
    since: Option<DateTime<Utc>>,
    beacons_available: Option<bool>,
    bss_load_available: Option<bool>,
    notes: Vec<String>,
    /// Supervisor note (paused / waiting / could not resume), shown first.
    supervisor_note: Option<String>,
    network: Option<Ulid>,
    session: Option<Ulid>,
    /// Latest associated-station total (connected + fresh siblings).
    associated: Option<(DateTime<Utc>, u32)>,
    ongoing_load: Option<LoadEvent>,
    last_count: Option<DeviceCount>,
}

enum Msg {
    Radio(nc_observe::host::RadioRead),
    Load(LoadSample),
    LoadEnded(Option<String>),
    RadioEnded(Option<String>),
}

pub struct PresenceManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    state: Mutex<State>,
    stop: Mutex<Option<Arc<AtomicBool>>>,
    net: NetRx,
    consumer: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The owner's intent (persisted as `presence_autostart`).
    wanted: AtomicBool,
    me: std::sync::Weak<PresenceManager>,
}

/// Settings key of the persisted "keep the presence monitor running" intent.
pub const INTENT_KEY: &str = "presence_autostart";

fn push_note(notes: &mut Vec<String>, note: String) {
    if !notes.contains(&note) {
        notes.push(note);
    }
    if notes.len() > MAX_NOTES {
        let extra = notes.len() - MAX_NOTES;
        notes.drain(..extra);
    }
}

impl PresenceManager {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>, net: NetRx) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            store,
            observer,
            events,
            state: Mutex::new(State::default()),
            stop: Mutex::new(None),
            consumer: Mutex::new(None),
            net,
            wanted: AtomicBool::new(false),
            me: me.clone(),
        })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    fn snapshot(&self) -> MonitorStatus {
        let s = self.state.lock().expect("presence state");
        MonitorStatus {
            radio_running: s.radio_running,
            load_running: s.load_running,
            since: s.since,
            radio_interval_ms: RADIO_INTERVAL_MS,
            beacons_available: s.beacons_available,
            bss_load_available: s.bss_load_available,
            load_consent: CONSENT.load(Ordering::Relaxed),
            notes: s.supervisor_note.iter().chain(s.notes.iter()).cloned().collect(),
        }
    }

    fn emit_status(&self) {
        let st = self.snapshot();
        self.emit("monitor.status", serde_json::to_value(&st).unwrap_or_default());
    }

    async fn store_obs(&self, session: Ulid, kind: &str, method: Method, payload: serde_json::Value) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-observe/presence".into(),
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

    async fn pick_network(&self) -> Result<(Ulid, Ulid), PresenceCtlError> {
        let other = |e: nc_store::StoreError| PresenceCtlError::Other(e.to_string());
        // Attribute to the network this computer is on now, never to a previous one.
        let link = self.net.borrow().link.clone();
        match crate::netwatch::bound_target(&self.store, self.observer, &link).await {
            Ok(Some(t)) => return Ok(t),
            Ok(None) => {}
            Err(crate::netwatch::PickError::Store(e)) => return Err(PresenceCtlError::Other(e)),
            Err(crate::netwatch::PickError::Down) => {
                return Err(PresenceCtlError::WifiUnavailable("The network is disconnected.".into()));
            }
            Err(crate::netwatch::PickError::Unknown) => {
                return Err(PresenceCtlError::Other("This network has not been observed yet: start a session on it first.".into()));
            }
        }
        if let Some(s) = self.store.current_session(self.observer).await.map_err(other)?
            && let (Ok(id), Some(n)) = (s.id.parse::<Ulid>(), s.network_id.as_deref().and_then(|n| n.parse::<Ulid>().ok()))
        {
            return Ok((n, id));
        }
        let n = self
            .store
            .latest_network()
            .await
            .map_err(other)?
            .ok_or_else(|| PresenceCtlError::Other("No network observed yet: start a session first.".into()))?;
        let s = self
            .store
            .latest_session_for_network(n)
            .await
            .map_err(other)?
            .ok_or_else(|| PresenceCtlError::Other("No session for this network.".into()))?;
        Ok((n, s))
    }

    /// Device sightings around `[from, to]` for attribution: DHCP discover/request = arrival; a device's
    /// last sighting (not seen since) = departure; first sighting = arrival.
    async fn sightings(&self, net: Ulid, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<Sighting> {
        let mut out = vec![];
        let devices = self.store.list_devices(Some(net), None).await.unwrap_or_default();
        let dhcp: Vec<DhcpObservation> = self
            .store
            .network_payloads_since::<DhcpObservation>(net, traffic_kinds::DHCP_OBSERVATION, from, 2_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        for d in dhcp.iter().filter(|d| d.at <= to && matches!(d.message_type.as_str(), "discover" | "request")) {
            let dev = devices.iter().find(|x| x.mac.as_deref() == Some(d.client_mac.as_str()));
            out.push(Sighting {
                at: d.at,
                device_id: dev.map(|x| x.id.clone()),
                mac: Some(d.client_mac.clone()),
                hostname: d.hostname.clone().or_else(|| dev.map(|x| x.display_name.clone())),
                appeared: true,
                source: format!("DHCP {}", d.message_type),
            });
        }
        let now = Utc::now();
        for x in &devices {
            if x.first_seen >= from && x.first_seen <= to {
                out.push(Sighting {
                    at: x.first_seen,
                    device_id: Some(x.id.clone()),
                    mac: x.mac.clone(),
                    hostname: Some(x.display_name.clone()),
                    appeared: true,
                    source: "first sighting".into(),
                });
            }
            // Last seen in the window and silent for at least a minute since.
            if x.last_seen >= from && x.last_seen <= to && now - x.last_seen > chrono::Duration::seconds(60) {
                out.push(Sighting {
                    at: x.last_seen,
                    device_id: Some(x.id.clone()),
                    mac: x.mac.clone(),
                    hostname: Some(x.display_name.clone()),
                    appeared: false,
                    source: "last sighting".into(),
                });
            }
        }
        out
    }

    async fn device_count(&self, net: Ulid) -> DeviceCount {
        let now = Utc::now();
        let associated = {
            let s = self.state.lock().expect("presence state");
            s.associated.filter(|(at, _)| now - *at < chrono::Duration::minutes(5)).map(|(_, n)| n)
        };
        let associated = match associated {
            Some(a) => Some(a),
            None => {
                // Monitor not running: fall back to the latest stored window if it is recent.
                let w: Option<RadioWindow> = self.store.latest_network_payload(net, presence_kinds::RADIO_WINDOW).await.ok().flatten();
                w.filter(|w| now - w.end < chrono::Duration::minutes(10)).and_then(|w| w.stations_last).map(u32::from)
            }
        };
        let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.ok().flatten();
        let mut exclude: Vec<String> = vec![];
        if let Some(s) = &snap {
            exclude.extend(s.ipv4.iter().map(|a| a.split('/').next().unwrap_or(a).to_string()));
            exclude.extend(s.gateways.iter().cloned());
        }
        let own_mac = snap.as_ref().and_then(|s| s.mac.clone()).map(|m| m.to_lowercase());
        let devices = self.store.list_devices(Some(net), None).await.unwrap_or_default();
        let recent: Vec<_> = devices
            .iter()
            .filter(|d| now - d.last_seen <= chrono::Duration::minutes(15))
            .filter(|d| !d.current_ip.as_ref().is_some_and(|ip| exclude.contains(ip)))
            .filter(|d| own_mac.is_none() || d.mac.as_ref().map(|m| m.to_lowercase()) != own_mac)
            .collect();
        let passive_only = recent.iter().filter(|d| !d.seen_by.is_empty() && d.seen_by.iter().all(|m| *m == ProbeMethod::Passive)).count() as u32;
        nc_engine::presence::device_count(now, associated, recent.len() as u32, passive_only, &[])
    }

    async fn consume(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Msg>, b: Bound) {
        let mut tracker = PresenceTracker::new(PresenceConfig::default());
        let mut detector = LoadDetector::new(LoadConfig::default());
        let mut radio_buf: Vec<RadioSample> = vec![];
        let mut load_buf: Vec<LoadSample> = vec![];
        let mut pending: VecDeque<PresenceEvent> = VecDeque::new();
        let mut hop = String::new();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut ended = (false, false);
        let (mut last_radio, mut last_load): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = (None, None);
        loop {
            tokio::select! {
                m = rx.recv() => {
                    let Some(m) = m else { break };
                    match m {
                        Msg::Radio(r) => {
                            let Some(c) = r.connected else { continue };
                            if is_gap(last_radio.replace(c.at), c.at) {
                                // Sleep or a stalled WLAN service: what changed during the gap is unknown, so
                                // start a fresh tracker (a confirmed event from before the gap still counts) and
                                // close the minute window at the gap.
                                info!("radio reads resumed after a gap; presence tracker restarted");
                                if let Some(ev) = tracker.flush() {
                                    pending.push_back(ev);
                                }
                                tracker = PresenceTracker::new(PresenceConfig::default());
                                self.flush(b, &mut radio_buf, &mut load_buf, &mut pending, &hop, false).await;
                            }
                            let mut total = c.stations.map(u32::from);
                            for s in r.siblings.iter().filter(|s| s.age_ms <= SIBLING_MAX_AGE_MS) {
                                if let (Some(t), Some(n)) = (total.as_mut(), s.stations) {
                                    *t += u32::from(n);
                                }
                            }
                            {
                                let mut st = self.state.lock().expect("presence state");
                                if c.tim_present { st.beacons_available = Some(true); } else if st.beacons_available.is_none() { st.beacons_available = Some(false); }
                                if c.stations.is_some() { st.bss_load_available = Some(true); } else if st.bss_load_available.is_none() { st.bss_load_available = Some(false); }
                                if let Some(t) = total { st.associated = Some((c.at, t)); }
                            }
                            for ev in tracker.push(&c) {
                                info!(kind = ?ev.kind, before = ev.stations_before, after = ev.stations_after, "presence change");
                                pending.push_back(ev);
                            }
                            radio_buf.push(c);
                        }
                        Msg::Load(s) => {
                            if is_gap(last_load.replace(s.at), s.at) {
                                // The load baseline and any ongoing event do not survive a gap.
                                detector = LoadDetector::new(LoadConfig::default());
                                self.state.lock().expect("presence state").ongoing_load = None;
                            }
                            for u in detector.push(&s) {
                                match u {
                                    LoadUpdate::Started(e) => {
                                        self.state.lock().expect("presence state").ongoing_load = Some(e.clone());
                                        self.emit("load.event", serde_json::to_value(&e).unwrap_or_default());
                                    }
                                    LoadUpdate::Ended(e) => {
                                        self.state.lock().expect("presence state").ongoing_load = None;
                                        self.store_obs(b.session, presence_kinds::LOAD_EVENT, Method::ActiveProbe, serde_json::to_value(&e).unwrap_or_default()).await;
                                        self.emit("load.event", serde_json::to_value(&e).unwrap_or_default());
                                    }
                                }
                            }
                            load_buf.push(s);
                        }
                        Msg::LoadEnded(err) => {
                            ended.1 = true;
                            let mut st = self.state.lock().expect("presence state");
                            st.load_running = false;
                            st.ongoing_load = None;
                            if let Some(e) = err { push_note(&mut st.notes, e); }
                            drop(st);
                            self.emit_status();
                        }
                        Msg::RadioEnded(err) => {
                            ended.0 = true;
                            let mut st = self.state.lock().expect("presence state");
                            st.radio_running = false;
                            if let Some(e) = err { push_note(&mut st.notes, e); }
                            drop(st);
                            self.emit_status();
                        }
                    }
                }
                _ = tick.tick() => {
                    if hop.is_empty() { hop = HOP.lock().map(|h| h.clone()).unwrap_or_default(); }
                    self.flush(b, &mut radio_buf, &mut load_buf, &mut pending, &hop, false).await;
                }
            }
            if ended == (true, true) {
                break;
            }
        }
        if let Some(ev) = tracker.flush() {
            pending.push_back(ev);
        }
        self.flush(b, &mut radio_buf, &mut load_buf, &mut pending, &hop, true).await;
        self.emit_status();
    }

    async fn flush(&self, b: Bound, radio: &mut Vec<RadioSample>, load: &mut Vec<LoadSample>, pending: &mut VecDeque<PresenceEvent>, hop: &str, all: bool) {
        if let Some(w) = nc_engine::presence::aggregate_window(radio) {
            self.store_obs(b.session, presence_kinds::RADIO_WINDOW, Method::Api, serde_json::to_value(&w).unwrap_or_default()).await;
        }
        radio.clear();
        if let Some(w) = nc_engine::load::aggregate_window(hop, load) {
            self.store_obs(b.session, presence_kinds::LOAD_WINDOW, Method::ActiveProbe, serde_json::to_value(&w).unwrap_or_default()).await;
        }
        load.clear();
        let net = Some(b.net);
        let now = Utc::now();
        while let Some(ev) = pending.front() {
            if !all && now - ev.at < chrono::Duration::seconds(ATTRIBUTION_DELAY_S) {
                break;
            }
            let mut ev = pending.pop_front().expect("front");
            if let Some(net) = net {
                let s = self.sightings(net, ev.at - chrono::Duration::minutes(16), ev.at + chrono::Duration::minutes(3)).await;
                nc_engine::presence::attribute(&mut ev, &s);
            }
            self.store_obs(b.session, presence_kinds::PRESENCE_EVENT, Method::Api, serde_json::to_value(&ev).unwrap_or_default()).await;
            self.emit("presence.event", serde_json::to_value(&ev).unwrap_or_default());
        }
        if let Some(net) = net {
            let c = self.device_count(net).await;
            let changed = {
                let mut st = self.state.lock().expect("presence state");
                let ch = st.last_count.as_ref().is_none_or(|p| {
                    (p.associated, p.seen_recently, p.total_low, p.total_high) != (c.associated, c.seen_recently, c.total_low, c.total_high)
                });
                st.last_count = Some(c.clone());
                ch
            };
            if changed {
                self.emit("presence.count", serde_json::to_value(&c).unwrap_or_default());
            }
        }
    }
}

/// First ISP hop used by the load thread (shared for the window label).
static HOP: Mutex<String> = Mutex::new(String::new());
/// Last known `external_lookups` consent (status() is synchronous).
static CONSENT: AtomicBool = AtomicBool::new(false);

/// The (network, session) a monitor run attributes its data to; fixed for the run.
#[derive(Debug, Clone, Copy)]
struct Bound {
    net: Ulid,
    session: Ulid,
}

/// True when consecutive readings are further apart than [`RADIO_GAP_S`] (or go backwards).
fn is_gap(prev: Option<DateTime<Utc>>, at: DateTime<Utc>) -> bool {
    prev.is_some_and(|p| at - p > chrono::Duration::seconds(RADIO_GAP_S) || at < p)
}

/// Next read deadline: one interval after the previous deadline, but never in the past (after sleep the
/// monotonic clock may have jumped; catching up would read back-to-back).
fn next_deadline(prev: std::time::Instant, now: std::time::Instant, interval: Duration) -> std::time::Instant {
    let next = prev + interval;
    if next < now { now + interval } else { next }
}

#[cfg(windows)]
fn radio_thread(stop: Arc<AtomicBool>, tx: mpsc::UnboundedSender<Msg>) {
    let Some(mut reader) = nc_observe::host::RadioReader::new() else {
        let _ = tx.send(Msg::RadioEnded(Some("The Wi-Fi interface went away.".into())));
        return;
    };
    let interval = Duration::from_millis(u64::from(RADIO_INTERVAL_MS));
    let mut next = std::time::Instant::now();
    let mut empty = 0u32;
    while !stop.load(Ordering::SeqCst) {
        let r = reader.read();
        if r.connected.is_none() {
            empty += 1;
            // Not associated for a while: the adapter may have been replaced (new GUID) or the WLAN service
            // restarted, so reopen the handle (local call, nothing transmitted). Keep the old one if that fails.
            if empty % REOPEN_AFTER_EMPTY_READS == 0
                && let Some(r2) = nc_observe::host::RadioReader::new()
            {
                reader = r2;
            }
        } else {
            empty = 0;
        }
        if tx.send(Msg::Radio(r)).is_err() {
            return;
        }
        next = next_deadline(next, std::time::Instant::now(), interval);
        while std::time::Instant::now() < next && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = tx.send(Msg::RadioEnded(None));
}

fn load_thread(gateway: Ipv4Addr, hop: Ipv4Addr, if_index: u32, stop: Arc<AtomicBool>, tx: mpsc::UnboundedSender<Msg>) {
    let mut probe = nc_observe::load::LoadProbe::new(gateway, hop, if_index);
    while !stop.load(Ordering::SeqCst) {
        if !CONSENT.load(Ordering::Relaxed) {
            let _ = tx.send(Msg::LoadEnded(Some("The load sensor stopped because internet diagnostics were turned off.".into())));
            return;
        }
        if tx.send(Msg::Load(probe.sample_second())).is_err() {
            return;
        }
    }
    let _ = tx.send(Msg::LoadEnded(None));
}

impl PresenceManager {
    /// Start the monitor; `actor` is "user" (API) or "system" (supervisor).
    async fn start_impl(&self, actor: &'static str) -> Result<MonitorStatus, PresenceCtlError> {
        {
            let me = self.me.upgrade().ok_or_else(|| PresenceCtlError::Other("shutting down".into()))?;
            if self.state.lock().expect("presence state").radio_running {
                return Err(PresenceCtlError::Running);
            }
            let (net, session) = self.pick_network().await?;
            #[cfg(windows)]
            let connected = tokio::task::spawn_blocking(|| nc_observe::host::RadioReader::new().map(|r| r.read().connected.is_some()))
                .await
                .map_err(|e| PresenceCtlError::Other(e.to_string()))?;
            #[cfg(not(windows))]
            let connected: Option<bool> = None;
            match connected {
                None => return Err(PresenceCtlError::WifiUnavailable("This computer has no Wi-Fi interface (or the WLAN service is off).".into())),
                Some(false) => {
                    return Err(PresenceCtlError::WifiUnavailable(
                        "Wi-Fi is not connected: the monitor reads the connected access point's beacons.".into(),
                    ));
                }
                Some(true) => {}
            }
            let consent = self.store.external_lookups_enabled().await;
            CONSENT.store(consent, Ordering::Relaxed);
            let mut notes = vec![];

            // Load sensor: gateway + first ISP hop, only with consent.
            let mut load_target = None;
            if consent {
                let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.ok().flatten();
                let gw = snap.as_ref().and_then(|s| s.gateways.iter().find_map(|g| g.parse::<Ipv4Addr>().ok()));
                let if_index = nc_observe::host::egress_if_index();
                match (gw, if_index) {
                    (Some(gw), Some(idx)) => {
                        // Up to 3 tries (ISP routers rate-limit TTL-expired replies), then the hop the last
                        // infrastructure traceroute recorded.
                        let mut hop = tokio::task::spawn_blocking(move || {
                            let limiter = nc_observe::discovery::RateLimiter::new(2, 8);
                            (0..3).find_map(|_| nc_observe::load::first_hop(gw, &limiter))
                        })
                        .await
                        .ok()
                        .flatten();
                        if hop.is_none() {
                            let report: Option<nc_model::UpstreamReport> =
                                self.store.latest_network_payload(net, nc_model::upstream_kinds::UPSTREAM_REPORT).await.ok().flatten();
                            hop = report
                                .and_then(|r| {
                                    r.traceroutes.iter().find_map(|t| {
                                        t.hops
                                            .iter()
                                            .find(|h| h.ttl == 2)
                                            .and_then(|h| h.responder.as_deref())
                                            .and_then(|x| x.parse::<Ipv4Addr>().ok())
                                    })
                                })
                                .filter(|h| *h != gw);
                        }
                        match hop {
                            Some(h) => load_target = Some((gw, h, idx)),
                            None => notes.push("The load sensor is off: the first hop beyond the router did not answer.".into()),
                        }
                    }
                    _ => notes.push("The load sensor is off: no IPv4 gateway is known yet.".into()),
                }
            } else {
                notes.push("The load sensor is off: it pings the first ISP hop, which needs the internet-diagnostics setting.".into());
            }

            {
                let mut s = self.state.lock().expect("presence state");
                if s.radio_running {
                    return Err(PresenceCtlError::Running);
                }
                *s = State {
                    radio_running: true,
                    load_running: load_target.is_some(),
                    since: Some(Utc::now()),
                    notes,
                    network: Some(net),
                    session: Some(session),
                    ..State::default()
                };
            }
            let stop = Arc::new(AtomicBool::new(false));
            *self.stop.lock().expect("stop") = Some(stop.clone());
            let (tx, rx) = mpsc::unbounded_channel();
            let consumer = tokio::spawn(me.clone().consume(rx, Bound { net, session }));
            *self.consumer.lock().expect("consumer") = Some(consumer);
            #[cfg(windows)]
            {
                let (st, tx2) = (stop.clone(), tx.clone());
                std::thread::Builder::new()
                    .name("nc-radio".into())
                    .spawn(move || radio_thread(st, tx2))
                    .map_err(|e| PresenceCtlError::Other(e.to_string()))?;
            }
            match load_target {
                Some((gw, hop, idx)) => {
                    if let Ok(mut h) = HOP.lock() {
                        *h = hop.to_string();
                    }
                    std::thread::Builder::new()
                        .name("nc-load".into())
                        .spawn(move || load_thread(gw, hop, idx, stop, tx))
                        .map_err(|e| PresenceCtlError::Other(e.to_string()))?;
                }
                None => {
                    let _ = tx.send(Msg::LoadEnded(None));
                }
            }
            let _ = self
                .store
                .audit(actor, "presence.start", None, json!({ "network": net.to_string(), "load_sensor": load_target.is_some() }))
                .await;
            info!(load = load_target.is_some(), actor, "presence monitor started");
            self.emit_status();
            Ok(self.snapshot())
        }
    }

    /// Stop the monitor and wait for its final flush; `note` (supervisor pauses) is shown in the status.
    async fn stop_impl(&self, actor: &'static str, note: Option<String>) -> MonitorStatus {
        let flag = self.stop.lock().expect("stop").take();
        if let Some(f) = flag {
            f.store(true, Ordering::SeqCst);
            let _ = self.store.audit(actor, "presence.stop", None, json!({ "note": note })).await;
            // The load thread finishes its current 1 s sample (≤ ~2 s); the radio thread checks every 100 ms.
            // Waiting for the consumer means its final windows are stored before a restart rebinds the monitor.
            let consumer = self.consumer.lock().expect("consumer").take();
            if let Some(c) = consumer
                && tokio::time::timeout(Duration::from_secs(10), c).await.is_err()
            {
                warn!("presence consumer did not finish within 10 s");
            }
        }
        {
            let mut s = self.state.lock().expect("presence state");
            s.supervisor_note = note;
        }
        self.emit_status();
        self.snapshot()
    }
}

impl Supervised for PresenceManager {
    fn what(&self) -> &'static str {
        "presence monitor"
    }
    fn intent_key(&self) -> &'static str {
        INTENT_KEY
    }
    fn wanted(&self) -> bool {
        self.wanted.load(Ordering::SeqCst)
    }
    fn set_wanted(&self, on: bool) {
        self.wanted.store(on, Ordering::SeqCst);
    }
    fn running(&self) -> bool {
        self.state.lock().map(|s| s.radio_running).unwrap_or(false)
    }
    fn bound_network(&self) -> Option<Ulid> {
        self.state.lock().ok().filter(|s| s.radio_running).and_then(|s| s.network)
    }
    fn consent(&self) -> BoxFuture<'_, bool> {
        // The radio part needs no consent; the load sensor checks `external_lookups` itself at start.
        async { true }.boxed()
    }
    fn start_system(&self) -> BoxFuture<'_, Result<(), String>> {
        async move {
            match self.start_impl("system").await {
                Ok(_) | Err(PresenceCtlError::Running) => Ok(()),
                Err(PresenceCtlError::WifiUnavailable(e)) | Err(PresenceCtlError::Other(e)) => Err(e),
            }
        }
        .boxed()
    }
    fn stop_system(&self, note: Option<String>) -> BoxFuture<'_, ()> {
        async move {
            self.stop_impl("system", note).await;
        }
        .boxed()
    }
    fn set_note(&self, note: Option<String>) {
        let changed = {
            let mut s = self.state.lock().expect("presence state");
            let changed = s.supervisor_note != note;
            s.supervisor_note = note;
            changed
        };
        if changed {
            self.emit_status();
        }
    }
}

impl PresenceControl for PresenceManager {
    fn status(&self) -> MonitorStatus {
        self.snapshot()
    }

    /// Owner start: on success the intent is persisted, so the monitor resumes after a restart.
    fn start(&self) -> BoxFuture<'_, Result<MonitorStatus, PresenceCtlError>> {
        async move {
            let st = self.start_impl("user").await?;
            self.set_wanted(true);
            persist_intent(&self.store, INTENT_KEY, true).await;
            Ok(st)
        }
        .boxed()
    }

    /// Owner stop: clears the intent (also stops the supervisor from resuming a paused monitor).
    fn stop(&self) -> BoxFuture<'_, MonitorStatus> {
        async move {
            self.set_wanted(false);
            persist_intent(&self.store, INTENT_KEY, false).await;
            self.stop_impl("user", None).await
        }
        .boxed()
    }

    fn summary(&self, network: Ulid, hours: i64) -> BoxFuture<'_, Result<PresenceSummary, String>> {
        async move {
            let end = Utc::now();
            let start = end - chrono::Duration::hours(hours);
            let e = |x: nc_store::StoreError| x.to_string();
            let radio: Vec<RadioWindow> =
                self.store.network_payloads_since(network, presence_kinds::RADIO_WINDOW, start, 25_000).await.map_err(e)?.into_iter().map(|(_, w)| w).collect();
            let mut events: Vec<PresenceEvent> =
                self.store.network_payloads_since(network, presence_kinds::PRESENCE_EVENT, start, 5_000).await.map_err(e)?.into_iter().map(|(_, w)| w).collect();
            let load: Vec<LoadWindow> =
                self.store.network_payloads_since(network, presence_kinds::LOAD_WINDOW, start, 25_000).await.map_err(e)?.into_iter().map(|(_, w)| w).collect();
            let mut load_events: Vec<LoadEvent> =
                self.store.network_payloads_since(network, presence_kinds::LOAD_EVENT, start, 5_000).await.map_err(e)?.into_iter().map(|(_, w)| w).collect();
            if let Some(o) = self.state.lock().ok().and_then(|s| s.ongoing_load.clone()) {
                load_events.push(o);
            }
            events.sort_by_key(|e| std::cmp::Reverse(e.at));
            load_events.sort_by_key(|e| std::cmp::Reverse(e.start));
            let count = Some(self.device_count(network).await);
            let mut notes = vec![
                "Station counts come from the access point's own beacons (BSS Load); they include this computer and only cover the radio this computer is connected to, plus sibling radios when Windows has a fresh entry.".into(),
                "Joins and leaves are inferred from count changes; association IDs in the beacon's TIM are hints, not device identities.".into(),
            ];
            if radio.is_empty() {
                notes.push("No radio data in this period: start the monitor.".into());
            }
            Ok(PresenceSummary { network_id: network.to_string(), start, end, monitor: self.snapshot(), count, events, radio, load, load_events, notes })
        }
        .boxed()
    }
}

/// Keep the consent cache fresh: the load thread stops when consent is withdrawn.
pub async fn housekeeping(store: Store) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    loop {
        tick.tick().await;
        CONSENT.store(store.external_lookups_enabled().await, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn gaps_restart_the_tracker() {
        let t = Utc.timestamp_opt(1_000_000, 0).unwrap();
        assert!(!is_gap(None, t));
        assert!(!is_gap(Some(t), t + chrono::Duration::seconds(2)));
        assert!(!is_gap(Some(t), t + chrono::Duration::seconds(RADIO_GAP_S)));
        assert!(is_gap(Some(t), t + chrono::Duration::seconds(RADIO_GAP_S + 1)));
        // Laptop asleep overnight.
        assert!(is_gap(Some(t), t + chrono::Duration::hours(9)));
        // Clock stepped back.
        assert!(is_gap(Some(t), t - chrono::Duration::seconds(5)));
    }

    #[test]
    fn deadline_never_catches_up_in_a_burst() {
        let i = Duration::from_millis(2_000);
        let t0 = std::time::Instant::now();
        // Normal cadence: one interval after the previous deadline.
        assert_eq!(next_deadline(t0, t0 + Duration::from_millis(30), i), t0 + i);
        // After a long stall (sleep), the next read is one interval from now, not hundreds of back-to-back reads.
        let late = t0 + Duration::from_secs(3_600);
        assert_eq!(next_deadline(t0, late, i), late + i);
    }

    #[test]
    fn notes_are_deduplicated_and_capped() {
        let mut v = vec![];
        for _ in 0..3 {
            push_note(&mut v, "same".into());
        }
        assert_eq!(v, vec!["same".to_string()]);
        for i in 0..20 {
            push_note(&mut v, format!("n{i}"));
        }
        assert_eq!(v.len(), MAX_NOTES);
        assert_eq!(v.last().map(String::as_str), Some("n19"));
    }
}
