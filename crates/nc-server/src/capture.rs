//! Passive capture manager (Phase 7, v1.1 scope: Wi-Fi client vantage).
//!
//! A dedicated OS thread runs the Npcap loop and aggregates frames in memory; every `WINDOW_S` seconds the
//! window (headers only, never payload) is sent to an async task that joins PIDs, stores observations,
//! resolves passively heard hosts into the inventory and runs the passive detectors.
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::traffic::{CaptureControl, CaptureCtlError};
use nc_model::{
    CaptureStatus, DnsObservation, FlowWindow, InterfaceSnapshot, Method, ObservationEnvelope, PrivacyClass, ProbeMethod, Proto, Reconciliation,
    ServiceAnnouncement, Source, TrafficSummary, kinds, traffic_kinds,
};
use nc_observe::capture::aggregate::{Aggregator, WindowOutput};
use nc_store::Store;
use nc_store::findings::CheckScope;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

use crate::infra::Analyzer;
use crate::netwatch::NetRx;
use crate::supervisor::{Supervised, persist_intent};

const WINDOW_S: u32 = 30;
const SNAPLEN: u32 = 2048;

#[derive(Default)]
struct State {
    running: bool,
    interface: Option<String>,
    started_at: Option<DateTime<Utc>>,
    packets: u64,
    bytes: u64,
    dropped: u64,
    windows: u64,
    error: Option<String>,
    network: Option<Ulid>,
    session: Option<Ulid>,
}

enum Msg {
    Window(Box<WindowOutput>),
    Tick { packets: u64, bytes: u64, dropped: u64 },
    Ended(Option<String>),
}

pub struct CaptureManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    analyzer: Arc<Analyzer>,
    state: Mutex<State>,
    stop: Mutex<Option<Arc<AtomicBool>>>,
    consumer: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Shared with the assessor's coverage report.
    pub active: Arc<AtomicBool>,
    net: NetRx,
    /// The owner's intent (persisted as `capture_autostart`).
    wanted: AtomicBool,
    me: std::sync::Weak<CaptureManager>,
}

/// Settings key of the persisted "keep passive capture running" intent.
pub const INTENT_KEY: &str = "capture_autostart";

/// The (network, session) a capture run attributes its windows to; fixed for the run.
#[derive(Debug, Clone, Copy)]
struct Bound {
    net: Ulid,
    session: Ulid,
}

impl CaptureManager {
    pub fn new(
        store: Store,
        observer: Ulid,
        events: broadcast::Sender<ServerEvent>,
        analyzer: Arc<Analyzer>,
        active: Arc<AtomicBool>,
        net: NetRx,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            store,
            observer,
            events,
            analyzer,
            state: Mutex::new(State::default()),
            stop: Mutex::new(None),
            consumer: Mutex::new(None),
            active,
            net,
            wanted: AtomicBool::new(false),
            me: me.clone(),
        })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    fn snapshot_status(&self) -> CaptureStatus {
        let s = self.state.lock().expect("capture state");
        CaptureStatus {
            npcap_installed: npcap_version().is_some(),
            npcap_version: npcap_version(),
            consent: false, // filled by status()/start() from the store
            running: s.running,
            interface: s.interface.clone(),
            started_at: s.started_at,
            packets: s.packets,
            bytes: s.bytes,
            dropped: s.dropped,
            windows_flushed: s.windows,
            window_s: WINDOW_S,
            error: s.error.clone(),
        }
    }

    async fn full_status(&self) -> CaptureStatus {
        let mut st = self.snapshot_status();
        st.consent = self.store.passive_capture_enabled().await;
        st
    }

    async fn store_obs(&self, session: Ulid, kind: &str, payload: serde_json::Value, privacy: PrivacyClass) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-observe/capture".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            Method::PassiveCapture,
            kind,
            payload,
            privacy,
        );
        if let Err(e) = self.store.insert_observations(&[env]).await {
            warn!("storing {kind} failed: {e}");
        }
    }

    async fn consume(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Msg>, b: Bound, flag: Arc<AtomicBool>) {
        let mut last_status = Instant::now() - Duration::from_secs(10);
        while let Some(m) = rx.recv().await {
            match m {
                Msg::Tick { packets, bytes, dropped } => {
                    {
                        let mut s = self.state.lock().expect("capture state");
                        s.packets = packets;
                        s.bytes = bytes;
                        s.dropped = dropped;
                    }
                    if last_status.elapsed() >= Duration::from_secs(5) {
                        last_status = Instant::now();
                        let st = self.full_status().await;
                        self.emit("capture.status", serde_json::to_value(&st).unwrap_or_default());
                    }
                }
                Msg::Window(out) => {
                    self.state.lock().expect("capture state").windows += 1;
                    // Always the run's own network: a restart on another network never receives these.
                    self.process_window(b.net, b.session, *out).await;
                }
                Msg::Ended(err) => {
                    {
                        let mut s = self.state.lock().expect("capture state");
                        s.running = false;
                        s.error = err.clone();
                    }
                    self.active.store(false, Ordering::SeqCst);
                    {
                        let mut stop = self.stop.lock().expect("stop");
                        if stop.as_ref().is_some_and(|f| Arc::ptr_eq(f, &flag)) {
                            *stop = None;
                        }
                    }
                    let st = self.full_status().await;
                    self.emit("capture.status", serde_json::to_value(&st).unwrap_or_default());
                    match err {
                        Some(e) => warn!("capture ended: {e}"),
                        None => info!("capture stopped"),
                    }
                }
            }
        }
    }

    async fn process_window(&self, net: Ulid, session: Ulid, mut out: WindowOutput) {
        // Join processes by (proto, local port) from the OS connection table (IPv4; others stay unknown).
        let conns = tokio::task::spawn_blocking(nc_observe::host::connections).await.unwrap_or_default();
        let mut by_port: HashMap<(&'static str, u16), (u32, Option<String>)> = HashMap::new();
        for c in &conns {
            let proto = match c.proto {
                Proto::Tcp => "tcp",
                Proto::Udp => "udp",
            };
            if let Some(port) = c.local.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
                by_port.entry((proto, port)).or_insert((c.pid, c.process.clone()));
            }
        }
        for f in &mut out.window.flows {
            let port = f.local.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
            let key = match f.proto.as_str() {
                "tcp" => port.map(|p| ("tcp", p)),
                "udp" => port.map(|p| ("udp", p)),
                _ => None,
            };
            if let Some((pid, process)) = key.and_then(|k| by_port.get(&k)) {
                f.pid = Some(*pid);
                f.process = process.clone();
            }
        }

        let w = &out.window;
        let flows = w.flows.len();
        let (packets, bytes) = (w.totals.all.packets, w.totals.all.bytes);
        self.store_obs(session, traffic_kinds::FLOW_WINDOW, serde_json::to_value(w).unwrap_or_default(), PrivacyClass::Behavioural).await;
        if !out.census.senders.is_empty() || !out.census.arp_intents.is_empty() {
            self.store_obs(
                session,
                traffic_kinds::BROADCAST_CENSUS,
                serde_json::to_value(&out.census).unwrap_or_default(),
                PrivacyClass::ThirdPartyIdentifier,
            )
            .await;
        }
        if !out.services.devices.is_empty() {
            self.store_obs(
                session,
                nc_model::lan_kinds::SERVICE_CENSUS,
                serde_json::to_value(&out.services).unwrap_or_default(),
                PrivacyClass::ThirdPartyIdentifier,
            )
            .await;
        }
        for d in &out.dns {
            self.store_obs(session, traffic_kinds::DNS_OBSERVATION, serde_json::to_value(d).unwrap_or_default(), PrivacyClass::Behavioural).await;
        }
        for d in &out.dhcp {
            self.store_obs(session, traffic_kinds::DHCP_OBSERVATION, serde_json::to_value(d).unwrap_or_default(), PrivacyClass::ThirdPartyIdentifier)
                .await;
        }
        for r in &out.ra {
            self.store_obs(session, traffic_kinds::ROUTER_ADVERT, serde_json::to_value(r).unwrap_or_default(), PrivacyClass::ThirdPartyIdentifier)
                .await;
        }
        for a in &out.arp {
            self.store_obs(session, traffic_kinds::ARP_OBSERVATION, serde_json::to_value(a).unwrap_or_default(), PrivacyClass::ThirdPartyIdentifier)
                .await;
        }

        // Passively heard hosts join the inventory (observe tier: listening only).
        for s in &out.sightings {
            let Some(ip) = &s.ipv4 else { continue };
            let ann = ServiceAnnouncement {
                ip: ip.clone(),
                method: Some(ProbeMethod::Passive),
                names: s.names.clone(),
                services: s.attributes.get("mdns_services").map(|v| v.split(',').map(str::to_owned).collect()).unwrap_or_default(),
                attributes: s.attributes.clone(),
            };
            match self.store.resolve_sighting(net, ip, Some(&s.mac), ProbeMethod::Passive, Some(&ann), s.at).await {
                Ok(res) if res.created => {
                    self.emit("device.discovered", json!({ "device_id": res.device_id.to_string(), "network_id": net.to_string() }))
                }
                Ok(_) => {}
                Err(e) => warn!("passive sighting {ip} not resolved: {e}"),
            }
        }

        // Passive detections. Never auto-resolved: one quiet window is not evidence of absence.
        if !out.arp.is_empty() || !out.dhcp.is_empty() || !out.ra.is_empty() {
            let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.ok().flatten();
            let gw = snap.as_ref().and_then(|s| s.gateways.first().cloned());
            let gw_macs: Vec<String> = match &gw {
                Some(g) => self
                    .store
                    .list_devices(Some(net), None)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| d.current_ip.as_deref() == Some(g.as_str()))
                    .filter_map(|d| d.mac)
                    .collect(),
                None => vec![],
            };
            let findings = nc_engine::passive::passive_findings(gw.as_deref(), &gw_macs, &out.arp, &out.dhcp, &out.ra, Utc::now());
            if !findings.is_empty() {
                match self.store.upsert_findings(net, &findings, &CheckScope { categories: vec![], ips: None }, Utc::now()).await {
                    Ok(o) if o.new + o.reopened > 0 => {
                        let total_open = self.store.list_findings(net, &[nc_model::FindingStatus::Open]).await.map(|v| v.len()).unwrap_or(0);
                        self.emit(
                            "findings.changed",
                            json!({ "network_id": net.to_string(), "new": o.new + o.reopened, "resolved": 0, "total_open": total_open }),
                        );
                    }
                    Ok(_) => {}
                    Err(e) => warn!("storing passive findings failed: {e}"),
                }
            }
        }
        self.emit(
            "traffic.window",
            json!({ "network_id": net.to_string(), "start": w.start, "end": w.end, "packets": packets, "bytes": bytes, "flows": flows }),
        );
    }

    async fn pick_network(&self) -> Result<(Ulid, Ulid), CaptureCtlError> {
        let other = |e: nc_store::StoreError| CaptureCtlError::Other(e.to_string());
        // Attribute to the network this computer is on now, never to a previous one.
        let link = self.net.borrow().link.clone();
        match crate::netwatch::bound_target(&self.store, self.observer, &link).await {
            Ok(Some(t)) => return Ok(t),
            Ok(None) => {}
            Err(crate::netwatch::PickError::Store(e)) => return Err(CaptureCtlError::Other(e)),
            Err(crate::netwatch::PickError::Down) => return Err(CaptureCtlError::Other("The network is disconnected.".into())),
            Err(crate::netwatch::PickError::Unknown) => {
                return Err(CaptureCtlError::Other("This network has not been observed yet: start a session on it first.".into()));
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
            .ok_or_else(|| CaptureCtlError::Other("No network observed yet: start a session first.".into()))?;
        let s = self
            .store
            .latest_session_for_network(n)
            .await
            .map_err(other)?
            .ok_or_else(|| CaptureCtlError::Other("No session for this network.".into()))?;
        Ok((n, s))
    }
}

fn npcap_version() -> Option<String> {
    nc_observe::npcap_version()
}

#[cfg(windows)]
fn egress_guid() -> Option<(String, String)> {
    let idx = nc_observe::windows::egress::best_interface_to_internet()?;
    nc_observe::windows::egress::all_adapters().into_iter().find(|a| a.if_index == idx).map(|a| (a.adapter_name, a.friendly_name))
}
#[cfg(not(windows))]
fn egress_guid() -> Option<(String, String)> {
    None
}

/// The capture thread: Npcap loop + in-memory aggregation; windows are handed to the async consumer.
#[cfg(windows)]
fn capture_thread(guid: String, iface: String, stop: Arc<AtomicBool>, tx: mpsc::UnboundedSender<Msg>) {
    use nc_observe::capture::live;
    let local = live::local_identity(&guid);
    let agg = RefCell::new(Aggregator::new(local, iface, Utc::now()));
    let counters = RefCell::new((0u64, 0u64));
    let mut last_flush = Instant::now();
    let mut last_drop = 0u64;
    let res = live::run_capture(
        &guid,
        SNAPLEN,
        &stop,
        |f| {
            let mut c = counters.borrow_mut();
            c.0 += 1;
            c.1 += u64::from(f.orig_len);
            agg.borrow_mut().ingest(&f);
        },
        |stats| {
            let dropped = stats.map(|s| s.dropped + s.if_dropped).unwrap_or(last_drop);
            let (p, b) = *counters.borrow();
            let _ = tx.send(Msg::Tick { packets: p, bytes: b, dropped });
            if last_flush.elapsed() >= Duration::from_secs(u64::from(WINDOW_S)) {
                last_flush = Instant::now();
                let out = agg.borrow_mut().flush(Utc::now(), dropped.saturating_sub(last_drop));
                last_drop = dropped;
                let _ = tx.send(Msg::Window(Box::new(out)));
            }
        },
    );
    // Final partial window so nothing captured is lost on stop.
    let out = agg.borrow_mut().flush(Utc::now(), 0);
    let _ = tx.send(Msg::Window(Box::new(out)));
    let _ = tx.send(Msg::Ended(res.err().map(|e| e.to_string())));
}

impl CaptureManager {
    /// Start capture; `actor` is "user" (API) or "system" (supervisor).
    async fn start_impl(&self, actor: &'static str) -> Result<CaptureStatus, CaptureCtlError> {
        let consent = self.store.passive_capture_enabled().await;
        CONSENT_CACHE.store(consent, Ordering::Relaxed);
        if !consent {
            return Err(CaptureCtlError::ConsentRequired);
        }
        if npcap_version().is_none() {
            return Err(CaptureCtlError::NpcapUnavailable(
                "Install Npcap (npcap.com) to enable passive capture; everything else works without it.".into(),
            ));
        }
        let me = self.me.upgrade().ok_or_else(|| CaptureCtlError::Other("shutting down".into()))?;
        if self.state.lock().expect("capture state").running {
            return Err(CaptureCtlError::Running);
        }
        let (net, session) = self.pick_network().await?;
        let (guid, iface) = egress_guid().ok_or_else(|| CaptureCtlError::Other("No network adapter with internet access.".into()))?;
        {
            let mut s = self.state.lock().expect("capture state");
            if s.running {
                return Err(CaptureCtlError::Running);
            }
            *s = State {
                running: true,
                interface: Some(iface.clone()),
                started_at: Some(Utc::now()),
                network: Some(net),
                session: Some(session),
                ..State::default()
            };
        }
        let stop = Arc::new(AtomicBool::new(false));
        *self.stop.lock().expect("stop") = Some(stop.clone());
        self.active.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        let consumer = tokio::spawn(me.clone().consume(rx, Bound { net, session }, stop.clone()));
        *self.consumer.lock().expect("consumer") = Some(consumer);
        #[cfg(windows)]
        {
            let iface2 = iface.clone();
            if let Err(e) = std::thread::Builder::new().name("nc-capture".into()).spawn(move || capture_thread(guid, iface2, stop, tx)) {
                // The sender went with the failed closure, so the consumer ends; mark the run as not running.
                let mut s = self.state.lock().expect("capture state");
                s.running = false;
                s.error = Some(e.to_string());
                self.active.store(false, Ordering::SeqCst);
                return Err(CaptureCtlError::Other(e.to_string()));
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (guid, stop, tx);
        }
        let _ = self
            .store
            .audit(actor, "capture.start", None, json!({ "interface": iface, "network": net.to_string(), "promiscuous": false }))
            .await;
        info!(interface = %iface, actor, "passive capture started");
        let st = self.full_status().await;
        self.emit("capture.status", serde_json::to_value(&st).unwrap_or_default());
        Ok(st)
    }

    /// Stop capture and wait for the final window to be stored; `note` (supervisor pauses) is shown as the
    /// status error.
    async fn stop_impl(&self, actor: &'static str, note: Option<String>) -> CaptureStatus {
        let flag = self.stop.lock().expect("stop").clone();
        if let Some(f) = flag {
            f.store(true, Ordering::SeqCst);
            let _ = self.store.audit(actor, "capture.stop", None, json!({ "note": note })).await;
            // The thread notices within ~300 ms; the consumer then stores the final partial window.
            let consumer = self.consumer.lock().expect("consumer").take();
            if let Some(c) = consumer
                && tokio::time::timeout(Duration::from_secs(10), c).await.is_err()
            {
                warn!("capture consumer did not finish within 10 s");
            }
        }
        if note.is_some() {
            self.state.lock().expect("capture state").error = note;
        }
        let st = self.full_status().await;
        self.emit("capture.status", serde_json::to_value(&st).unwrap_or_default());
        st
    }
}

impl Supervised for CaptureManager {
    fn what(&self) -> &'static str {
        "passive capture"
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
        self.state.lock().map(|s| s.running).unwrap_or(false)
    }
    fn bound_network(&self) -> Option<Ulid> {
        self.state.lock().ok().filter(|s| s.running).and_then(|s| s.network)
    }
    fn consent(&self) -> BoxFuture<'_, bool> {
        async move {
            let c = self.store.passive_capture_enabled().await;
            CONSENT_CACHE.store(c, Ordering::Relaxed);
            c
        }
        .boxed()
    }
    fn start_system(&self) -> BoxFuture<'_, Result<(), String>> {
        async move {
            match self.start_impl("system").await {
                Ok(_) | Err(CaptureCtlError::Running) => Ok(()),
                Err(CaptureCtlError::ConsentRequired) => Err("passive capture consent is off".into()),
                Err(CaptureCtlError::NpcapUnavailable(e)) | Err(CaptureCtlError::Other(e)) => Err(e),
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
            let mut s = self.state.lock().expect("capture state");
            if s.running || s.error == note {
                false
            } else {
                s.error = note;
                true
            }
        };
        if changed {
            let mut st = self.snapshot_status();
            st.consent = CONSENT_CACHE.load(Ordering::Relaxed);
            self.emit("capture.status", serde_json::to_value(&st).unwrap_or_default());
        }
    }
}

impl CaptureControl for CaptureManager {
    fn status(&self) -> CaptureStatus {
        // status() is synchronous: consent comes from the cache refreshed by housekeeping/start/settings.
        let mut st = self.snapshot_status();
        st.consent = CONSENT_CACHE.load(Ordering::Relaxed);
        st
    }

    /// Owner start: on success the intent is persisted, so capture resumes after a restart.
    fn start(&self) -> BoxFuture<'_, Result<CaptureStatus, CaptureCtlError>> {
        async move {
            let st = self.start_impl("user").await?;
            self.set_wanted(true);
            persist_intent(&self.store, INTENT_KEY, true).await;
            Ok(st)
        }
        .boxed()
    }

    /// Owner stop: clears the intent.
    fn stop(&self) -> BoxFuture<'_, CaptureStatus> {
        async move {
            self.set_wanted(false);
            persist_intent(&self.store, INTENT_KEY, false).await;
            self.stop_impl("user", None).await
        }
        .boxed()
    }

    fn summary(&self, network: Ulid, minutes: i64) -> BoxFuture<'_, Result<Option<TrafficSummary>, String>> {
        async move {
            let end = Utc::now();
            let start = end - chrono::Duration::minutes(minutes);
            let windows: Vec<FlowWindow> = self
                .store
                .network_payloads_since::<FlowWindow>(network, traffic_kinds::FLOW_WINDOW, start, 3_000)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(_, w)| w)
                .collect();
            if windows.is_empty() {
                return Ok(None);
            }
            let dns: Vec<DnsObservation> = self
                .store
                .network_payloads_since::<DnsObservation>(network, traffic_kinds::DNS_OBSERVATION, start, 20_000)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(_, d)| d)
                .collect();
            let an = self.analyzer.clone();
            let lookup = move |ip: &str| an.asn_lookup(ip).map(|a| (format!("AS{} {}", a.asn, a.name), a.country.clone()));
            Ok(Some(nc_engine::traffic::summarize(&network.to_string(), &windows, &dns, &lookup, start, end)))
        }
        .boxed()
    }

    fn reconcile(&self, network: Ulid) -> BoxFuture<'_, Result<Reconciliation, String>> {
        async move {
            let conns = tokio::task::spawn_blocking(nc_observe::host::connections).await.map_err(|e| e.to_string())?;
            let os: Vec<(String, String)> = conns
                .into_iter()
                .filter(|c| c.proto == Proto::Tcp && c.state.as_deref() == Some("established"))
                .filter_map(|c| c.remote.map(|r| (c.local, r)))
                .filter(|(l, r)| !l.starts_with("127.") && !r.starts_with("127.") && !r.starts_with("0.0.0.0"))
                .collect();
            // Compare against everything captured since the capture started (max 60 min): idle sockets only
            // show up when they send keep-alives, which can be minutes apart.
            let started = self.state.lock().ok().and_then(|s| s.started_at);
            let since = started.unwrap_or_else(Utc::now).max(Utc::now() - chrono::Duration::minutes(60)) - chrono::Duration::seconds(5);
            let windows =
                self.store.network_payloads_since::<FlowWindow>(network, traffic_kinds::FLOW_WINDOW, since, 100).await.map_err(|e| e.to_string())?;
            let flows: Vec<_> = windows.into_iter().flat_map(|(_, w)| w.flows).collect();
            let mut r = nc_engine::traffic::reconcile(&os, &flows, Utc::now());
            if !self.active.load(Ordering::SeqCst) {
                r.note = format!("Capture is not running, so recent connections can't match. {}", r.note);
            }
            Ok(r)
        }
        .boxed()
    }
}

/// Last known consent value for the synchronous status() path (refreshed on start and by the settings poller).
static CONSENT_CACHE: AtomicBool = AtomicBool::new(false);

/// Keep the consent cache fresh (status() is synchronous) and enforce retention daily.
pub async fn housekeeping(store: Store, retention_months: u32) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    let mut last_retention: Option<Instant> = None;
    loop {
        tick.tick().await;
        CONSENT_CACHE.store(store.passive_capture_enabled().await, Ordering::Relaxed);
        if last_retention.is_none_or(|t| t.elapsed() >= Duration::from_secs(24 * 3600)) {
            last_retention = Some(Instant::now());
            let today = Utc::now().date_naive();
            let keep_from = today.checked_sub_months(chrono::Months::new(retention_months)).and_then(|d| d.with_day0(0)).unwrap_or(today);
            match store.drop_partitions_before(keep_from).await {
                Ok(d) if !d.is_empty() => info!(dropped = ?d, "retention: dropped old observation partitions"),
                Ok(_) => {}
                Err(e) => warn!("retention failed: {e}"),
            }
        }
    }
}

use chrono::Datelike as _;
