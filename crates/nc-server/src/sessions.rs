//! Session manager: owns the host collector task for the active session (plan Phase 2).
//!
//! Collector loop: initial snapshot; on OS change notifications (debounced) re-snapshot and record
//! config changes; every 15 s poll neighbour/connection tables and store them only when changed
//! (plus a 5-minute heartbeat).
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::{BoxFuture, FutureExt};
use nc_api::{ServerEvent, SessionControl};
use nc_model::{Connection, InterfaceSnapshot, Method, Neighbor, ObservationEnvelope, PrivacyClass, Session, Source, Tier, diff_snapshots, kinds};
use nc_store::{SessionError, Store};
use serde_json::json;
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use ulid::Ulid;

const POLL: Duration = Duration::from_secs(15);
const HEARTBEAT: Duration = Duration::from_secs(300);
const DEBOUNCE: Duration = Duration::from_millis(1500);

struct Active {
    id: Ulid,
    cancel: watch::Sender<bool>,
    task: JoinHandle<()>,
}

pub struct SessionManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    active: Mutex<Option<Active>>,
}

impl SessionManager {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new(Self { store, observer, events, active: Mutex::new(None) })
    }

    fn publish_session(&self, s: &Session) {
        let _ = self.events.send(ServerEvent { name: "session.state", data: serde_json::to_value(s).unwrap_or_default() });
    }

    async fn start_impl(&self, tier: Tier) -> Result<Session, SessionError> {
        let mut active = self.active.lock().await;
        if active.is_some() {
            return Err(SessionError::AlreadyActive);
        }
        let snapshot = tokio::task::spawn_blocking(nc_observe::host::egress_snapshot).await.ok().flatten();
        let network = match &snapshot {
            Some(s) => {
                let fp = crate::netwatch::network_fingerprint(s);
                let label = s.wlan.as_ref().and_then(|w| w.ssid.clone());
                Some(self.store.upsert_network(&fp, label.as_deref()).await?)
            }
            None => None,
        };
        if tier != Tier::Observe {
            let Some(net) = network else {
                return Err(SessionError::TierNotAuthorized("No network detected; only the observe tier is available.".into()));
            };
            let auth = self.store.active_authorization(net).await?;
            match auth {
                Some(a) if a.tier.rank() >= tier.rank() => {}
                Some(a) => {
                    return Err(SessionError::TierNotAuthorized(format!(
                        "This network is authorized for '{}' only. Grant '{}' in Settings.",
                        a.tier.as_str(),
                        tier.as_str()
                    )));
                }
                None => {
                    return Err(SessionError::TierNotAuthorized(
                        "This network has no active authorization. Grant one in Settings (you must own the network or have permission).".into(),
                    ));
                }
            }
        }
        let session = self.store.create_session(self.observer, network, tier).await?;
        let id: Ulid = session.id.parse().expect("server-generated ulid");
        let _ = self.store.audit("user", "session.start", Some(&session.id), json!({ "tier": tier.as_str() })).await;
        let (cancel, cancel_rx) = watch::channel(false);
        let collector = Collector { store: self.store.clone(), observer: self.observer, session: id, events: self.events.clone() };
        let task = tokio::spawn(collector.run(snapshot, cancel_rx));
        *active = Some(Active { id, cancel, task });
        info!(session = %id, "session started");
        self.publish_session(&session);
        Ok(session)
    }

    async fn stop_impl(&self, id: Ulid, reason: &'static str) -> Result<Option<Session>, SessionError> {
        let mut active = self.active.lock().await;
        if let Some(a) = active.as_ref().filter(|a| a.id == id) {
            let _ = a.cancel.send(true);
            let a = active.take().expect("checked");
            if tokio::time::timeout(Duration::from_secs(1), a.task).await.is_err() {
                warn!("collector did not stop within 1 s; aborted");
            }
        }
        let s = self.store.end_session(id, reason).await?;
        if let Some(s) = &s {
            let _ = self.store.audit("user", "session.stop", Some(&s.id), json!({ "reason": reason })).await;
            info!(session = %id, reason, "session stopped");
            self.publish_session(s);
        }
        Ok(s)
    }
}

impl SessionControl for SessionManager {
    fn observer_id(&self) -> Ulid {
        self.observer
    }
    fn start(&self, tier: Tier) -> BoxFuture<'_, Result<Session, SessionError>> {
        self.start_impl(tier).boxed()
    }
    fn stop(&self, id: Ulid, reason: &'static str) -> BoxFuture<'_, Result<Option<Session>, SessionError>> {
        self.stop_impl(id, reason).boxed()
    }
}

struct Collector {
    store: Store,
    observer: Ulid,
    session: Ulid,
    events: broadcast::Sender<ServerEvent>,
}

fn neighbor_key(n: &[Neighbor]) -> Vec<(String, Option<String>, String)> {
    n.iter().map(|x| (x.ip.clone(), x.mac.clone(), x.state.clone())).collect()
}

fn connection_key(c: &[Connection]) -> Vec<String> {
    let mut v: Vec<String> = c.iter().map(|x| format!("{:?}|{}|{:?}|{:?}|{}", x.proto, x.local, x.remote, x.state, x.pid)).collect();
    v.sort();
    v
}

impl Collector {
    fn envelope(&self, kind: &str, payload: serde_json::Value, privacy: PrivacyClass) -> ObservationEnvelope {
        ObservationEnvelope::new(
            self.observer,
            self.session,
            Source {
                collector: "nc-observe/host".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            Method::Api,
            kind,
            payload,
            privacy,
        )
    }

    async fn store(&self, batch: Vec<ObservationEnvelope>) {
        if batch.is_empty() {
            return;
        }
        match self.store.insert_observations(&batch).await {
            Ok(n) => {
                let _ =
                    self.events.send(ServerEvent { name: "observation.batch", data: json!({ "session_id": self.session.to_string(), "count": n }) });
            }
            Err(e) => warn!("storing observations failed: {e}"),
        }
    }

    async fn run(self, initial: Option<InterfaceSnapshot>, mut cancel: watch::Receiver<bool>) {
        let (sig_tx, mut sig_rx) = mpsc::unbounded_channel();
        #[cfg(windows)]
        let _watcher = match nc_observe::host::Watcher::start(sig_tx) {
            Ok(w) => Some(w),
            Err(e) => {
                warn!("change notifications unavailable: {e}");
                None
            }
        };
        #[cfg(not(windows))]
        drop(sig_tx);

        // Initial state
        let mut prev = initial;
        let mut batch = vec![];
        if let Some(s) = &prev {
            batch.push(self.envelope(kinds::INTERFACE_SNAPSHOT, serde_json::to_value(s).unwrap_or_default(), PrivacyClass::Normal));
        }
        for c in diff_snapshots(None, prev.as_ref(), chrono::Utc::now()) {
            batch.push(self.envelope(kinds::CONFIG_CHANGE, serde_json::to_value(&c).unwrap_or_default(), PrivacyClass::Normal));
        }
        self.store(batch).await;

        let mut last_neighbors: Option<(Vec<(String, Option<String>, String)>, Instant)> = None;
        let mut last_conns: Option<(Vec<String>, Instant)> = None;
        let mut poll = tokio::time::interval(POLL);
        // After sleep, poll once rather than replaying every missed tick back-to-back.
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The session belongs to the network it started on: while this computer is on another network (or
        // offline), its neighbour/connection tables and interface snapshots are not stored here.
        let home = prev.as_ref().map(crate::netwatch::network_fingerprint);
        let mut away = false;
        let mut pending_change: Option<tokio::time::Instant> = None;

        loop {
            let debounce = async {
                match pending_change {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = cancel.changed() => break,
                Some(_) = sig_rx.recv() => {
                    pending_change = Some(tokio::time::Instant::now() + DEBOUNCE);
                }
                _ = debounce => {
                    pending_change = None;
                    let next = tokio::task::spawn_blocking(nc_observe::host::egress_snapshot).await.ok().flatten();
                    let changes = diff_snapshots(prev.as_ref(), next.as_ref(), chrono::Utc::now());
                    let was_away = away;
                    away = is_away(home.as_ref(), next.as_ref());
                    if away != was_away {
                        info!(session = %self.session, away, "session collector: {}", if away { "left the session's network; pausing tables" } else { "back on the session's network" });
                    }
                    if !changes.is_empty() {
                        let mut batch = vec![];
                        // The config change itself is recorded (it says where we went); the snapshot only when it
                        // describes this session's network, so per-network "latest snapshot" lookups stay right.
                        if let Some(s) = next.as_ref().filter(|_| !away) {
                            batch.push(self.envelope(kinds::INTERFACE_SNAPSHOT, serde_json::to_value(s).unwrap_or_default(), PrivacyClass::Normal));
                        }
                        for c in &changes {
                            batch.push(self.envelope(kinds::CONFIG_CHANGE, serde_json::to_value(c).unwrap_or_default(), PrivacyClass::Normal));
                        }
                        self.store(batch).await;
                        let summary = changes.iter().map(|c| c.summary.clone()).collect::<Vec<_>>().join("; ");
                        info!(%summary, "network configuration changed");
                        let _ = self.events.send(ServerEvent {
                            name: "network.changed",
                            data: json!({ "session_id": self.session.to_string(), "summary": summary }),
                        });
                        prev = next;
                    }
                }
                _ = poll.tick() => {
                    if away {
                        continue;
                    }
                    let if_index = tokio::task::spawn_blocking(nc_observe::host::egress_if_index).await.ok().flatten();
                    let (neigh, conns) = tokio::task::spawn_blocking(move || {
                        (if_index.map(nc_observe::host::neighbors).unwrap_or_default(), nc_observe::host::connections())
                    })
                    .await
                    .unwrap_or_default();
                    let mut batch = vec![];
                    let nk = neighbor_key(&neigh);
                    if last_neighbors.as_ref().is_none_or(|(k, t)| *k != nk || t.elapsed() > HEARTBEAT) {
                        batch.push(self.envelope(kinds::NEIGHBOR_TABLE, json!({ "items": neigh }), PrivacyClass::ThirdPartyIdentifier));
                        last_neighbors = Some((nk, Instant::now()));
                    }
                    let ck = connection_key(&conns);
                    if last_conns.as_ref().is_none_or(|(k, t)| *k != ck || t.elapsed() > HEARTBEAT) {
                        batch.push(self.envelope(kinds::CONNECTION_TABLE, json!({ "items": conns }), PrivacyClass::Behavioural));
                        last_conns = Some((ck, Instant::now()));
                    }
                    self.store(batch).await;
                }
            }
        }
    }
}


/// True when the current egress snapshot is not the session's network (offline, or another network). A
/// session started without a network (`home` None) is never "away".
fn is_away(home: Option<&serde_json::Value>, now: Option<&InterfaceSnapshot>) -> bool {
    match (home, now) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(h), Some(s)) => crate::netwatch::network_fingerprint(s) != *h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(gw: &str, ssid: &str, ip: &str) -> InterfaceSnapshot {
        serde_json::from_value(json!({
            "observed_at": "2026-12-06T00:00:00Z", "interface": "Wi-Fi", "description": "x", "if_type": 71, "mac": null,
            "mac_randomized": false, "ipv4": [ip], "ipv6": [], "gateways": [gw], "dns": [], "category": "private",
            "wlan": { "ssid": ssid },
        }))
        .unwrap_or_else(|e| panic!("snapshot fixture: {e}"))
    }

    #[test]
    fn away_from_the_sessions_network() {
        let home_snap = snap("192.168.1.1", "Home", "192.168.1.5/24");
        let home = crate::netwatch::network_fingerprint(&home_snap);
        assert!(!is_away(Some(&home), Some(&home_snap)));
        // New DHCP lease on the same network: not away.
        assert!(!is_away(Some(&home), Some(&snap("192.168.1.1", "Home", "192.168.1.77/24"))));
        assert!(is_away(Some(&home), Some(&snap("10.0.0.1", "Cafe", "10.0.0.9/24"))));
        assert!(is_away(Some(&home), None));
        assert!(!is_away(None, None));
    }
}
