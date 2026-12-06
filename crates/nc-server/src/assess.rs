//! Phase 6 assessor: Wi-Fi survey, read-only security checks, fingerprinting, findings, coverage, OUI database.
//!
//! Reacts to `discovery.finished` (fingerprint + new-device/UPnP findings) and `infra.finished`
//! (DNS-interception finding) on the event bus, so the discovery and upstream engines stay unchanged.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::assess::{AssessControl, AssessError};
use nc_api::infra::AsnDatabaseStatus;
use nc_model::{
    CoverageReport, DeviceFeatures, DeviceSummary, Finding, FindingCategory, InterfaceSnapshot, Method, ObservationEnvelope, PrivacyClass,
    ServiceCheck, Source, Tier, UpstreamReport, VisibilityProfile, WifiReport, WifiSurvey, discovery_kinds, kinds, security_kinds, upstream_kinds,
    wifi_kinds,
};
use nc_observe::discovery::{RateLimiter, Scope};
use nc_observe::oui::OuiDb;
use nc_store::Store;
use nc_store::findings::CheckScope;
use serde_json::json;
use tokio::sync::broadcast;
use tracing::{info, warn};
use ulid::Ulid;

/// Ports whose services get a read-only metadata check (subset of the curated probe list).
const CHECK_PORTS: &[u16] = &[21, 22, 23, 80, 139, 443, 445, 554, 3389, 5000, 5900, 8008, 8080, 8443];
/// Security checks never exceed this rate, whatever the authorization allows.
const CHECK_PPS: u32 = 10;

struct OuiState {
    db: Option<Arc<OuiDb>>,
    updated_at: Option<DateTime<Utc>>,
}

pub struct Assessor {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    oui_path: PathBuf,
    oui: RwLock<OuiState>,
    checking: AtomicBool,
    downloading: AtomicBool,
    scanning: tokio::sync::Mutex<()>,
    current: Mutex<Option<RateLimiter>>,
    /// Set by the capture manager while passive capture runs (coverage report).
    capture_active: Arc<AtomicBool>,
    me: std::sync::Weak<Assessor>,
}

fn file_time(p: &std::path::Path) -> Option<DateTime<Utc>> {
    std::fs::metadata(p).ok()?.modified().ok().map(DateTime::<Utc>::from)
}

fn other(e: impl std::fmt::Display) -> AssessError {
    AssessError::Other(e.to_string())
}

impl Assessor {
    pub fn new(
        store: Store,
        observer: Ulid,
        events: broadcast::Sender<ServerEvent>,
        data_dir: PathBuf,
        capture_active: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let oui_path = data_dir.join("oui.db");
        let db = oui_path.exists().then(|| OuiDb::load(&oui_path)).and_then(|r| match r {
            Ok(db) => {
                info!(entries = db.len(), "OUI database loaded");
                Some(Arc::new(db))
            }
            Err(e) => {
                warn!("OUI database unreadable: {e}");
                None
            }
        });
        let updated_at = file_time(&oui_path);
        let me = Arc::new_cyclic(|me| Self {
            store,
            observer,
            events: events.clone(),
            oui_path,
            oui: RwLock::new(OuiState { db, updated_at }),
            checking: AtomicBool::new(false),
            downloading: AtomicBool::new(false),
            scanning: tokio::sync::Mutex::new(()),
            current: Mutex::new(None),
            capture_active,
            me: me.clone(),
        });
        tokio::spawn(me.clone().listen(events.subscribe()));
        me
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    async fn store_obs(&self, session: Ulid, kind: &str, payload: serde_json::Value, privacy: PrivacyClass, method: Method) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-observe/assess".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            method,
            kind,
            payload,
            privacy,
        );
        if let Err(e) = self.store.insert_observations(&[env]).await {
            warn!("storing {kind} failed: {e}");
        }
    }

    /// Event-bus reactions (decoupled from the discovery and upstream engines).
    async fn listen(self: Arc<Self>, mut rx: broadcast::Receiver<ServerEvent>) {
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            match ev.name {
                "discovery.finished" if ev.data["status"] == "completed" => {
                    let session = ev.data["session_id"].as_str().and_then(|s| s.parse::<Ulid>().ok());
                    let started: Option<DateTime<Utc>> = ev.data["started_at"].as_str().and_then(|s| s.parse().ok());
                    if let (Some(session), Some(started)) = (session, started) {
                        let me = self.clone();
                        tokio::spawn(async move {
                            if let Err(e) = me.after_discovery(session, started).await {
                                warn!("post-discovery assessment failed: {e}");
                            }
                        });
                    }
                }
                "infra.finished" => {
                    if let Ok(r) = serde_json::from_value::<UpstreamReport>(ev.data.clone()) {
                        let me = self.clone();
                        tokio::spawn(async move {
                            let Ok(net) = r.network_id.parse::<Ulid>() else { return };
                            let f = nc_engine::findings::dns_findings(&r.network_id, &r);
                            me.record_findings(net, &f, CheckScope { categories: vec![FindingCategory::DnsInterception], ips: None }).await;
                        });
                    }
                }
                _ => {}
            }
        }
    }

    async fn after_discovery(&self, session: Ulid, started: DateTime<Utc>) -> Result<(), String> {
        let net = self
            .store
            .session(session)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|s| s.network_id)
            .and_then(|n| n.parse::<Ulid>().ok())
            .ok_or("session has no network")?;
        self.fingerprint_network(net).await?;
        let devices = self.store.list_devices(Some(net), None).await.map_err(|e| e.to_string())?;
        let new_ids: BTreeSet<String> =
            self.store.devices_first_seen_since(net, started).await.map_err(|e| e.to_string())?.iter().map(|u| u.to_string()).collect();
        let new: Vec<DeviceSummary> = devices.iter().filter(|d| new_ids.contains(&d.id)).cloned().collect();
        let baseline = self.store.discovery_run_count(net).await.map_err(|e| e.to_string())? > 1;
        let now = Utc::now();
        let nd = nc_engine::findings::new_device_findings(&new, baseline, now);
        // New-device findings never auto-resolve (empty category scope); UPnP is re-observed by every discovery.
        self.record_findings(net, &nd, CheckScope { categories: vec![], ips: None }).await;
        let up = nc_engine::findings::upnp_findings(&devices, now);
        self.record_findings(net, &up, CheckScope { categories: vec![FindingCategory::Upnp], ips: None }).await;
        Ok(())
    }

    async fn record_findings(&self, net: Ulid, findings: &[Finding], scope: CheckScope) {
        match self.store.upsert_findings(net, findings, &scope, Utc::now()).await {
            Ok(o) => {
                if o.new + o.reopened + o.resolved > 0 {
                    let total_open = self.store.list_findings(net, &[nc_model::FindingStatus::Open]).await.map(|v| v.len()).unwrap_or(0);
                    self.emit(
                        "findings.changed",
                        json!({ "network_id": net.to_string(), "new": o.new + o.reopened, "resolved": o.resolved, "total_open": total_open }),
                    );
                }
            }
            Err(e) => warn!("storing findings failed: {e}"),
        }
    }

    fn oui_db(&self) -> Option<Arc<OuiDb>> {
        self.oui.read().ok().and_then(|s| s.db.clone())
    }

    /// Recompute every device's fingerprint from stored evidence.
    async fn fingerprint_network(&self, net: Ulid) -> Result<usize, String> {
        let e = |e: nc_store::StoreError| e.to_string();
        let devices = self.store.list_devices(Some(net), None).await.map_err(e)?;
        let facts = self.store.probe_facts(net).await.map_err(e)?;
        let checks = self.store.latest_service_checks(net).await.map_err(e)?;
        let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.map_err(e)?;
        let gateways: BTreeSet<String> = snap.map(|s| s.gateways.into_iter().collect()).unwrap_or_default();
        let oui = self.oui_db();
        let mut by_ip: BTreeMap<&str, Vec<&ServiceCheck>> = BTreeMap::new();
        for c in &checks {
            by_ip.entry(c.ip.as_str()).or_default().push(c);
        }
        let mut n = 0;
        for d in &devices {
            let Ok(id) = d.id.parse::<Ulid>() else { continue };
            let attributes = self.store.device_detail(id).await.map_err(e)?.map(|x| x.attributes).unwrap_or_default();
            let ip = d.current_ip.clone().unwrap_or_default();
            let f = facts.get(&ip).cloned().unwrap_or_default();
            let cs = by_ip.get(ip.as_str()).cloned().unwrap_or_default();
            let features = DeviceFeatures {
                mac: d.mac.clone(),
                mac_randomized: d.mac_randomized,
                oui_vendor: d.mac.as_deref().and_then(|m| oui.as_ref().and_then(|o| o.lookup(m))),
                reply_ttl: f.reply_ttl,
                open_ports: f.open_ports.into_iter().collect(),
                names: d.names.clone(),
                services: d.services.clone(),
                attributes,
                http_titles: cs.iter().filter_map(|c| c.http_title.clone()).collect(),
                http_servers: cs.iter().filter_map(|c| c.http_server.clone()).collect(),
                tls_subjects: cs.iter().filter_map(|c| c.tls.as_ref().map(|t| t.subject.clone())).collect(),
                is_gateway: gateways.contains(&ip),
            };
            let fp = nc_engine::fingerprint::classify(&features);
            self.store.set_fingerprint(id, &fp).await.map_err(e)?;
            n += 1;
        }
        if n > 0 {
            self.emit("devices.fingerprinted", json!({ "network_id": net.to_string(), "devices": n }));
        }
        Ok(n)
    }

    async fn session_for(&self, net: Ulid) -> Result<Ulid, AssessError> {
        if let Some(s) = self.store.current_session(self.observer).await.map_err(other)?
            && s.network_id.as_deref() == Some(net.to_string().as_str())
            && let Ok(id) = s.id.parse()
        {
            return Ok(id);
        }
        self.store.latest_session_for_network(net).await.map_err(other)?.ok_or_else(|| AssessError::Other("no session for this network".into()))
    }

    async fn current_network(&self) -> Result<Ulid, AssessError> {
        if let Some(n) = self.store.current_session(self.observer).await.map_err(other)?.and_then(|s| s.network_id).and_then(|n| n.parse().ok()) {
            return Ok(n);
        }
        self.store.latest_network().await.map_err(other)?.ok_or_else(|| AssessError::Other("no network observed yet".into()))
    }

    async fn run_checks(
        self: Arc<Self>,
        run_id: Ulid,
        net: Ulid,
        targets: Vec<(Ipv4Addr, u16)>,
        limiter: RateLimiter,
    ) -> Result<(usize, u32), String> {
        let session = self.session_for(net).await.map_err(|e| e.to_string())?;
        let total = targets.len();
        let progress = |phase: &str, done: usize| {
            self.emit("security.progress", json!({ "run_id": run_id.to_string(), "phase": phase, "done": done, "total": total }))
        };
        progress("services", 0);
        let mut checks = vec![];
        for (i, (ip, port)) in targets.iter().enumerate() {
            if limiter.is_cancelled() {
                return Err("cancelled".into());
            }
            let (ip, port, lim) = (*ip, *port, limiter.clone());
            let c = tokio::task::spawn_blocking(move || nc_observe::security::check_service(ip, port, Duration::from_secs(4), &lim))
                .await
                .map_err(|e| e.to_string())?;
            self.store_obs(
                session,
                security_kinds::SERVICE_CHECK,
                serde_json::to_value(&c).unwrap_or_default(),
                PrivacyClass::ThirdPartyIdentifier,
                Method::ActiveProbe,
            )
            .await;
            checks.push(c);
            progress("services", i + 1);
        }
        progress("rules", total);
        let now = Utc::now();
        let devices = self.store.list_devices(Some(net), None).await.map_err(|e| e.to_string())?;
        let mut findings = nc_engine::security::service_findings(&checks, now);
        for f in &mut findings {
            let ip = f.subject.split(':').next().unwrap_or_default();
            f.device_id = devices.iter().find(|d| d.current_ip.as_deref() == Some(ip)).map(|d| d.id.clone());
        }
        let ips: Vec<String> = targets.iter().map(|(ip, _)| ip.to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        let before = self.store.list_findings(net, &[nc_model::FindingStatus::Open]).await.map(|v| v.len()).unwrap_or(0);
        self.record_findings(
            net,
            &findings,
            CheckScope { categories: vec![FindingCategory::ExposedService, FindingCategory::Certificate], ips: Some(ips) },
        )
        .await;
        let after = self.store.list_findings(net, &[nc_model::FindingStatus::Open]).await.map(|v| v.len()).unwrap_or(0);
        progress("fingerprint", total);
        self.fingerprint_network(net).await?;
        Ok((findings.len(), after.saturating_sub(before) as u32))
    }
}

impl AssessControl for Assessor {
    fn wifi_scan(&self, network: Option<Ulid>) -> BoxFuture<'_, Result<WifiReport, AssessError>> {
        async move {
            let _guard = self.scanning.try_lock().map_err(|_| AssessError::Running)?;
            let net = match network {
                Some(n) => n,
                None => self.current_network().await?,
            };
            let session = self.session_for(net).await?;
            let survey: WifiSurvey =
                tokio::task::spawn_blocking(nc_observe::host::wifi_survey).await.map_err(other)?.ok_or(AssessError::WifiUnavailable)?;
            self.store_obs(
                session,
                wifi_kinds::WIFI_SURVEY,
                serde_json::to_value(&survey).unwrap_or_default(),
                PrivacyClass::ThirdPartyIdentifier,
                Method::Api,
            )
            .await;
            let analysis = nc_engine::wifi::analyze(&survey);
            self.record_findings(
                net,
                &analysis.findings,
                CheckScope { categories: vec![FindingCategory::WeakWifi, FindingCategory::EvilTwin], ips: None },
            )
            .await;
            let report = WifiReport { survey, analysis };
            self.emit("wifi.scanned", serde_json::to_value(&report).unwrap_or_default());
            Ok(report)
        }
        .boxed()
    }

    fn wifi_report(&self, network: Ulid) -> BoxFuture<'_, Result<Option<WifiReport>, AssessError>> {
        async move {
            let survey: Option<WifiSurvey> = self.store.latest_network_payload(network, wifi_kinds::WIFI_SURVEY).await.map_err(other)?;
            Ok(survey.map(|survey| {
                let analysis = nc_engine::wifi::analyze(&survey);
                WifiReport { survey, analysis }
            }))
        }
        .boxed()
    }

    fn security_check(&self, net: Ulid) -> BoxFuture<'_, Result<Ulid, AssessError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| other("shutting down"))?;
            let auth = self.store.active_authorization(net).await.map_err(other)?;
            let scope = check_scope(auth.as_ref(), Utc::now())?;
            let facts = self.store.probe_facts(net).await.map_err(other)?;
            let open: Vec<(Ipv4Addr, Vec<u16>)> =
                facts.iter().filter_map(|(ip, f)| ip.parse::<Ipv4Addr>().ok().map(|ip| (ip, f.open_ports.iter().copied().collect()))).collect();
            let targets = check_targets(&scope, &open);
            if self.checking.swap(true, Ordering::SeqCst) {
                return Err(AssessError::Running);
            }
            let run_id = Ulid::generate();
            let pps = auth.as_ref().map(|a| a.rate_limit_pps).unwrap_or(1);
            let limiter = RateLimiter::new(CHECK_PPS.min(pps.max(1) as u32), 2_000);
            *self.current.lock().expect("current") = Some(limiter.clone());
            let _ = self
                .store
                .audit(
                    "user",
                    "security.check",
                    Some(&run_id.to_string()),
                    json!({ "network": net.to_string(), "targets": targets.len(), "pps": CHECK_PPS, "read_only": true }),
                )
                .await;
            info!(run = %run_id, targets = targets.len(), "security check started");
            tokio::spawn(async move {
                let checked = targets.len();
                let res = me.clone().run_checks(run_id, net, targets, limiter).await;
                me.checking.store(false, Ordering::SeqCst);
                *me.current.lock().expect("current") = None;
                match res {
                    Ok((findings, new)) => {
                        info!(run = %run_id, checked, findings, "security check finished");
                        me.emit("security.finished", json!({ "run_id": run_id.to_string(), "checked": checked, "findings": findings, "new": new }));
                    }
                    Err(e) => {
                        warn!("security check ended: {e}");
                        me.emit(
                            "security.finished",
                            json!({ "run_id": run_id.to_string(), "checked": checked, "findings": 0, "new": 0, "error": e }),
                        );
                    }
                }
                let _ = me.store.audit("system", "security.check.finish", Some(&run_id.to_string()), json!({ "checked": checked })).await;
            });
            Ok(run_id)
        }
        .boxed()
    }

    fn coverage(&self, net: Ulid) -> BoxFuture<'_, Result<CoverageReport, AssessError>> {
        async move {
            let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.map_err(other)?;
            let vis: Option<VisibilityProfile> = self.store.latest_network_payload(net, discovery_kinds::VISIBILITY_PROFILE).await.map_err(other)?;
            let up: Option<UpstreamReport> = self.store.latest_network_payload(net, upstream_kinds::UPSTREAM_REPORT).await.map_err(other)?;
            let wifi: Option<WifiSurvey> = self.store.latest_network_payload(net, wifi_kinds::WIFI_SURVEY).await.map_err(other)?;
            let tier = self.store.active_authorization(net).await.map_err(other)?.map(|a| a.tier);
            let inputs = nc_engine::coverage::CoverageInputs {
                snapshot: snap.as_ref(),
                visibility: vis.as_ref(),
                upstream: up.as_ref(),
                wifi: wifi.as_ref(),
                tier,
                capture_active: self.capture_active.load(Ordering::SeqCst),
            };
            Ok(nc_engine::coverage::coverage(&net.to_string(), &inputs, Utc::now()))
        }
        .boxed()
    }

    fn oui_status(&self) -> AsnDatabaseStatus {
        let s = self.oui.read().expect("oui lock");
        AsnDatabaseStatus {
            installed: s.db.is_some(),
            source: s.db.as_ref().map(|d| d.source.clone()),
            updated_at: s.updated_at,
            entries: s.db.as_ref().map(|d| d.len() as u64),
        }
    }

    fn download_oui(&self) -> BoxFuture<'_, Result<(), AssessError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| other("shutting down"))?;
            if self.downloading.swap(true, Ordering::SeqCst) {
                return Err(AssessError::Running);
            }
            let _ = self.store.audit("user", "oui_database.download", None, json!({ "sources": nc_observe::oui::DOWNLOAD_URLS })).await;
            tokio::spawn(async move {
                let path = me.oui_path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    nc_observe::oui::download(&path, Duration::from_secs(120))?;
                    OuiDb::load(&path)
                })
                .await;
                me.downloading.store(false, Ordering::SeqCst);
                match res {
                    Ok(Ok(db)) => {
                        let entries = db.len();
                        if let Ok(mut s) = me.oui.write() {
                            s.db = Some(Arc::new(db));
                            s.updated_at = file_time(&me.oui_path);
                        }
                        info!(entries, "OUI database downloaded");
                        me.emit("oui.downloaded", json!({ "entries": entries }));
                        // Vendors feed fingerprints: refresh the current network.
                        if let Ok(net) = me.current_network().await {
                            let _ = me.fingerprint_network(net).await;
                        }
                    }
                    Ok(Err(e)) => warn!("OUI download failed: {e}"),
                    Err(e) => warn!("OUI download task failed: {e}"),
                }
            });
            Ok(())
        }
        .boxed()
    }

    fn stop_all(&self) -> usize {
        match self.current.lock().expect("current").as_ref() {
            Some(l) => {
                l.cancel();
                1
            }
            None => 0,
        }
    }
}

/// Pure authorization decision for service checks: an in-force Probe-tier authorization; returns its private scope.
fn check_scope(auth: Option<&nc_model::Authorization>, now: chrono::DateTime<Utc>) -> Result<Scope, AssessError> {
    match auth.filter(|a| a.tier.rank() >= Tier::Probe.rank() && crate::discovery::authorization_in_force(a, now)) {
        Some(a) => Ok(Scope { cidrs: crate::discovery::authorized_cidrs(a), exclude: vec![] }),
        None => Err(AssessError::NotAuthorized(
            "Service checks connect to devices' open ports. Grant the Probe tier for this network in Settings.".into(),
        )),
    }
}

/// (ip, port) pairs to check: hosts inside the scope, ports in the curated read-only list.
fn check_targets(scope: &Scope, open: &[(Ipv4Addr, Vec<u16>)]) -> Vec<(Ipv4Addr, u16)> {
    open.iter()
        .filter(|(ip, _)| scope.contains(*ip))
        .flat_map(|(ip, ports)| ports.iter().filter(|p| CHECK_PORTS.contains(p)).map(move |p| (*ip, *p)))
        .collect()
}

#[cfg(test)]
mod check_auth_tests {
    use super::*;
    use nc_model::Authorization;

    fn auth(tier: Tier, scope: &[&str]) -> Authorization {
        Authorization {
            id: "a".into(),
            network_id: "n".into(),
            tier,
            scope_cidrs: scope.iter().map(|s| s.to_string()).collect(),
            rate_limit_pps: 50,
            statement: "I own this network".into(),
            granted_at: Utc::now() - chrono::Duration::hours(1),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            revoked_at: None,
        }
    }

    fn denied(r: Result<Scope, AssessError>) -> bool {
        matches!(r, Err(AssessError::NotAuthorized(_)))
    }

    #[test]
    fn no_authorization_refused() {
        assert!(denied(check_scope(None, Utc::now())));
    }

    #[test]
    fn expired_or_revoked_refused() {
        let now = Utc::now();
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(denied(check_scope(Some(&a), now)));
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.revoked_at = Some(now - chrono::Duration::seconds(1));
        assert!(denied(check_scope(Some(&a), now)));
    }

    #[test]
    fn discover_tier_refused() {
        assert!(denied(check_scope(Some(&auth(Tier::Discover, &["192.168.1.0/24"])), Utc::now())));
        assert!(denied(check_scope(Some(&auth(Tier::Observe, &["192.168.1.0/24"])), Utc::now())));
    }

    #[test]
    fn out_of_scope_targets_and_uncurated_ports_refused() {
        let scope = check_scope(Some(&auth(Tier::Probe, &["192.168.1.0/24", "8.8.8.0/24"])), Utc::now()).unwrap();
        let port = CHECK_PORTS[0];
        let open = vec![
            ("192.168.1.10".parse().unwrap(), vec![port, 31337]),
            ("192.168.2.10".parse().unwrap(), vec![port]),
            ("8.8.8.8".parse().unwrap(), vec![port]),
        ];
        assert_eq!(check_targets(&scope, &open), vec![("192.168.1.10".parse().unwrap(), port)]);
    }
}
