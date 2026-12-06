//! Discovery engine (Phase 3): authorization-gated, scoped, rate-limited, audited jobs with a kill switch.
//!
//! Phases per job (each only if the session tier + authorization allow the method):
//!   neighbor_cache → arp sweep → announcements (mDNS/SSDP/WSD browse, mDNS/NBNS unicast to found hosts)
//!   → icmp + tcp (probe tier) → visibility profile.
//! Positive results become `probe_result` / `service_announcement` observations and are resolved to devices.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::{DiscoveryControl, DiscoveryError, ServerEvent};
use nc_model::{
    Authorization, DiscoveryRun, InterfaceSnapshot, Method, ObservationEnvelope, PrivacyClass, ProbeMethod, ProbeOutcome, ProbeResult,
    ServiceAnnouncement, Source, TCP_PORTS, Tier, VisibilityProfile, discovery_kinds, kinds,
};
use nc_observe::discovery::scope::Cidr;
use nc_observe::discovery::{RateLimiter, Scope};
use nc_store::Store;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

/// Hard cap on addresses per job regardless of authorization (enterprise sweeps come with sampling in Phase 11).
const MAX_TARGETS: usize = 4096;
const THREADS: usize = 32;

struct Job {
    run: DiscoveryRun,
    limiter: RateLimiter,
}

pub struct DiscoveryEngine {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    jobs: Mutex<HashMap<Ulid, Job>>,
    me: std::sync::Weak<DiscoveryEngine>,
}

impl DiscoveryEngine {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self { store, observer, events, jobs: Mutex::new(HashMap::new()), me: me.clone() })
    }

    fn update(&self, id: Ulid, f: impl FnOnce(&mut DiscoveryRun)) -> Option<DiscoveryRun> {
        let mut jobs = self.jobs.lock().expect("jobs");
        let j = jobs.get_mut(&id)?;
        f(&mut j.run);
        Some(j.run.clone())
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    async fn start_impl(self: Arc<Self>, session_id: Ulid, methods: Option<Vec<ProbeMethod>>) -> Result<DiscoveryRun, DiscoveryError> {
        let other = |e: nc_store::StoreError| DiscoveryError::Other(e.to_string());
        let session = self.store.current_session(self.observer).await.map_err(other)?;
        let Some(session) = session.filter(|s| s.id == session_id.to_string()) else { return Err(DiscoveryError::NoSuchSession) };
        if self.jobs.lock().expect("jobs").values().any(|j| j.run.status == "running") {
            return Err(DiscoveryError::AlreadyRunning);
        }
        let tier = session.tier;
        // Re-check the authorization at job start (it may have been revoked/expired since the session began).
        let network = session.network_id.as_deref().and_then(|n| n.parse::<Ulid>().ok());
        if let Some(m) = &methods {
            check_methods_for_tier(tier, m)?;
        }
        let auth = match network {
            Some(n) => self.store.active_authorization(n).await.map_err(other)?,
            None => None,
        };
        let (methods, cidrs) = authorize_job(tier, methods, auth.as_ref(), Utc::now())?;
        let Some(network) = network else { return Err(DiscoveryError::TierNotAuthorized("No network identified for this session.".into())) };

        // Scope = authorized CIDRs; ARP is further restricted to the connected subnet (it only works on-link).
        let snapshot = self.store.payloads::<InterfaceSnapshot>(session_id, kinds::INTERFACE_SNAPSHOT, 1).await.map_err(other)?.pop().map(|(_, s)| s);
        let local: Option<Ipv4Addr> = snapshot.as_ref().and_then(|s| s.ipv4.first()).and_then(|a| a.split('/').next()).and_then(|a| a.parse().ok());
        let connected = snapshot.as_ref().and_then(|s| s.ipv4.first()).and_then(|a| Cidr::parse(a));
        let scope = Scope { cidrs, exclude: local.into_iter().collect() };
        let pps = auth.as_ref().map(|a| a.rate_limit_pps as u32).unwrap_or(50);
        let budget = 20_000u64;

        let job_id = Ulid::generate();
        let run = DiscoveryRun {
            job_id: job_id.to_string(),
            session_id: session.id.clone(),
            tier,
            methods: methods.clone(),
            scope: scope.cidrs.iter().map(|c| c.to_string()).collect(),
            started_at: Utc::now(),
            finished_at: None,
            probes_sent: 0,
            hosts_found: 0,
            status: "running".into(),
            error: None,
        };
        let limiter = RateLimiter::new(pps, budget);
        self.jobs.lock().expect("jobs").insert(job_id, Job { run: run.clone(), limiter: limiter.clone() });
        let _ = self
            .store
            .audit(
                "user",
                "discovery.start",
                Some(&run.job_id),
                json!({ "session": run.session_id, "tier": tier.as_str(), "methods": methods, "scope": run.scope, "pps": pps }),
            )
            .await;
        info!(job = %job_id, ?methods, scope = ?run.scope, "discovery started");

        let me = self.clone();
        let ctx = JobCtx { job: job_id, session: session_id, network, methods, scope, connected, local, limiter, snapshot };
        tokio::spawn(async move {
            let result = me.clone().run(ctx).await;
            let run = me.update(job_id, |r| {
                r.finished_at = Some(Utc::now());
                match &result {
                    Ok(cancelled) => r.status = if *cancelled { "cancelled".into() } else { "completed".into() },
                    Err(e) => {
                        r.status = "failed".into();
                        r.error = Some(e.clone());
                    }
                }
            });
            if let Some(run) = run {
                let _ = me
                    .store
                    .audit(
                        "system",
                        "discovery.finish",
                        Some(&run.job_id),
                        json!({ "status": run.status, "probes_sent": run.probes_sent, "hosts_found": run.hosts_found }),
                    )
                    .await;
                me.store_obs(
                    session_id,
                    discovery_kinds::DISCOVERY_RUN,
                    serde_json::to_value(&run).unwrap_or_default(),
                    PrivacyClass::Normal,
                    Method::ActiveProbe,
                )
                .await;
                me.emit("discovery.finished", serde_json::to_value(&run).unwrap_or_default());
                info!(job = %job_id, status = %run.status, hosts = run.hosts_found, probes = run.probes_sent, "discovery finished");
            }
        });
        Ok(run)
    }

    async fn store_obs(&self, session: Ulid, kind: &str, payload: serde_json::Value, privacy: PrivacyClass, method: Method) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-observe/discovery".into(),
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

    /// Store a positive probe result and resolve it to a device. Returns true if a new device appeared.
    async fn record_probe(&self, ctx: &JobCtx, r: &ProbeResult, ann: Option<&ServiceAnnouncement>) {
        let method = if r.method == ProbeMethod::NeighborCache { Method::Api } else { Method::ActiveProbe };
        self.store_obs(
            ctx.session,
            discovery_kinds::PROBE_RESULT,
            serde_json::to_value(r).unwrap_or_default(),
            PrivacyClass::ThirdPartyIdentifier,
            method,
        )
        .await;
        match self.store.resolve_sighting(ctx.network, &r.target, r.mac.as_deref(), r.method, ann, r.at).await {
            Ok(res) => {
                let name = if res.created { "device.discovered" } else { "device.updated" };
                self.emit(name, json!({ "device_id": res.device_id.to_string(), "network_id": ctx.network.to_string() }));
            }
            Err(e) => warn!("identity resolution failed for {}: {e}", r.target),
        }
    }

    fn progress(&self, ctx: &JobCtx, phase: &str, found: &BTreeSet<Ipv4Addr>) {
        let sent = ctx.limiter.sent();
        let run = self.update(ctx.job, |r| {
            r.probes_sent = sent;
            r.hosts_found = found.len() as u32;
        });
        if let Some(run) = run {
            self.emit(
                "job.progress",
                json!({ "job_id": run.job_id, "probes_sent": run.probes_sent, "hosts_found": run.hosts_found, "phase": phase }),
            );
        }
    }

    /// Run a blocking probe function, streaming its results back to async code.
    async fn stream_probes<F>(&self, ctx: &JobCtx, phase: &str, found: &mut BTreeSet<Ipv4Addr>, macs: &mut BTreeMap<Ipv4Addr, String>, f: F)
    where
        F: FnOnce(&(dyn Fn(ProbeResult) + Sync)) + Send + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded_channel::<ProbeResult>();
        let handle = tokio::task::spawn_blocking(move || {
            f(&move |r| {
                let _ = tx.send(r);
            })
        });
        let mut tick = tokio::time::interval(Duration::from_millis(750));
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(r) => {
                        if r.outcome == ProbeOutcome::Reply || r.outcome == ProbeOutcome::Refused {
                            if let Ok(ip) = r.target.parse::<Ipv4Addr>() {
                                found.insert(ip);
                                if let Some(m) = &r.mac {
                                    macs.insert(ip, m.clone());
                                }
                            }
                            let mut r = r;
                            if r.mac.is_none() {
                                r.mac = r.target.parse().ok().and_then(|ip: Ipv4Addr| macs.get(&ip).cloned());
                            }
                            self.record_probe(ctx, &r, None).await;
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => self.progress(ctx, phase, found),
            }
        }
        let _ = handle.await;
        self.progress(ctx, phase, found);
    }

    /// Returns Ok(true) if cancelled.
    async fn run(self: Arc<Self>, ctx: JobCtx) -> Result<bool, String> {
        let mut found: BTreeSet<Ipv4Addr> = BTreeSet::new();
        let mut macs: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
        let mut announcements_seen = false;
        let has = |m: ProbeMethod| ctx.methods.contains(&m);

        // 1. Neighbour cache (passive).
        if has(ProbeMethod::NeighborCache) {
            let neigh = tokio::task::spawn_blocking(|| nc_observe::host::egress_if_index().map(nc_observe::host::neighbors).unwrap_or_default())
                .await
                .unwrap_or_default();
            for n in neigh.iter().filter(|n| n.mac.is_some()) {
                let Ok(ip) = n.ip.parse::<Ipv4Addr>() else { continue };
                found.insert(ip);
                macs.insert(ip, n.mac.clone().unwrap_or_default());
                let r = ProbeResult {
                    target: n.ip.clone(),
                    method: ProbeMethod::NeighborCache,
                    outcome: ProbeOutcome::Reply,
                    mac: n.mac.clone(),
                    rtt_us: None,
                    ttl: None,
                    port: None,
                    at: n.last_seen,
                };
                self.record_probe(&ctx, &r, None).await;
            }
            self.progress(&ctx, "neighbor_cache", &found);
        }

        // 2. ARP sweep of scope ∩ connected subnet.
        #[cfg(windows)]
        if has(ProbeMethod::Arp) && !ctx.limiter.is_cancelled() {
            if let (Some(local), Some(conn)) = (ctx.local, ctx.connected) {
                let targets: Vec<Ipv4Addr> = ctx.scope.hosts().into_iter().filter(|ip| conn.contains(*ip)).take(MAX_TARGETS).collect();
                let lim = ctx.limiter.clone();
                self.stream_probes(&ctx, "arp", &mut found, &mut macs, move |cb| {
                    nc_observe::discovery::arp::sweep(local, &targets, &lim, THREADS, cb)
                })
                .await;
            }
        }

        // 3. Announcements.
        if let Some(local) = ctx.local {
            let wait = Duration::from_secs(4);
            let mut anns: Vec<ServiceAnnouncement> = vec![];
            let lim = ctx.limiter.clone();
            let scope = ctx.scope.clone();
            let targets: Vec<Ipv4Addr> = found.iter().copied().filter(|ip| ctx.scope.contains(*ip)).collect();
            let (m_mdns, m_ssdp, m_wsd, m_nbns) = (has(ProbeMethod::Mdns), has(ProbeMethod::Ssdp), has(ProbeMethod::Wsd), has(ProbeMethod::Nbns));
            if (m_mdns || m_ssdp || m_wsd || m_nbns) && !ctx.limiter.is_cancelled() {
                self.progress(&ctx, "announcements", &found);
                let res = tokio::task::spawn_blocking(move || {
                    use nc_observe::discovery::announce::{mdns, nbns, ssdp, wsd};
                    let mut v = vec![];
                    if m_mdns {
                        v.extend(mdns::browse(local, &lim, wait));
                        v.extend(mdns::unicast(local, &targets, &lim, Duration::from_secs(2)));
                    }
                    if m_ssdp {
                        v.extend(ssdp::search(local, &scope, &lim, wait));
                    }
                    if m_wsd {
                        v.extend(wsd::probe(local, &lim, wait));
                    }
                    if m_nbns {
                        v.extend(nbns::node_status(local, &targets, &lim, Duration::from_secs(2)));
                    }
                    v
                })
                .await
                .unwrap_or_default();
                anns.extend(res);
            }
            for a in &anns {
                let Ok(ip) = a.ip.parse::<Ipv4Addr>() else { continue };
                if !ctx.scope.contains(ip) {
                    continue; // announcements from outside the authorized scope are ignored
                }
                announcements_seen = true;
                found.insert(ip);
                self.store_obs(
                    ctx.session,
                    discovery_kinds::SERVICE_ANNOUNCEMENT,
                    serde_json::to_value(a).unwrap_or_default(),
                    PrivacyClass::ThirdPartyIdentifier,
                    Method::ActiveProbe,
                )
                .await;
                let r = ProbeResult {
                    target: a.ip.clone(),
                    method: a.method.unwrap_or(ProbeMethod::Mdns),
                    outcome: ProbeOutcome::Reply,
                    mac: macs.get(&ip).cloned(),
                    rtt_us: None,
                    ttl: None,
                    port: None,
                    at: Utc::now(),
                };
                if let Err(e) = self.store.resolve_sighting(ctx.network, &r.target, r.mac.as_deref(), r.method, Some(a), r.at).await {
                    warn!("resolve announcement failed: {e}");
                } else {
                    self.emit("device.updated", json!({ "network_id": ctx.network.to_string() }));
                }
            }
            self.progress(&ctx, "announcements", &found);
        }

        // 4. Probe tier: ICMP over scope (finds hosts that ignore ARP from routed parts later), TCP on found hosts.
        #[cfg(windows)]
        if has(ProbeMethod::Icmp) && !ctx.limiter.is_cancelled() {
            let targets: Vec<Ipv4Addr> = ctx.scope.hosts().into_iter().take(MAX_TARGETS).collect();
            let lim = ctx.limiter.clone();
            self.stream_probes(&ctx, "icmp", &mut found, &mut macs, move |cb| nc_observe::discovery::icmp::ping(&targets, &lim, THREADS, 1000, cb))
                .await;
        }
        if has(ProbeMethod::Tcp) && !ctx.limiter.is_cancelled() {
            let targets: Vec<Ipv4Addr> = found.iter().copied().filter(|ip| ctx.scope.contains(*ip)).collect();
            let lim = ctx.limiter.clone();
            self.stream_probes(&ctx, "tcp", &mut found, &mut macs, move |cb| {
                nc_observe::discovery::tcp::connect_scan(&targets, TCP_PORTS, &lim, THREADS, Duration::from_millis(800), cb)
            })
            .await;
        }

        // 5. Visibility profile.
        let profile = visibility(&ctx, &found, &macs, announcements_seen);
        self.store_obs(
            ctx.session,
            discovery_kinds::VISIBILITY_PROFILE,
            serde_json::to_value(&profile).unwrap_or_default(),
            PrivacyClass::Normal,
            Method::ActiveProbe,
        )
        .await;
        Ok(ctx.limiter.is_cancelled())
    }
}

const ALL_METHODS: [ProbeMethod; 8] = [
    ProbeMethod::NeighborCache,
    ProbeMethod::Arp,
    ProbeMethod::Mdns,
    ProbeMethod::Ssdp,
    ProbeMethod::Wsd,
    ProbeMethod::Nbns,
    ProbeMethod::Icmp,
    ProbeMethod::Tcp,
];

/// Every requested method must be allowed by the session tier.
fn check_methods_for_tier(tier: Tier, methods: &[ProbeMethod]) -> Result<(), DiscoveryError> {
    match methods.iter().find(|x| !tier.allows(**x)) {
        Some(bad) => Err(DiscoveryError::TierNotAuthorized(format!(
            "{bad:?} requires the '{}' tier; this session is '{}'.",
            bad.required_tier().as_str(),
            tier.as_str()
        ))),
        None => Ok(()),
    }
}

/// True if `a` is in force at `now` (not revoked, not expired). The store query filters the same way;
/// this repeats it so a stale row can never authorize probing.
pub(crate) fn authorization_in_force(a: &Authorization, now: chrono::DateTime<Utc>) -> bool {
    a.revoked_at.is_none_or(|r| r > now) && a.expires_at.is_none_or(|e| e > now)
}

/// The authorization's scope as CIDRs, keeping only private / CGNAT / link-local ranges (public space is never probed).
pub(crate) fn authorized_cidrs(a: &Authorization) -> Vec<Cidr> {
    a.scope_cidrs.iter().filter_map(|c| Cidr::parse(c)).filter(nc_observe::discovery::scope::is_private_range).collect()
}

/// Pure authorization decision for a discovery job: the methods that may run and the CIDRs they may touch.
/// Active methods (everything but the neighbour cache) need an in-force authorization whose tier covers the
/// session tier (and so every method the session tier allows).
fn authorize_job(
    tier: Tier,
    requested: Option<Vec<ProbeMethod>>,
    auth: Option<&Authorization>,
    now: chrono::DateTime<Utc>,
) -> Result<(Vec<ProbeMethod>, Vec<Cidr>), DiscoveryError> {
    let methods: Vec<ProbeMethod> = match requested {
        Some(m) => {
            check_methods_for_tier(tier, &m)?;
            m
        }
        None => ALL_METHODS.into_iter().filter(|m| tier.allows(*m)).collect(),
    };
    let auth = auth.filter(|a| authorization_in_force(a, now));
    if methods.iter().any(|m| *m != ProbeMethod::NeighborCache) {
        match auth {
            Some(a) if a.tier.rank() >= tier.rank() && methods.iter().all(|m| a.tier.allows(*m)) => {}
            _ => return Err(DiscoveryError::TierNotAuthorized("The network authorization is missing, revoked or expired.".into())),
        }
    }
    Ok((methods, auth.map(authorized_cidrs).unwrap_or_default()))
}

struct JobCtx {
    job: Ulid,
    session: Ulid,
    network: Ulid,
    methods: Vec<ProbeMethod>,
    scope: Scope,
    connected: Option<Cidr>,
    local: Option<Ipv4Addr>,
    limiter: RateLimiter,
    snapshot: Option<InterfaceSnapshot>,
}

fn visibility(ctx: &JobCtx, found: &BTreeSet<Ipv4Addr>, macs: &BTreeMap<Ipv4Addr, String>, announcements_seen: bool) -> VisibilityProfile {
    let gateway: Option<Ipv4Addr> = ctx.snapshot.as_ref().and_then(|s| s.gateways.iter().find_map(|g| g.parse().ok()));
    let hosts_found = found.len() as u32;
    let stations = ctx.snapshot.as_ref().and_then(|s| s.wlan.as_ref()).and_then(|w| w.bss_load.as_ref()).map(|b| b.stations);
    // AP-reported stations include us; the gateway is usually not a Wi-Fi station.
    let clients_found = found.iter().filter(|ip| Some(**ip) != gateway).count() as u32;
    let unseen = stations.map(|s| (s as u32).saturating_sub(1).saturating_sub(clients_found));
    let mut by_mac: BTreeMap<&str, u32> = BTreeMap::new();
    for m in macs.values() {
        *by_mac.entry(m.as_str()).or_default() += 1;
    }
    let proxy: Vec<String> = by_mac.into_iter().filter(|(_, c)| *c > 3).map(|(m, _)| m.to_string()).collect();
    let isolation = clients_found == 0 && stations.map(|s| s > 2).unwrap_or(false);
    let mut notes = vec![];
    if isolation {
        notes.push("Only the router answered although the access point reports other stations: client isolation is likely.".to_string());
    }
    if !proxy.is_empty() {
        notes.push("Some MAC addresses answer for many IPs (proxy ARP); they are not counted as separate devices.".to_string());
    }
    if !announcements_seen {
        notes.push("No device answered service-discovery queries (mDNS/SSDP/WS-Discovery/NetBIOS); names may be missing.".to_string());
    }
    if let Some(u) = unseen.filter(|u| *u > 0) {
        notes.push(format!("The access point reports at least {u} more connected device(s) than were found (asleep, isolated or silent)."));
    }
    VisibilityProfile {
        at: Utc::now(),
        hosts_found,
        ap_reported_stations: stations,
        unseen_estimate: unseen,
        isolation_suspected: isolation,
        proxy_arp_macs: proxy,
        announcements_seen,
        captive_portal_suspected: false,
        notes,
    }
}

impl DiscoveryControl for DiscoveryEngine {
    fn start(&self, session: Ulid, methods: Option<Vec<ProbeMethod>>) -> BoxFuture<'_, Result<DiscoveryRun, DiscoveryError>> {
        match self.me.upgrade() {
            Some(me) => me.start_impl(session, methods).boxed(),
            None => futures_util::future::ready(Err(DiscoveryError::Other("engine shutting down".into()))).boxed(),
        }
    }
    fn job(&self, id: Ulid) -> Option<DiscoveryRun> {
        self.jobs.lock().expect("jobs").get(&id).map(|j| {
            let mut r = j.run.clone();
            if r.status == "running" {
                r.probes_sent = j.limiter.sent();
            }
            r
        })
    }
    fn stop_all(&self) -> usize {
        let jobs = self.jobs.lock().expect("jobs");
        let mut n = 0;
        for j in jobs.values().filter(|j| j.run.status == "running") {
            j.limiter.cancel();
            n += 1;
        }
        if n > 0 {
            info!(cancelled = n, "kill switch: active discovery cancelled");
        }
        n
    }
}

#[allow(dead_code)]
fn _assert_tier(_: Tier) {}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as CDur;

    pub(crate) fn auth(tier: Tier, scope: &[&str]) -> Authorization {
        Authorization {
            id: "a".into(),
            network_id: "n".into(),
            tier,
            scope_cidrs: scope.iter().map(|s| s.to_string()).collect(),
            rate_limit_pps: 50,
            statement: "I own this network".into(),
            granted_at: Utc::now() - CDur::hours(1),
            expires_at: Some(Utc::now() + CDur::hours(1)),
            revoked_at: None,
        }
    }

    fn refused(r: Result<(Vec<ProbeMethod>, Vec<Cidr>), DiscoveryError>) -> bool {
        matches!(r, Err(DiscoveryError::TierNotAuthorized(_)))
    }

    #[test]
    fn no_authorization_refuses_active_methods() {
        let now = Utc::now();
        assert!(refused(authorize_job(Tier::Discover, None, None, now)));
        assert!(refused(authorize_job(Tier::Probe, Some(vec![ProbeMethod::Icmp]), None, now)));
        // Passive-only (neighbour cache) needs no authorization and gets no scope.
        let (m, s) = authorize_job(Tier::Observe, None, None, now).unwrap();
        assert_eq!(m, vec![ProbeMethod::NeighborCache]);
        assert!(s.is_empty());
    }

    #[test]
    fn expired_or_revoked_refused() {
        let now = Utc::now();
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.expires_at = Some(now - CDur::seconds(1));
        assert!(refused(authorize_job(Tier::Probe, None, Some(&a), now)));
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.revoked_at = Some(now - CDur::seconds(1));
        assert!(refused(authorize_job(Tier::Discover, Some(vec![ProbeMethod::Arp]), Some(&a), now)));
        assert!(!authorization_in_force(&a, now));
        assert!(authorization_in_force(&auth(Tier::Probe, &[]), now));
    }

    #[test]
    fn tier_lower_than_method_refused() {
        let now = Utc::now();
        let a = auth(Tier::Discover, &["192.168.1.0/24"]);
        // Session at Discover asking for ICMP/TCP.
        assert!(refused(authorize_job(Tier::Discover, Some(vec![ProbeMethod::Icmp]), Some(&a), now)));
        assert!(refused(authorize_job(Tier::Discover, Some(vec![ProbeMethod::Tcp]), Some(&a), now)));
        // Session claims Probe but the authorization is only Discover.
        assert!(refused(authorize_job(Tier::Probe, None, Some(&a), now)));
        // Observe session cannot ask for ARP.
        assert!(refused(authorize_job(Tier::Observe, Some(vec![ProbeMethod::Arp]), Some(&a), now)));
        // Discover within Discover: allowed, and the default set has no probe-tier method.
        let (m, _) = authorize_job(Tier::Discover, None, Some(&a), now).unwrap();
        assert!(!m.contains(&ProbeMethod::Icmp) && !m.contains(&ProbeMethod::Tcp) && m.contains(&ProbeMethod::Arp));
    }

    #[test]
    fn scope_is_authorized_private_cidrs_only() {
        let now = Utc::now();
        let a = auth(Tier::Probe, &["192.168.1.0/24", "8.8.8.0/24", "0.0.0.0/0", "garbage"]);
        let (_, cidrs) = authorize_job(Tier::Probe, None, Some(&a), now).unwrap();
        assert_eq!(cidrs, vec![Cidr::parse("192.168.1.0/24").unwrap()]);
        let scope = Scope { cidrs, exclude: vec![] };
        assert!(scope.contains("192.168.1.20".parse().unwrap()));
        // Targets outside scope_cidrs are refused by the scope every phase filters on.
        assert!(!scope.contains("192.168.2.20".parse().unwrap()));
        assert!(!scope.contains("8.8.8.8".parse().unwrap()));
        assert!(scope.hosts().iter().all(|ip| Cidr::parse("192.168.1.0/24").unwrap().contains(*ip)));
    }
}
