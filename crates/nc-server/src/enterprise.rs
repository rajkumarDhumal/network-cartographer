//! Enterprise manager (plan Phase 11): live L3 mapping inside the active Probe-tier authorization.
//!
//! Safety rules:
//! - It needs an active authorization whose tier allows ICMP.
//! - Every target CIDR must lie inside the authorization's scope_cidrs, and inside private (RFC 1918)
//!   space. ISP, CGNAT (100.64/10) and public ranges are never mapped.
//! - Destinations are probed only inside that scope. Intermediate routers answer TTL expiry on their own.
//! - Probes go through the authorization's rate limiter (pps, capped at 50) and a hard probe budget.
//! - PTR lookups go only to the configured resolver, and only for addresses that already answered.
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::enterprise::{EnterpriseControl, EnterpriseCtlError};
use nc_engine::l3::{NameSource, PipelineConfig, PipelineInput, Prober};
use nc_model::{
    AggregateEntry, EnterpriseReport, EnterpriseRunRequest, EnterpriseStatus, InterfaceSnapshot, Ipv4Cidr, MAX_TARGETS_PER_JOB, Method,
    ObservationEnvelope, PrivacyClass, ProbeMethod, ProbeReply, SamplingBudget, Source, WhatIfRequest, WhatIfResult, enterprise_kinds, kinds,
};
use nc_observe::discovery::RateLimiter;
use nc_observe::upstream::l3probe::{IcmpProber, reverse_lookup};
use nc_store::Store;
use serde_json::json;
use tokio::sync::broadcast;
use tracing::{info, warn};
use ulid::Ulid;

const DEFAULT_MAX_PROBES: u64 = 20_000;
const HARD_MAX_PROBES: u64 = 1_000_000;
const MAX_PPS: u32 = 50;
const PROBE_TIMEOUT_MS: u32 = 1000;
const PTR_TIMEOUT: Duration = Duration::from_millis(800);
/// PTR lookups per second (kept gentle for the resolver).
const PTR_PER_SEC: u64 = 20;

fn private_ranges() -> [Ipv4Cidr; 3] {
    [
        Ipv4Cidr { base: Ipv4Addr::new(10, 0, 0, 0), prefix: 8 },
        Ipv4Cidr { base: Ipv4Addr::new(172, 16, 0, 0), prefix: 12 },
        Ipv4Cidr { base: Ipv4Addr::new(192, 168, 0, 0), prefix: 16 },
    ]
}

/// Checks the requested targets against the authorization scope and private space. Returns the CIDRs to map.
pub fn resolve_scope(requested: &[String], auth_scope: &[String]) -> Result<Vec<Ipv4Cidr>, EnterpriseCtlError> {
    let auth: Vec<Ipv4Cidr> = auth_scope.iter().filter_map(|c| Ipv4Cidr::parse(c)).collect();
    if auth.is_empty() {
        return Err(EnterpriseCtlError::Forbidden("The authorization has no IPv4 scope.".into()));
    }
    let wanted: Vec<Ipv4Cidr> = if requested.is_empty() {
        auth.clone()
    } else {
        requested
            .iter()
            .map(|s| Ipv4Cidr::parse(s).ok_or_else(|| EnterpriseCtlError::BadRequest(format!("Not an IPv4 CIDR: {s}"))))
            .collect::<Result<_, _>>()?
    };
    let private = private_ranges();
    for c in &wanted {
        if !auth.iter().any(|a| a.covers(c)) {
            return Err(EnterpriseCtlError::Forbidden(format!("{c} is outside the authorized scope ({}).", auth_scope.join(", "))));
        }
        if !private.iter().any(|p| p.covers(c)) {
            return Err(EnterpriseCtlError::Forbidden(format!(
                "{c} is not private (RFC 1918) address space. Enterprise mapping never probes ISP, carrier-grade NAT or public ranges."
            )));
        }
    }
    Ok(wanted)
}

/// Pure authorization check: an in-force authorization whose tier allows ICMP (Probe).
fn require_probe_auth(auth: Option<nc_model::Authorization>, now: chrono::DateTime<Utc>) -> Result<nc_model::Authorization, EnterpriseCtlError> {
    auth.filter(|a| a.tier.allows(ProbeMethod::Icmp) && crate::discovery::authorization_in_force(a, now))
        .ok_or_else(|| EnterpriseCtlError::Forbidden("Enterprise mapping needs the owner's active Probe-tier authorization for this network.".into()))
}

/// Destination guard shared by the live prober and the PTR source.
fn in_scope(scope: &[Ipv4Cidr], ip: Ipv4Addr) -> bool {
    scope.iter().any(|c| c.contains(ip))
}

/// Real prober: IcmpSendEcho2 with a TTL, under the authorization's rate limiter and budget, destinations in scope only.
struct LiveProber {
    icmp: IcmpProber,
    limiter: RateLimiter,
    scope: Vec<Ipv4Cidr>,
    sent: u64,
    budget: u64,
}

impl Prober for LiveProber {
    fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
        if !in_scope(&self.scope, dst) || self.sent >= self.budget || !self.limiter.acquire() {
            return None;
        }
        self.sent += 1;
        self.icmp.probe(dst, ttl, PROBE_TIMEOUT_MS)
    }
    fn exhausted(&self) -> bool {
        self.sent >= self.budget || self.limiter.is_cancelled()
    }
    fn probes_sent(&self) -> u64 {
        self.sent
    }
}

struct LiveNames {
    resolver: Option<Ipv4Addr>,
    scope: Vec<Ipv4Cidr>,
    last: std::time::Instant,
}

impl NameSource for LiveNames {
    fn reverse(&mut self, ip: Ipv4Addr) -> Option<String> {
        let server = self.resolver?;
        if !in_scope(&self.scope, ip) {
            return None;
        }
        let gap = Duration::from_millis(1000 / PTR_PER_SEC);
        let wait = gap.saturating_sub(self.last.elapsed());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        self.last = std::time::Instant::now();
        reverse_lookup(server, ip, PTR_TIMEOUT).ok().flatten()
    }
}

pub struct EnterpriseManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    status: Arc<Mutex<EnterpriseStatus>>,
    me: std::sync::Weak<EnterpriseManager>,
}

impl EnterpriseManager {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            store,
            observer,
            events,
            status: Arc::new(Mutex::new(EnterpriseStatus {
                running: false,
                phase: None,
                probes_sent: 0,
                max_probes: 0,
                last_report_id: None,
                error: None,
            })),
            me: me.clone(),
        })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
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

    async fn run(
        self: Arc<Self>,
        net: Ulid,
        auth_id: String,
        scope: Vec<Ipv4Cidr>,
        pps: u32,
        max_probes: u64,
        use_hints: bool,
        alias: bool,
    ) -> Result<EnterpriseReport, String> {
        let started_at = Utc::now();
        let session = self.session_for(net).await?;
        let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.map_err(|e| e.to_string())?;
        let resolver: Option<Ipv4Addr> = snap.as_ref().and_then(|s| s.dns.iter().find_map(|d| d.parse().ok()));
        let scope_s: Vec<String> = scope.iter().map(|c| c.to_string()).collect();
        let input = PipelineInput {
            scope: scope_s.clone(),
            budget: SamplingBudget { max_probes, pps, max_targets_per_job: MAX_TARGETS_PER_JOB },
            range_hints: vec![],
            seed: started_at.timestamp_millis() as u64,
            at: started_at,
        };
        let mut cfg = PipelineConfig::default();
        if !alias {
            cfg.ipid_rounds = 0;
        }
        let status = self.status.clone();
        let events = self.events.clone();
        let scope_p = scope.clone();
        let out = tokio::task::spawn_blocking(move || -> Result<nc_engine::l3::PipelineOutput, String> {
            let icmp = IcmpProber::new().map_err(|e| format!("ICMP unavailable: {e}"))?;
            let mut prober = LiveProber { icmp, limiter: RateLimiter::new(pps, max_probes), scope: scope_p.clone(), sent: 0, budget: max_probes };
            let mut names = LiveNames { resolver, scope: scope_p, last: std::time::Instant::now() };
            let mut last_emit = std::time::Instant::now();
            let mut last_phase = String::new();
            let mut progress = |phase: &str, sent: u64| {
                if let Ok(mut s) = status.lock() {
                    s.phase = Some(phase.to_string());
                    s.probes_sent = sent;
                }
                if phase != last_phase || last_emit.elapsed() >= Duration::from_millis(500) {
                    last_phase = phase.to_string();
                    last_emit = std::time::Instant::now();
                    let _ = events.send(ServerEvent {
                        name: "enterprise.progress",
                        data: json!({ "phase": phase, "probes_sent": sent, "max_probes": max_probes }),
                    });
                }
            };
            let names_opt: Option<&mut dyn NameSource> = if use_hints { Some(&mut names) } else { None };
            Ok(nc_engine::l3::run_pipeline(&mut prober, None, names_opt, &input, &cfg, &mut progress))
        })
        .await
        .map_err(|e| e.to_string())??;

        let mut notes = out.notes;
        notes.push("IP-ID alias resolution is not available live yet: replies come through IcmpSendEcho2, which hides IP-IDs. Aliases use point-to-point mates and names only.".into());
        if use_hints && resolver.is_none() {
            notes.push("No DNS resolver known for this network: no reverse-DNS hints.".into());
        }
        notes.push("PAC and Active Directory hints are not gathered by this build.".into());
        let report = EnterpriseReport {
            id: Ulid::generate().to_string(),
            network_id: net.to_string(),
            started_at,
            finished_at: Utc::now(),
            scope: scope_s,
            authorization_id: auth_id,
            traces: out.traces.len() as u32,
            sampling: out.sampling,
            subnets: out.subnets,
            aliases: out.aliases,
            graph: out.graph,
            hints: out.hints,
            tree: out.tree,
            ipid_counters: out.ipid_counters,
            notes,
        };
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-engine/enterprise".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            Method::ActiveProbe,
            enterprise_kinds::ENTERPRISE_REPORT,
            serde_json::to_value(&report).map_err(|e| e.to_string())?,
            PrivacyClass::Normal,
        );
        self.store.insert_observations(&[env]).await.map_err(|e| e.to_string())?;
        Ok(report)
    }

    async fn latest_report(&self, network: Ulid) -> Result<Option<EnterpriseReport>, String> {
        self.store.latest_network_payload(network, enterprise_kinds::ENTERPRISE_REPORT).await.map_err(|e| e.to_string())
    }
}

impl EnterpriseControl for EnterpriseManager {
    fn start(&self, network: Ulid, req: EnterpriseRunRequest) -> BoxFuture<'_, Result<EnterpriseStatus, EnterpriseCtlError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| EnterpriseCtlError::Other("shutting down".into()))?;
            let auth = self.store.active_authorization(network).await.map_err(|e| EnterpriseCtlError::Other(e.to_string()))?;
            let auth = require_probe_auth(auth, Utc::now())?;
            let scope = resolve_scope(&req.targets, &auth.scope_cidrs)?;
            let max_probes = req.max_probes.unwrap_or(DEFAULT_MAX_PROBES).clamp(100, HARD_MAX_PROBES);
            let pps = (auth.rate_limit_pps.max(1) as u32).min(MAX_PPS);
            let st = {
                let mut s = self.status.lock().expect("status");
                if s.running {
                    return Err(EnterpriseCtlError::Running);
                }
                *s = EnterpriseStatus {
                    running: true,
                    phase: Some("planning".into()),
                    probes_sent: 0,
                    max_probes,
                    last_report_id: s.last_report_id.clone(),
                    error: None,
                };
                s.clone()
            };
            let scope_s: Vec<String> = scope.iter().map(|c| c.to_string()).collect();
            let _ = self
                .store
                .audit(
                    "user",
                    "enterprise.run",
                    Some(&auth.id),
                    json!({ "network": network.to_string(), "scope": scope_s, "max_probes": max_probes, "pps": pps }),
                )
                .await;
            let (hints, alias) = (req.use_hints.unwrap_or(true), req.alias_resolution.unwrap_or(true));
            let auth_id = auth.id.clone();
            tokio::spawn(async move {
                let res = me.clone().run(network, auth_id, scope, pps, max_probes, hints, alias).await;
                let mut s = me.status.lock().expect("status").clone();
                s.running = false;
                match &res {
                    Ok(r) => {
                        info!(subnets = r.subnets.len(), routers = r.aliases.len(), probes = r.sampling.probes_sent, "enterprise mapping finished");
                        s.phase = Some("done".into());
                        s.last_report_id = Some(r.id.clone());
                        s.probes_sent = r.sampling.probes_sent;
                    }
                    Err(e) => {
                        warn!("enterprise mapping failed: {e}");
                        s.phase = None;
                        s.error = Some(e.clone());
                    }
                }
                *me.status.lock().expect("status") = s.clone();
                me.emit(
                    "enterprise.finished",
                    json!({ "network_id": network.to_string(), "ok": res.is_ok(), "report_id": s.last_report_id, "error": s.error }),
                );
            });
            Ok(st)
        }
        .boxed()
    }

    fn status(&self) -> EnterpriseStatus {
        self.status.lock().expect("status").clone()
    }

    fn latest(&self, network: Ulid) -> BoxFuture<'_, Result<Option<EnterpriseReport>, String>> {
        async move { self.latest_report(network).await }.boxed()
    }

    fn tree(&self, network: Ulid, include_hosts: bool) -> BoxFuture<'_, Result<Option<Vec<AggregateEntry>>, String>> {
        async move {
            let Some(r) = self.latest_report(network).await? else { return Ok(None) };
            if !include_hosts {
                return Ok(Some(r.tree));
            }
            Ok(Some(
                tokio::task::spawn_blocking(move || nc_engine::l3::aggregate(&r.graph, &r.subnets, &r.hints, true))
                    .await
                    .map_err(|e| e.to_string())?,
            ))
        }
        .boxed()
    }

    fn what_if(&self, network: Ulid, req: WhatIfRequest) -> BoxFuture<'_, Result<Option<WhatIfResult>, String>> {
        async move {
            let Some(r) = self.latest_report(network).await? else { return Ok(None) };
            Ok(Some(tokio::task::spawn_blocking(move || nc_engine::l3::what_if(&r.graph, &req)).await.map_err(|e| e.to_string())?))
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn scope_defaults_to_authorization() {
        let r = resolve_scope(&[], &s(&["192.168.1.0/24"])).unwrap();
        assert_eq!(r, vec![Ipv4Cidr::parse("192.168.1.0/24").unwrap()]);
    }

    #[test]
    fn target_outside_authorization_is_forbidden() {
        assert!(matches!(resolve_scope(&s(&["10.2.0.0/16"]), &s(&["10.1.0.0/16"])), Err(EnterpriseCtlError::Forbidden(_))));
        assert!(resolve_scope(&s(&["10.1.4.0/24"]), &s(&["10.1.0.0/16"])).is_ok());
    }

    #[test]
    fn public_and_cgnat_ranges_are_refused_even_if_authorized() {
        assert!(matches!(resolve_scope(&s(&["100.64.0.0/16"]), &s(&["100.64.0.0/10"])), Err(EnterpriseCtlError::Forbidden(_))));
        assert!(matches!(resolve_scope(&[], &s(&["8.8.8.0/24"])), Err(EnterpriseCtlError::Forbidden(_))));
    }

    fn auth(tier: nc_model::Tier, scope: &[&str]) -> nc_model::Authorization {
        nc_model::Authorization {
            id: "a".into(),
            network_id: "n".into(),
            tier,
            scope_cidrs: s(scope),
            rate_limit_pps: 50,
            statement: "I own this network".into(),
            granted_at: Utc::now() - chrono::Duration::hours(1),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            revoked_at: None,
        }
    }

    #[test]
    fn no_authorization_is_forbidden() {
        assert!(matches!(require_probe_auth(None, Utc::now()), Err(EnterpriseCtlError::Forbidden(_))));
    }

    #[test]
    fn expired_or_revoked_is_forbidden() {
        let now = Utc::now();
        let mut a = auth(nc_model::Tier::Probe, &["10.0.0.0/8"]);
        a.expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(matches!(require_probe_auth(Some(a), now), Err(EnterpriseCtlError::Forbidden(_))));
        let mut a = auth(nc_model::Tier::Probe, &["10.0.0.0/8"]);
        a.revoked_at = Some(now - chrono::Duration::seconds(1));
        assert!(matches!(require_probe_auth(Some(a), now), Err(EnterpriseCtlError::Forbidden(_))));
        assert!(require_probe_auth(Some(auth(nc_model::Tier::Probe, &["10.0.0.0/8"])), now).is_ok());
    }

    #[test]
    fn discover_tier_is_forbidden() {
        let a = auth(nc_model::Tier::Discover, &["10.0.0.0/8"]);
        assert!(matches!(require_probe_auth(Some(a), Utc::now()), Err(EnterpriseCtlError::Forbidden(_))));
    }

    #[test]
    fn prober_destination_guard() {
        let scope = resolve_scope(&s(&["10.1.4.0/24"]), &s(&["10.1.0.0/16"])).unwrap();
        assert!(in_scope(&scope, Ipv4Addr::new(10, 1, 4, 9)));
        assert!(!in_scope(&scope, Ipv4Addr::new(10, 1, 5, 9)));
        assert!(!in_scope(&scope, Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn bad_cidr_is_bad_request() {
        assert!(matches!(resolve_scope(&s(&["nope"]), &s(&["10.0.0.0/8"])), Err(EnterpriseCtlError::BadRequest(_))));
    }
}
