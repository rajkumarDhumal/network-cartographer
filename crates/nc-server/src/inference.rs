//! Inference manager (plan Phase 9b): gathers evidence from the store (and, with a probe-tier authorization,
//! light RTT profiles of the owner's devices), runs the engine (wired-vs-wireless, identity linking, topology
//! hypotheses, AP attachment, unseen-device count, EIG recommendations) and stores one report per run.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::inference::{InferenceControl, InferenceCtlError};
use nc_model::{
    DeviceSummary, DhcpObservation, DiscoveryRun, IdentityLink, IdentityReview, InferenceReport, InterfaceSnapshot, Method, ObservationEnvelope,
    PrivacyClass, ProbeMethod, ProbeOutcome, ProbeResult, RadioWindow, ReviewState, RttProfile, Source, UpstreamReport, WifiSurvey, discovery_kinds,
    inference_kinds, kinds, presence_kinds, traffic_kinds, upstream_kinds, wifi_kinds,
};
use nc_observe::discovery::RateLimiter;
use nc_observe::discovery::scope::Cidr;
use nc_store::Store;
use serde_json::json;
use tokio::sync::broadcast;
use tracing::{info, warn};
use ulid::Ulid;

/// At most this many devices get an RTT profile per run (≈2 s and 40 echoes each).
const MAX_PROFILES: usize = 40;
/// Stored profiles younger than this are reused when a run does not measure.
const PROFILE_MAX_AGE_H: i64 = 24;

pub struct InferenceManager {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    running: Mutex<Option<Ulid>>,
    me: std::sync::Weak<InferenceManager>,
}

impl InferenceManager {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self { store, observer, events, running: Mutex::new(None), me: me.clone() })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    fn progress(&self, run: Ulid, phase: &str, done: u64, total: u64) {
        self.emit("inference.progress", json!({ "run_id": run.to_string(), "phase": phase, "done": done, "total": total }));
    }

    async fn store_obs(&self, session: Ulid, kind: &str, method: Method, privacy: PrivacyClass, payload: serde_json::Value) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-engine/inference".into(),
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

    async fn session_for(&self, net: Ulid) -> Result<Ulid, String> {
        if let Some(s) = self.store.current_session(self.observer).await.map_err(|e| e.to_string())?
            && s.network_id.as_deref() == Some(net.to_string().as_str())
            && let Ok(id) = s.id.parse::<Ulid>()
        {
            return Ok(id);
        }
        self.store.latest_session_for_network(net).await.map_err(|e| e.to_string())?.ok_or_else(|| "No session for this network.".into())
    }

    /// Latest owner decision per link id.
    async fn reviews(&self, net: Ulid) -> BTreeMap<String, ReviewState> {
        let since = Utc::now() - Duration::days(3650);
        let mut v: Vec<IdentityReview> = self
            .store
            .network_payloads_since(net, inference_kinds::IDENTITY_REVIEW, since, 10_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, r)| r)
            .collect();
        v.sort_by_key(|r| r.at);
        v.into_iter().map(|r| (r.link_id, r.decision)).collect()
    }

    /// Chao1 capture–recapture rounds: devices that answered in each of the last discovery runs (≤ 10, 7 days).
    async fn sweep_rounds(&self, net: Ulid) -> Vec<BTreeSet<String>> {
        let since = Utc::now() - Duration::days(7);
        let mut runs: Vec<DiscoveryRun> = self
            .store
            .network_payloads_since(net, discovery_kinds::DISCOVERY_RUN, since, 200)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, r)| r)
            .filter(|r: &DiscoveryRun| r.status == "completed" && r.finished_at.is_some())
            .collect();
        runs.sort_by_key(|r| r.started_at);
        // A run may be stored twice (start + finish); keep one per job.
        let mut seen = BTreeSet::new();
        runs.retain(|r| seen.insert(r.job_id.clone()));
        let runs: Vec<DiscoveryRun> = runs.into_iter().rev().take(10).collect();
        let Some(oldest) = runs.iter().map(|r| r.started_at).min() else { return vec![] };
        let probes: Vec<ProbeResult> = self
            .store
            .network_payloads_since(net, discovery_kinds::PROBE_RESULT, oldest, 100_000)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        runs.iter()
            .map(|r| {
                let end = r.finished_at.unwrap_or(r.started_at);
                probes
                    .iter()
                    .filter(|p| p.at >= r.started_at && p.at <= end && p.outcome == ProbeOutcome::Reply)
                    .map(|p| p.mac.clone().unwrap_or_else(|| p.target.clone()))
                    .collect::<BTreeSet<String>>()
            })
            .filter(|s| !s.is_empty())
            .collect()
    }

    async fn run(self: Arc<Self>, run_id: Ulid, net: Ulid, measure: bool) -> Result<InferenceReport, String> {
        let session = self.session_for(net).await?;
        let mut notes: Vec<String> = vec![];
        let st = |e: nc_store::StoreError| e.to_string();
        let snap: Option<InterfaceSnapshot> = self.store.latest_network_payload(net, kinds::INTERFACE_SNAPSHOT).await.map_err(st)?;
        let gateway: Option<Ipv4Addr> = snap.as_ref().and_then(|s| s.gateways.iter().find_map(|g| g.parse().ok()));
        let own_ips: Vec<String> =
            snap.as_ref().map(|s| s.ipv4.iter().map(|a| a.split('/').next().unwrap_or(a).to_string()).collect()).unwrap_or_default();
        let observer_wireless = snap.as_ref().is_some_and(|s| s.wlan.is_some());
        let devices: Vec<DeviceSummary> = self.store.list_devices(Some(net), None).await.map_err(st)?;
        let others: Vec<&DeviceSummary> = devices
            .iter()
            .filter(|d| {
                d.current_ip.as_ref().is_some_and(|ip| !own_ips.contains(ip) && Some(ip.as_str()) != gateway.map(|g| g.to_string()).as_deref())
            })
            .collect();

        // 1. RTT profiles (light active probing, probe tier only).
        self.progress(run_id, "rtt_profiles", 0, others.len() as u64);
        let mut profiles: BTreeMap<String, RttProfile> = BTreeMap::new();
        let since = Utc::now() - Duration::hours(PROFILE_MAX_AGE_H);
        for (_, p) in self.store.network_payloads_since::<RttProfile>(net, inference_kinds::RTT_PROFILE, since, 5_000).await.map_err(st)? {
            profiles.insert(p.ip.clone(), p); // ascending time → latest wins
        }
        if measure {
            let auth = self.store.active_authorization(net).await.map_err(st)?;
            let recent = Utc::now() - Duration::hours(2);
            let candidates: Vec<(Ipv4Addr, String)> = others
                .iter()
                .filter(|d| d.last_seen >= recent)
                .filter_map(|d| d.current_ip.as_ref()?.parse::<Ipv4Addr>().ok().map(|ip| (ip, d.id.clone())))
                .collect();
            match plan_rtt_probes(auth.as_ref(), gateway, candidates, Utc::now()) {
                Ok(RttPlan { gateway: gw, targets, pps }) => {
                    let total = targets.len() as u64;
                    for (i, (ip, id)) in targets.into_iter().enumerate() {
                        let mut p = tokio::task::spawn_blocking(move || {
                            let limiter = RateLimiter::new(pps, 200);
                            nc_observe::discovery::rtt::profile(
                                ip,
                                gw,
                                nc_observe::discovery::rtt::DEFAULT_ECHOES,
                                nc_observe::discovery::rtt::DEFAULT_SPACING_MS,
                                &limiter,
                            )
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                        p.device_id = Some(id);
                        self.store_obs(
                            session,
                            inference_kinds::RTT_PROFILE,
                            Method::ActiveProbe,
                            PrivacyClass::Normal,
                            serde_json::to_value(&p).unwrap_or_default(),
                        )
                        .await;
                        profiles.insert(p.ip.clone(), p);
                        self.progress(run_id, "rtt_profiles", i as u64 + 1, total);
                    }
                    notes.push(format!("Measured RTT profiles of {total} recently seen devices (40 small echoes each)."));
                }
                Err(RttRefusal::NoGateway) => notes.push("No IPv4 gateway known: RTT profiles skipped.".into()),
                Err(RttRefusal::NotAuthorized) => {
                    notes.push("RTT profiles need a probe-tier authorization for this network; using stored profiles only.".into())
                }
                Err(RttRefusal::GatewayOutOfScope) => notes
                    .push("RTT profiles echo the gateway as a reference, but it is outside the authorized scope; using stored profiles only.".into()),
            }
        }

        // 2. Wired vs wireless.
        self.progress(run_id, "classify", 0, 1);
        let media: Vec<nc_model::MediumEstimate> = others
            .iter()
            .filter_map(|d| {
                let p = profiles.get(d.current_ip.as_deref()?)?;
                let class = d
                    .fingerprint
                    .as_ref()
                    .map(|f| serde_json::to_value(f.class).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default());
                let prior = nc_engine::medium::prior(d.mac_randomized, class.as_deref(), d.vendor.as_deref());
                let mut e = nc_engine::medium::classify(p, &prior);
                e.device_id = Some(d.id.clone());
                Some(e)
            })
            .collect();

        // 3. Identity linking.
        self.progress(run_id, "identity", 0, 1);
        let dhcp: Vec<DhcpObservation> = self
            .store
            .network_payloads_since(net, traffic_kinds::DHCP_OBSERVATION, Utc::now() - Duration::days(30), 20_000)
            .await
            .map_err(st)?
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        let facts = self.store.probe_facts(net).await.map_err(st)?;
        let records: Vec<nc_engine::identity::Record> = devices
            .iter()
            .filter(|d| !d.current_ip.as_ref().is_some_and(|ip| own_ips.contains(ip)))
            .map(|d| {
                let mac = d.mac.clone();
                let last_dhcp = mac.as_ref().and_then(|m| dhcp.iter().rev().find(|x| x.client_mac.eq_ignore_ascii_case(m)));
                let f = d.current_ip.as_ref().and_then(|ip| facts.get(ip));
                nc_engine::identity::Record {
                    device_id: d.id.clone(),
                    label: d.display_name.clone(),
                    mac,
                    mac_randomized: d.mac_randomized,
                    hostname: last_dhcp.and_then(|x| x.hostname.clone()).or_else(|| d.names.first().cloned()),
                    dhcp_params: last_dhcp
                        .filter(|x| !x.param_request_list.is_empty())
                        .map(|x| x.param_request_list.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")),
                    vendor_class: last_dhcp.and_then(|x| x.vendor_class.clone()),
                    mdns_names: d.names.iter().filter(|n| n.ends_with(".local")).cloned().collect(),
                    services: d.services.clone(),
                    open_ports: f.map(|f| f.open_ports.clone()).unwrap_or_default(),
                    ttl: f.and_then(|f| f.reply_ttl),
                    vendor: d.vendor.clone(),
                    device_class: d
                        .fingerprint
                        .as_ref()
                        .and_then(|fp| serde_json::to_value(fp.class).ok())
                        .and_then(|v| v.as_str().map(str::to_owned)),
                    first_seen: d.first_seen,
                    last_seen: d.last_seen,
                }
            })
            .collect();
        let mut model = nc_engine::identity::FsModel::default();
        nc_engine::identity::fit_em(&records, &mut model, 30);
        let reviews = self.reviews(net).await;
        let identity = nc_engine::identity::link(&records, &model, &reviews);

        // 4. Unseen devices (AP count + Chao1 over real sweep rounds).
        let rounds = self.sweep_rounds(net).await;
        let radio: Option<RadioWindow> = self.store.latest_network_payload(net, presence_kinds::RADIO_WINDOW).await.map_err(st)?;
        let associated = radio.filter(|w| Utc::now() - w.end < Duration::minutes(30)).and_then(|w| w.stations_last).map(u32::from);
        let recent = Utc::now() - Duration::minutes(15);
        let seen: Vec<&&DeviceSummary> = others.iter().filter(|d| d.last_seen >= recent).collect();
        let passive_only = seen.iter().filter(|d| !d.seen_by.is_empty() && d.seen_by.iter().all(|m| *m == ProbeMethod::Passive)).count() as u32;
        let unseen = nc_engine::presence::device_count(Utc::now(), associated, seen.len() as u32, passive_only, &rounds);
        if rounds.len() < 2 {
            notes.push("Fewer than 2 completed discovery runs in 7 days: no capture–recapture estimate of hidden devices.".into());
        }

        // 5. Attachment + hypotheses + recommendations.
        self.progress(run_id, "hypotheses", 0, 1);
        let survey: Option<WifiSurvey> = self.store.latest_network_payload(net, wifi_kinds::WIFI_SURVEY).await.map_err(st)?;
        let attachment = survey.as_ref().map(nc_engine::hypotheses::attachment);
        let upstream: Option<UpstreamReport> = self.store.latest_network_payload(net, upstream_kinds::UPSTREAM_REPORT).await.map_err(st)?;
        let ttls: Vec<(String, u8)> = facts.iter().filter_map(|(ip, f)| f.reply_ttl.map(|t| (ip.clone(), t))).collect();
        let ev = nc_engine::hypotheses::Evidence {
            nat: upstream.as_ref().map(|u| u.nat.clone()),
            gateway_ip: gateway.map(|g| g.to_string()),
            observer_wireless,
            attachment: attachment.clone(),
            media: media.clone(),
            count: Some(unseen.clone()),
            devices_seen: seen.len() as u32,
            ttls,
            extra_routers: vec![],
        };
        let hypotheses = nc_engine::hypotheses::build(&ev);
        let catalogue = nc_engine::eig::catalogue(&ev, &hypotheses);
        let recommendations = nc_engine::eig::recommend(&hypotheses, &catalogue, 8);

        let algorithms = vec![
            (nc_engine::medium::ALGORITHM.0.to_string(), nc_engine::medium::ALGORITHM.1.to_string()),
            (nc_engine::identity::ALGORITHM.0.to_string(), nc_engine::identity::ALGORITHM.1.to_string()),
            (nc_engine::hypotheses::ALGORITHM.0.to_string(), nc_engine::hypotheses::ALGORITHM.1.to_string()),
            (nc_engine::eig::ALGORITHM.0.to_string(), nc_engine::eig::ALGORITHM.1.to_string()),
            (nc_engine::presence::ALGORITHM.0.to_string(), nc_engine::presence::ALGORITHM.1.to_string()),
        ];
        let report = InferenceReport {
            network_id: net.to_string(),
            run_id: run_id.to_string(),
            at: Utc::now(),
            hypotheses,
            media,
            identity,
            unseen: Some(unseen),
            attachment,
            recommendations,
            algorithms,
            notes,
        };
        self.store_obs(
            session,
            inference_kinds::INFERENCE_REPORT,
            Method::Api,
            PrivacyClass::ThirdPartyIdentifier,
            serde_json::to_value(&report).unwrap_or_default(),
        )
        .await;
        Ok(report)
    }
}

fn apply_reviews(links: &mut [IdentityLink], reviews: &BTreeMap<String, ReviewState>) {
    for l in links {
        l.review = reviews.get(&l.id).copied();
    }
}

impl InferenceControl for InferenceManager {
    fn start(&self, network: Ulid, rtt_profiles: bool) -> BoxFuture<'_, Result<Ulid, InferenceCtlError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| InferenceCtlError::Other("shutting down".into()))?;
            let run_id = Ulid::generate();
            {
                let mut r = self.running.lock().expect("running");
                if r.is_some() {
                    return Err(InferenceCtlError::Running);
                }
                *r = Some(run_id);
            }
            let _ = self.store.audit("user", "inference.run", None, json!({ "network": network.to_string(), "rtt_profiles": rtt_profiles })).await;
            tokio::spawn(async move {
                let res = me.clone().run(run_id, network, rtt_profiles).await;
                *me.running.lock().expect("running") = None;
                match res {
                    Ok(r) => {
                        info!(hypotheses = r.hypotheses.hypotheses.len(), media = r.media.len(), links = r.identity.len(), "inference run finished");
                        me.emit("inference.finished", json!({ "run_id": run_id.to_string(), "network_id": network.to_string(), "ok": true }));
                    }
                    Err(e) => {
                        warn!("inference run failed: {e}");
                        me.emit(
                            "inference.finished",
                            json!({ "run_id": run_id.to_string(), "network_id": network.to_string(), "ok": false, "error": e }),
                        );
                    }
                }
            });
            Ok(run_id)
        }
        .boxed()
    }

    fn running(&self) -> Option<Ulid> {
        *self.running.lock().expect("running")
    }

    fn latest(&self, network: Ulid) -> BoxFuture<'_, Result<Option<InferenceReport>, String>> {
        async move {
            let r: Option<InferenceReport> =
                self.store.latest_network_payload(network, inference_kinds::INFERENCE_REPORT).await.map_err(|e| e.to_string())?;
            let Some(mut r) = r else { return Ok(None) };
            let reviews = self.reviews(network).await;
            apply_reviews(&mut r.identity, &reviews);
            Ok(Some(r))
        }
        .boxed()
    }

    fn review(&self, network: Ulid, link_id: String, decision: ReviewState) -> BoxFuture<'_, Result<IdentityLink, InferenceCtlError>> {
        async move {
            let other = |e: String| InferenceCtlError::Other(e);
            let report = self.latest(network).await.map_err(other)?.ok_or_else(|| InferenceCtlError::NotFound("No inference run yet.".into()))?;
            let mut link = report.identity.into_iter().find(|l| l.id == link_id).ok_or_else(|| InferenceCtlError::NotFound(link_id.clone()))?;
            let session = self.session_for(network).await.map_err(other)?;
            let rv = IdentityReview { link_id: link_id.clone(), decision, at: Utc::now() };
            self.store_obs(
                session,
                inference_kinds::IDENTITY_REVIEW,
                Method::UserAssertion,
                PrivacyClass::ThirdPartyIdentifier,
                serde_json::to_value(&rv).unwrap_or_default(),
            )
            .await;
            let _ = self.store.audit("user", "identity.review", Some(&link_id), json!({ "decision": decision })).await;
            link.review = Some(decision);
            Ok(link)
        }
        .boxed()
    }
}

#[derive(Debug, PartialEq)]
enum RttRefusal {
    NoGateway,
    NotAuthorized,
    GatewayOutOfScope,
}

#[derive(Debug, PartialEq)]
struct RttPlan {
    gateway: Ipv4Addr,
    targets: Vec<(Ipv4Addr, String)>,
    pps: u32,
}

/// Pure authorization + scope decision for RTT profiling. Each profile echoes both the device and the gateway,
/// so both must lie inside the in-force Probe-tier authorization's private scope; at most 50 pps.
fn plan_rtt_probes(
    auth: Option<&nc_model::Authorization>,
    gateway: Option<Ipv4Addr>,
    candidates: Vec<(Ipv4Addr, String)>,
    now: chrono::DateTime<Utc>,
) -> Result<RttPlan, RttRefusal> {
    let gateway = gateway.ok_or(RttRefusal::NoGateway)?;
    let a = auth.filter(|a| crate::discovery::authorization_in_force(a, now) && a.tier.allows(ProbeMethod::Icmp)).ok_or(RttRefusal::NotAuthorized)?;
    let cidrs: Vec<Cidr> = crate::discovery::authorized_cidrs(a);
    let in_scope = |ip: Ipv4Addr| cidrs.iter().any(|c| c.contains(ip));
    if !in_scope(gateway) {
        return Err(RttRefusal::GatewayOutOfScope);
    }
    let targets = candidates.into_iter().filter(|(ip, _)| in_scope(*ip) && *ip != gateway).take(MAX_PROFILES).collect();
    Ok(RttPlan { gateway, targets, pps: (a.rate_limit_pps.max(1) as u32).min(50) })
}

#[cfg(test)]
mod rtt_auth_tests {
    use super::*;
    use nc_model::{Authorization, Tier};

    fn auth(tier: Tier, scope: &[&str]) -> Authorization {
        Authorization {
            id: "a".into(),
            network_id: "n".into(),
            tier,
            scope_cidrs: scope.iter().map(|s| s.to_string()).collect(),
            rate_limit_pps: 500,
            statement: "I own this network".into(),
            granted_at: Utc::now() - Duration::hours(1),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            revoked_at: None,
        }
    }
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn cands() -> Vec<(Ipv4Addr, String)> {
        vec![(ip("192.168.1.20"), "d1".into()), (ip("192.168.2.20"), "d2".into()), (ip("8.8.8.8"), "d3".into())]
    }
    const GW: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 168, 1, 1));

    #[test]
    fn no_authorization_refused() {
        assert_eq!(plan_rtt_probes(None, GW, cands(), Utc::now()), Err(RttRefusal::NotAuthorized));
    }

    #[test]
    fn expired_or_revoked_refused() {
        let now = Utc::now();
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.expires_at = Some(now - Duration::seconds(1));
        assert_eq!(plan_rtt_probes(Some(&a), GW, cands(), now), Err(RttRefusal::NotAuthorized));
        let mut a = auth(Tier::Probe, &["192.168.1.0/24"]);
        a.revoked_at = Some(now - Duration::seconds(1));
        assert_eq!(plan_rtt_probes(Some(&a), GW, cands(), now), Err(RttRefusal::NotAuthorized));
    }

    #[test]
    fn discover_tier_refused() {
        let a = auth(Tier::Discover, &["192.168.1.0/24"]);
        assert_eq!(plan_rtt_probes(Some(&a), GW, cands(), Utc::now()), Err(RttRefusal::NotAuthorized));
    }

    #[test]
    fn out_of_scope_targets_and_gateway_refused() {
        let a = auth(Tier::Probe, &["192.168.1.0/24", "8.8.8.0/24"]);
        let plan = plan_rtt_probes(Some(&a), GW, cands(), Utc::now()).unwrap();
        assert_eq!(plan.targets, vec![(ip("192.168.1.20"), "d1".to_string())]);
        assert_eq!(plan.pps, 50, "capped at 50 pps");
        let a = auth(Tier::Probe, &["192.168.2.0/24"]);
        assert_eq!(plan_rtt_probes(Some(&a), GW, cands(), Utc::now()), Err(RttRefusal::GatewayOutOfScope));
        assert_eq!(plan_rtt_probes(Some(&a), None, cands(), Utc::now()), Err(RttRefusal::NoGateway));
    }
}
