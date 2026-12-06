//! Upstream analyzer (Phase 5): traceroute, STUN public IP, UPnP WAN IP, resolver identity, offline ASN,
//! NAT inference. Runs only with the user's "internet diagnostics" consent (checked by the API).
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::infra::{AsnDatabaseStatus, InfraControl, InfraError};
use nc_engine::nat::{NatInputs, assess};
use nc_model::{
    Interception, InterfaceSnapshot, Method, NatMappingTest, ObservationEnvelope, PrivacyClass, PublicIp, ResolverIdentity, Source, StunMapping,
    Traceroute, UpstreamReport, kinds, upstream_kinds,
};
use nc_observe::discovery::scope::Cidr;
use nc_observe::discovery::{RateLimiter, Scope};
use nc_observe::upstream::asn::AsnDb;
use nc_store::Store;
use serde_json::json;
use tokio::sync::broadcast;
use tracing::{info, warn};
use ulid::Ulid;

const TRACE_TARGETS: &[Ipv4Addr] = &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)];
const STUN_SERVERS: &[&str] = &["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

struct AsnState {
    db: Option<Arc<AsnDb>>,
    updated_at: Option<DateTime<Utc>>,
}

pub struct Analyzer {
    store: Store,
    observer: Ulid,
    events: broadcast::Sender<ServerEvent>,
    asn_path: PathBuf,
    asn: RwLock<AsnState>,
    running: AtomicBool,
    downloading: AtomicBool,
    me: std::sync::Weak<Analyzer>,
}

fn file_time(p: &std::path::Path) -> Option<DateTime<Utc>> {
    std::fs::metadata(p).ok()?.modified().ok().map(DateTime::<Utc>::from)
}

impl Analyzer {
    pub fn new(store: Store, observer: Ulid, events: broadcast::Sender<ServerEvent>, data_dir: PathBuf) -> Arc<Self> {
        let asn_path = data_dir.join("ip2asn-v4.tsv.gz");
        let db = if asn_path.exists() {
            match AsnDb::load(&asn_path) {
                Ok(db) => {
                    info!(entries = db.len(), "ASN database loaded");
                    Some(Arc::new(db))
                }
                Err(e) => {
                    warn!("ASN database unreadable: {e}");
                    None
                }
            }
        } else {
            None
        };
        let updated_at = file_time(&asn_path);
        Arc::new_cyclic(|me| Self {
            store,
            observer,
            events,
            asn_path,
            asn: RwLock::new(AsnState { db, updated_at }),
            running: AtomicBool::new(false),
            downloading: AtomicBool::new(false),
            me: me.clone(),
        })
    }

    fn emit(&self, name: &'static str, data: serde_json::Value) {
        let _ = self.events.send(ServerEvent { name, data });
    }

    fn asn_db(&self) -> Option<Arc<AsnDb>> {
        self.asn.read().ok().and_then(|s| s.db.clone())
    }

    /// Offline ASN lookup for any IPv4 address string (used by traffic summaries).
    pub fn asn_lookup(&self, ip: &str) -> Option<nc_model::AsnInfo> {
        let ip: Ipv4Addr = ip.parse().ok()?;
        self.asn_db()?.lookup(ip)
    }

    async fn store_obs(&self, session: Ulid, kind: &str, payload: serde_json::Value, privacy: PrivacyClass) {
        let env = ObservationEnvelope::new(
            self.observer,
            session,
            Source {
                collector: "nc-observe/upstream".into(),
                collector_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            Method::External,
            kind,
            payload,
            privacy,
        );
        if let Err(e) = self.store.insert_observations(&[env]).await {
            warn!("storing {kind} failed: {e}");
        }
    }

    async fn run(self: Arc<Self>, run_id: Ulid, network: Ulid) -> Result<UpstreamReport, String> {
        let progress = |phase: &str| self.emit("infra.progress", json!({ "run_id": run_id.to_string(), "phase": phase }));
        let session = self.store.latest_session_for_network(network).await.map_err(|e| e.to_string())?.ok_or("no session for this network")?;
        let snapshot: Option<InterfaceSnapshot> = self
            .store
            .latest_observation(session, kinds::INTERFACE_SNAPSHOT)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|(_, v)| serde_json::from_value(v).ok());
        let observer_ip: Option<Ipv4Addr> = snapshot.as_ref().and_then(|s| s.ipv4.first()).and_then(|a| a.split('/').next()?.parse().ok());
        let gateway_ip: Option<Ipv4Addr> = snapshot.as_ref().and_then(|s| s.gateways.iter().find_map(|g| g.parse().ok()));
        let dns: Vec<Ipv4Addr> = snapshot.as_ref().map(|s| s.dns.iter().filter_map(|d| d.parse().ok()).collect()).unwrap_or_default();
        let mut notes = vec![];

        // 1. Traceroutes.
        progress("traceroute");
        let limiter = RateLimiter::new(20, 400);
        let traces: Vec<Traceroute> = {
            #[cfg(windows)]
            {
                let lim = limiter.clone();
                tokio::task::spawn_blocking(move || TRACE_TARGETS.iter().map(|t| nc_observe::upstream::trace::traceroute(*t, 20, 2, &lim)).collect())
                    .await
                    .unwrap_or_default()
            }
            #[cfg(not(windows))]
            {
                Vec::new()
            }
        };

        // 2. Public IP via STUN.
        progress("public_ip");
        let public: Option<PublicIp> = tokio::task::spawn_blocking(|| {
            STUN_SERVERS.iter().find_map(|s| {
                nc_observe::upstream::stun::binding(s, Duration::from_secs(3)).ok().map(|a| PublicIp {
                    ip: a.ip().to_string(),
                    source: "stun".into(),
                    server: Some((*s).to_string()),
                    at: Utc::now(),
                })
            })
        })
        .await
        .ok()
        .flatten();
        if public.is_none() {
            notes.push("STUN public-IP lookup failed (UDP may be blocked).".to_string());
        }
        // 2b. Mapping behaviour: one local socket, two servers (plan v1.1).
        let mapping: Option<NatMappingTest> =
            tokio::task::spawn_blocking(|| nc_observe::upstream::stun::mapping_test(STUN_SERVERS, Duration::from_secs(3)))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|(port, m)| {
                    nc_engine::nat::interpret_mapping(port, m.into_iter().map(|(server, a)| StunMapping { server, mapped: a.to_string() }).collect())
                });
        // 2c. Port-allocation probe (Phase 9): 16 fresh sockets, 150 ms apart, to one STUN server.
        progress("port_block");
        let mut mapping = mapping;
        if let Some(m) = mapping.as_mut() {
            let samples = tokio::task::spawn_blocking(|| {
                nc_observe::upstream::stun::port_block_probe(STUN_SERVERS[0], 16, Duration::from_millis(150), Duration::from_secs(2))
            })
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
            m.port_block = nc_engine::nat::classify_port_block(&samples);
            if let Some(b) = &m.port_block {
                m.evidence.extend(b.evidence.iter().cloned());
            }
        }

        // 3. Router WAN IP via UPnP IGD (LAN only).
        progress("upnp");
        let upnp_wan: Option<String> = match (observer_ip, snapshot.as_ref().and_then(|s| s.ipv4.first()).and_then(|c| Cidr::parse(c))) {
            (Some(local), Some(cidr)) => {
                let lim = limiter.clone();
                tokio::task::spawn_blocking(move || {
                    let scope = Scope { cidrs: vec![cidr], exclude: vec![] };
                    nc_observe::upstream::upnp::wan_ip(local, &scope, &lim, Duration::from_secs(3))
                })
                .await
                .ok()
                .flatten()
            }
            _ => None,
        };
        if upnp_wan.is_none() {
            notes.push("The router doesn't report its WAN address (UPnP IGD off or unsupported).".to_string());
        }

        // 4. Resolver identity + interception check.
        progress("dns");
        let probe = {
            let d = dns.clone();
            tokio::task::spawn_blocking(move || nc_observe::upstream::dns::probe_resolvers(&d, Duration::from_secs(3))).await.ok()
        };

        // 5. ASN enrichment (offline database).
        progress("asn");
        let db = self.asn_db();
        if db.is_none() {
            notes.push("ASN/ISP names unavailable: download the offline IP-to-ASN database in Settings.".to_string());
        }
        let lookup = |ip: &str| db.as_ref().and_then(|d| ip.parse::<Ipv4Addr>().ok().and_then(|i| d.lookup(i)));
        let mut traces = traces;
        for t in &mut traces {
            for h in &mut t.hops {
                if let Some(r) = &h.responder {
                    if h.class == Some(nc_model::AddrClass::Public) {
                        h.asn = lookup(r);
                    }
                }
            }
        }
        let public_asn = public.as_ref().and_then(|p| lookup(&p.ip));
        let resolver = probe.map(|p| {
            let egress: Vec<String> = {
                let mut v: Vec<String> = p.via_configured.iter().flat_map(|(_, ips)| ips.iter().map(|i| i.to_string())).collect();
                v.sort();
                v.dedup();
                v
            };
            let mut r = ResolverIdentity {
                configured: dns.iter().map(|d| d.to_string()).collect(),
                egress_asn: egress.first().and_then(|e| lookup(e)),
                egress_ips: egress,
                interception: p.interception,
                evidence: p.evidence,
            };
            guard_google_forwarder(&mut r, db.is_some());
            r
        });

        // 6. NAT inference.
        let primary = traces.iter().find(|t| t.reached).or(traces.first());
        let nat = assess(&NatInputs {
            observer_ip,
            gateway_ip,
            upnp_wan_ip: upnp_wan.as_deref().and_then(|w| w.parse().ok()),
            public_ip: public.as_ref().and_then(|p| p.ip.parse().ok()),
            trace: primary,
            mapping: mapping.as_ref(),
        });

        let report = UpstreamReport {
            at: Utc::now(),
            network_id: network.to_string(),
            observer_ip: observer_ip.map(|i| i.to_string()),
            gateway_ip: gateway_ip.map(|i| i.to_string()),
            public_ip: public.clone(),
            upnp_wan_ip: upnp_wan.clone(),
            public_asn,
            traceroutes: traces.clone(),
            nat,
            resolver: resolver.clone(),
            mapping,
            notes,
        };
        for t in &traces {
            self.store_obs(session, upstream_kinds::TRACEROUTE, serde_json::to_value(t).unwrap_or_default(), PrivacyClass::Normal).await;
        }
        if let Some(p) = &public {
            self.store_obs(session, upstream_kinds::PUBLIC_IP, serde_json::to_value(p).unwrap_or_default(), PrivacyClass::Normal).await;
        }
        if let Some(w) = &upnp_wan {
            self.store_obs(session, upstream_kinds::UPNP_WAN, json!({ "wan_ip": w }), PrivacyClass::Normal).await;
        }
        if let Some(r) = &resolver {
            self.store_obs(session, upstream_kinds::RESOLVER_IDENTITY, serde_json::to_value(r).unwrap_or_default(), PrivacyClass::Normal).await;
        }
        self.store_obs(session, upstream_kinds::UPSTREAM_REPORT, serde_json::to_value(&report).unwrap_or_default(), PrivacyClass::Normal).await;
        Ok(report)
    }
}

/// Google Public DNS's network. A configured resolver that simply forwards to 8.8.8.8 shows the same
/// Google egress as a direct query, which the raw rule reads as interception (plan v1.1 false-alarm guard).
const GOOGLE_ASN: u32 = 15169;

fn guard_google_forwarder(r: &mut ResolverIdentity, asn_available: bool) {
    if r.interception != Interception::Suspected {
        return;
    }
    if r.egress_asn.as_ref().is_some_and(|a| a.asn == GOOGLE_ASN) {
        r.interception = Interception::Unknown;
        r.evidence.push(
            "Your configured resolver's queries leave from Google's network (AS15169): it most likely forwards to Google Public DNS, \
             so its answers look the same as a direct query. Interception can't be told apart from forwarding here."
                .into(),
        );
    } else if !asn_available {
        r.evidence.push("Without the offline ASN database this check can't rule out a router that simply forwards to Google Public DNS.".into());
    }
}

impl InfraControl for Analyzer {
    fn analyze(&self, network: Ulid) -> BoxFuture<'_, Result<Ulid, InfraError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| InfraError::Other("shutting down".into()))?;
            if self.running.swap(true, Ordering::SeqCst) {
                return Err(InfraError::Running);
            }
            let run_id = Ulid::generate();
            let _ = self
                .store
                .audit(
                    "user",
                    "infrastructure.analyze",
                    Some(&run_id.to_string()),
                    json!({ "network": network.to_string(), "targets": TRACE_TARGETS }),
                )
                .await;
            tokio::spawn(async move {
                let result = me.clone().run(run_id, network).await;
                me.running.store(false, Ordering::SeqCst);
                match result {
                    Ok(report) => {
                        info!(verdict = ?report.nat.verdict, confidence = report.nat.confidence, "upstream analysis finished");
                        me.emit("infra.finished", serde_json::to_value(&report).unwrap_or_default());
                    }
                    Err(e) => {
                        warn!("upstream analysis failed: {e}");
                        me.emit("infra.progress", json!({ "run_id": run_id.to_string(), "phase": format!("failed: {e}") }));
                    }
                }
            });
            Ok(run_id)
        }
        .boxed()
    }

    fn asn_status(&self) -> AsnDatabaseStatus {
        let s = self.asn.read().expect("asn lock");
        AsnDatabaseStatus {
            installed: s.db.is_some(),
            source: s.db.as_ref().map(|d| d.source.clone()),
            updated_at: s.updated_at,
            entries: s.db.as_ref().map(|d| d.len() as u64),
        }
    }

    fn download_asn(&self) -> BoxFuture<'_, Result<(), InfraError>> {
        async move {
            let me = self.me.upgrade().ok_or_else(|| InfraError::Other("shutting down".into()))?;
            if self.downloading.swap(true, Ordering::SeqCst) {
                return Err(InfraError::Running);
            }
            let _ = self.store.audit("user", "asn_database.download", None, json!({ "source": "https://iptoasn.com/data/ip2asn-v4.tsv.gz" })).await;
            tokio::spawn(async move {
                let path = me.asn_path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    nc_observe::upstream::asn::download(&path, Duration::from_secs(120))?;
                    AsnDb::load(&path)
                })
                .await;
                me.downloading.store(false, Ordering::SeqCst);
                match res {
                    Ok(Ok(db)) => {
                        let entries = db.len();
                        if let Ok(mut s) = me.asn.write() {
                            s.db = Some(Arc::new(db));
                            s.updated_at = file_time(&me.asn_path);
                        }
                        info!(entries, "ASN database downloaded");
                        me.emit("asn.downloaded", json!({ "entries": entries }));
                    }
                    Ok(Err(e)) => warn!("ASN download failed: {e}"),
                    Err(e) => warn!("ASN download task failed: {e}"),
                }
            });
            Ok(())
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_model::AsnInfo;

    fn res(asn: Option<u32>) -> ResolverIdentity {
        ResolverIdentity {
            configured: vec!["192.168.1.1".into()],
            egress_ips: vec!["172.253.1.1".into()],
            egress_asn: asn.map(|a| AsnInfo { asn: a, name: "X".into(), country: None, prefix: Some("p".into()), source: "s".into() }),
            interception: Interception::Suspected,
            evidence: vec![],
        }
    }

    #[test]
    fn google_forwarder_is_not_interception() {
        let mut r = res(Some(GOOGLE_ASN));
        guard_google_forwarder(&mut r, true);
        assert_eq!(r.interception, Interception::Unknown);
        let mut r = res(Some(18229));
        guard_google_forwarder(&mut r, true);
        assert_eq!(r.interception, Interception::Suspected);
        let mut r = res(None);
        guard_google_forwarder(&mut r, false);
        assert_eq!(r.interception, Interception::Suspected);
        assert!(r.evidence.iter().any(|e| e.contains("offline ASN database")));
    }
}
