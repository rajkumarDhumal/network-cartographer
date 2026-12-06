//! Passive LAN insight manager (Phase 12b). It builds the insight from stored service censuses and the
//! inventory on request. Every 10 minutes it refreshes the security findings (LLMNR/NBNS use, sensitive
//! services, UPnP IGD on a non-gateway) for the latest network.
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::lan::LanControl;
use nc_model::{InterfaceSnapshot, LanInsight, ServiceCensus, kinds, lan_kinds};
use nc_store::Store;
use nc_store::findings::CheckScope;
use serde_json::json;
use tokio::sync::broadcast;
use tracing::warn;
use ulid::Ulid;

/// Cap on census windows read per request (7 days of 30 s windows ≈ 20,160).
const MAX_WINDOWS: i64 = 21_000;
const FINDINGS_EVERY: Duration = Duration::from_secs(600);

pub struct LanManager {
    store: Store,
    events: broadcast::Sender<ServerEvent>,
}

impl LanManager {
    pub fn new(store: Store, events: broadcast::Sender<ServerEvent>) -> Arc<Self> {
        Arc::new(Self { store, events })
    }

    async fn build(&self, network: Ulid, hours: u32) -> Result<Option<LanInsight>, String> {
        let since = Utc::now() - chrono::Duration::hours(i64::from(hours));
        let rows: Vec<(chrono::DateTime<Utc>, ServiceCensus)> =
            self.store.network_payloads_since(network, lan_kinds::SERVICE_CENSUS, since, MAX_WINDOWS).await.map_err(|e| e.to_string())?;
        if rows.is_empty() {
            return Ok(None);
        }
        let censuses: Vec<ServiceCensus> = rows.into_iter().map(|(_, c)| c).collect();
        let inventory = self.store.list_devices(Some(network), None).await.map_err(|e| e.to_string())?;
        let personal = self.store.personal_activity_enabled().await;
        let net = network.to_string();
        let now = Utc::now();
        let insight = tokio::task::spawn_blocking(move || nc_engine::lan::build(&net, &censuses, &inventory, personal, now))
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(insight))
    }

    async fn refresh_findings(&self) -> Result<(), String> {
        let Some(net) = self.store.list_networks().await.map_err(|e| e.to_string())?.into_iter().max_by_key(|n| n.last_seen) else { return Ok(()) };
        let Ok(network) = net.id.parse::<Ulid>() else { return Ok(()) };
        let Some(insight) = self.build(network, 24).await? else { return Ok(()) };
        let snap: Option<InterfaceSnapshot> =
            self.store.latest_network_payload(network, kinds::INTERFACE_SNAPSHOT).await.map_err(|e| e.to_string())?;
        let gw = snap.as_ref().and_then(|s| s.gateways.first().cloned());
        let findings = nc_engine::lan::findings(&insight, gw.as_deref(), Utc::now());
        if findings.is_empty() {
            return Ok(());
        }
        let o = self
            .store
            .upsert_findings(network, &findings, &CheckScope { categories: vec![], ips: None }, Utc::now())
            .await
            .map_err(|e| e.to_string())?;
        if o.new + o.reopened > 0 {
            let total_open = self.store.list_findings(network, &[nc_model::FindingStatus::Open]).await.map(|v| v.len()).unwrap_or(0);
            let _ = self.events.send(ServerEvent {
                name: "findings.changed",
                data: json!({ "network_id": network.to_string(), "new": o.new + o.reopened, "resolved": 0, "total_open": total_open }),
            });
        }
        Ok(())
    }
}

/// Background loop: refresh LAN security findings every 10 minutes.
pub async fn run_loop(m: Arc<LanManager>) {
    let mut tick = tokio::time::interval(FINDINGS_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Err(e) = m.refresh_findings().await {
            warn!("LAN findings refresh failed: {e}");
        }
    }
}

impl LanControl for LanManager {
    fn insight(&self, network: Ulid, hours: u32) -> BoxFuture<'_, Result<Option<LanInsight>, String>> {
        async move { self.build(network, hours).await }.boxed()
    }
}
