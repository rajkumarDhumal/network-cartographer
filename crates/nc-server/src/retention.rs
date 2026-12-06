//! Evidence-log retention (plan §10.1, Phase 13): once a day, keep monthly partitions ahead of time,
//! drop whole months past the configured horizon (`[retention] months`, default 12) and delete expired
//! rows of raw high-volume kinds (radio/load windows, ARP, broadcast census, neighbour/connection tables:
//! 90 days; DNS and flow windows: 30 days). Reports, findings, predictions, change events, snapshots,
//! surveys and probe results are kept.
use std::time::Duration;

use chrono::Utc;
use nc_store::Store;
use nc_store::settings::RetentionPolicy;
use tracing::{info, warn};

/// How often retention runs.
const PERIOD: Duration = Duration::from_secs(24 * 3600);
/// Wait after startup so retention doesn't compete with startup work.
const START_DELAY: Duration = Duration::from_secs(120);
/// Monthly partitions created ahead of the current month (startup creates 2; this keeps it true for long uptimes).
const MONTHS_AHEAD: u32 = 2;

/// Run forever: apply `RetentionPolicy::with_months(months)` daily.
pub async fn run_loop(store: Store, months: u32) {
    let policy = RetentionPolicy::with_months(months);
    info!(?policy, "retention: scheduled daily");
    tokio::time::sleep(START_DELAY).await;
    let mut tick = tokio::time::interval(PERIOD);
    loop {
        tick.tick().await;
        run_once(&store, &policy).await;
    }
}

async fn run_once(store: &Store, policy: &RetentionPolicy) {
    // Without a partition for the current month, rows land in obs.observation_default, which retention never drops
    // and which blocks creating that month's partition later.
    if let Err(e) = store.ensure_observation_partitions(MONTHS_AHEAD).await {
        warn!("retention: creating observation partitions failed: {e}");
    }
    let started = std::time::Instant::now();
    match store.apply_retention(policy, Utc::now().date_naive()).await {
        Ok(r) => {
            let rows: u64 = r.rows.iter().map(|k| k.rows).sum();
            if !r.partitions_dropped.is_empty() || rows > 0 {
                let per_kind: Vec<String> = r.rows.iter().filter(|k| k.rows > 0).map(|k| format!("{}={}", k.kind, k.rows)).collect();
                info!(
                    dropped = ?r.partitions_dropped,
                    rows,
                    per_kind = %per_kind.join(","),
                    keep_from = %r.keep_from,
                    ms = started.elapsed().as_millis() as u64,
                    "retention: removed expired observations"
                );
            } else {
                info!(keep_from = %r.keep_from, partitions = r.partitions_present.len(), "retention: nothing to remove");
            }
            if r.default_partition_rows > 0 {
                warn!(rows = r.default_partition_rows, "retention: observations in obs.observation_default (a monthly partition was missing)");
            }
        }
        Err(e) => warn!("retention failed: {e}"),
    }
}
