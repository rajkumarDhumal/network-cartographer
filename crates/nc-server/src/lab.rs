//! Research lab runner (Phase 8). The experiment registry lives in the main database (`lab` schema);
//! simulated observations are replayed into a **separate database** so they can never mix with real evidence.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use futures_util::future::{BoxFuture, FutureExt};
use nc_api::ServerEvent;
use nc_api::lab::{LabControl, LabError};
use nc_model::{ExperimentKind, ExperimentManifest};
use nc_store::{DbConfig, Store};
use serde_json::json;
use tokio::sync::{OnceCell, broadcast};
use tracing::{info, warn};
use ulid::Ulid;

pub const LAB_DATABASE: &str = "network_cartographer_lab";
const MAX_REPLICATES: u32 = 5_000;

pub struct LabRunner {
    store: Store,
    events: broadcast::Sender<ServerEvent>,
    lab_db: DbConfig,
    lab_store: OnceCell<Store>,
    busy: AtomicBool,
    me: std::sync::Weak<LabRunner>,
}

impl LabRunner {
    pub fn new(store: Store, events: broadcast::Sender<ServerEvent>, main_db: &DbConfig) -> Arc<Self> {
        let mut lab_db = main_db.clone();
        lab_db.database = LAB_DATABASE.into();
        Arc::new_cyclic(|me| Self { store, events, lab_db, lab_store: OnceCell::new(), busy: AtomicBool::new(false), me: me.clone() })
    }

    /// Lazily create/migrate the lab database (same schema as the real one).
    async fn lab_store(&self) -> Result<&Store, String> {
        self.lab_store
            .get_or_try_init(|| async {
                Store::ensure_database(&self.lab_db).await.map_err(|e| e.to_string())?;
                let s = Store::connect(&self.lab_db).await.map_err(|e| e.to_string())?;
                s.migrate().await.map_err(|e| e.to_string())?;
                s.ensure_observation_partitions(1).await.map_err(|e| e.to_string())?;
                Ok::<Store, String>(s)
            })
            .await
    }

    fn validate(m: &ExperimentManifest) -> Result<(), LabError> {
        if m.name.trim().is_empty() {
            return Err(LabError::BadManifest("name must not be empty".into()));
        }
        if m.replicates > MAX_REPLICATES {
            return Err(LabError::BadManifest(format!("replicates must be ≤ {MAX_REPLICATES}")));
        }
        if !m.generator.is_object() || !m.visibility.is_object() {
            return Err(LabError::BadManifest("generator and visibility must be JSON objects".into()));
        }
        Ok(())
    }
}

impl LabControl for LabRunner {
    fn presets(&self) -> Vec<ExperimentManifest> {
        nc_lab::experiments::presets()
    }

    fn start(&self, manifest: ExperimentManifest, rerun_of: Option<Ulid>) -> BoxFuture<'_, Result<Ulid, LabError>> {
        async move {
            Self::validate(&manifest)?;
            let me = self.me.upgrade().ok_or_else(|| LabError::Other("shutting down".into()))?;
            if self.busy.swap(true, Ordering::SeqCst) {
                return Err(LabError::Busy);
            }
            let id = Ulid::generate();
            let started = Utc::now();
            let hash = nc_lab::experiments::manifest_hash(&manifest);
            if let Err(e) = self.store.create_experiment(id, &manifest, &hash, started, rerun_of).await {
                self.busy.store(false, Ordering::SeqCst);
                return Err(LabError::Other(e.to_string()));
            }
            info!(%id, kind = ?manifest.kind, seed = manifest.seed, "lab experiment started");
            tokio::spawn(async move {
                let lab_store = if manifest.kind == ExperimentKind::Discovery {
                    match me.lab_store().await {
                        Ok(s) => Some(s.clone()),
                        Err(e) => {
                            warn!("lab database unavailable: {e}");
                            None
                        }
                    }
                } else {
                    None
                };
                let events = me.events.clone();
                let sid = id.to_string();
                let mut last: (String, u64) = (String::new(), u64::MAX);
                let mut progress = move |phase: &str, done: u64, total: u64| {
                    // Throttle: phase changes or every 2 % step.
                    let step = if total == 0 { 0 } else { done * 50 / total };
                    if phase != last.0 || step != last.1 {
                        last = (phase.to_string(), step);
                        let _ = events
                            .send(ServerEvent { name: "lab.progress", data: json!({ "id": sid, "phase": phase, "done": done, "total": total }) });
                    }
                };
                let mut result = nc_lab::experiments::run(id, &manifest, lab_store.as_ref(), started, &mut progress).await;
                if let Some(orig) = rerun_of
                    && let Ok(Some(prev)) = me.store.experiment(orig).await
                {
                    let same = prev.output_hash.is_some() && prev.output_hash == result.output_hash;
                    result.notes.insert(
                        0,
                        if same {
                            format!("Reproduced: output hash matches experiment {orig} exactly.")
                        } else {
                            format!(
                                "NOT reproduced: output hash differs from experiment {orig} ({:?} vs {:?}).",
                                prev.output_hash, result.output_hash
                            )
                        },
                    );
                }
                if let Err(e) = me.store.finish_experiment(&result).await {
                    warn!("storing lab result failed: {e}");
                }
                me.busy.store(false, Ordering::SeqCst);
                info!(%id, status = ?result.status, hash = ?result.output_hash, "lab experiment finished");
                let _ = me.events.send(ServerEvent {
                    name: "lab.finished",
                    data: json!({ "id": id.to_string(), "status": result.status, "output_hash": result.output_hash }),
                });
            });
            Ok(id)
        }
        .boxed()
    }
}
