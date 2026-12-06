//! Lab experiment registry (Phase 8). Never touches real evidence.
use chrono::{DateTime, Utc};
use nc_model::{ExperimentManifest, ExperimentResult, ExperimentStatus, ExperimentSummary};
use sqlx::Row;
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError, to_ulid, to_uuid};

fn kind_str(m: &ExperimentManifest) -> String {
    serde_json::to_value(m.kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

impl Store {
    pub async fn create_experiment(
        &self,
        id: Ulid,
        m: &ExperimentManifest,
        manifest_hash: &str,
        started_at: DateTime<Utc>,
        rerun_of: Option<Ulid>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO lab.experiment (id, name, kind, seed, manifest, manifest_hash, status, started_at, rerun_of) \
             VALUES ($1, $2, $3, $4, $5, $6, 'running', $7, $8)",
        )
        .bind(to_uuid(id))
        .bind(&m.name)
        .bind(kind_str(m))
        .bind(m.seed as i64)
        .bind(serde_json::to_value(m).unwrap_or_default())
        .bind(manifest_hash)
        .bind(started_at)
        .bind(rerun_of.map(to_uuid))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn finish_experiment(&self, r: &ExperimentResult) -> Result<(), StoreError> {
        let id: Ulid = r.id.parse().map_err(|_| StoreError::Db(sqlx::Error::Protocol("bad experiment id".into())))?;
        let status = serde_json::to_value(r.status).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_else(|| "failed".into());
        sqlx::query("UPDATE lab.experiment SET status = $2, finished_at = $3, output_hash = $4, result = $5 WHERE id = $1")
            .bind(to_uuid(id))
            .bind(status)
            .bind(r.finished_at)
            .bind(&r.output_hash)
            .bind(serde_json::to_value(r).unwrap_or_default())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Experiments left "running" by a crashed process become failed at startup.
    pub async fn fail_dangling_experiments(&self) -> Result<u64, StoreError> {
        Ok(sqlx::query("UPDATE lab.experiment SET status = 'failed', finished_at = now() WHERE status = 'running'")
            .execute(self.pool())
            .await?
            .rows_affected())
    }

    pub async fn experiment(&self, id: Ulid) -> Result<Option<ExperimentResult>, StoreError> {
        let row =
            sqlx::query("SELECT id, manifest, manifest_hash, status, started_at, finished_at, output_hash, result FROM lab.experiment WHERE id = $1")
                .bind(to_uuid(id))
                .fetch_optional(self.pool())
                .await?;
        Ok(row.and_then(|r| {
            if let Some(v) = r.get::<Option<serde_json::Value>, _>("result")
                && let Ok(res) = serde_json::from_value::<ExperimentResult>(v)
            {
                return Some(res);
            }
            // Still running (or failed before a result was written): synthesize a minimal result.
            let manifest: ExperimentManifest = serde_json::from_value(r.get("manifest")).ok()?;
            Some(ExperimentResult {
                id: to_ulid(r.get::<Uuid, _>("id")).to_string(),
                manifest,
                manifest_hash: r.get("manifest_hash"),
                output_hash: r.get("output_hash"),
                status: serde_json::from_value(serde_json::Value::String(r.get("status"))).unwrap_or(ExperimentStatus::Failed),
                started_at: r.get("started_at"),
                finished_at: r.get("finished_at"),
                algorithms: Default::default(),
                metrics: vec![],
                calibration: vec![],
                tables: vec![],
                notes: vec![],
                error: None,
                disclaimer: nc_model::LAB_DISCLAIMER.into(),
            })
        }))
    }

    pub async fn list_experiments(&self, limit: i64) -> Result<Vec<ExperimentSummary>, StoreError> {
        let rows = sqlx::query("SELECT id FROM lab.experiment ORDER BY started_at DESC LIMIT $1").bind(limit).fetch_all(self.pool()).await?;
        let mut out = vec![];
        for r in rows {
            if let Some(e) = self.experiment(to_ulid(r.get("id"))).await? {
                out.push(ExperimentSummary {
                    id: e.id,
                    name: e.manifest.name.clone(),
                    kind: e.manifest.kind,
                    seed: e.manifest.seed,
                    status: e.status,
                    started_at: e.started_at,
                    finished_at: e.finished_at,
                    output_hash: e.output_hash,
                    headline: e.metrics.iter().filter(|m| m.params.is_empty()).take(4).cloned().collect(),
                });
            }
        }
        Ok(out)
    }
}
