//! Repositories for observers, networks, sessions and observations (Phase 2).
use chrono::{DateTime, Utc};
use nc_model::{ObservationEnvelope, Session, Tier};
use serde::de::DeserializeOwned;
use sqlx::Row;
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError};

pub fn to_uuid(u: Ulid) -> Uuid {
    Uuid::from_u128(u.0)
}
pub fn to_ulid(u: Uuid) -> Ulid {
    Ulid(u.as_u128())
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("a session is already active")]
    AlreadyActive,
    #[error("tier not authorized for this network: {0}")]
    TierNotAuthorized(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for SessionError {
    fn from(e: sqlx::Error) -> Self {
        SessionError::Store(StoreError::Db(e))
    }
}

fn row_to_session(r: &sqlx::postgres::PgRow) -> Session {
    let id: Uuid = r.get("id");
    let network_id: Option<Uuid> = r.get("network_id");
    let tier: String = r.get("tier");
    Session {
        id: to_ulid(id).to_string(),
        network_id: network_id.map(|n| to_ulid(n).to_string()),
        tier: Tier::parse(&tier).unwrap_or(Tier::Observe),
        started_at: r.get("started_at"),
        ended_at: r.get("ended_at"),
        end_reason: r.get("end_reason"),
        observation_count: r.get("observation_count"),
    }
}

const SESSION_COLS: &str = "s.id, s.network_id, s.tier::text AS tier, s.started_at, s.ended_at, s.end_reason, \
    (SELECT count(*) FROM obs.observation o WHERE o.session_id = s.id) AS observation_count";

impl Store {
    pub async fn upsert_observer(
        &self,
        id: Ulid,
        platform: &str,
        os_version: Option<&str>,
        hostname: Option<&str>,
        app_version: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO core.observer (id, platform, os_version, hostname, app_version) VALUES ($1,$2,$3,$4,$5) \
             ON CONFLICT (id) DO UPDATE SET os_version = EXCLUDED.os_version, hostname = EXCLUDED.hostname, app_version = EXCLUDED.app_version",
        )
        .bind(to_uuid(id))
        .bind(platform)
        .bind(os_version)
        .bind(hostname)
        .bind(app_version)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Find a network by identifying fingerprint keys (containment match) or create it.
    pub async fn upsert_network(&self, fingerprint: &serde_json::Value, label: Option<&str>) -> Result<Ulid, StoreError> {
        if let Some(row) = sqlx::query("UPDATE core.network SET last_seen = now() WHERE fingerprint @> $1 RETURNING id")
            .bind(fingerprint)
            .fetch_optional(self.pool())
            .await?
        {
            return Ok(to_ulid(row.get("id")));
        }
        let id = Ulid::generate();
        sqlx::query("INSERT INTO core.network (id, label, fingerprint) VALUES ($1, $2, $3)")
            .bind(to_uuid(id))
            .bind(label)
            .bind(fingerprint)
            .execute(self.pool())
            .await?;
        Ok(id)
    }

    /// Mark sessions left open by a crash/restart as ended.
    pub async fn close_dangling_sessions(&self, observer: Ulid) -> Result<u64, StoreError> {
        let r = sqlx::query("UPDATE core.session SET ended_at = now(), end_reason = 'server_restart' WHERE observer_id = $1 AND ended_at IS NULL")
            .bind(to_uuid(observer))
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected())
    }

    pub async fn create_session(&self, observer: Ulid, network: Option<Ulid>, tier: Tier) -> Result<Session, SessionError> {
        let id = Ulid::generate();
        let res = sqlx::query("INSERT INTO core.session (id, observer_id, network_id, tier) VALUES ($1, $2, $3, $4::core.tier)")
            .bind(to_uuid(id))
            .bind(to_uuid(observer))
            .bind(network.map(to_uuid))
            .bind(tier.as_str())
            .execute(self.pool())
            .await;
        if let Err(sqlx::Error::Database(e)) = &res
            && e.is_unique_violation()
        {
            return Err(SessionError::AlreadyActive);
        }
        res?;
        Ok(self.session(id).await?.expect("just inserted"))
    }

    pub async fn end_session(&self, id: Ulid, reason: &str) -> Result<Option<Session>, StoreError> {
        sqlx::query("UPDATE core.session SET ended_at = now(), end_reason = $2 WHERE id = $1 AND ended_at IS NULL")
            .bind(to_uuid(id))
            .bind(reason)
            .execute(self.pool())
            .await?;
        self.session(id).await
    }

    pub async fn set_session_network(&self, id: Ulid, network: Ulid) -> Result<(), StoreError> {
        sqlx::query("UPDATE core.session SET network_id = $2 WHERE id = $1").bind(to_uuid(id)).bind(to_uuid(network)).execute(self.pool()).await?;
        Ok(())
    }

    pub async fn session(&self, id: Ulid) -> Result<Option<Session>, StoreError> {
        let sql = format!("SELECT {SESSION_COLS} FROM core.session s WHERE s.id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(to_uuid(id)).fetch_optional(self.pool()).await?;
        Ok(row.as_ref().map(row_to_session))
    }

    pub async fn current_session(&self, observer: Ulid) -> Result<Option<Session>, StoreError> {
        let sql = format!("SELECT {SESSION_COLS} FROM core.session s WHERE s.observer_id = $1 AND s.ended_at IS NULL");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(to_uuid(observer)).fetch_optional(self.pool()).await?;
        Ok(row.as_ref().map(row_to_session))
    }

    pub async fn list_sessions(&self, limit: i64) -> Result<Vec<Session>, StoreError> {
        let sql = format!("SELECT {SESSION_COLS} FROM core.session s ORDER BY s.started_at DESC LIMIT $1");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(limit.clamp(1, 500)).fetch_all(self.pool()).await?;
        Ok(rows.iter().map(row_to_session).collect())
    }

    /// Append observations; idempotent on observation id (duplicates are ignored).
    pub async fn insert_observations(&self, items: &[ObservationEnvelope]) -> Result<u64, StoreError> {
        let mut tx = self.pool().begin().await?;
        let mut inserted = 0;
        for e in items {
            let r = sqlx::query(
                "INSERT INTO obs.observation (observation_ulid, session_id, observer_id, observed_at, kind, method, passive, \
                 collector, collector_version, payload_schema, payload, privacy_class) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING",
            )
            .bind(to_uuid(e.observation_id))
            .bind(to_uuid(e.session_id))
            .bind(to_uuid(e.observer_id))
            .bind(e.observed_at)
            .bind(&e.kind)
            .bind(serde_json::to_value(e.method).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default())
            .bind(e.method.is_passive())
            .bind(&e.source.collector)
            .bind(&e.source.collector_version)
            .bind(e.schema_version as i16)
            .bind(&e.payload)
            .bind(serde_json::to_value(e.privacy_class).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default())
            .execute(&mut *tx)
            .await?;
            inserted += r.rows_affected();
        }
        tx.commit().await?;
        Ok(inserted)
    }

    /// Payloads of one kind for a session, newest first.
    pub async fn payloads<T: DeserializeOwned>(&self, session: Ulid, kind: &str, limit: i64) -> Result<Vec<(DateTime<Utc>, T)>, StoreError> {
        let rows = sqlx::query(
            "SELECT observed_at, payload FROM obs.observation WHERE session_id = $1 AND kind = $2 ORDER BY observed_at DESC, id DESC LIMIT $3",
        )
        .bind(to_uuid(session))
        .bind(kind)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                let v: serde_json::Value = r.get("payload");
                serde_json::from_value(v).ok().map(|p| (r.get("observed_at"), p))
            })
            .collect())
    }

    pub async fn audit(&self, actor: &str, action: &str, target: Option<&str>, details: serde_json::Value) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO ops.audit_log (actor, action, target, details) VALUES ($1, $2, $3, $4)")
            .bind(actor)
            .bind(action)
            .bind(target)
            .bind(details)
            .execute(self.pool())
            .await?;
        Ok(())
    }
}
