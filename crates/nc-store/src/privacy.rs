//! "Delete my data" (plan Phase 13, data and privacy).
//!
//! Two operations, each one transaction:
//! - [`Store::delete_network_data`]: everything recorded for one network: observations of its sessions, graph
//!   snapshots (with nodes, edges, edge evidence and their analysis runs), findings, devices, identifier links,
//!   identity decisions, identifiers, authorizations, sessions and the network row itself.
//! - [`Store::delete_all_data`]: the same for every network, plus observations of sessions that never got a network
//!   and the audit log.
//!
//! Kept on purpose: `core.setting` (consents and preferences), `core.observer` (this machine), `core.algorithm_version`
//! (code metadata) and the `lab` schema (synthetic experiments only; it never references real evidence).
//! The audit log is kept on a per-network delete (it holds opaque ids, scopes and counts, never hardware addresses or
//! names, and is the accountability record for active probing); a delete-all clears it. Either way a final
//! `privacy.delete_*` audit entry records that a deletion happened and how many rows went.
//!
//! Both refuse while a session is active on the affected data ([`DeleteError::ActiveSession`]): ending a session
//! is an explicit user action. Partitions: per-network deletes go through the partitioned parent and use each
//! partition's `(session_id, kind, observed_at)` index; delete-all uses `TRUNCATE`, which empties every partition
//! (monthly partitions stay, empty, so ingest keeps working).
use sqlx::{Postgres, Row, Transaction};
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError, to_uuid};

/// Rows removed by a deletion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletionReport {
    pub networks: i64,
    pub sessions: i64,
    /// Exact for a per-network delete; the planner's row estimate for delete-all (`TRUNCATE` does not count).
    pub observations: i64,
    pub devices: i64,
    pub identifiers: i64,
    pub identifier_links: i64,
    pub identity_decisions: i64,
    pub findings: i64,
    pub authorizations: i64,
    pub graph_snapshots: i64,
    pub analysis_runs: i64,
    pub audit_entries: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    #[error("a session is still active; stop it first")]
    ActiveSession,
    #[error("network not found")]
    NotFound,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for DeleteError {
    fn from(e: sqlx::Error) -> Self {
        DeleteError::Store(StoreError::Db(e))
    }
}

/// Tables emptied by [`Store::delete_all_data`], in one `TRUNCATE` (no CASCADE: a new table that references one of
/// these must be added here on purpose, otherwise the truncate fails loudly instead of silently keeping data).
const TRUNCATE_ALL: &str = "TRUNCATE obs.observation, derived.edge_evidence, derived.graph_edge, derived.graph_node, \
     derived.graph_snapshot, derived.analysis_run, core.finding, core.identity_decision, core.device_identifier_link, \
     core.device, core.identifier, core.authorization, core.session, core.network, ops.audit_log";

async fn exec(tx: &mut Transaction<'_, Postgres>, sql: &'static str, id: Uuid) -> Result<i64, sqlx::Error> {
    Ok(sqlx::query(sql).bind(id).execute(&mut **tx).await?.rows_affected() as i64)
}

async fn count(tx: &mut Transaction<'_, Postgres>, sql: &'static str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sql).fetch_one(&mut **tx).await
}

impl Store {
    /// Delete everything recorded for one network (see the module docs). Transactional: all or nothing.
    pub async fn delete_network_data(&self, network: Ulid) -> Result<DeletionReport, DeleteError> {
        let net = to_uuid(network);
        let mut tx = self.pool().begin().await?;
        // Row lock: a session or authorization being created for this network now waits for us and then fails its
        // foreign key, so nothing new can slip in between the checks and the deletes.
        let found: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM core.network WHERE id = $1 FOR UPDATE").bind(net).fetch_optional(&mut *tx).await?;
        if found.is_none() {
            return Err(DeleteError::NotFound);
        }
        let active: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM core.session WHERE network_id = $1 AND ended_at IS NULL)")
            .bind(net)
            .fetch_one(&mut *tx)
            .await?;
        if active {
            return Err(DeleteError::ActiveSession);
        }

        let mut r = DeletionReport::default();
        let sessions: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM core.session WHERE network_id = $1").bind(net).fetch_all(&mut *tx).await?;
        if !sessions.is_empty() {
            // Uses the per-partition (session_id, kind, observed_at) index; observations carry no network column.
            r.observations =
                sqlx::query("DELETE FROM obs.observation WHERE session_id = ANY($1)").bind(&sessions).execute(&mut *tx).await?.rows_affected() as i64;
        }

        // Graph snapshots cascade to nodes, edges and edge evidence; then drop their now-unused analysis runs.
        let runs: Vec<Uuid> =
            sqlx::query_scalar("DELETE FROM derived.graph_snapshot WHERE network_id = $1 RETURNING run_id").bind(net).fetch_all(&mut *tx).await?;
        r.graph_snapshots = runs.len() as i64;
        if !runs.is_empty() {
            r.analysis_runs = sqlx::query(
                "DELETE FROM derived.analysis_run a WHERE a.id = ANY($1) AND NOT EXISTS (SELECT 1 FROM derived.graph_snapshot g WHERE g.run_id = a.id)",
            )
            .bind(&runs)
            .execute(&mut *tx)
            .await?
            .rows_affected() as i64;
        }

        r.findings = exec(&mut tx, "DELETE FROM core.finding WHERE network_id = $1", net).await?;
        r.identity_decisions =
            exec(&mut tx, "DELETE FROM core.identity_decision WHERE device_ids && ARRAY(SELECT id FROM core.device WHERE network_id = $1)", net)
                .await?;

        // Links of this network's devices or identifiers. Detach any surviving link that points at one of them first
        // (superseded_by is a plain foreign key).
        const DOOMED_LINKS: &str = "SELECT l.id FROM core.device_identifier_link l WHERE l.device_id IN (SELECT id FROM core.device WHERE network_id = $1) \
             OR l.identifier_id IN (SELECT id FROM core.identifier WHERE network_id = $1)";
        let doomed: Vec<Uuid> = sqlx::query_scalar(DOOMED_LINKS).bind(net).fetch_all(&mut *tx).await?;
        if !doomed.is_empty() {
            sqlx::query("UPDATE core.device_identifier_link SET superseded_by = NULL WHERE superseded_by = ANY($1) AND NOT (id = ANY($1))")
                .bind(&doomed)
                .execute(&mut *tx)
                .await?;
            let touched: Vec<Uuid> = sqlx::query_scalar("DELETE FROM core.device_identifier_link WHERE id = ANY($1) RETURNING identifier_id")
                .bind(&doomed)
                .fetch_all(&mut *tx)
                .await?;
            r.identifier_links = touched.len() as i64;
            // Network-less identifiers that only this network's devices used.
            r.identifiers += sqlx::query(
                "DELETE FROM core.identifier i WHERE i.id = ANY($1) AND i.network_id IS NULL \
                 AND NOT EXISTS (SELECT 1 FROM core.device_identifier_link l WHERE l.identifier_id = i.id)",
            )
            .bind(&touched)
            .execute(&mut *tx)
            .await?
            .rows_affected() as i64;
        }
        r.devices = exec(&mut tx, "DELETE FROM core.device WHERE network_id = $1", net).await?;
        r.identifiers += exec(&mut tx, "DELETE FROM core.identifier WHERE network_id = $1", net).await?;
        r.authorizations = exec(&mut tx, "DELETE FROM core.authorization WHERE network_id = $1", net).await?;
        r.sessions = exec(&mut tx, "DELETE FROM core.session WHERE network_id = $1", net).await?;
        r.networks = exec(&mut tx, "DELETE FROM core.network WHERE id = $1", net).await?;

        audit_deletion(&mut tx, "privacy.delete_network", Some(&network.to_string()), &r).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// Delete all collected data for every network (see the module docs); settings, the observer row, algorithm
    /// metadata and synthetic lab experiments stay. Transactional: all or nothing.
    pub async fn delete_all_data(&self) -> Result<DeletionReport, DeleteError> {
        let mut tx = self.pool().begin().await?;
        // Block session starts until we are done, then check that none is active.
        sqlx::query("LOCK TABLE core.session IN SHARE ROW EXCLUSIVE MODE").execute(&mut *tx).await?;
        let active: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM core.session WHERE ended_at IS NULL)").fetch_one(&mut *tx).await?;
        if active {
            return Err(DeleteError::ActiveSession);
        }
        let r = DeletionReport {
            networks: count(&mut tx, "SELECT count(*) FROM core.network").await?,
            sessions: count(&mut tx, "SELECT count(*) FROM core.session").await?,
            // Estimate: counting a large evidence log row by row is exactly what TRUNCATE avoids.
            observations: count(
                &mut tx,
                "SELECT COALESCE(sum(GREATEST(c.reltuples, 0)), 0)::bigint FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid \
                 WHERE i.inhparent = 'obs.observation'::regclass",
            )
            .await?,
            devices: count(&mut tx, "SELECT count(*) FROM core.device").await?,
            identifiers: count(&mut tx, "SELECT count(*) FROM core.identifier").await?,
            identifier_links: count(&mut tx, "SELECT count(*) FROM core.device_identifier_link").await?,
            identity_decisions: count(&mut tx, "SELECT count(*) FROM core.identity_decision").await?,
            findings: count(&mut tx, "SELECT count(*) FROM core.finding").await?,
            authorizations: count(&mut tx, "SELECT count(*) FROM core.authorization").await?,
            graph_snapshots: count(&mut tx, "SELECT count(*) FROM derived.graph_snapshot").await?,
            analysis_runs: count(&mut tx, "SELECT count(*) FROM derived.analysis_run").await?,
            audit_entries: count(&mut tx, "SELECT count(*) FROM ops.audit_log").await?,
        };
        sqlx::query(TRUNCATE_ALL).execute(&mut *tx).await?;
        audit_deletion(&mut tx, "privacy.delete_all", None, &r).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// Exact row count of a network's observations.
    pub async fn network_observation_count(&self, network: Ulid) -> Result<i64, StoreError> {
        let n: i64 =
            sqlx::query("SELECT count(*) AS n FROM obs.observation o WHERE o.session_id IN (SELECT id FROM core.session WHERE network_id = $1)")
                .bind(to_uuid(network))
                .fetch_one(self.pool())
                .await?
                .get("n");
        Ok(n)
    }
}

async fn audit_deletion(tx: &mut Transaction<'_, Postgres>, action: &str, target: Option<&str>, r: &DeletionReport) -> Result<(), sqlx::Error> {
    let details = serde_json::json!({
        "networks": r.networks, "sessions": r.sessions, "observations": r.observations, "devices": r.devices,
        "identifiers": r.identifiers, "identifier_links": r.identifier_links, "identity_decisions": r.identity_decisions,
        "findings": r.findings, "authorizations": r.authorizations, "graph_snapshots": r.graph_snapshots,
        "analysis_runs": r.analysis_runs, "audit_entries": r.audit_entries,
    });
    sqlx::query("INSERT INTO ops.audit_log (actor, action, target, details) VALUES ('user', $1, $2, $3)")
        .bind(action)
        .bind(target)
        .bind(details)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
