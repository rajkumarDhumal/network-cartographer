//! Security findings, device fingerprints and Phase 6 evidence queries.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{Finding, FindingCategory, FindingStatus, Fingerprint, ServiceCheck};
use sqlx::Row;
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError, to_ulid, to_uuid};

/// Which existing findings a check was able to re-observe. Findings in scope that the check did not
/// produce again are marked resolved; findings outside the scope are left alone.
#[derive(Debug, Clone)]
pub struct CheckScope {
    pub categories: Vec<FindingCategory>,
    /// Only findings whose subject's IP (text before the first ':' for "ip:port") is in this list.
    /// None = every subject in the categories (e.g. a full Wi-Fi survey).
    pub ips: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpsertOutcome {
    pub new: u32,
    pub reopened: u32,
    pub resolved: u32,
}

/// Probe facts per IP from stored probe results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeFacts {
    pub reply_ttl: Option<u8>,
    pub open_ports: BTreeSet<u16>,
}

fn cat_str(c: FindingCategory) -> String {
    serde_json::to_value(c).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}
fn enum_str<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

fn row_to_finding(r: &sqlx::postgres::PgRow) -> Option<Finding> {
    let mut f: Finding = serde_json::from_value(r.get("payload")).ok()?;
    f.id = to_ulid(r.get("id")).to_string();
    f.status = serde_json::from_value(serde_json::Value::String(r.get("status"))).ok()?;
    f.first_seen = r.get("first_seen");
    f.last_seen = r.get("last_seen");
    f.device_id = r.get::<Option<Uuid>, _>("device_id").map(|u| to_ulid(u).to_string());
    Some(f)
}

impl Store {
    /// Insert or refresh findings produced by one check; resolve in-scope findings not seen again.
    /// Acknowledged findings stay acknowledged when seen again; resolved ones reopen.
    pub async fn upsert_findings(
        &self,
        network: Ulid,
        findings: &[Finding],
        scope: &CheckScope,
        at: DateTime<Utc>,
    ) -> Result<UpsertOutcome, StoreError> {
        let mut tx = self.pool().begin().await?;
        let mut out = UpsertOutcome::default();
        let net = to_uuid(network);
        for f in findings {
            let device: Option<Uuid> = f.device_id.as_deref().and_then(|d| d.parse::<Ulid>().ok()).map(to_uuid);
            let prev: Option<String> = sqlx::query_scalar("SELECT status FROM core.finding WHERE network_id = $1 AND key = $2")
                .bind(net)
                .bind(&f.key)
                .fetch_optional(&mut *tx)
                .await?;
            match prev.as_deref() {
                None => out.new += 1,
                Some("resolved") => out.reopened += 1,
                _ => {}
            }
            sqlx::query(
                "INSERT INTO core.finding (id, network_id, key, category, severity, status, device_id, payload, first_seen, last_seen) \
                 VALUES ($1, $2, $3, $4, $5, 'open', $6, $7, $8, $8) \
                 ON CONFLICT (network_id, key) DO UPDATE SET \
                   category = EXCLUDED.category, severity = EXCLUDED.severity, payload = EXCLUDED.payload, \
                   device_id = COALESCE(EXCLUDED.device_id, core.finding.device_id), last_seen = EXCLUDED.last_seen, \
                   status = CASE WHEN core.finding.status = 'resolved' THEN 'open' ELSE core.finding.status END",
            )
            .bind(to_uuid(Ulid::generate()))
            .bind(net)
            .bind(&f.key)
            .bind(cat_str(f.category))
            .bind(enum_str(&f.severity))
            .bind(device)
            .bind(serde_json::to_value(f).unwrap_or_default())
            .bind(at)
            .execute(&mut *tx)
            .await?;
        }
        // Resolve in-scope findings that this check did not report again.
        let keys: Vec<String> = findings.iter().map(|f| f.key.clone()).collect();
        let cats: Vec<String> = scope.categories.iter().map(|c| cat_str(*c)).collect();
        let r = sqlx::query(
            "UPDATE core.finding SET status = 'resolved' \
             WHERE network_id = $1 AND status <> 'resolved' AND category = ANY($2) AND NOT (key = ANY($3)) \
             AND ($4::text[] IS NULL OR split_part(payload->>'subject', ':', 1) = ANY($4))",
        )
        .bind(net)
        .bind(&cats)
        .bind(&keys)
        .bind(scope.ips.as_ref())
        .execute(&mut *tx)
        .await?;
        out.resolved = r.rows_affected() as u32;
        tx.commit().await?;
        Ok(out)
    }

    /// Findings of a network filtered by status (empty = all).
    pub async fn list_findings(&self, network: Ulid, statuses: &[FindingStatus]) -> Result<Vec<Finding>, StoreError> {
        let st: Vec<String> = statuses.iter().map(enum_str).collect();
        let rows = sqlx::query(
            "SELECT id, status, device_id, payload, first_seen, last_seen FROM core.finding \
             WHERE network_id = $1 AND (cardinality($2::text[]) = 0 OR status = ANY($2)) \
             ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, last_seen DESC LIMIT 2000",
        )
        .bind(to_uuid(network))
        .bind(&st)
        .fetch_all(self.pool())
        .await?;
        Ok(rows.iter().filter_map(row_to_finding).collect())
    }

    pub async fn set_finding_status(&self, id: Ulid, status: FindingStatus) -> Result<Option<Finding>, StoreError> {
        let row = sqlx::query("UPDATE core.finding SET status = $2 WHERE id = $1 RETURNING id, status, device_id, payload, first_seen, last_seen")
            .bind(to_uuid(id))
            .bind(enum_str(&status))
            .fetch_optional(self.pool())
            .await?;
        Ok(row.as_ref().and_then(row_to_finding))
    }

    pub async fn set_fingerprint(&self, device: Ulid, fp: &Fingerprint) -> Result<(), StoreError> {
        sqlx::query("UPDATE core.device SET fingerprint = $2 WHERE id = $1")
            .bind(to_uuid(device))
            .bind(serde_json::to_value(fp).unwrap_or_default())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Reply TTL (ICMP) and open TCP ports per IP, from the newest probe results of a network.
    pub async fn probe_facts(&self, network: Ulid) -> Result<BTreeMap<String, ProbeFacts>, StoreError> {
        let rows = sqlx::query(
            "SELECT DISTINCT ON (o.payload->>'target', o.payload->>'method', o.payload->>'port') \
               o.payload->>'target' AS target, o.payload->>'method' AS method, (o.payload->>'port')::int AS port, \
               (o.payload->>'ttl')::int AS ttl, o.payload->>'outcome' AS outcome \
             FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = 'probe_result' AND o.payload->>'method' IN ('icmp', 'tcp') \
             ORDER BY o.payload->>'target', o.payload->>'method', o.payload->>'port', o.observed_at DESC",
        )
        .bind(to_uuid(network))
        .fetch_all(self.pool())
        .await?;
        let mut out: BTreeMap<String, ProbeFacts> = BTreeMap::new();
        for r in rows {
            let target: String = r.get("target");
            let method: String = r.get("method");
            let outcome: String = r.get("outcome");
            let e = out.entry(target).or_default();
            if outcome != "reply" {
                continue;
            }
            match method.as_str() {
                "icmp" => e.reply_ttl = r.get::<Option<i32>, _>("ttl").and_then(|t| u8::try_from(t).ok()),
                "tcp" => {
                    if let Some(p) = r.get::<Option<i32>, _>("port").and_then(|p| u16::try_from(p).ok()) {
                        e.open_ports.insert(p);
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Newest service check per ip:port on a network.
    pub async fn latest_service_checks(&self, network: Ulid) -> Result<Vec<ServiceCheck>, StoreError> {
        let rows = sqlx::query(
            "SELECT DISTINCT ON (o.payload->>'ip', o.payload->>'port') o.payload \
             FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = 'service_check' \
             ORDER BY o.payload->>'ip', o.payload->>'port', o.observed_at DESC",
        )
        .bind(to_uuid(network))
        .fetch_all(self.pool())
        .await?;
        Ok(rows.iter().filter_map(|r| serde_json::from_value(r.get("payload")).ok()).collect())
    }

    /// Device ids of a network first seen at or after `since` (for new-device findings).
    pub async fn devices_first_seen_since(&self, network: Ulid, since: DateTime<Utc>) -> Result<Vec<Ulid>, StoreError> {
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM core.device WHERE network_id = $1 AND status = 'active' AND first_seen >= $2")
            .bind(to_uuid(network))
            .bind(since)
            .fetch_all(self.pool())
            .await?;
        Ok(ids.into_iter().map(to_ulid).collect())
    }

    /// Number of completed discovery runs stored for a network (a "baseline" exists after the first).
    pub async fn discovery_run_count(&self, network: Ulid) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = 'discovery_run' AND o.payload->>'status' = 'completed'",
        )
        .bind(to_uuid(network))
        .fetch_one(self.pool())
        .await?)
    }
}
