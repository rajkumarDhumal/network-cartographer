//! Key/value user settings (consents).
use sqlx::Row;

use crate::{Store, StoreError};

impl Store {
    pub async fn get_setting(&self, key: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let row = sqlx::query("SELECT value FROM core.setting WHERE key = $1").bind(key).fetch_optional(self.pool()).await?;
        Ok(row.map(|r| r.get("value")))
    }

    pub async fn set_setting(&self, key: &str, value: &serde_json::Value) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO core.setting (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(value)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Latest payload of a kind across all sessions of a network.
    pub async fn latest_network_payload<T: serde::de::DeserializeOwned>(&self, network: ulid::Ulid, kind: &str) -> Result<Option<T>, StoreError> {
        let row = sqlx::query(
            "SELECT o.payload FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = $2 ORDER BY o.observed_at DESC LIMIT 1",
        )
        .bind(crate::to_uuid(network))
        .bind(kind)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| serde_json::from_value(r.get("payload")).ok()))
    }

    /// Consent for traffic to third-party services (STUN, public traceroute, DNS test names, dataset downloads).
    pub async fn external_lookups_enabled(&self) -> bool {
        matches!(self.get_setting("external_lookups").await, Ok(Some(serde_json::Value::Bool(true))))
    }

    /// Consent for passive capture on this computer's adapter (Phase 7). Off unless the user turns it on.
    /// Owner opt-in for personal-device activity patterns (default off).
    pub async fn personal_activity_enabled(&self) -> bool {
        matches!(self.get_setting("personal_activity").await, Ok(Some(serde_json::Value::Bool(true))))
    }

    pub async fn passive_capture_enabled(&self) -> bool {
        matches!(self.get_setting("passive_capture").await, Ok(Some(serde_json::Value::Bool(true))))
    }

    /// Payloads of a kind for a network observed at or after `since`, oldest first (bounded by `limit`).
    pub async fn network_payloads_since<T: serde::de::DeserializeOwned>(
        &self,
        network: ulid::Ulid,
        kind: &str,
        since: chrono::DateTime<chrono::Utc>,
        limit: i64,
    ) -> Result<Vec<(chrono::DateTime<chrono::Utc>, T)>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM (SELECT o.observed_at, o.payload FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = $2 AND o.observed_at >= $3 ORDER BY o.observed_at DESC LIMIT $4) t ORDER BY observed_at",
        )
        .bind(crate::to_uuid(network))
        .bind(kind)
        .bind(since)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().filter_map(|r| serde_json::from_value(r.get("payload")).ok().map(|p| (r.get("observed_at"), p))).collect())
    }

    /// Time of the oldest observation of `kind` on a network (None when there is none).
    pub async fn first_network_observation_at(&self, network: ulid::Ulid, kind: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>, StoreError> {
        let t: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT min(o.observed_at) FROM obs.observation o JOIN core.session s ON s.id = o.session_id WHERE s.network_id = $1 AND o.kind = $2",
        )
        .bind(crate::to_uuid(network))
        .bind(kind)
        .fetch_one(self.pool())
        .await?;
        Ok(t)
    }

    /// Names of the monthly observation partitions (`observation_YYYY_MM`), from the catalog.
    pub async fn observation_partitions(&self) -> Result<Vec<String>, StoreError> {
        let mut names: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent \
             JOIN pg_namespace n ON n.oid = p.relnamespace WHERE n.nspname = 'obs' AND p.relname = 'observation' AND c.relname ~ '^observation_[0-9]{4}_[0-9]{2}$'",
        )
        .fetch_all(self.pool())
        .await?;
        names.sort();
        Ok(names)
    }

    /// Retention (plan Phase 7): drop monthly observation partitions that end before `keep_from`.
    /// The evidence log is append-only row-wise; retention removes whole months only. Returns dropped names.
    pub async fn drop_partitions_before(&self, keep_from: chrono::NaiveDate) -> Result<Vec<String>, StoreError> {
        let names = self.observation_partitions().await?;
        let mut dropped = vec![];
        for name in partitions_to_drop(&names, keep_from) {
            // The name comes from the catalog and matched a strict pattern (checked again by partitions_to_drop).
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE obs.{name}"))).execute(self.pool()).await?;
            dropped.push(name);
        }
        Ok(dropped)
    }

    /// What `apply_retention` would do now, without changing anything.
    pub async fn retention_dry_run(&self, policy: &RetentionPolicy, today: chrono::NaiveDate) -> Result<RetentionReport, StoreError> {
        self.retention(policy, today, false).await
    }

    /// Apply the retention policy: drop old monthly partitions, then delete expired rows of raw kinds in batches.
    pub async fn apply_retention(&self, policy: &RetentionPolicy, today: chrono::NaiveDate) -> Result<RetentionReport, StoreError> {
        self.retention(policy, today, true).await
    }

    async fn retention(&self, policy: &RetentionPolicy, today: chrono::NaiveDate, apply: bool) -> Result<RetentionReport, StoreError> {
        let keep_from = policy.partition_keep_from(today);
        let names = self.observation_partitions().await?;
        let partitions = partitions_to_drop(&names, keep_from);
        if apply {
            for name in &partitions {
                sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE obs.{name}"))).execute(self.pool()).await?;
            }
        }
        let mut rows = vec![];
        for (kind, cutoff) in policy.row_cutoffs(today) {
            // Rows in partitions that are being dropped anyway are not counted again.
            let from = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(keep_from.and_hms_opt(0, 0, 0).expect("midnight"), chrono::Utc);
            let n = if apply {
                let mut total = 0u64;
                loop {
                    let r = sqlx::query(
                        "DELETE FROM obs.observation o USING (SELECT id, observed_at FROM obs.observation \
                         WHERE kind = $1 AND observed_at < $2 AND observed_at >= $3 LIMIT $4) d WHERE o.id = d.id AND o.observed_at = d.observed_at",
                    )
                    .bind(&kind)
                    .bind(cutoff)
                    .bind(from)
                    .bind(RETENTION_DELETE_BATCH)
                    .execute(self.pool())
                    .await?;
                    total += r.rows_affected();
                    if r.rows_affected() < RETENTION_DELETE_BATCH as u64 {
                        break;
                    }
                }
                total
            } else {
                let c: i64 = sqlx::query_scalar("SELECT count(*) FROM obs.observation WHERE kind = $1 AND observed_at < $2 AND observed_at >= $3")
                    .bind(&kind)
                    .bind(cutoff)
                    .bind(from)
                    .fetch_one(self.pool())
                    .await?;
                c as u64
            };
            rows.push(KindRetention { kind, cutoff, rows: n });
        }
        let default_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM obs.observation_default").fetch_one(self.pool()).await.unwrap_or(0);
        Ok(RetentionReport {
            applied: apply,
            keep_from,
            partitions_present: names,
            partitions_dropped: partitions,
            rows,
            default_partition_rows: default_rows as u64,
        })
    }
}

/// Rows deleted per statement by the row-level retention (keeps locks and WAL bursts short).
pub const RETENTION_DELETE_BATCH: i64 = 5_000;

/// Raw, high-volume kinds removed row-wise after `raw_days` (plan §10.1: raw sightings/radio 90 days).
/// Reports, findings, predictions, change events, snapshots, surveys and probe results are kept.
pub const RAW_KINDS: &[&str] = &["arp_observation", "broadcast_census", "radio_window", "load_window", "connection_table", "neighbor_table"];
/// Sensitive own-traffic kinds removed after `sensitive_days` (plan §10.1: DNS and flow records 30 days).
pub const SENSITIVE_KINDS: &[&str] = &["dns_observation", "flow_window"];

/// Retention policy for the evidence log (`obs.observation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Whole monthly partitions that end on or before the first day of (this month − `partition_months`) are dropped.
    /// Clamped to ≥ 1, so the current and previous month are always kept.
    pub partition_months: u32,
    /// Days to keep rows of [`RAW_KINDS`]; 0 disables row-level deletion for them.
    pub raw_days: u32,
    /// Days to keep rows of [`SENSITIVE_KINDS`]; 0 disables row-level deletion for them.
    pub sensitive_days: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self { partition_months: 12, raw_days: 90, sensitive_days: 30 }
    }
}

impl RetentionPolicy {
    /// Policy with the configured partition horizon (`[retention] months`) and the default raw/sensitive windows.
    pub fn with_months(months: u32) -> Self {
        Self { partition_months: months.max(1), ..Self::default() }
    }

    /// First day of the oldest month that is kept whole.
    pub fn partition_keep_from(&self, today: chrono::NaiveDate) -> chrono::NaiveDate {
        use chrono::Datelike;
        let first = chrono::NaiveDate::from_ymd_opt(today.year(), today.month(), 1).expect("valid date");
        first.checked_sub_months(chrono::Months::new(self.partition_months.max(1))).unwrap_or(first)
    }

    /// Row-level cutoffs (kind, delete rows observed before this instant), midnight UTC aligned.
    pub fn row_cutoffs(&self, today: chrono::NaiveDate) -> Vec<(String, chrono::DateTime<chrono::Utc>)> {
        let at = |days: u32| {
            let d = today - chrono::Duration::days(i64::from(days));
            chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(d.and_hms_opt(0, 0, 0).expect("midnight"), chrono::Utc)
        };
        let mut out = vec![];
        if self.sensitive_days > 0 {
            out.extend(SENSITIVE_KINDS.iter().map(|k| (k.to_string(), at(self.sensitive_days))));
        }
        if self.raw_days > 0 {
            out.extend(RAW_KINDS.iter().map(|k| (k.to_string(), at(self.raw_days))));
        }
        out
    }
}

/// Rows removed (or, in a dry run, that would be removed) for one kind.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KindRetention {
    pub kind: String,
    pub cutoff: chrono::DateTime<chrono::Utc>,
    pub rows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RetentionReport {
    pub applied: bool,
    pub keep_from: chrono::NaiveDate,
    pub partitions_present: Vec<String>,
    pub partitions_dropped: Vec<String>,
    pub rows: Vec<KindRetention>,
    /// Rows that landed in the catch-all partition (a monthly partition was missing); retention never drops it.
    pub default_partition_rows: u64,
}

/// Month range `[start, end)` of a partition named `observation_YYYY_MM`.
pub fn partition_range(name: &str) -> Option<(chrono::NaiveDate, chrono::NaiveDate)> {
    let rest = name.strip_prefix("observation_")?;
    let (y, m) = rest.split_once('_')?;
    if y.len() != 4 || m.len() != 2 || !y.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m) = (y.parse::<i32>().ok()?, m.parse::<u32>().ok()?);
    let start = chrono::NaiveDate::from_ymd_opt(y, m, 1)?;
    let end = start.checked_add_months(chrono::Months::new(1))?;
    Some((start, end))
}

/// Monthly partitions that end on or before `keep_from` (whole months older than the horizon). Malformed names are never selected.
pub fn partitions_to_drop(names: &[String], keep_from: chrono::NaiveDate) -> Vec<String> {
    names.iter().filter(|n| partition_range(n).is_some_and(|(_, end)| end <= keep_from)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use chrono::{NaiveDate, TimeZone, Utc};

    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn partition_names_parse_strictly() {
        assert_eq!(partition_range("observation_2026_12"), Some((d(2026, 12, 1), d(2027, 1, 1))));
        assert_eq!(partition_range("observation_2027_02"), Some((d(2027, 2, 1), d(2027, 3, 1))));
        for bad in ["observation_default", "observation_2026_13", "observation_2026_1", "observation_20a6_01", "obs_2026_01", "observation_2026_01x"]
        {
            assert_eq!(partition_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn keep_from_is_month_aligned_and_never_current_month() {
        let p = RetentionPolicy::with_months(12);
        assert_eq!(p.partition_keep_from(d(2026, 12, 6)), d(2025, 12, 1));
        assert_eq!(p.partition_keep_from(d(2026, 3, 31)), d(2025, 3, 1));
        // 0 is clamped to 1: the current month and the previous one are always kept.
        let p0 = RetentionPolicy { partition_months: 0, ..RetentionPolicy::default() };
        assert_eq!(p0.partition_keep_from(d(2026, 1, 15)), d(2025, 12, 1));
        assert_eq!(RetentionPolicy::with_months(0).partition_months, 1);
    }

    #[test]
    fn only_whole_months_before_the_horizon_are_dropped() {
        let names: Vec<String> = [
            "observation_2025_10",
            "observation_2025_11",
            "observation_2025_12",
            "observation_2026_12",
            "observation_2027_01",
            "observation_default",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let keep_from = RetentionPolicy::with_months(12).partition_keep_from(d(2026, 12, 6));
        assert_eq!(partitions_to_drop(&names, keep_from), vec!["observation_2025_10".to_string(), "observation_2025_11".to_string()]);
        // One month of retention on 2027-01-03 keeps Dec 2026 and Jan 2027 (and the future partition).
        let keep_from = RetentionPolicy::with_months(1).partition_keep_from(d(2027, 1, 3));
        assert_eq!(keep_from, d(2026, 12, 1));
        let dropped = partitions_to_drop(&names, keep_from);
        assert_eq!(dropped, vec!["observation_2025_10", "observation_2025_11", "observation_2025_12"]);
        assert!(!dropped.iter().any(|n| n == "observation_default"));
    }

    #[test]
    fn row_cutoffs_cover_raw_and_sensitive_kinds_only() {
        let p = RetentionPolicy::default();
        let c = p.row_cutoffs(d(2026, 12, 6));
        let get = |k: &str| c.iter().find(|(kind, _)| kind == k).map(|(_, t)| *t);
        assert_eq!(get("dns_observation"), Some(Utc.with_ymd_and_hms(2026, 11, 6, 0, 0, 0).unwrap()));
        assert_eq!(get("flow_window"), Some(Utc.with_ymd_and_hms(2026, 11, 6, 0, 0, 0).unwrap()));
        assert_eq!(get("radio_window"), Some(Utc.with_ymd_and_hms(2026, 9, 7, 0, 0, 0).unwrap()));
        // Reports, findings inputs and predictions are never row-deleted.
        for kept in ["inference_report", "prediction", "change_event", "interface_snapshot", "probe_result", "upstream_report", "survey_spot"] {
            assert_eq!(get(kept), None, "{kept}");
        }
        assert_eq!(c.len(), RAW_KINDS.len() + SENSITIVE_KINDS.len());
        // 0 disables a class.
        let none = RetentionPolicy { raw_days: 0, sensitive_days: 0, ..p };
        assert!(none.row_cutoffs(d(2026, 12, 6)).is_empty());
    }
}
