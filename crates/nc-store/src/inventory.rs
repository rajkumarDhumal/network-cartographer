//! Networks, authorizations, identity resolution and device queries (Phase 3).
//!
//! Identity policy (plan section 10.3), implemented conservatively:
//! - A MAC identifier (network-scoped) anchors a device. Different MACs are never merged automatically.
//! - An IPv4 identifier links to the device currently holding it; when another device takes the IP
//!   (DHCP reassignment) the old link is closed (valid_during upper bound set), never deleted.
//! - Names/UUIDs from announcements attach to the device with lower confidence.
use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use nc_model::{Authorization, DeviceDetail, DeviceSummary, Identifier, Network, ProbeMethod, ProbeResult, ServiceAnnouncement, Sighting, Tier};
use sqlx::Row;
use sqlx::postgres::PgRow;
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError, to_ulid, to_uuid};

fn row_to_auth(r: &PgRow) -> Authorization {
    let scope: Vec<sqlx::types::ipnet::IpNet> = r.get("scope_cidrs");
    Authorization {
        id: to_ulid(r.get("id")).to_string(),
        network_id: to_ulid(r.get("network_id")).to_string(),
        tier: Tier::parse(r.get::<String, _>("tier").as_str()).unwrap_or(Tier::Observe),
        scope_cidrs: scope.iter().map(|c| c.to_string()).collect(),
        rate_limit_pps: r.get("rate_limit_pps"),
        statement: r.get("statement"),
        granted_at: r.get("granted_at"),
        expires_at: r.get("expires_at"),
        revoked_at: r.get("revoked_at"),
    }
}

const AUTH_COLS: &str = "id, network_id, tier::text AS tier, scope_cidrs, rate_limit_pps, statement, granted_at, expires_at, revoked_at";
const ACTIVE: &str = "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())";

/// Result of resolving one sighting to a device.
pub struct Resolved {
    pub device_id: Ulid,
    pub created: bool,
}

impl Store {
    // ---------------- networks & authorizations ----------------

    pub async fn list_networks(&self) -> Result<Vec<Network>, StoreError> {
        let rows = sqlx::query("SELECT id, label, fingerprint, first_seen, last_seen FROM core.network ORDER BY last_seen DESC")
            .fetch_all(self.pool())
            .await?;
        let mut out = vec![];
        for r in rows {
            let id: Uuid = r.get("id");
            out.push(Network {
                id: to_ulid(id).to_string(),
                label: r.get("label"),
                fingerprint: r.get("fingerprint"),
                first_seen: r.get("first_seen"),
                last_seen: r.get("last_seen"),
                active_authorization: self.active_authorization(to_ulid(id)).await?,
            });
        }
        Ok(out)
    }

    pub async fn network_exists(&self, id: Ulid) -> Result<bool, StoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM core.network WHERE id = $1)").bind(to_uuid(id)).fetch_one(self.pool()).await?)
    }

    pub async fn active_authorization(&self, network: Ulid) -> Result<Option<Authorization>, StoreError> {
        let sql = format!("SELECT {AUTH_COLS} FROM core.authorization WHERE network_id = $1 AND {ACTIVE} ORDER BY granted_at DESC LIMIT 1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(to_uuid(network)).fetch_optional(self.pool()).await?;
        Ok(row.as_ref().map(row_to_auth))
    }

    pub async fn list_authorizations(&self, network: Ulid) -> Result<Vec<Authorization>, StoreError> {
        let sql = format!("SELECT {AUTH_COLS} FROM core.authorization WHERE network_id = $1 ORDER BY granted_at DESC");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(to_uuid(network)).fetch_all(self.pool()).await?;
        Ok(rows.iter().map(row_to_auth).collect())
    }

    /// Grant an authorization; any previous active one for the network is revoked (one active at a time).
    pub async fn grant_authorization(
        &self,
        network: Ulid,
        tier: Tier,
        scope: &[String],
        pps: i32,
        statement: &str,
        expires_in_hours: Option<i64>,
    ) -> Result<Authorization, StoreError> {
        let id = Ulid::generate();
        let expires: Option<DateTime<Utc>> = expires_in_hours.map(|h| Utc::now() + Duration::hours(h));
        let mut tx = self.pool().begin().await?;
        sqlx::query("UPDATE core.authorization SET revoked_at = now() WHERE network_id = $1 AND revoked_at IS NULL")
            .bind(to_uuid(network))
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO core.authorization (id, network_id, tier, scope_cidrs, rate_limit_pps, statement, expires_at) VALUES ($1, $2, $3::core.tier, $4::cidr[], $5, $6, $7)")
            .bind(to_uuid(id))
            .bind(to_uuid(network))
            .bind(tier.as_str())
            .bind(scope)
            .bind(pps)
            .bind(statement)
            .bind(expires)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let sql = format!("SELECT {AUTH_COLS} FROM core.authorization WHERE id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(to_uuid(id)).fetch_one(self.pool()).await?;
        Ok(row_to_auth(&row))
    }

    pub async fn revoke_authorization(&self, id: Ulid) -> Result<bool, StoreError> {
        let r = sqlx::query("UPDATE core.authorization SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
            .bind(to_uuid(id))
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }

    // ---------------- identity resolution ----------------

    /// Resolve a positive sighting (probe reply or announcement) to a device; creates it if new.
    pub async fn resolve_sighting(
        &self,
        network: Ulid,
        ip: &str,
        mac: Option<&str>,
        method: ProbeMethod,
        announcement: Option<&ServiceAnnouncement>,
        at: DateTime<Utc>,
    ) -> Result<Resolved, StoreError> {
        let mut tx = self.pool().begin().await?;
        let net = to_uuid(network);
        let method_s = serde_json::to_value(method).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();

        // 1. Anchor: MAC (preferred) or current holder of the IP.
        let mac_ident = match mac {
            Some(m) => Some(upsert_identifier(&mut tx, "mac", m, net, at).await?),
            None => None,
        };
        let ip_ident = upsert_identifier(&mut tx, "ipv4", ip, net, at).await?;
        let mut device: Option<Uuid> = None;
        if let Some(mi) = mac_ident {
            device = active_device_for(&mut tx, mi).await?;
        }
        if device.is_none() && mac_ident.is_none() {
            device = active_device_for(&mut tx, ip_ident).await?;
        }
        let created = device.is_none();
        let device = match device {
            Some(d) => d,
            None => {
                let d = to_uuid(Ulid::generate());
                sqlx::query("INSERT INTO core.device (id, network_id, display_name, first_seen, last_seen) VALUES ($1, $2, $3, $4, $4)")
                    .bind(d)
                    .bind(net)
                    .bind(ip)
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                if let Some(mi) = mac_ident {
                    let conf = if mac.map(is_randomized).unwrap_or(false) { 0.85 } else { 0.95 };
                    insert_link(&mut tx, d, mi, conf, &method_s, at).await?;
                }
                d
            }
        };

        // 2. IP link: move it to this device if someone else held it (reassignment), close their link.
        match active_device_for(&mut tx, ip_ident).await? {
            Some(holder) if holder == device => {}
            Some(_) => {
                close_links(&mut tx, ip_ident, at).await?;
                insert_link(&mut tx, device, ip_ident, if mac.is_some() { 0.9 } else { 0.6 }, &method_s, at).await?;
            }
            None => insert_link(&mut tx, device, ip_ident, if mac.is_some() { 0.9 } else { 0.6 }, &method_s, at).await?,
        }

        // 3. Names / UUIDs / attributes from announcements.
        let mut display: Option<String> = None;
        if let Some(a) = announcement {
            for name in &a.names {
                let kind = match a.method {
                    Some(ProbeMethod::Nbns) => "nbns_name",
                    Some(ProbeMethod::Mdns) => "mdns_name",
                    _ => "hostname",
                };
                let id = upsert_identifier(&mut tx, kind, name, net, at).await?;
                if active_device_for(&mut tx, id).await?.is_none() {
                    insert_link(&mut tx, device, id, 0.7, &method_s, at).await?;
                }
                display.get_or_insert_with(|| name.trim_end_matches(".local").trim_end_matches('.').to_string());
            }
            if let Some(udn) = a.attributes.get("udn") {
                let id = upsert_identifier(&mut tx, "ssdp_udn", udn, net, at).await?;
                if active_device_for(&mut tx, id).await?.is_none() {
                    insert_link(&mut tx, device, id, 0.8, &method_s, at).await?;
                }
            }
            if let Some(fname) = a.attributes.get("friendly_name") {
                display.get_or_insert_with(|| fname.clone());
            }
            let mut attrs: BTreeMap<String, serde_json::Value> =
                a.attributes.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone()))).collect();
            if !a.services.is_empty() {
                attrs.insert("services".into(), serde_json::json!(a.services));
            }
            sqlx::query("UPDATE core.device SET attributes = attributes || $2 WHERE id = $1")
                .bind(device)
                .bind(serde_json::to_value(&attrs).unwrap_or_default())
                .execute(&mut *tx)
                .await?;
        }

        // 4. Bookkeeping: last_seen, seen_by, display name (user label wins).
        sqlx::query(
            "UPDATE core.device SET last_seen = GREATEST(last_seen, $2), \
             seen_by = (SELECT ARRAY(SELECT DISTINCT unnest(seen_by || ARRAY[$3::text]) ORDER BY 1)), \
             display_name = COALESCE(label, $4, CASE WHEN display_name ~ '^[0-9.]+$' THEN $5 ELSE display_name END) \
             WHERE id = $1",
        )
        .bind(device)
        .bind(at)
        .bind(&method_s)
        .bind(display)
        .bind(ip)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Resolved { device_id: to_ulid(device), created })
    }

    // ---------------- device queries ----------------

    pub async fn list_devices(&self, network: Option<Ulid>, q: Option<&str>) -> Result<Vec<DeviceSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT d.id FROM core.device d \
             WHERE d.status = 'active' AND ($1::uuid IS NULL OR d.network_id = $1) \
             AND ($2::text IS NULL OR d.display_name ILIKE '%' || $2 || '%' OR EXISTS ( \
                 SELECT 1 FROM core.device_identifier_link l JOIN core.identifier i ON i.id = l.identifier_id \
                 WHERE l.device_id = d.id AND i.value ILIKE '%' || $2 || '%')) \
             ORDER BY d.last_seen DESC LIMIT 1000",
        )
        .bind(network.map(to_uuid))
        .bind(q.filter(|s| !s.is_empty()))
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(d) = self.device_summary(to_ulid(r.get("id"))).await? {
                out.push(d);
            }
        }
        Ok(out)
    }

    pub async fn device_summary(&self, id: Ulid) -> Result<Option<DeviceSummary>, StoreError> {
        let Some(d) = sqlx::query("SELECT id, network_id, label, display_name, attributes, seen_by, first_seen, last_seen, status, fingerprint FROM core.device WHERE id = $1")
            .bind(to_uuid(id))
            .fetch_optional(self.pool())
            .await?
        else {
            return Ok(None);
        };
        let idents = self.active_identifiers(id).await?;
        let first = |k: &str| idents.iter().find(|i| i.kind == k).map(|i| i.value.clone());
        let mac = first("mac");
        let attrs: serde_json::Value = d.get("attributes");
        let services: Vec<String> = attrs.get("services").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
        let seen_by: Vec<String> = d.get("seen_by");
        let fingerprint: Option<nc_model::Fingerprint> =
            d.get::<Option<serde_json::Value>, _>("fingerprint").and_then(|v| serde_json::from_value(v).ok());
        Ok(Some(DeviceSummary {
            id: id.to_string(),
            network_id: to_ulid(d.get("network_id")).to_string(),
            label: d.get("label"),
            display_name: d.get("display_name"),
            current_ip: first("ipv4"),
            mac_randomized: mac.as_deref().map(is_randomized).unwrap_or(false),
            mac,
            vendor: fingerprint.as_ref().and_then(|f| f.vendor.clone()),
            names: idents.iter().filter(|i| matches!(i.kind.as_str(), "hostname" | "mdns_name" | "nbns_name")).map(|i| i.value.clone()).collect(),
            services,
            first_seen: d.get("first_seen"),
            last_seen: d.get("last_seen"),
            seen_by: seen_by.iter().filter_map(|s| serde_json::from_value(serde_json::Value::String(s.clone())).ok()).collect(),
            status: d.get("status"),
            fingerprint,
        }))
    }

    async fn active_identifiers(&self, device: Ulid) -> Result<Vec<Identifier>, StoreError> {
        let rows = sqlx::query(
            "SELECT i.kind, i.value, i.first_seen, i.last_seen, l.confidence FROM core.device_identifier_link l \
             JOIN core.identifier i ON i.id = l.identifier_id \
             WHERE l.device_id = $1 AND l.superseded_by IS NULL AND upper_inf(l.valid_during) ORDER BY i.kind, i.last_seen DESC",
        )
        .bind(to_uuid(device))
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|r| Identifier {
                kind: r.get("kind"),
                value: r.get("value"),
                first_seen: r.get("first_seen"),
                last_seen: r.get("last_seen"),
                confidence: r.get("confidence"),
            })
            .collect())
    }

    pub async fn device_detail(&self, id: Ulid) -> Result<Option<DeviceDetail>, StoreError> {
        let Some(summary) = self.device_summary(id).await? else { return Ok(None) };
        let identifiers = self.active_identifiers(id).await?;
        let attrs: serde_json::Value =
            sqlx::query_scalar("SELECT attributes FROM core.device WHERE id = $1").bind(to_uuid(id)).fetch_one(self.pool()).await?;
        let attributes = attrs
            .as_object()
            .map(|m| m.iter().filter(|(k, _)| *k != "services").filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
            .unwrap_or_default();
        // Sightings: probe evidence for any IP this device has held.
        let ips: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT i.value FROM core.device_identifier_link l JOIN core.identifier i ON i.id = l.identifier_id WHERE l.device_id = $1 AND i.kind = 'ipv4'",
        )
        .bind(to_uuid(id))
        .fetch_all(self.pool())
        .await?;
        let rows = sqlx::query(
            "SELECT payload FROM obs.observation WHERE kind = 'probe_result' AND payload->>'target' = ANY($1) ORDER BY observed_at DESC LIMIT 50",
        )
        .bind(&ips)
        .fetch_all(self.pool())
        .await?;
        let sightings = rows
            .iter()
            .filter_map(|r| serde_json::from_value::<ProbeResult>(r.get("payload")).ok())
            .map(|p| Sighting { at: p.at, method: p.method, outcome: p.outcome, ip: p.target, rtt_us: p.rtt_us })
            .collect();
        Ok(Some(DeviceDetail { summary, identifiers, attributes, sightings }))
    }

    pub async fn set_device_label(&self, id: Ulid, label: Option<&str>) -> Result<Option<DeviceSummary>, StoreError> {
        let label = label.map(str::trim).filter(|s| !s.is_empty());
        let r = sqlx::query("UPDATE core.device SET label = $2, display_name = COALESCE($2, display_name) WHERE id = $1")
            .bind(to_uuid(id))
            .bind(label)
            .execute(self.pool())
            .await?;
        if r.rows_affected() == 0 {
            return Ok(None);
        }
        sqlx::query("INSERT INTO core.identity_decision (id, action, device_ids, details) VALUES ($1, 'label', $2, $3)")
            .bind(to_uuid(Ulid::generate()))
            .bind(vec![to_uuid(id)])
            .bind(serde_json::json!({ "label": label }))
            .execute(self.pool())
            .await?;
        self.device_summary(id).await
    }
}

pub fn is_randomized(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

async fn upsert_identifier(tx: &mut Tx<'_>, kind: &str, value: &str, net: Uuid, at: DateTime<Utc>) -> Result<Uuid, StoreError> {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO core.identifier (id, kind, value, network_id, first_seen, last_seen) VALUES ($1, $2, $3, $4, $5, $5) \
         ON CONFLICT (kind, value, network_id) DO UPDATE SET last_seen = GREATEST(core.identifier.last_seen, EXCLUDED.last_seen) RETURNING id",
    )
    .bind(to_uuid(Ulid::generate()))
    .bind(kind)
    .bind(value.to_lowercase())
    .bind(net)
    .bind(at)
    .fetch_one(&mut **tx)
    .await?;
    Ok(id)
}

async fn active_device_for(tx: &mut Tx<'_>, identifier: Uuid) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT l.device_id FROM core.device_identifier_link l JOIN core.device d ON d.id = l.device_id \
         WHERE l.identifier_id = $1 AND l.superseded_by IS NULL AND upper_inf(l.valid_during) AND d.status = 'active' \
         ORDER BY l.created_at DESC LIMIT 1",
    )
    .bind(identifier)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn insert_link(tx: &mut Tx<'_>, device: Uuid, identifier: Uuid, confidence: f32, method: &str, at: DateTime<Utc>) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO core.device_identifier_link (id, device_id, identifier_id, valid_during, confidence, method) VALUES ($1, $2, $3, tstzrange($4, NULL), $5, $6)")
        .bind(to_uuid(Ulid::generate()))
        .bind(device)
        .bind(identifier)
        .bind(at)
        .bind(confidence)
        .bind(method)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn close_links(tx: &mut Tx<'_>, identifier: Uuid, at: DateTime<Utc>) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE core.device_identifier_link SET valid_during = tstzrange(lower(valid_during), GREATEST($2, lower(valid_during))) \
         WHERE identifier_id = $1 AND superseded_by IS NULL AND upper_inf(valid_during)",
    )
    .bind(identifier)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_randomized;

    #[test]
    fn randomized_bit() {
        assert!(is_randomized("a6:bf:c9:00:00:01"));
        assert!(!is_randomized("24:b2:b9:00:00:01"));
    }
}
