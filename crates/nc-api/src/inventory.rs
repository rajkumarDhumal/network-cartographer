//! Networks, authorizations and devices (Phase 3).
use std::str::FromStr;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nc_model::{Authorization, DeviceDetail, DeviceSummary, Network, Tier};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::problem::Problem;

#[derive(Debug, Serialize, ToSchema)]
pub struct NetworkList {
    pub items: Vec<Network>,
}
#[derive(Debug, Serialize, ToSchema)]
pub struct AuthorizationList {
    pub items: Vec<Authorization>,
}
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceList {
    pub items: Vec<DeviceSummary>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct GrantAuthorization {
    pub tier: Tier,
    pub scope_cidrs: Vec<String>,
    pub rate_limit_pps: Option<i32>,
    pub statement: String,
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LabelBody {
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceQuery {
    pub network_id: Option<String>,
    pub q: Option<String>,
}

/// Largest scope one authorization may cover (a /16).
pub const MAX_SCOPE_ADDRESSES: u64 = 65_536;

pub(crate) fn db_unavailable() -> Response {
    Problem::new(StatusCode::SERVICE_UNAVAILABLE, "db-unavailable", "Database unavailable", None).into_response()
}
pub(crate) fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("{e}");
    Problem::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Internal error", None).into_response()
}
pub(crate) fn parse_ulid(s: &str) -> Result<Ulid, Response> {
    Ulid::from_str(s).map_err(|_| Problem::new(StatusCode::BAD_REQUEST, "bad-id", "Malformed id", None).into_response())
}
fn unprocessable(code: &str, title: &str, detail: String) -> Response {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, code, title, Some(detail)).into_response()
}

/// Validate a requested scope: private ranges only, each ≤ /16 worth of addresses, at least one entry.
pub fn validate_scope(cidrs: &[String]) -> Result<Vec<String>, String> {
    use nc_observe::discovery::scope::{Cidr, is_private_range};
    if cidrs.is_empty() {
        return Err("at least one CIDR is required".into());
    }
    let mut out = vec![];
    let mut total = 0u64;
    for c in cidrs {
        let cidr = Cidr::parse(c.trim()).ok_or_else(|| format!("'{c}' is not an IPv4 CIDR like 192.168.1.0/24"))?;
        if !is_private_range(&cidr) {
            return Err(format!("'{c}' is not a private (RFC 1918 / CGNAT / link-local) range"));
        }
        total += cidr.size();
        out.push(cidr.to_string());
    }
    if total > MAX_SCOPE_ADDRESSES {
        return Err(format!("scope covers {total} addresses; the maximum is {MAX_SCOPE_ADDRESSES} (/16)"));
    }
    Ok(out)
}

#[utoipa::path(get, path = "/api/v1/networks", responses((status = 200, body = NetworkList)))]
pub async fn networks(State(s): State<AppState>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    match store.list_networks().await {
        Ok(items) => Json(NetworkList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/networks/{id}/authorizations", params(("id" = String, Path)), responses((status = 200, body = AuthorizationList)))]
pub async fn authorizations(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.list_authorizations(id).await {
        Ok(items) => Json(AuthorizationList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/networks/{id}/authorizations", params(("id" = String, Path)), request_body = GrantAuthorization,
    responses((status = 201, body = Authorization), (status = 422, body = Problem), (status = 404, body = Problem)))]
pub async fn grant(State(s): State<AppState>, Path(id): Path<String>, Json(body): Json<GrantAuthorization>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    if body.tier == Tier::Observe {
        return unprocessable("tier-invalid", "Observe needs no authorization", "Choose discover or probe.".into());
    }
    if body.statement.trim().len() < 10 {
        return unprocessable(
            "statement-required",
            "Attestation required",
            "State that you own the network or have the owner's permission (at least 10 characters).".into(),
        );
    }
    let scope = match validate_scope(&body.scope_cidrs) {
        Ok(s) => s,
        Err(e) => return unprocessable("scope-invalid", "Invalid scope", e),
    };
    let pps = body.rate_limit_pps.unwrap_or(50);
    if !(1..=200).contains(&pps) {
        return unprocessable("rate-invalid", "Invalid rate limit", "rate_limit_pps must be 1..200".into());
    }
    let hours = body.expires_in_hours.unwrap_or(24);
    if !(1..=24 * 30).contains(&hours) {
        return unprocessable("expiry-invalid", "Invalid expiry", "expires_in_hours must be 1..720".into());
    }
    match store.network_exists(id).await {
        Ok(true) => {}
        Ok(false) => return Problem::not_found().into_response(),
        Err(e) => return internal(e),
    }
    match store.grant_authorization(id, body.tier, &scope, pps, body.statement.trim(), Some(hours)).await {
        Ok(a) => {
            let _ = store
                .audit(
                    "user",
                    "authorization.grant",
                    Some(&a.id),
                    serde_json::json!({ "network": a.network_id, "tier": a.tier, "scope": a.scope_cidrs, "pps": pps }),
                )
                .await;
            (StatusCode::CREATED, Json(a)).into_response()
        }
        Err(e) => internal(e),
    }
}

#[utoipa::path(delete, path = "/api/v1/authorizations/{id}", params(("id" = String, Path)), responses((status = 204), (status = 404, body = Problem)))]
pub async fn revoke(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.revoke_authorization(id).await {
        Ok(true) => {
            let _ = store.audit("user", "authorization.revoke", Some(&id.to_string()), serde_json::json!({})).await;
            // Revocation also stops any running active discovery immediately.
            if let Some(d) = &s.discovery {
                d.stop_all();
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/devices", params(("network_id" = Option<String>, Query), ("q" = Option<String>, Query)), responses((status = 200, body = DeviceList)))]
pub async fn devices(State(s): State<AppState>, Query(q): Query<DeviceQuery>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let net = match q.network_id.as_deref().filter(|s| !s.is_empty()).map(parse_ulid).transpose() {
        Ok(n) => n,
        Err(r) => return r,
    };
    match store.list_devices(net, q.q.as_deref()).await {
        Ok(items) => Json(DeviceList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/devices/{id}", params(("id" = String, Path)), responses((status = 200, body = DeviceDetail), (status = 404, body = Problem)))]
pub async fn device(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.device_detail(id).await {
        Ok(Some(d)) => Json(d).into_response(),
        Ok(None) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/label", params(("id" = String, Path)), request_body = LabelBody, responses((status = 200, body = DeviceSummary)))]
pub async fn label(State(s): State<AppState>, Path(id): Path<String>, Json(body): Json<LabelBody>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.set_device_label(id, body.label.as_deref()).await {
        Ok(Some(d)) => {
            let _ = s.events.send(crate::ServerEvent { name: "device.updated", data: serde_json::json!({ "device_id": d.id }) });
            Json(d).into_response()
        }
        Ok(None) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::validate_scope;

    #[test]
    fn scope_rules() {
        assert_eq!(validate_scope(&["192.168.1.34/24".into()]).unwrap(), vec!["192.168.1.0/24"]);
        assert!(validate_scope(&[]).is_err());
        assert!(validate_scope(&["8.8.8.0/24".into()]).is_err());
        assert!(validate_scope(&["10.0.0.0/8".into()]).is_err()); // too large
        assert!(validate_scope(&["10.1.0.0/16".into()]).is_ok());
        assert!(validate_scope(&["nonsense".into()]).is_err());
    }
}
