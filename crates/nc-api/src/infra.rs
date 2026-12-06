//! Settings (consents) and infrastructure/upstream analysis endpoints (Phase 5).
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use nc_model::{UpstreamReport, upstream_kinds};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AsnDatabaseStatus {
    pub installed: bool,
    pub source: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub entries: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Settings {
    pub external_lookups: bool,
    /// Consent for passive capture on this computer's adapter (Phase 7).
    pub passive_capture: bool,
    /// Owner opt-in: show activity patterns of personal devices (phones, computers) on Local services.
    pub personal_activity: bool,
    pub asn_database: AsnDatabaseStatus,
    pub oui_database: AsnDatabaseStatus,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SettingsUpdate {
    pub external_lookups: Option<bool>,
    pub passive_capture: Option<bool>,
    pub personal_activity: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RunStarted {
    pub run_id: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct NetQuery {
    pub network_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum InfraError {
    #[error("an analysis is already running")]
    Running,
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's upstream analyzer.
pub trait InfraControl: Send + Sync {
    fn analyze(&self, network: Ulid) -> BoxFuture<'_, Result<Ulid, InfraError>>;
    fn asn_status(&self) -> AsnDatabaseStatus;
    fn download_asn(&self) -> BoxFuture<'_, Result<(), InfraError>>;
}

fn lookups_disabled() -> Response {
    Problem::new(
        StatusCode::FORBIDDEN,
        "external-lookups-disabled",
        "Internet diagnostics are disabled",
        Some("Enable 'Internet diagnostics' in Settings. It contacts public STUN/DNS/traceroute targets and reveals your public IP to them.".into()),
    )
    .into_response()
}

async fn settings_of(s: &AppState) -> Settings {
    let (external, passive, personal) = match &s.store {
        Some(st) => (st.external_lookups_enabled().await, st.passive_capture_enabled().await, st.personal_activity_enabled().await),
        None => (false, false, false),
    };
    let none = || AsnDatabaseStatus { installed: false, source: None, updated_at: None, entries: None };
    let asn = s.infra.as_ref().map(|i| i.asn_status()).unwrap_or_else(none);
    let oui = s.assess.as_ref().map(|a| a.oui_status()).unwrap_or_else(none);
    Settings { external_lookups: external, passive_capture: passive, personal_activity: personal, asn_database: asn, oui_database: oui }
}

#[utoipa::path(get, path = "/api/v1/settings", responses((status = 200, body = Settings)))]
pub async fn get_settings(State(s): State<AppState>) -> Response {
    if s.store.is_none() {
        return db_unavailable();
    }
    Json(settings_of(&s).await).into_response()
}

#[utoipa::path(put, path = "/api/v1/settings", request_body = SettingsUpdate, responses((status = 200, body = Settings)))]
pub async fn put_settings(State(s): State<AppState>, Json(body): Json<SettingsUpdate>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    if let Some(v) = body.external_lookups {
        if let Err(e) = store.set_setting("external_lookups", &serde_json::Value::Bool(v)).await {
            return internal(e);
        }
        let _ = store.audit("user", "settings.external_lookups", None, serde_json::json!({ "enabled": v })).await;
    }
    if let Some(v) = body.personal_activity {
        if let Err(e) = store.set_setting("personal_activity", &serde_json::Value::Bool(v)).await {
            return internal(e);
        }
        let _ = store.audit("user", "settings.personal_activity", None, serde_json::json!({ "enabled": v })).await;
    }
    if let Some(v) = body.passive_capture {
        if let Err(e) = store.set_setting("passive_capture", &serde_json::Value::Bool(v)).await {
            return internal(e);
        }
        let _ = store.audit("user", "settings.passive_capture", None, serde_json::json!({ "enabled": v })).await;
        // Withdrawing consent stops a running capture immediately.
        if !v && let Some(c) = &s.capture {
            c.stop().await;
        }
    }
    Json(settings_of(&s).await).into_response()
}

#[utoipa::path(post, path = "/api/v1/settings/asn-database/download", responses((status = 202, body = RunStarted), (status = 403, body = Problem)))]
pub async fn download_asn(State(s): State<AppState>) -> Response {
    let (Some(store), Some(infra)) = (&s.store, &s.infra) else { return db_unavailable() };
    if !store.external_lookups_enabled().await {
        return lookups_disabled();
    }
    match infra.download_asn().await {
        Ok(()) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "downloading" }))).into_response(),
        Err(InfraError::Running) => Problem::new(StatusCode::CONFLICT, "download-running", "A download is already running", None).into_response(),
        Err(InfraError::Other(e)) => internal(e),
    }
}

pub(crate) async fn network_or_latest(s: &AppState, q: &NetQuery) -> Result<Ulid, Response> {
    let store = s.store.as_ref().ok_or_else(db_unavailable)?;
    match q.network_id.as_deref().filter(|n| !n.is_empty()) {
        Some(n) => parse_ulid(n),
        None => match store.latest_network().await {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Err(Problem::new(StatusCode::NOT_FOUND, "not-found", "No network observed yet", None).into_response()),
            Err(e) => Err(internal(e)),
        },
    }
}

#[utoipa::path(post, path = "/api/v1/infrastructure/analyze", params(("network_id" = Option<String>, Query)),
    responses((status = 202, body = RunStarted), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn analyze(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let (Some(store), Some(infra)) = (&s.store, &s.infra) else { return db_unavailable() };
    if !store.external_lookups_enabled().await {
        return lookups_disabled();
    }
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match infra.analyze(net).await {
        Ok(run) => (StatusCode::ACCEPTED, Json(RunStarted { run_id: run.to_string(), status: "running".into() })).into_response(),
        Err(InfraError::Running) => {
            Problem::new(StatusCode::CONFLICT, "analysis-running", "An upstream analysis is already running", None).into_response()
        }
        Err(InfraError::Other(e)) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/infrastructure", params(("network_id" = Option<String>, Query)),
    responses((status = 200, body = UpstreamReport), (status = 404, body = Problem)))]
pub async fn report(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let store = s.store.as_ref().expect("checked");
    match store.latest_network_payload::<UpstreamReport>(net, upstream_kinds::UPSTREAM_REPORT).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No upstream analysis for this network yet", None).into_response(),
        Err(e) => internal(e),
    }
}
