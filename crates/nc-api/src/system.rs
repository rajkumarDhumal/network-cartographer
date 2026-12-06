use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use nc_model::Capabilities;
use serde::Serialize;
use utoipa::ToSchema;

use crate::AppState;

#[derive(Debug, Serialize, ToSchema)]
pub struct DbStatus {
    pub connected: bool,
    pub server_version: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SystemStatus {
    pub app_version: String,
    pub started_at: DateTime<Utc>,
    pub uptime_s: i64,
    pub db: DbStatus,
}

#[utoipa::path(get, path = "/api/v1/system/status", responses((status = 200, body = SystemStatus), (status = 401, body = crate::problem::Problem)))]
pub async fn status(State(s): State<AppState>) -> Json<SystemStatus> {
    let db = match &s.store {
        Some(store) => match store.server_version().await {
            Ok(v) => DbStatus { connected: true, server_version: Some(v) },
            Err(_) => DbStatus { connected: false, server_version: None },
        },
        None => DbStatus { connected: false, server_version: None },
    };
    Json(SystemStatus { app_version: s.app_version.to_string(), started_at: s.started_at, uptime_s: (Utc::now() - s.started_at).num_seconds(), db })
}

#[utoipa::path(get, path = "/api/v1/system/capabilities", responses((status = 200, body = Capabilities), (status = 401, body = crate::problem::Problem)))]
pub async fn capabilities(State(s): State<AppState>) -> Json<Capabilities> {
    Json(s.capabilities.read().await.clone())
}
