//! `nc-server`: one local process serving the API and the built UI on 127.0.0.1 (plan Â§5).

mod assess;
mod capture;
mod config;
mod discovery;
mod enterprise;
mod history;
mod inference;
mod infra;
mod lab;
mod lan;
mod netwatch;
mod presence;
mod retention;
mod sessions;
mod supervisor;
mod survey;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use chrono::Utc;
use nc_api::{AppState, ServerEvent};
use nc_model::Capabilities;
use nc_store::Store;
use tokio::sync::{RwLock, broadcast};
use tower_http::services::ServeDir;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .init();

    let root = config::project_root();
    let cfg = config::load(&root)?;
    let token = config::load_or_create_token(&root)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], cfg.port));

    let store = connect_store(&cfg).await;

    let initial = tokio::task::spawn_blocking(nc_observe::probe_capabilities).await?;
    let capabilities = Arc::new(RwLock::new(initial));
    let (events, _) = broadcast::channel::<ServerEvent>(256);

    let mut discovery_ctl: Option<Arc<dyn nc_api::DiscoveryControl>> = None;
    let mut infra_ctl: Option<Arc<dyn nc_api::infra::InfraControl>> = None;
    let mut assess_ctl: Option<Arc<dyn nc_api::assess::AssessControl>> = None;
    let mut capture_ctl: Option<Arc<dyn nc_api::traffic::CaptureControl>> = None;
    let mut lab_ctl: Option<Arc<dyn nc_api::lab::LabControl>> = None;
    let mut presence_ctl: Option<Arc<dyn nc_api::presence::PresenceControl>> = None;
    let mut inference_ctl: Option<Arc<dyn nc_api::inference::InferenceControl>> = None;
    let mut history_ctl: Option<Arc<dyn nc_api::history::HistoryControl>> = None;
    let mut enterprise_ctl: Option<Arc<dyn nc_api::enterprise::EnterpriseControl>> = None;
    let mut survey_ctl: Option<Arc<dyn nc_api::survey::SurveyControl>> = None;
    let mut lan_ctl: Option<Arc<dyn nc_api::lan::LanControl>> = None;
    let session_ctl: Option<Arc<dyn nc_api::SessionControl>> = match &store {
        Some(s) => {
            let observer = config::load_or_create_observer_id(&root)?;
            let hostname = std::env::var("COMPUTERNAME").ok();
            s.upsert_observer(observer, std::env::consts::OS, None, hostname.as_deref(), env!("CARGO_PKG_VERSION")).await?;
            let closed = s.close_dangling_sessions(observer).await?;
            if closed > 0 {
                info!(closed, "closed sessions left open by a previous run");
            }
            discovery_ctl = Some(discovery::DiscoveryEngine::new(s.clone(), observer, events.clone()));
            let analyzer = infra::Analyzer::new(s.clone(), observer, events.clone(), root.join("data"));
            let capture_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
            infra_ctl = Some(analyzer.clone());
            assess_ctl = Some(assess::Assessor::new(s.clone(), observer, events.clone(), root.join("data"), capture_active.clone()));
            // Network and sleep watcher: monitors follow the owner's intent across restarts and network changes.
            let net = netwatch::spawn(Some(s.clone()));
            let cm = capture::CaptureManager::new(s.clone(), observer, events.clone(), analyzer, capture_active, net.clone());
            tokio::spawn(supervisor::supervise(cm.clone(), s.clone(), net.clone()));
            capture_ctl = Some(cm);
            tokio::spawn(retention::run_loop(s.clone(), cfg.retention_months));
            tokio::spawn(capture::housekeeping(s.clone(), cfg.retention_months));
            let pm = presence::PresenceManager::new(s.clone(), observer, events.clone(), net.clone());
            tokio::spawn(supervisor::supervise(pm.clone(), s.clone(), net.clone()));
            presence_ctl = Some(pm);
            tokio::spawn(presence::housekeeping(s.clone()));
            inference_ctl = Some(inference::InferenceManager::new(s.clone(), observer, events.clone()));
            let hm = history::HistoryManager::new(s.clone(), observer, events.clone());
            tokio::spawn(history::run_loop(hm.clone()));
            history_ctl = Some(hm);
            enterprise_ctl = Some(enterprise::EnterpriseManager::new(s.clone(), observer, events.clone()));
            survey_ctl = Some(survey::SurveyManager::new(s.clone(), observer, token.clone()));
            let lm = lan::LanManager::new(s.clone(), events.clone());
            tokio::spawn(lan::run_loop(lm.clone()));
            lan_ctl = Some(lm);
            if let Ok(n) = s.fail_dangling_experiments().await
                && n > 0
            {
                info!(n, "marked lab experiments interrupted by a previous run as failed");
            }
            if let Some(db) = &cfg.db {
                lab_ctl = Some(lab::LabRunner::new(s.clone(), events.clone(), db));
            }
            Some(sessions::SessionManager::new(s.clone(), observer, events.clone()))
        }
        None => None,
    };

    let state = AppState {
        token: Arc::from(token.as_str()),
        allowed_origins: Arc::new(vec![
            format!("http://127.0.0.1:{}", cfg.port),
            format!("http://localhost:{}", cfg.port),
            "http://127.0.0.1:5173".into(), // Vite dev server
            "http://localhost:5173".into(),
        ]),
        started_at: Utc::now(),
        app_version: env!("CARGO_PKG_VERSION"),
        store,
        sessions: session_ctl,
        discovery: discovery_ctl,
        infra: infra_ctl,
        assess: assess_ctl,
        capture: capture_ctl,
        lab: lab_ctl,
        presence: presence_ctl,
        inference: inference_ctl,
        history: history_ctl,
        enterprise: enterprise_ctl,
        survey: survey_ctl,
        lan: lan_ctl,
        capabilities: capabilities.clone(),
        events: events.clone(),
    };

    tokio::spawn(refresh_capabilities(capabilities, events));

    let web_dist = root.join("web").join("dist");
    // The static page carries the API token, so it gets the same loopback-Host check as the API (DNS rebinding).
    let ui = static_ui(&web_dist, token.clone()).layer(axum::middleware::from_fn(nc_api::security::loopback_host_guard));
    let app = nc_api::router(state).merge(ui);

    let listener = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))?;
    info!("Network Cartographer listening on http://{addr}");
    if !web_dist.join("index.html").exists() {
        warn!("UI not built ({}): run `npm run build` in web/ or use the Vite dev server", web_dist.display());
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutting down");
        })
        .await?;
    Ok(())
}

async fn connect_store(cfg: &config::Config) -> Option<Store> {
    let Some(db) = cfg.db.clone() else {
        warn!("no [postgres] section in config/nc.local.toml — running without a database");
        return None;
    };
    let result = async {
        Store::ensure_database(&db).await?;
        let store = Store::connect(&db).await?;
        store.migrate().await?;
        store.ensure_observation_partitions(2).await?;
        Ok::<_, nc_store::StoreError>(store)
    }
    .await;
    match result {
        Ok(s) => {
            info!(version = %s.server_version().await.unwrap_or_default(), "database ready (migrations applied)");
            Some(s)
        }
        Err(e) => {
            warn!("database unavailable, continuing without it: {e}");
            None
        }
    }
}

/// Re-probe capabilities periodically; publish `capability.changed` when they differ.
async fn refresh_capabilities(caps: Arc<RwLock<Capabilities>>, events: broadcast::Sender<ServerEvent>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.tick().await;
    loop {
        tick.tick().await;
        let Ok(new) = tokio::task::spawn_blocking(nc_observe::probe_capabilities).await else { continue };
        let changed = *caps.read().await != new;
        if changed {
            info!("capabilities changed");
            *caps.write().await = new.clone();
            let _ = events.send(ServerEvent { name: "capability.changed", data: serde_json::to_value(&new).unwrap_or_default() });
        }
    }
}

#[derive(Clone)]
struct UiState {
    index: Arc<Option<String>>,
}

/// Serve the built SPA; index.html gets the API token injected as a meta tag.
fn static_ui(dist: &Path, token: String) -> Router {
    let index = std::fs::read_to_string(dist.join("index.html"))
        .ok()
        .map(|html| html.replacen("</head>", &format!("<meta name=\"nc-token\" content=\"{token}\"></head>"), 1));
    let ui = UiState { index: Arc::new(index) };
    let assets = ServeDir::new(dist.to_path_buf());
    Router::new()
        .route("/", axum::routing::get(spa_index))
        .route("/index.html", axum::routing::get(spa_index))
        // `.fallback` (not `not_found_service`) so client-side routes like /infrastructure return 200.
        .fallback_service(assets.fallback(axum::routing::get(spa_index).with_state(ui.clone())))
        .with_state(ui)
}

async fn spa_index(State(ui): State<UiState>) -> Response {
    match ui.index.as_ref() {
        Some(html) => ([(header::CACHE_CONTROL, "no-store")], Html(html.clone())).into_response(),
        None => (StatusCode::SERVICE_UNAVAILABLE, "UI not built: run `npm run build` in web/").into_response(),
    }
}

#[allow(dead_code)]
fn _assert_paths(_: PathBuf) {}
