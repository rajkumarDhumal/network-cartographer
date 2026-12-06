//! "Delete my data" (plan Phase 13, data and privacy).
//!
//! `DELETE /api/v1/data?network_id=<id>` removes everything recorded for one network; `DELETE /api/v1/data?all=true`
//! removes all collected data (settings, consents and synthetic lab experiments stay). See `nc_store::privacy` for
//! exactly what goes.
//!
//! Safety:
//! - The body must be `{"confirm":"DELETE"}` (exact, case-sensitive); anything else is `400 confirmation-required`.
//! - Exactly one scope: `network_id` or `all=true`; otherwise `400 bad-scope`.
//! - **Refuses, never auto-stops**: while passive capture, the presence monitor, an inference run or an enterprise run
//!   is active, or a session is still open on the affected data, the answer is `409 data-in-use` naming what to stop.
//!   Stopping work is a visible user action; a delete request silently ending a capture would be surprising, and
//!   background tasks would otherwise keep writing rows for the network being deleted.
//! - The store deletes in one transaction and writes a `privacy.delete_*` audit entry; an SSE `data.deleted` event
//!   tells open tabs to reload.
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nc_store::privacy::{DeleteError, DeletionReport};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;
use crate::{AppState, ServerEvent};

/// The exact confirmation word the body must carry.
pub const CONFIRM_WORD: &str = "DELETE";

#[derive(Debug, Default, Deserialize)]
pub struct DeleteQuery {
    pub network_id: Option<String>,
    /// `true` to delete data for every network.
    pub all: Option<String>,
}

/// Body of `DELETE /api/v1/data`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DeleteDataBody {
    /// Must be exactly `"DELETE"`.
    pub confirm: String,
}

/// What was deleted.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeleteDataResult {
    /// `network` or `all`.
    pub scope: String,
    pub network_id: Option<String>,
    pub networks: i64,
    pub sessions: i64,
    /// Exact for one network; an estimate for `all` (the evidence log is truncated, not counted).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Network(Ulid),
    All,
}

fn bad_request(code: &str, title: &str, detail: &str) -> Response {
    Problem::new(StatusCode::BAD_REQUEST, code, title, Some(detail.to_string())).into_response()
}

/// Validate the query and confirmation body without touching the database.
pub fn validate(q: &DeleteQuery, body: &[u8]) -> Result<Scope, Response> {
    let confirmed = serde_json::from_slice::<DeleteDataBody>(body).map(|b| b.confirm == CONFIRM_WORD).unwrap_or(false);
    if !confirmed {
        return Err(bad_request(
            "confirmation-required",
            "Deletion not confirmed",
            "Send the JSON body {\"confirm\":\"DELETE\"} to confirm. Deleted data cannot be recovered.",
        ));
    }
    let all = match q.all.as_deref().map(str::trim) {
        None | Some("") | Some("false") | Some("0") => false,
        Some("true") | Some("1") => true,
        Some(_) => return Err(bad_request("bad-scope", "Invalid scope", "all must be true or false")),
    };
    let network = q.network_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match (network, all) {
        (Some(_), true) => Err(bad_request("bad-scope", "Invalid scope", "Give either network_id or all=true, not both")),
        (None, false) => Err(bad_request("bad-scope", "Invalid scope", "Give network_id=<id> to delete one network, or all=true")),
        (None, true) => Ok(Scope::All),
        (Some(n), false) => parse_ulid(n).map(Scope::Network),
    }
}

/// Background work that writes evidence and must be stopped first (none of it is scoped to one network).
pub fn running_work(s: &AppState) -> Vec<&'static str> {
    let mut busy = vec![];
    if s.capture.as_ref().is_some_and(|c| c.status().running) {
        busy.push("passive capture");
    }
    if s.presence.as_ref().is_some_and(|p| {
        let st = p.status();
        st.radio_running || st.load_running
    }) {
        busy.push("presence monitor");
    }
    if s.inference.as_ref().is_some_and(|i| i.running().is_some()) {
        busy.push("inference run");
    }
    if s.enterprise.as_ref().is_some_and(|e| e.status().running) {
        busy.push("enterprise mapping run");
    }
    busy
}

fn in_use(what: &str) -> Response {
    Problem::new(StatusCode::CONFLICT, "data-in-use", "Stop running work before deleting data", Some(format!("Still running: {what}.")))
        .into_response()
}

fn to_result(scope: Scope, r: DeletionReport) -> DeleteDataResult {
    DeleteDataResult {
        scope: if scope == Scope::All { "all" } else { "network" }.into(),
        network_id: match scope {
            Scope::Network(n) => Some(n.to_string()),
            Scope::All => None,
        },
        networks: r.networks,
        sessions: r.sessions,
        observations: r.observations,
        devices: r.devices,
        identifiers: r.identifiers,
        identifier_links: r.identifier_links,
        identity_decisions: r.identity_decisions,
        findings: r.findings,
        authorizations: r.authorizations,
        graph_snapshots: r.graph_snapshots,
        analysis_runs: r.analysis_runs,
        audit_entries: r.audit_entries,
    }
}

#[utoipa::path(delete, path = "/api/v1/data",
    params(("network_id" = Option<String>, Query, description = "Delete the data of this network"),
           ("all" = Option<bool>, Query, description = "Delete the data of every network")),
    request_body = DeleteDataBody,
    responses((status = 200, body = DeleteDataResult), (status = 400, body = Problem), (status = 404, body = Problem),
              (status = 409, body = Problem), (status = 503, body = Problem)))]
pub async fn delete_data(State(s): State<AppState>, Query(q): Query<DeleteQuery>, body: Bytes) -> Response {
    let scope = match validate(&q, &body) {
        Ok(scope) => scope,
        Err(r) => return r,
    };
    let busy = running_work(&s);
    if !busy.is_empty() {
        return in_use(&busy.join(", "));
    }
    let Some(store) = &s.store else { return db_unavailable() };
    let res = match scope {
        Scope::Network(n) => store.delete_network_data(n).await,
        Scope::All => store.delete_all_data().await,
    };
    match res {
        Ok(r) => {
            let out = to_result(scope, r);
            tracing::info!(scope = %out.scope, networks = out.networks, sessions = out.sessions, "user data deleted");
            let _ =
                s.events.send(ServerEvent { name: "data.deleted", data: serde_json::json!({ "scope": out.scope, "network_id": out.network_id }) });
            Json(out).into_response()
        }
        Err(DeleteError::NotFound) => Problem::not_found().into_response(),
        Err(DeleteError::ActiveSession) => in_use("an active session (stop it on the Session page)"),
        Err(DeleteError::Store(e)) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, header};
    use chrono::Utc;
    use futures_util::future::BoxFuture;
    use nc_model::{Capabilities, CaptureStatus, Reconciliation, TrafficSummary};
    use tokio::sync::{RwLock, broadcast};
    use tower::ServiceExt;

    use super::*;
    use crate::router;
    use crate::traffic::{CaptureControl, CaptureCtlError};

    pub(super) fn state() -> AppState {
        AppState {
            token: Arc::from("secret-token"),
            allowed_origins: Arc::new(vec!["http://127.0.0.1:7878".into()]),
            started_at: Utc::now(),
            app_version: "test",
            store: None,
            sessions: None,
            discovery: None,
            infra: None,
            assess: None,
            capture: None,
            lab: None,
            presence: None,
            inference: None,
            history: None,
            enterprise: None,
            survey: None,
            lan: None,
            capabilities: Arc::new(RwLock::new(Capabilities::unknown("test"))),
            events: broadcast::channel(16).0,
        }
    }

    struct RunningCapture;
    impl CaptureControl for RunningCapture {
        fn status(&self) -> CaptureStatus {
            CaptureStatus {
                npcap_installed: true,
                npcap_version: None,
                consent: true,
                running: true,
                interface: None,
                started_at: None,
                packets: 0,
                bytes: 0,
                dropped: 0,
                windows_flushed: 0,
                window_s: 60,
                error: None,
            }
        }
        fn start(&self) -> BoxFuture<'_, Result<CaptureStatus, CaptureCtlError>> {
            Box::pin(async { Err(CaptureCtlError::Running) })
        }
        fn stop(&self) -> BoxFuture<'_, CaptureStatus> {
            Box::pin(async { self.status() })
        }
        fn summary(&self, _: Ulid, _: i64) -> BoxFuture<'_, Result<Option<TrafficSummary>, String>> {
            Box::pin(async { Ok(None) })
        }
        fn reconcile(&self, _: Ulid) -> BoxFuture<'_, Result<Reconciliation, String>> {
            Box::pin(async { Err("unused".into()) })
        }
    }

    async fn call(s: AppState, query: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/data{query}"))
            .header(header::HOST, "127.0.0.1:7878")
            .header(header::AUTHORIZATION, "Bearer secret-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = router(s).oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    const OK_BODY: &str = r#"{"confirm":"DELETE"}"#;
    const NET: &str = "01JEXAMPLE0000000000000000";

    #[tokio::test]
    async fn requires_the_token() {
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/data?all=true")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::from(OK_BODY))
            .unwrap();
        let res = router(state()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refuses_without_exact_confirmation() {
        for body in ["", "{}", r#"{"confirm":"delete"}"#, r#"{"confirm":"yes"}"#, r#"{"confirm":" DELETE"}"#, r#"{"confirm":true}"#, "DELETE"] {
            let (status, v) = call(state(), "?all=true", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "body {body:?}");
            assert_eq!(v["code"], "confirmation-required", "body {body:?}");
        }
    }

    #[tokio::test]
    async fn requires_exactly_one_scope() {
        for q in ["", "?all=false", "?network_id=", "?all=maybe", &format!("?network_id={NET}&all=true")] {
            let (status, v) = call(state(), q, OK_BODY).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "query {q:?}");
            assert_eq!(v["code"], "bad-scope", "query {q:?}");
        }
        let (status, v) = call(state(), "?network_id=not-a-ulid", OK_BODY).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(v["code"], "bad-id");
    }

    #[tokio::test]
    async fn valid_request_without_database_is_503() {
        for q in ["?all=true".to_string(), format!("?network_id={NET}")] {
            let (status, v) = call(state(), &q, OK_BODY).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(v["code"], "db-unavailable");
        }
    }

    #[tokio::test]
    async fn refuses_while_capture_runs() {
        let mut s = state();
        s.capture = Some(Arc::new(RunningCapture));
        let (status, v) = call(s, "?all=true", OK_BODY).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(v["code"], "data-in-use");
        assert!(v["detail"].as_str().unwrap().contains("passive capture"));
    }

    #[test]
    fn validate_parses_scopes() {
        let q = DeleteQuery { network_id: Some(NET.into()), all: None };
        assert_eq!(validate(&q, OK_BODY.as_bytes()).unwrap(), Scope::Network(NET.parse().unwrap()));
        let q = DeleteQuery { network_id: None, all: Some("true".into()) };
        assert_eq!(validate(&q, OK_BODY.as_bytes()).unwrap(), Scope::All);
    }

    #[tokio::test]
    async fn openapi_lists_the_delete_route() {
        let req = Request::builder().uri("/api/v1/openapi.json").header(header::HOST, "127.0.0.1:7878").body(Body::empty()).unwrap();
        let res = router(state()).oneshot(req).await.unwrap();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["paths"]["/api/v1/data"]["delete"].is_object());
        assert!(v["components"]["schemas"]["DeleteDataBody"].is_object());
        assert!(v["components"]["schemas"]["DeleteDataResult"].is_object());
    }

    /// Temporary-database tests. Ignored by default: they need the local PostgreSQL configured in
    /// `config/nc.local.toml` (`[postgres]` host/port/superuser/superuser_password). Each test creates its own
    /// `network_cartographer_migtest_<random>` database, runs every migration from zero with the app's migrator, and
    /// drops the database afterwards (also when the test fails). The real databases are never opened.
    ///
    /// Run: `scripts/db/migrations_from_scratch.ps1`, or
    /// `cargo test -p nc-api privacy::tests::db -- --ignored --test-threads=1`.
    mod db {
        use std::collections::HashMap;
        use std::path::PathBuf;

        use nc_model::{Method, ObservationEnvelope, PrivacyClass, ProbeMethod, Source, Tier};
        use nc_store::sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use nc_store::{DbConfig, Store, to_uuid};

        use super::*;

        const PREFIX: &str = "network_cartographer_migtest_";

        fn root() -> PathBuf {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
        }

        /// Minimal reader for the `[postgres]` table of `config/nc.local.toml` (keeps `toml` out of the deps).
        /// Values are never printed.
        fn unquote(v: &str) -> String {
            let v = v.trim();
            if let Some(rest) = v.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = rest.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                out.push(match n {
                                    'n' => '\n',
                                    't' => '\t',
                                    other => other,
                                });
                            }
                        }
                        '"' => break,
                        c => out.push(c),
                    }
                }
                out
            } else if let Some(rest) = v.strip_prefix('\'') {
                rest.split('\'').next().unwrap_or_default().to_string()
            } else {
                v.split('#').next().unwrap_or_default().trim().to_string()
            }
        }

        fn base_config() -> DbConfig {
            let path = root().join("config").join("nc.local.toml");
            let text = std::fs::read_to_string(&path).expect("config/nc.local.toml is required for the temporary-database tests");
            let mut section = String::new();
            let mut kv: HashMap<String, String> = HashMap::new();
            for line in text.trim_start_matches('\u{feff}').lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if l.starts_with('[') {
                    section = l.trim_matches(|c| c == '[' || c == ']').trim().to_string();
                    continue;
                }
                if section == "postgres"
                    && let Some((k, v)) = l.split_once('=')
                {
                    kv.insert(k.trim().to_string(), unquote(v));
                }
            }
            DbConfig {
                host: kv.get("host").cloned().unwrap_or_else(|| "127.0.0.1".into()),
                port: kv.get("port").and_then(|p| p.parse().ok()).unwrap_or(5432),
                user: kv.get("superuser").cloned().unwrap_or_else(|| "postgres".into()),
                password: kv.get("superuser_password").cloned().expect("[postgres] superuser_password missing"),
                database: String::new(),
            }
        }

        /// Create a fresh database, migrate it with the app's migrator, run `body`, then drop the database.
        async fn with_temp_db<F, Fut>(body: F)
        where
            F: FnOnce(Store) -> Fut,
            Fut: std::future::Future<Output = ()> + Send + 'static,
        {
            let base = base_config();
            let name = format!("{PREFIX}{}", Ulid::generate().to_string().to_lowercase());
            assert!(!["network_cartographer", "network_cartographer_lab", "postgres"].contains(&name.as_str()));
            let cfg = DbConfig { database: name.clone(), ..base.clone() };
            Store::ensure_database(&cfg).await.expect("create temporary database");
            let store = Store::connect(&cfg).await.expect("connect to temporary database");
            let outcome = match store.migrate().await {
                Ok(()) => tokio::spawn(body(store.clone())).await,
                Err(e) => {
                    store.pool().close().await;
                    drop_db(&base, &name).await;
                    panic!("migrations failed on an empty database: {e}");
                }
            };
            store.pool().close().await;
            drop_db(&base, &name).await;
            if let Err(e) = outcome {
                std::panic::resume_unwind(e.into_panic());
            }
        }

        async fn drop_db(base: &DbConfig, name: &str) {
            assert!(name.starts_with(PREFIX), "refusing to drop {name}");
            let admin = PgConnectOptions::new().host(&base.host).port(base.port).username(&base.user).password(&base.password).database("postgres");
            let pool = PgPoolOptions::new().max_connections(1).connect_with(admin).await.expect("connect to maintenance db");
            let sql = format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
            nc_store::sqlx::query(nc_store::sqlx::AssertSqlSafe(sql)).execute(&pool).await.expect("drop temporary database");
            pool.close().await;
        }

        async fn n(store: &Store, sql: &'static str) -> i64 {
            nc_store::sqlx::query_scalar(sql).fetch_one(store.pool()).await.unwrap()
        }

        async fn n_net(store: &Store, sql: &'static str, net: Ulid) -> i64 {
            nc_store::sqlx::query_scalar(sql).bind(to_uuid(net)).fetch_one(store.pool()).await.unwrap()
        }

        fn obs(observer: Ulid, session: Ulid, kind: &str, payload: serde_json::Value, at: Option<chrono::DateTime<Utc>>) -> ObservationEnvelope {
            let mut e = ObservationEnvelope::new(
                observer,
                session,
                Source { collector: "test".into(), collector_version: "0".into(), platform: "test".into() },
                Method::Api,
                kind,
                payload,
                PrivacyClass::ThirdPartyIdentifier,
            );
            if let Some(at) = at {
                e.observed_at = at;
            }
            e
        }

        /// One network with every kind of row the delete must remove. Returns the network id.
        async fn seed(store: &Store, observer: Ulid, label: &str, mac: &str) -> Ulid {
            let net = store.upsert_network(&serde_json::json!({ "test_label": label }), Some(label)).await.unwrap();
            let session = store.create_session(observer, Some(net), Tier::Observe).await.unwrap();
            let sid: Ulid = session.id.parse().unwrap();
            let old = chrono::DateTime::parse_from_rfc3339("2020-01-15T00:00:00Z").unwrap().with_timezone(&Utc);
            store
                .insert_observations(&[
                    obs(observer, sid, "neighbor_entry", serde_json::json!({ "ip": "192.168.1.10", "mac": mac }), None),
                    // Lands in obs.observation_default (no 2020 partition): deletes must reach every partition.
                    obs(observer, sid, "neighbor_entry", serde_json::json!({ "ip": "192.168.1.11" }), Some(old)),
                ])
                .await
                .unwrap();
            let dev = store.resolve_sighting(net, "192.168.1.10", Some(mac), ProbeMethod::Arp, None, Utc::now()).await.unwrap().device_id;
            store.grant_authorization(net, Tier::Discover, &["192.168.1.0/24".into()], 20, "my own network", None).await.unwrap();
            let p = store.pool();
            nc_store::sqlx::query(
                "INSERT INTO core.finding (id, network_id, key, category, severity, device_id, payload, first_seen, last_seen) \
                 VALUES ($1, $2, 'test', 'security', 'low', $3, '{}', now(), now())",
            )
            .bind(to_uuid(Ulid::generate()))
            .bind(to_uuid(net))
            .bind(to_uuid(dev))
            .execute(p)
            .await
            .unwrap();
            nc_store::sqlx::query("INSERT INTO core.identity_decision (id, action, device_ids) VALUES ($1, 'label', ARRAY[$2]::uuid[])")
                .bind(to_uuid(Ulid::generate()))
                .bind(to_uuid(dev))
                .execute(p)
                .await
                .unwrap();
            let alg = store.algorithm_version("privacy-test", "1").await.unwrap();
            let (run, snap) = (to_uuid(Ulid::generate()), to_uuid(Ulid::generate()));
            let (ev, _) = store.latest_observation(sid, "neighbor_entry").await.unwrap().unwrap();
            nc_store::sqlx::query("INSERT INTO derived.analysis_run (id, kind, algorithm_version_id, params_hash, input_spec) VALUES ($1, 'graph_build', $2, 'x', '{}')")
                .bind(run)
                .bind(alg)
                .execute(p)
                .await
                .unwrap();
            nc_store::sqlx::query(
                "INSERT INTO derived.graph_snapshot (id, run_id, network_id, projection, node_count, edge_count) VALUES ($1, $2, $3, 'l2', 1, 1)",
            )
            .bind(snap)
            .bind(run)
            .bind(to_uuid(net))
            .execute(p)
            .await
            .unwrap();
            nc_store::sqlx::query("INSERT INTO derived.graph_node (snapshot_id, node_key, kind, label, epistemic, confidence) VALUES ($1, 'n', 'device', 'd', 'observed', 1)")
                .bind(snap)
                .execute(p)
                .await
                .unwrap();
            nc_store::sqlx::query(
                "INSERT INTO derived.graph_edge (snapshot_id, edge_key, src_key, dst_key, kind, directed, epistemic, confidence, method) \
                 VALUES ($1, 'e', 'n', 'n', 'l2', false, 'observed', 1, 'test')",
            )
            .bind(snap)
            .execute(p)
            .await
            .unwrap();
            nc_store::sqlx::query("INSERT INTO derived.edge_evidence (snapshot_id, edge_key, observation_id, observed_at) VALUES ($1, 'e', $2, $3)")
                .bind(snap)
                .bind(ev.id)
                .bind(ev.at)
                .execute(p)
                .await
                .unwrap();
            store.end_session(sid, "test").await.unwrap();
            net
        }

        /// Rows attributable to one network, per table.
        async fn footprint(store: &Store, net: Ulid) -> Vec<(&'static str, i64)> {
            vec![
                ("observations", store.network_observation_count(net).await.unwrap()),
                ("networks", n_net(store, "SELECT count(*) FROM core.network WHERE id = $1", net).await),
                ("sessions", n_net(store, "SELECT count(*) FROM core.session WHERE network_id = $1", net).await),
                ("devices", n_net(store, "SELECT count(*) FROM core.device WHERE network_id = $1", net).await),
                ("identifiers", n_net(store, "SELECT count(*) FROM core.identifier WHERE network_id = $1", net).await),
                (
                    "links",
                    n_net(
                        store,
                        "SELECT count(*) FROM core.device_identifier_link l JOIN core.device d ON d.id = l.device_id WHERE d.network_id = $1",
                        net,
                    )
                    .await,
                ),
                (
                    "decisions",
                    n_net(
                        store,
                        "SELECT count(*) FROM core.identity_decision WHERE device_ids && ARRAY(SELECT id FROM core.device WHERE network_id = $1)",
                        net,
                    )
                    .await,
                ),
                ("findings", n_net(store, "SELECT count(*) FROM core.finding WHERE network_id = $1", net).await),
                ("authorizations", n_net(store, "SELECT count(*) FROM core.authorization WHERE network_id = $1", net).await),
                ("snapshots", n_net(store, "SELECT count(*) FROM derived.graph_snapshot WHERE network_id = $1", net).await),
                (
                    "edges",
                    n_net(
                        store,
                        "SELECT count(*) FROM derived.graph_edge e JOIN derived.graph_snapshot s ON s.id = e.snapshot_id WHERE s.network_id = $1",
                        net,
                    )
                    .await,
                ),
                (
                    "evidence",
                    n_net(
                        store,
                        "SELECT count(*) FROM derived.edge_evidence e JOIN derived.graph_snapshot s ON s.id = e.snapshot_id WHERE s.network_id = $1",
                        net,
                    )
                    .await,
                ),
            ]
        }

        #[tokio::test]
        #[ignore = "needs the local PostgreSQL from config/nc.local.toml; run scripts/db/migrations_from_scratch.ps1"]
        async fn migrations_run_from_scratch() {
            with_temp_db(|store| async move {
                // Every migration file is recorded as applied, and a second run is a no-op.
                let files = std::fs::read_dir(root().join("migrations"))
                    .unwrap()
                    .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "sql"))
                    .count() as i64;
                assert_eq!(n(&store, "SELECT count(*) FROM _sqlx_migrations WHERE success").await, files);
                store.migrate().await.expect("re-running migrations is idempotent");
                store.ensure_observation_partitions(2).await.unwrap();
                store.ensure_observation_partitions(2).await.unwrap();

                // Smoke test: observer, network, session, observation round trip, device listing, defaults.
                let observer = Ulid::generate();
                store.upsert_observer(observer, "windows", Some("11"), Some("test-host"), "test").await.unwrap();
                let net = store.upsert_network(&serde_json::json!({ "gateway": "test" }), Some("smoke")).await.unwrap();
                let session = store.create_session(observer, Some(net), Tier::Observe).await.unwrap();
                let sid: Ulid = session.id.parse().unwrap();
                let e = obs(observer, sid, "neighbor_entry", serde_json::json!({ "ip": "192.168.1.10" }), None);
                assert_eq!(store.insert_observations(&[e.clone(), e]).await.unwrap(), 1, "ingest is idempotent");
                let got: Vec<(chrono::DateTime<Utc>, serde_json::Value)> = store.payloads(sid, "neighbor_entry", 10).await.unwrap();
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].1["ip"], "192.168.1.10");
                store.resolve_sighting(net, "192.168.1.10", Some("aa:bb:cc:00:00:01"), ProbeMethod::Arp, None, Utc::now()).await.unwrap();
                let devices = store.list_devices(Some(net), None).await.unwrap();
                assert_eq!(devices.len(), 1);
                assert_eq!(store.list_networks().await.unwrap().len(), 1);
                assert_eq!(store.get_setting("external_lookups").await.unwrap(), Some(serde_json::json!(false)));
                assert!(store.current_session(observer).await.unwrap().is_some());
                store.end_session(sid, "test").await.unwrap();
                assert!(store.current_session(observer).await.unwrap().is_none());
                // Observations are append-only.
                assert!(nc_store::sqlx::query("UPDATE obs.observation SET kind = 'x'").execute(store.pool()).await.is_err());
            })
            .await;
        }

        #[tokio::test]
        #[ignore = "needs the local PostgreSQL from config/nc.local.toml; run scripts/db/migrations_from_scratch.ps1"]
        async fn delete_my_data_removes_one_network_and_keeps_others() {
            with_temp_db(|store| async move {
                store.ensure_observation_partitions(1).await.unwrap();
                let observer = Ulid::generate();
                store.upsert_observer(observer, "windows", None, None, "test").await.unwrap();
                store.set_setting("external_lookups", &serde_json::json!(true)).await.unwrap();
                let a = seed(&store, observer, "A", "aa:bb:cc:00:00:01").await;
                let b = seed(&store, observer, "B", "aa:bb:cc:00:00:02").await;
                let before_b = footprint(&store, b).await;
                for (what, count) in footprint(&store, a).await {
                    assert!(count > 0, "seed created no {what}");
                }

                // Refused while a session is open on A (and for delete-all).
                let open = store.create_session(observer, Some(a), Tier::Observe).await.unwrap();
                assert!(matches!(store.delete_network_data(a).await, Err(DeleteError::ActiveSession)));
                assert!(matches!(store.delete_all_data().await, Err(DeleteError::ActiveSession)));
                assert!(store.network_exists(a).await.unwrap(), "a refused delete changes nothing");
                store.end_session(open.id.parse().unwrap(), "test").await.unwrap();

                let r = store.delete_network_data(a).await.unwrap();
                assert_eq!((r.networks, r.sessions, r.observations), (1, 2, 2));
                assert_eq!((r.devices, r.findings, r.authorizations, r.graph_snapshots, r.analysis_runs, r.identity_decisions), (1, 1, 1, 1, 1, 1));
                assert!(r.identifiers >= 2 && r.identifier_links >= 2);
                for (what, count) in footprint(&store, a).await {
                    assert_eq!(count, 0, "{what} left for the deleted network");
                }
                assert_eq!(footprint(&store, b).await, before_b, "the other network is untouched");
                assert!(matches!(store.delete_network_data(a).await, Err(DeleteError::NotFound)));
                assert_eq!(n(&store, "SELECT count(*) FROM ops.audit_log WHERE action = 'privacy.delete_network'").await, 1);

                // Through the API, with confirmation.
                let mut s = state();
                s.store = Some(store.clone());
                let (status, v) = call(s.clone(), &format!("?network_id={b}"), r#"{"confirm":"nope"}"#).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
                assert!(store.network_exists(b).await.unwrap());
                let (status, v) = call(s.clone(), &format!("?network_id={b}"), OK_BODY).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                assert_eq!(v["scope"], "network");
                assert_eq!(v["devices"], 1);
                assert!(!store.network_exists(b).await.unwrap());
                let (status, v) = call(s.clone(), &format!("?network_id={b}"), OK_BODY).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{v}");

                // Delete everything: data goes, settings / observer / partitions stay, ingest still works.
                let c = seed(&store, observer, "C", "aa:bb:cc:00:00:03").await;
                // A network-less session's observations are only reachable by delete-all.
                let orphan = store.create_session(observer, None, Tier::Observe).await.unwrap();
                let oid: Ulid = orphan.id.parse().unwrap();
                store.insert_observations(&[obs(observer, oid, "interface_snapshot", serde_json::json!({}), None)]).await.unwrap();
                store.end_session(oid, "test").await.unwrap();
                let partitions = n(&store, "SELECT count(*) FROM pg_inherits WHERE inhparent = 'obs.observation'::regclass").await;
                let (status, v) = call(s.clone(), "?all=true", OK_BODY).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                assert_eq!(v["scope"], "all");
                assert!(!store.network_exists(c).await.unwrap());
                for t in [
                    "obs.observation",
                    "core.network",
                    "core.session",
                    "core.device",
                    "core.identifier",
                    "core.device_identifier_link",
                    "core.identity_decision",
                    "core.finding",
                    "core.authorization",
                    "derived.graph_snapshot",
                    "derived.graph_node",
                    "derived.graph_edge",
                    "derived.edge_evidence",
                    "derived.analysis_run",
                ] {
                    let sql = format!("SELECT count(*) FROM {t}");
                    let left: i64 = nc_store::sqlx::query_scalar(nc_store::sqlx::AssertSqlSafe(sql)).fetch_one(store.pool()).await.unwrap();
                    assert_eq!(left, 0, "{t} not emptied");
                }
                assert_eq!(n(&store, "SELECT count(*) FROM ops.audit_log").await, 1, "only the delete-all record remains");
                assert_eq!(store.get_setting("external_lookups").await.unwrap(), Some(serde_json::json!(true)), "settings kept");
                assert_eq!(n(&store, "SELECT count(*) FROM core.observer").await, 1, "observer kept");
                assert_eq!(n(&store, "SELECT count(*) FROM pg_inherits WHERE inhparent = 'obs.observation'::regclass").await, partitions);
                let again = seed(&store, observer, "D", "aa:bb:cc:00:00:04").await;
                assert_eq!(store.network_observation_count(again).await.unwrap(), 2, "ingest works after delete-all");
            })
            .await;
        }
    }
}
