//! Plan §15 performance probes for Network Cartographer.
//!
//! Commands (run from the repo root; release build recommended):
//!   graph [N...]            build + metrics + JSON for N-device maps; betweenness at 5,000 nodes / 20,000 edges
//!   ingest                  insert rate into the scratch DB (batches of 1, 100, 1000)
//!   seed90                  fill the scratch DB with 90 days of home-like history (payload templates from the live DB)
//!   queries                 p50/p95 of the store queries the API uses, against the scratch DB
//!   graphdb [N]             save_graph + load_latest_graph at N devices, scratch DB
//!   retention-dry-run [live|scratch]   what retention would remove now (never deletes)
//!   retention-apply-scratch apply retention on the scratch DB and time it
//!   drop-scratch            drop the scratch database
//!
//! The scratch database is `nc_perf_scratch` on the same server as the live DB; the live DB is only read.
//! Credentials come from config/nc.local.toml and are never printed.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use chrono::{Datelike, NaiveDate, Utc};
use nc_engine::graph_build::{BuildInput, add_metrics, build};
use nc_model::{DeviceSummary, InterfaceSnapshot, Method, ObsRef, ObservationEnvelope, PrivacyClass, Source};
use nc_store::settings::RetentionPolicy;
use nc_store::{DbConfig, Store, sqlx};
use ulid::Ulid;

const SCRATCH_DB: &str = "nc_perf_scratch";

fn root() -> PathBuf {
    let mut dir = std::env::current_dir().expect("cwd");
    loop {
        if dir.join("Cargo.toml").exists() && dir.join("crates").is_dir() {
            return dir;
        }
        if !dir.pop() {
            panic!("run from inside the repository");
        }
    }
}

struct Cfg {
    db: DbConfig,
    retention_months: u32,
}

fn config() -> anyhow::Result<Cfg> {
    let text = std::fs::read_to_string(root().join("config").join("nc.local.toml")).context("reading config/nc.local.toml")?;
    let v: toml::Value = toml::from_str(text.trim_start_matches('\u{feff}'))?;
    let pg = v.get("postgres").context("no [postgres] section")?;
    let s = |k: &str, d: &str| pg.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string();
    let db = DbConfig {
        host: s("host", "127.0.0.1"),
        port: pg.get("port").and_then(|x| x.as_integer()).unwrap_or(5432) as u16,
        user: s("superuser", "postgres"),
        password: pg.get("superuser_password").and_then(|x| x.as_str()).context("no password")?.to_string(),
        database: s("database", "network_cartographer"),
    };
    let retention_months = v.get("retention").and_then(|r| r.get("months")).and_then(|m| m.as_integer()).unwrap_or(12).max(1) as u32;
    Ok(Cfg { db, retention_months })
}

async fn live() -> anyhow::Result<Store> {
    Ok(Store::connect(&config()?.db).await?)
}

async fn scratch() -> anyhow::Result<Store> {
    let mut db = config()?.db;
    if !(db.host == "127.0.0.1" || db.host == "localhost") {
        bail!("scratch DB only on a local server");
    }
    db.database = SCRATCH_DB.into();
    Store::ensure_database(&db).await?;
    let s = Store::connect(&db).await?;
    s.migrate().await?;
    s.ensure_observation_partitions(2).await?;
    Ok(s)
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((p * v.len() as f64).ceil() as usize).saturating_sub(1).min(v.len() - 1);
    v[i]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

// ---------------------------------------------------------------- graph

fn snapshot() -> InterfaceSnapshot {
    serde_json::from_value(serde_json::json!({
        "observed_at": Utc::now(), "interface": "Wi-Fi", "description": "x", "if_type": 71, "mac": null, "mac_randomized": false,
        "ipv4": ["10.0.0.2/16"], "ipv6": [], "gateways": ["10.0.0.1"], "dns": ["10.0.0.1"], "category": "private",
        "wlan": {"ssid": "home", "bssid": "20:0c:86:00:00:00", "rssi_dbm": -45, "signal_quality": null, "channel": 36,
                 "rx_rate_kbps": null, "tx_rate_kbps": null, "phy": null, "bss_load": null}
    }))
    .expect("snapshot json")
}

fn devices(n: usize) -> Vec<DeviceSummary> {
    (0..n)
        .map(|i| {
            let ip = format!("10.0.{}.{}", (i + 2) / 250, (i + 2) % 250 + 1);
            serde_json::from_value(serde_json::json!({
                "id": Ulid::generate().to_string(), "network_id": "n", "label": null, "display_name": ip, "current_ip": ip,
                "mac": format!("02:00:00:{:02x}:{:02x}:{:02x}", (i >> 16) & 255, (i >> 8) & 255, i & 255), "mac_randomized": true,
                "vendor": null, "names": [format!("host-{i}.local")], "services": ["_http._tcp"], "first_seen": Utc::now(), "last_seen": Utc::now(),
                "seen_by": [], "status": "active", "fingerprint": null
            }))
            .expect("device json")
        })
        .collect()
}

fn input(n: usize) -> BuildInput {
    let devs = devices(n);
    let probe_evidence = devs
        .iter()
        .filter_map(|d| d.current_ip.clone())
        .map(|ip| (ip, (0..3).map(|k| ObsRef { id: k, at: Utc::now() }).collect()))
        .collect::<BTreeMap<_, _>>();
    BuildInput { network_id: Ulid::generate().to_string(), snapshot: Some((ObsRef { id: 1, at: Utc::now() }, snapshot())), devices: devs, probe_evidence, trace: None }
}

/// Deterministic pseudo-random simple graph with n nodes and m edges.
fn random_graph(n: usize, m: usize, mut seed: u64) -> nc_graph::Graph {
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut set = std::collections::HashSet::new();
    // spanning chain first so the graph is connected
    for i in 1..n {
        set.insert((i - 1, i));
    }
    while set.len() < m {
        let (a, b) = ((next() % n as u64) as usize, (next() % n as u64) as usize);
        if a != b {
            set.insert((a.min(b), a.max(b)));
        }
    }
    let mut g = nc_graph::Graph::new(n, false);
    for (a, b) in set {
        g.add_edge(a, b, 1.0);
    }
    g
}

fn cmd_graph(sizes: &[usize]) {
    println!("| devices | nodes | edges | build ms | metrics ms | JSON ms | JSON KB |");
    println!("|---|---|---|---|---|---|---|");
    for &n in sizes {
        let inp = input(n);
        let t = Instant::now();
        let (mut view, _ev) = build(&inp, "l3_connectivity");
        let tb = t.elapsed();
        let t = Instant::now();
        add_metrics(&mut view);
        let tm = t.elapsed();
        let t = Instant::now();
        let json = serde_json::to_vec(&view).unwrap();
        let tj = t.elapsed();
        println!("| {n} | {} | {} | {:.1} | {:.1} | {:.1} | {} |", view.nodes.len(), view.edges.len(), ms(tb), ms(tm), ms(tj), json.len() / 1024);
    }
    for (n, m) in [(2_000usize, 8_000usize), (5_000, 20_000)] {
        let g = random_graph(n, m, 0x9E37_79B9_7F4A_7C15);
        let t = Instant::now();
        let b = nc_graph::betweenness_centrality(&g, true);
        let te = t.elapsed();
        let t = Instant::now();
        let _ = nc_graph::betweenness_sampled(&g, 256, 7, true);
        let ts = t.elapsed();
        let t = Instant::now();
        let _ = nc_graph::articulation_points(&g);
        let _ = nc_graph::bridges(&g);
        let _ = nc_graph::connected_components(&g);
        let tc = t.elapsed();
        println!(
            "betweenness exact n={n} m={}: {:.0} ms (max {:.4}); sampled(256 pivots): {:.0} ms; articulation+bridges+components: {:.1} ms",
            g.edge_count(),
            ms(te),
            b.iter().cloned().fold(0.0, f64::max),
            ms(ts),
            ms(tc)
        );
    }
}

// ---------------------------------------------------------------- scratch DB fixtures

async fn fixture(s: &Store) -> anyhow::Result<(Ulid, Ulid)> {
    let observer = Ulid::from_parts(1, 0x7065_7266); // fixed ids so reruns reuse the fixture
    let network = Ulid::from_parts(1, 0x6e65_7477);
    sqlx::query("INSERT INTO core.observer (id, platform, app_version) VALUES ($1, 'windows', 'perf') ON CONFLICT DO NOTHING")
        .bind(nc_store::to_uuid(observer))
        .execute(s.pool())
        .await?;
    sqlx::query("INSERT INTO core.network (id, fingerprint, label) VALUES ($1, '{\"perf\":true}', 'perf') ON CONFLICT DO NOTHING")
        .bind(nc_store::to_uuid(network))
        .execute(s.pool())
        .await?;
    Ok((observer, network))
}

async fn session(s: &Store, observer: Ulid, network: Ulid, start: chrono::DateTime<Utc>, end: chrono::DateTime<Utc>) -> anyhow::Result<Ulid> {
    let id = Ulid::generate();
    sqlx::query("INSERT INTO core.session (id, observer_id, network_id, started_at, ended_at, end_reason) VALUES ($1,$2,$3,$4,$5,'perf')")
        .bind(nc_store::to_uuid(id))
        .bind(nc_store::to_uuid(observer))
        .bind(nc_store::to_uuid(network))
        .bind(start)
        .bind(end)
        .execute(s.pool())
        .await?;
    Ok(id)
}

async fn cmd_ingest() -> anyhow::Result<()> {
    let s = scratch().await?;
    let (observer, network) = fixture(&s).await?;
    let now = Utc::now();
    let sess = session(&s, observer, network, now, now).await?;
    let payload = serde_json::json!({"start": now, "end": now, "bssid": "20:0c:86:00:00:00", "stations_last": 7, "utilization_mean": 12.5,
        "samples": 30, "rssi_mean": -48.2, "note": "perf ingest payload of a typical radio window size ............................................."});
    let src = Source { collector: "perf".into(), collector_version: "0".into(), platform: "windows".into() };
    println!("payload ~{} bytes", payload.to_string().len());
    for batch in [1usize, 100, 1000] {
        let total = if batch == 1 { 2_000 } else { 30_000 };
        let t = Instant::now();
        let mut done = 0;
        while done < total {
            let items: Vec<ObservationEnvelope> = (0..batch)
                .map(|_| ObservationEnvelope::new(observer, sess, src.clone(), Method::Api, "radio_window", payload.clone(), PrivacyClass::Normal))
                .collect();
            s.insert_observations(&items).await?;
            done += batch;
        }
        let el = t.elapsed().as_secs_f64();
        println!("batch {batch:>4}: {done} observations in {el:.2} s = {:.0} obs/s", done as f64 / el);
    }
    // Concurrent writers (capture + presence + history run at once in the server).
    let t = Instant::now();
    let mut tasks = vec![];
    for _ in 0..4 {
        let s = s.clone();
        let src = src.clone();
        let payload = payload.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..10 {
                let items: Vec<ObservationEnvelope> = (0..500)
                    .map(|_| ObservationEnvelope::new(observer, sess, src.clone(), Method::Api, "radio_window", payload.clone(), PrivacyClass::Normal))
                    .collect();
                s.insert_observations(&items).await.unwrap();
            }
        }));
    }
    for t in tasks {
        t.await?;
    }
    let el = t.elapsed().as_secs_f64();
    println!("4 concurrent writers, batch 500: 20000 observations in {el:.2} s = {:.0} obs/s", 20_000.0 / el);
    sqlx::query("DELETE FROM obs.observation WHERE session_id = $1").bind(nc_store::to_uuid(sess)).execute(s.pool()).await?;
    Ok(())
}

/// (kind, rows per day, privacy) of a home network with capture + presence running all day (worst case).
const MIX: &[(&str, i64)] = &[
    ("radio_window", 1440),
    ("load_window", 1440),
    ("flow_window", 2880),
    ("dns_observation", 8000),
    ("arp_observation", 2000),
    ("broadcast_census", 1440),
    ("service_census", 30),
    ("dhcp_observation", 20),
    ("change_event", 40),
    ("prediction", 4),
    ("interface_snapshot", 4),
    ("upstream_report", 2),
    ("inference_report", 1),
];

async fn cmd_seed90(days: i64) -> anyhow::Result<()> {
    let live = live().await?;
    let s = scratch().await?;
    let (observer, network) = fixture(&s).await?;
    // Partitions for the past months too.
    let today = Utc::now().date_naive();
    let mut m = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap().checked_sub_months(chrono::Months::new(((days / 28) + 1) as u32)).unwrap();
    while m <= today {
        let next = m.checked_add_months(chrono::Months::new(1)).unwrap();
        let name = format!("observation_{:04}_{:02}", m.year(), m.month());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE TABLE IF NOT EXISTS obs.{name} PARTITION OF obs.observation FOR VALUES FROM ('{m}') TO ('{next}')")))
            .execute(s.pool())
            .await?;
        m = next;
    }
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM obs.observation").fetch_one(s.pool()).await?;
    if existing > 100_000 {
        println!("scratch DB already seeded ({existing} rows); skipping");
        return Ok(());
    }
    // Templates: latest real payload of each kind (read-only on the live DB).
    let mut templates = BTreeMap::new();
    for (kind, _) in MIX {
        let row: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT payload FROM obs.observation WHERE kind = $1 ORDER BY observed_at DESC LIMIT 1").bind(kind).fetch_optional(live.pool()).await?;
        templates.insert(*kind, row.unwrap_or_else(|| serde_json::json!({"synthetic": true})));
    }
    let end = Utc::now();
    let t0 = Instant::now();
    let mut total = 0i64;
    for d in (0..days).rev() {
        let day_start = end - chrono::Duration::days(d + 1);
        let sess = session(&s, observer, network, day_start, day_start + chrono::Duration::days(1)).await?;
        for (kind, per_day) in MIX {
            let step_s = 86_400.0 / *per_day as f64;
            let n = sqlx::query(
                "INSERT INTO obs.observation (observation_ulid, session_id, observer_id, observed_at, kind, method, passive, collector, collector_version, payload_schema, payload, privacy_class) \
                 SELECT gen_random_uuid(), $1, $2, t, $3, 'api', false, 'perf', '0', 1, \
                        jsonb_set(jsonb_set(jsonb_set($4::jsonb, '{start}', to_jsonb(t), false), '{end}', to_jsonb(t + interval '60 s'), false), '{at}', to_jsonb(t), false), 'normal' \
                 FROM (SELECT $5::timestamptz + make_interval(secs => g * $6) AS t FROM generate_series(0, $7 - 1) g) x",
            )
            .bind(nc_store::to_uuid(sess))
            .bind(nc_store::to_uuid(observer))
            .bind(kind)
            .bind(&templates[kind])
            .bind(day_start)
            .bind(step_s)
            .bind(per_day)
            .execute(s.pool())
            .await?;
            total += n.rows_affected() as i64;
        }
        if d % 10 == 0 {
            println!("day -{d}: {total} rows so far ({:.0} s)", t0.elapsed().as_secs_f64());
        }
    }
    sqlx::query("ANALYZE obs.observation").execute(s.pool()).await?;
    let size: String = sqlx::query_scalar("SELECT pg_size_pretty(pg_database_size(current_database()))").fetch_one(s.pool()).await?;
    println!("seeded {total} rows over {days} days in {:.0} s; scratch DB size {size}", t0.elapsed().as_secs_f64());
    Ok(())
}

async fn time<F, Fut, T>(label: &str, runs: usize, mut f: F) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
    T: Count,
{
    let _ = f().await?; // warm-up
    let mut v = vec![];
    let mut n = 0;
    for _ in 0..runs {
        let t = Instant::now();
        n = f().await?.count();
        v.push(ms(t.elapsed()));
    }
    println!("| {label} | {n} | {:.1} | {:.1} |", pct(&mut v.clone(), 0.5), pct(&mut v, 0.95));
    Ok(())
}

trait Count {
    fn count(&self) -> usize;
}
impl<T> Count for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }
}
impl<T> Count for Option<T> {
    fn count(&self) -> usize {
        usize::from(self.is_some())
    }
}

async fn cmd_queries(runs: usize) -> anyhow::Result<()> {
    let s = scratch().await?;
    let (_, network) = fixture(&s).await?;
    let now = Utc::now();
    type V = serde_json::Value;
    println!("| store call (API use) | rows | p50 ms | p95 ms |");
    println!("|---|---|---|---|");
    time("latest_network_payload(interface_snapshot) — assess/lan/inference", runs, || async {
        Ok(s.latest_network_payload::<V>(network, "interface_snapshot").await?)
    })
    .await?;
    time("latest_network_payload(radio_window) — presence/inference", runs, || async { Ok(s.latest_network_payload::<V>(network, "radio_window").await?) })
        .await?;
    time("first_network_observation_at(radio_window) — /predictions", runs, || async {
        Ok(s.first_network_observation_at(network, "radio_window").await?)
    })
    .await?;
    time("payloads_since(flow_window, 60 min) — /traffic", runs, || async {
        Ok(s.network_payloads_since::<V>(network, "flow_window", now - chrono::Duration::minutes(60), 3_000).await?)
    })
    .await?;
    time("payloads_since(dns_observation, 60 min) — /traffic", runs, || async {
        Ok(s.network_payloads_since::<V>(network, "dns_observation", now - chrono::Duration::minutes(60), 20_000).await?)
    })
    .await?;
    time("payloads_since(radio_window, 24 h) — /presence", runs, || async {
        Ok(s.network_payloads_since::<V>(network, "radio_window", now - chrono::Duration::hours(24), 25_000).await?)
    })
    .await?;
    time("payloads_since(radio_window, 14 d) — /presence?hours=336", runs.min(5), || async {
        Ok(s.network_payloads_since::<V>(network, "radio_window", now - chrono::Duration::days(14), 25_000).await?)
    })
    .await?;
    time("payloads_since(dhcp_observation, 30 d) — predictions/inference", runs, || async {
        Ok(s.network_payloads_since::<V>(network, "dhcp_observation", now - chrono::Duration::days(30), 20_000).await?)
    })
    .await?;
    time("payloads_since(change_event, 7 d) — /changes", runs, || async {
        Ok(s.network_payloads_since::<V>(network, "change_event", now - chrono::Duration::days(7), 50_000).await?)
    })
    .await?;
    time("payloads_since(radio_window, 60 d) — history points() (x2 kinds per call)", runs.min(5), || async {
        Ok(s.network_payloads_since::<V>(network, "radio_window", now - chrono::Duration::days(60), 200_000).await?)
    })
    .await?;
    time("payloads_since(load_window, 60 d) — history points()", runs.min(5), || async {
        Ok(s.network_payloads_since::<V>(network, "load_window", now - chrono::Duration::days(60), 200_000).await?)
    })
    .await?;
    Ok(())
}

async fn cmd_graphdb(n: usize, runs: usize) -> anyhow::Result<()> {
    let s = scratch().await?;
    let (_, network) = fixture(&s).await?;
    let mut inp = input(n);
    inp.network_id = network.to_string();
    let (mut view, ev) = build(&inp, "l3_connectivity");
    add_metrics(&mut view);
    let t = Instant::now();
    let snap = s.save_graph(&view, ("perf-builder", "0"), serde_json::json!({}), &ev).await?;
    println!("save_graph: {} nodes / {} edges / {} evidence links in {:.0} ms (snapshot {snap})", view.nodes.len(), view.edges.len(), ev.values().map(Vec::len).sum::<usize>(), ms(t.elapsed()));
    println!("| store call | rows | p50 ms | p95 ms |");
    println!("|---|---|---|---|");
    time(&format!("load_latest_graph ({n} devices) — GET /graph cache hit"), runs, || async {
        Ok(s.load_latest_graph(network, "l3_connectivity").await?.map(|(v, _)| v.nodes))
    })
    .await?;
    let t = Instant::now();
    let v = s.load_latest_graph(network, "l3_connectivity").await?.unwrap().0;
    let tl = t.elapsed();
    let t = Instant::now();
    let body = serde_json::to_vec(&v)?;
    println!("one GET /graph equivalent: load {:.0} ms + JSON {:.0} ms, {} KB", ms(tl), ms(t.elapsed()), body.len() / 1024);
    Ok(())
}

async fn cmd_retention(which: &str, apply: bool) -> anyhow::Result<()> {
    let cfg = config()?;
    let s = if which == "live" { live().await? } else { scratch().await? };
    let policy = RetentionPolicy::with_months(cfg.retention_months);
    let today = Utc::now().date_naive();
    println!("policy: {policy:?}; today {today}");
    let t = Instant::now();
    let r = if apply {
        if which == "live" {
            bail!("refusing to apply retention to the live DB from the perf tool");
        }
        s.apply_retention(&policy, today).await?
    } else {
        s.retention_dry_run(&policy, today).await?
    };
    println!("{}", serde_json::to_string_pretty(&r)?);
    println!("took {:.0} ms", ms(t.elapsed()));
    Ok(())
}

async fn cmd_drop_scratch() -> anyhow::Result<()> {
    let mut db = config()?.db;
    db.database = "postgres".into();
    let s = Store::connect(&db).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {SCRATCH_DB} WITH (FORCE)"))).execute(s.pool()).await?;
    println!("dropped {SCRATCH_DB}");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let nums: Vec<usize> = args.iter().skip(1).filter_map(|a| a.parse().ok()).collect();
    match args.first().map(String::as_str) {
        Some("graph") => cmd_graph(if nums.is_empty() { &[100, 500, 1_000, 2_000, 5_000] } else { &nums }),
        Some("ingest") => cmd_ingest().await?,
        Some("seed90") => cmd_seed90(nums.first().copied().unwrap_or(90) as i64).await?,
        Some("queries") => cmd_queries(nums.first().copied().unwrap_or(15)).await?,
        Some("graphdb") => cmd_graphdb(nums.first().copied().unwrap_or(2_000), 15).await?,
        Some("retention-dry-run") => cmd_retention(args.get(1).map(String::as_str).unwrap_or("live"), false).await?,
        Some("retention-apply-scratch") => cmd_retention("scratch", true).await?,
        Some("drop-scratch") => cmd_drop_scratch().await?,
        _ => bail!("usage: nc-perf graph|ingest|seed90|queries|graphdb|retention-dry-run [live|scratch]|retention-apply-scratch|drop-scratch"),
    }
    Ok(())
}
