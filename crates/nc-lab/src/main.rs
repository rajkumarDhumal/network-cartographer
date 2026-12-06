//! `nc-lab` CLI: run experiments and export synthetic datasets without the server.
//!
//!   nc-lab presets                           list built-in manifests (index, kind, name)
//!   nc-lab show-preset <index>               print a preset manifest as JSON (edit it, then `run` it)
//!   nc-lab run <index | short name | manifest.json> [--out result.json]
//!                                            run an experiment (Discovery needs NC_LAB_DB, see below)
//!   nc-lab generate home|enterprise --seed N --out <dir> [--rounds R]
//!                                            generate a network, simulate a scan, export the dataset
//!
//! NC_LAB_DB="host=127.0.0.1;port=5432;user=postgres;password=...;database=network_cartographer_lab"
//! enables the Discovery experiment (it replays observations through the real store into that database).
use std::path::PathBuf;

use anyhow::{Context, bail};
use chrono::Utc;
use nc_lab::experiments;
use nc_model::ExperimentManifest;
use ulid::Ulid;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn lab_db_from_env() -> Option<nc_store::DbConfig> {
    let s = std::env::var("NC_LAB_DB").ok()?;
    let mut cfg = nc_store::DbConfig {
        host: "127.0.0.1".into(),
        port: 5432,
        user: "postgres".into(),
        password: String::new(),
        database: "network_cartographer_lab".into(),
    };
    for kv in s.split(';') {
        let Some((k, v)) = kv.split_once('=') else { continue };
        match k.trim() {
            "host" => cfg.host = v.into(),
            "port" => cfg.port = v.parse().unwrap_or(5432),
            "user" => cfg.user = v.into(),
            "password" => cfg.password = v.into(),
            "database" => cfg.database = v.into(),
            _ => {}
        }
    }
    Some(cfg)
}

fn load_manifest(spec: &str) -> anyhow::Result<ExperimentManifest> {
    if let Ok(i) = spec.parse::<usize>() {
        return experiments::presets().into_iter().nth(i).with_context(|| format!("no preset {i}"));
    }
    // Short preset names ("presence-household") are the part of the name before the first ':'.
    if !std::path::Path::new(spec).exists()
        && let Some(p) = experiments::presets().into_iter().find(|p| p.name.split(':').next() == Some(spec))
    {
        return Ok(p);
    }
    let text = std::fs::read_to_string(spec).with_context(|| format!("reading {spec}"))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).with_context(|| format!("parsing {spec}"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("presets") => {
            for (i, p) in experiments::presets().iter().enumerate() {
                println!("{i}  {:<16} {}", format!("{:?}", p.kind), p.name);
            }
        }
        Some("show-preset") => {
            let m = load_manifest(args.get(1).map_or("0", String::as_str))?;
            println!("{}", serde_json::to_string_pretty(&m)?);
        }
        Some("run") => {
            let m = load_manifest(args.get(1).context("usage: nc-lab run <index | manifest.json>")?)?;
            let store = match lab_db_from_env() {
                Some(cfg) => {
                    nc_store::Store::ensure_database(&cfg).await?;
                    let s = nc_store::Store::connect(&cfg).await?;
                    s.migrate().await?;
                    Some(s)
                }
                None => None,
            };
            let mut last = String::new();
            let mut progress = |phase: &str, done: u64, total: u64| {
                if phase != last {
                    eprintln!("  {phase}: {done}/{total}");
                    last = phase.to_string();
                }
            };
            let r = experiments::run(Ulid::nil(), &m, store.as_ref(), Utc::now(), &mut progress).await;
            if let Some(e) = &r.error {
                bail!("experiment failed: {e}");
            }
            println!("manifest {}\noutput   {}", r.manifest_hash, r.output_hash.clone().unwrap_or_default());
            for mv in &r.metrics {
                let params: Vec<String> = mv.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                println!("  {:<32} {:>10.4}  n={:<6} {}", mv.name, mv.value, mv.n, params.join(" "));
            }
            for t in &r.tables {
                println!("\n{}\n  {}", t.title, t.columns.join(" | "));
                for row in &t.rows {
                    println!("  {}", row.join(" | "));
                }
            }
            for n in &r.notes {
                println!("- {n}");
            }
            if let Some(out) = arg_value(&args, "--out") {
                std::fs::write(&out, serde_json::to_string_pretty(&r)?)?;
                eprintln!("wrote {out}");
            }
        }
        Some("generate") => {
            let kind = args.get(1).map_or("home", String::as_str);
            let seed: u64 = arg_value(&args, "--seed").and_then(|s| s.parse().ok()).unwrap_or(1);
            let out = PathBuf::from(arg_value(&args, "--out").context("--out <dir> is required")?);
            let rounds: u32 = arg_value(&args, "--rounds").and_then(|s| s.parse().ok()).unwrap_or(2);
            let start = experiments::presets()[0].start;
            let net = match kind {
                "enterprise" => nc_lab::generate::enterprise(seed, start, &nc_lab::generate::EnterpriseConfig::default()),
                _ => nc_lab::generate::home(seed, start, &nc_lab::generate::HomeConfig::default()),
            };
            let plan = nc_lab::sim::ScanPlan { rounds, ..nc_lab::sim::ScanPlan::default() };
            let mut rng = nc_lab::rng::Rng::new(seed).fork(1);
            let sim = nc_lab::sim::simulate(&net, &nc_lab::truth::Visibility::default(), &plan, &mut rng);
            std::fs::create_dir_all(&out)?;
            nc_lab::export::export_dataset(&out, &net, &sim)?;
            println!("{} devices, {} observations → {}", net.devices.len(), sim.envelopes.len(), out.display());
        }
        _ => {
            eprintln!("usage: nc-lab presets | show-preset <i> | run <i | manifest.json> [--out f] | generate home|enterprise --seed N --out <dir>");
        }
    }
    Ok(())
}
