//! Experiment runner: manifest → ExperimentResult. Reproducibility: every random draw comes from
//! `Rng::new(manifest.seed)` forks and the simulated clock; `output_hash` covers only the outputs
//! (metrics, calibration, tables, notes, algorithms), never wall-clock metadata or database ids.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{
    CalibrationBin, DeviceClass, DeviceFeatures, ExperimentKind, ExperimentManifest, ExperimentResult, ExperimentStatus, MetricValue,
    ObservationEnvelope, ProbeMethod, ProbeOutcome, ProbeResult, ResultTable, ServiceAnnouncement, Tier, discovery_kinds,
};
use nc_store::Store;
use serde::Serialize;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::generate::{self, HomeConfig};
use crate::metrics;
use crate::rng::Rng;
use crate::sim::{self, ScanPlan};
use crate::truth::{LabNetwork, Visibility};

/// Progress callback: (phase, done, total).
pub type Progress<'a> = &'a mut (dyn FnMut(&str, u64, u64) + Send);

#[derive(Debug, Default, Clone, Serialize)]
pub struct Outcome {
    pub metrics: Vec<MetricValue>,
    pub calibration: Vec<CalibrationBin>,
    pub tables: Vec<ResultTable>,
    pub notes: Vec<String>,
    pub algorithms: BTreeMap<String, String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of the canonical manifest JSON (serde_json maps are key-sorted).
pub fn manifest_hash(m: &ExperimentManifest) -> String {
    sha256_hex(serde_json::to_value(m).unwrap_or_default().to_string().as_bytes())
}

/// SHA-256 of the canonical outputs.
pub fn output_hash(o: &Outcome) -> String {
    sha256_hex(serde_json::to_value(o).unwrap_or_default().to_string().as_bytes())
}

fn fixed_start() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z").expect("valid").with_timezone(&Utc)
}

/// Built-in manifests shown in the Research Lab.
pub fn presets() -> Vec<ExperimentManifest> {
    let m = |name: &str, kind, replicates, generator: serde_json::Value, visibility: serde_json::Value| ExperimentManifest {
        name: name.into(),
        kind,
        seed: 1,
        start: fixed_start(),
        replicates,
        generator,
        visibility,
    };
    vec![
        m(
            "NAT tier calibration (all scenarios × Wi-Fi jitter)",
            ExperimentKind::NatCalibration,
            200,
            serde_json::json!({}),
            serde_json::json!({ "jitter_profiles": ["wired", "wifi_quiet", "wifi_busy", "wifi_bad"], "upnp_p": 0.3 }),
        ),
        m(
            "Device classification on simulated homes",
            ExperimentKind::Fingerprint,
            60,
            serde_json::json!({ "devices": [6, 30], "randomized_mac_share": 0.5 }),
            serde_json::json!({ "tier": "probe", "rounds": 2 }),
        ),
        m(
            "Discovery recall vs visibility (replayed through the real store)",
            ExperimentKind::Discovery,
            8,
            serde_json::json!({ "devices": [6, 25], "randomized_mac_share": 0.5 }),
            serde_json::json!({ "cells": ["clean", "sleepy", "multicast_filtered", "isolated", "lossy_public"], "rounds": 3 }),
        ),
        m(
            "Graph algorithms on classic models (negative controls)",
            ExperimentKind::GraphValidation,
            5,
            serde_json::json!({ "n": 150 }),
            serde_json::json!({}),
        ),
        m(
            "presence-household: join/leave/rejoin detection, attribution and device count on a simulated household AP (24 h)",
            ExperimentKind::Presence,
            20,
            serde_json::json!({ "hours": 24, "devices": 6, "wired": 2, "rotating_share": 0.5 }),
            serde_json::json!({
                "glitch_p": 0.005, "glitch_run_p": 0.0, "probe_response_p": 0.02, "bss_load_missing_p": 0.005, "stale_p": 0.005,
                "refresh_s": 0, "transient_per_hour": 0.1, "dhcp_p": 0.7, "last_seen_p": 0.5, "distractors_per_hour": 1.0,
                "sweep_rounds": 4, "sweep_q_scale": 1.0, "passive_p": 0.3
            }),
        ),
        m(
            "presence-noisy: presence on a busy AP with heavy beacon noise, slow BSS Load refresh and transient stations (24 h)",
            ExperimentKind::Presence,
            20,
            serde_json::json!({ "hours": 24, "devices": 12, "wired": 3, "rotating_share": 0.7 }),
            serde_json::json!({
                "glitch_p": 0.02, "glitch_run_p": 0.05, "probe_response_p": 0.15, "bss_load_missing_p": 0.05, "stale_p": 0.05,
                "refresh_s": 4, "transient_per_hour": 1.0, "dhcp_p": 0.5, "last_seen_p": 0.4, "distractors_per_hour": 4.0,
                "sweep_rounds": 4, "sweep_q_scale": 0.7, "passive_p": 0.2
            }),
        ),
        m(
            "medium-home: wired vs Wi-Fi from interleaved gateway/device RTT profiles, observer on Wi-Fi (quiet/busy/bad)",
            ExperimentKind::Medium,
            40,
            serde_json::json!({
                "devices": 12, "wireless_share": 0.6, "sleeper_scale": 1.0, "slow_stack_share": 0.15, "mesh_backhaul_share": 0.0,
                "icmp_blocked_p": 0.03, "echoes": 20, "spacing_ms": 50
            }),
            serde_json::json!({ "jitter_profiles": ["wifi_quiet", "wifi_busy", "wifi_bad"], "router_icmp_ms": [0.05, 0.8], "class_known_p": 0.7 }),
        ),
        m(
            "medium-busy: wired vs Wi-Fi with slow router ICMP, slow embedded stacks and mesh wireless backhaul (busy/bad)",
            ExperimentKind::Medium,
            40,
            serde_json::json!({
                "devices": 16, "wireless_share": 0.6, "sleeper_scale": 1.0, "slow_stack_share": 0.3, "mesh_backhaul_share": 0.1,
                "icmp_blocked_p": 0.05, "echoes": 20, "spacing_ms": 50
            }),
            serde_json::json!({ "jitter_profiles": ["wifi_busy", "wifi_bad"], "router_icmp_ms": [0.2, 2.0], "class_known_p": 0.5 }),
        ),
        m(
            "identity-rotation: Fellegi–Sunter identity links across MAC rotation (per-SSID / per-connect / daily) in a household over 5 days",
            ExperimentKind::Identity,
            30,
            serde_json::json!({
                "days": 5, "residents": 3, "iot": 4, "guests_per_day": 0.7, "android_share": 0.45, "laptop_p": 0.6, "tablet_p": 0.3,
                "laptop_randomized_p": 0.5, "per_ssid": 0.3, "per_connect": 0.35, "daily": 0.35, "generic_hostname_p": 0.15, "shared_model_p": 0.3
            }),
            serde_json::json!({
                "dhcp_seen_p": 0.85, "mdns_p": 0.6, "port_scan_p": 0.5, "ttl_p": 0.7, "class_p": 0.6, "class_err_p": 0.1, "em_iterations": 50
            }),
        ),
        m(
            "identity-hard: identity links with mostly per-connect rotation, Android-heavy households, same-model phones, many guests and sparse DHCP/mDNS",
            ExperimentKind::Identity,
            30,
            serde_json::json!({
                "days": 5, "residents": 5, "iot": 6, "guests_per_day": 2.0, "android_share": 0.7, "laptop_p": 0.6, "tablet_p": 0.3,
                "laptop_randomized_p": 0.7, "per_ssid": 0.1, "per_connect": 0.6, "daily": 0.3, "generic_hostname_p": 0.3, "shared_model_p": 0.6
            }),
            serde_json::json!({
                "dhcp_seen_p": 0.6, "mdns_p": 0.3, "port_scan_p": 0.3, "ttl_p": 0.5, "class_p": 0.5, "class_err_p": 0.15, "em_iterations": 50
            }),
        ),
        m(
            "inference-home: topology hypotheses (upstream × LAN), attachment and EIG vs round-robin on simulated homes",
            ExperimentKind::TopologyInference,
            400,
            serde_json::json!({ "mix": "prior", "wifi_devices": [3, 15], "wired_devices": [1, 5] }),
            serde_json::json!({
                "media_coverage": 0.7, "media_error": 0.08, "media_vague": 0.15, "scan_miss_p": 0.15, "bss_load_missing_p": 0.1,
                "ttl_p": 0.8, "spurious_ttl_p": 0.03, "upnp_p": 0.3, "seen_p_wifi": 0.75, "seen_p_wired": 0.95,
                "jitter": ["wifi_quiet", "wifi_busy"], "eig_max_steps": 40, "eig_entropy": 0.5, "eig_truth_p": 0.9
            }),
        ),
        m(
            "inference-hard: topology hypotheses with uniform truths, sparse/noisy medium estimates, missed APs and no UPnP",
            ExperimentKind::TopologyInference,
            400,
            serde_json::json!({ "mix": "uniform", "wifi_devices": [2, 20], "wired_devices": [1, 3] }),
            serde_json::json!({
                "media_coverage": 0.4, "media_error": 0.15, "media_vague": 0.3, "scan_miss_p": 0.35, "bss_load_missing_p": 0.3,
                "ttl_p": 0.5, "spurious_ttl_p": 0.08, "upnp_p": 0.0, "seen_p_wifi": 0.6, "seen_p_wired": 0.9,
                "jitter": ["wifi_busy", "wifi_bad"], "eig_max_steps": 40, "eig_entropy": 0.5, "eig_truth_p": 0.9
            }),
        ),
        m(
            "changepoint-home: change detection (CUSUM/BOCPD, Beta-Binomial) on per-minute queue, loss, stations and RTT series with injected changes, roams and own-traffic episodes (3 days)",
            ExperimentKind::ChangeDetection,
            20,
            serde_json::json!({
                "days": 3, "saturation_per_day": 1.5, "own_traffic_per_day": 2.0, "loss_burst_per_day": 1.0,
                "station_changes_per_day": 3.0, "roam_per_day": 3.0, "rtt_changes_per_day": 1.0
            }),
            serde_json::json!({ "noise_scale": 1.0, "spike_p": 0.01, "transient_per_day": 4.0, "budget_per_day": 10, "tolerance_min": 10 }),
        ),
        m(
            "changepoint-noisy: change detection with heavier Wi-Fi noise, frequent spikes and 2-minute transients, more roams and changes (3 days)",
            ExperimentKind::ChangeDetection,
            20,
            serde_json::json!({
                "days": 3, "saturation_per_day": 3.0, "own_traffic_per_day": 4.0, "loss_burst_per_day": 2.0,
                "station_changes_per_day": 6.0, "roam_per_day": 8.0, "rtt_changes_per_day": 2.0
            }),
            serde_json::json!({ "noise_scale": 2.0, "spike_p": 0.04, "transient_per_day": 12.0, "budget_per_day": 10, "tolerance_min": 10 }),
        ),
        m(
            "forecast-weekly: hour-of-week quantile forecasts vs seasonal-naive on 5-week weekly-seasonal series (stable / regime shift / no season)",
            ExperimentKind::Forecast,
            10,
            serde_json::json!({ "weeks": 5, "step_min": 5, "base": 10.0, "amp": 0.8 }),
            serde_json::json!({ "noise": 0.15, "day_noise": 0.08, "eval_days": 14, "short_days": 10 }),
        ),
        m(
            "l3-enterprise-small: L3 mapping (traces, TraceNET subnets, IP-ID aliases, what-if) on a simulated 3-site routed enterprise",
            ExperimentKind::L3Topology,
            5,
            serde_json::json!({ "sites": 3, "vlans": 6, "hosts": [10, 40], "icmp_filtered_share": 0.3 }),
            serde_json::json!({
                "anonymous_router_share": 0.05, "icmp_rate_limit": 0, "ipid_mix": [0.6, 0.15, 0.1, 0.15], "ptr_share": 0.7, "ptr_stale_share": 0.05,
                "regions": 0, "dual_homed_share": 0.34, "loss": 0.01, "max_probes": 15000, "hints": false
            }),
        ),
        m(
            "l3-enterprise-large: L3 mapping at scale: 30 sites in 5 regions, 30% dual-homed, > 4,096 targets (job chaining, sampled betweenness)",
            ExperimentKind::L3Topology,
            3,
            serde_json::json!({ "sites": 30, "vlans": 8, "hosts": [10, 40], "icmp_filtered_share": 0.3 }),
            serde_json::json!({
                "anonymous_router_share": 0.05, "icmp_rate_limit": 0, "ipid_mix": [0.6, 0.15, 0.1, 0.15], "ptr_share": 0.7, "ptr_stale_share": 0.05,
                "regions": 5, "dual_homed_share": 0.3, "loss": 0.01, "max_probes": 80000, "hints": false
            }),
        ),
        m(
            "l3-hostile: L3 mapping with many anonymous routers, ICMP rate limiting, mostly random/zero IP-IDs, sparse and stale PTRs",
            ExperimentKind::L3Topology,
            5,
            serde_json::json!({ "sites": 6, "vlans": 6, "hosts": [5, 30], "icmp_filtered_share": 0.5 }),
            serde_json::json!({
                "anonymous_router_share": 0.2, "icmp_rate_limit": 20, "ipid_mix": [0.25, 0.2, 0.3, 0.25], "ptr_share": 0.4, "ptr_stale_share": 0.25,
                "regions": 2, "dual_homed_share": 0.3, "loss": 0.03, "unreachable_share": 0.2, "max_probes": 20000, "hints": false
            }),
        ),
        m(
            "survey-apartment: walk survey (room verdicts, zone map, walls, heatmap) in simulated 5–7 room flats, router at one end, room-label and grid modes × 3 noise levels",
            ExperimentKind::WalkSurvey,
            40,
            serde_json::json!({ "floor_cols": [[3, 4]], "rooms": [5, 7], "mesh_p": 0.0, "neighbours": [5, 20], "brick_share": 0.3, "open_share": 0.15 }),
            serde_json::json!({
                "noise": ["low", "mid", "high"], "modes": ["room_labels", "grid"], "spots": [2, 4], "mislabel_p": 0.05, "grid_error_m": 1.0,
                "scans": 4, "router_hint_p": 0.5, "heldout": 30
            }),
        ),
        m(
            "survey-house: walk survey in simulated 2-floor houses (10–14 rooms, mesh node in half of them), room labels × 3 noise levels",
            ExperimentKind::WalkSurvey,
            30,
            serde_json::json!({ "floor_cols": [[3, 4], [2, 3]], "rooms": [10, 14], "mesh_p": 0.5, "neighbours": [5, 20], "brick_share": 0.3, "open_share": 0.15 }),
            serde_json::json!({
                "noise": ["low", "mid", "high"], "modes": ["room_labels"], "spots": [2, 4], "mislabel_p": 0.05, "grid_error_m": 1.0,
                "scans": 4, "router_hint_p": 0.5, "heldout": 30
            }),
        ),
    ]
}

/// Run one experiment. `lab_store` (a separate database) is needed only for `Discovery`.
pub async fn run(id: Ulid, m: &ExperimentManifest, lab_store: Option<&Store>, started_at: DateTime<Utc>, progress: Progress<'_>) -> ExperimentResult {
    let res: Result<Outcome, String> = match m.kind {
        ExperimentKind::NatCalibration => {
            let out = crate::nat_lab::run(m, &mut |d, t| progress("nat", d, t));
            Ok(Outcome { metrics: out.metrics, calibration: out.calibration, tables: out.tables, notes: out.notes, algorithms: out.algorithms })
        }
        ExperimentKind::Fingerprint => Ok(fingerprint_experiment(m, progress)),
        ExperimentKind::Discovery => match lab_store {
            Some(s) => discovery_experiment(m, s, progress).await,
            None => Err("The discovery experiment replays observations through the real store and needs the lab database.".into()),
        },
        ExperimentKind::GraphValidation => Ok(graph_experiment(m, progress)),
        ExperimentKind::Presence => crate::presence_lab::run(m, progress),
        ExperimentKind::Medium => crate::medium_lab::run(m, progress),
        ExperimentKind::Identity => crate::identity_lab::run(m, progress),
        ExperimentKind::TopologyInference => crate::inference_lab::run(m, progress),
        ExperimentKind::ChangeDetection => crate::change_lab::run(m, progress),
        ExperimentKind::Forecast => crate::change_lab::run_forecast(m, progress),
        ExperimentKind::L3Topology => crate::l3_lab::run(m, progress),
        ExperimentKind::WalkSurvey => crate::survey_lab::run(m, progress),
    };
    let finished = Utc::now();
    match res {
        Ok(o) => ExperimentResult {
            id: id.to_string(),
            manifest: m.clone(),
            manifest_hash: manifest_hash(m),
            output_hash: Some(output_hash(&o)),
            status: ExperimentStatus::Completed,
            started_at,
            finished_at: Some(finished),
            algorithms: o.algorithms,
            metrics: o.metrics,
            calibration: o.calibration,
            tables: o.tables,
            notes: o.notes,
            error: None,
            disclaimer: nc_model::LAB_DISCLAIMER.into(),
        },
        Err(e) => ExperimentResult {
            id: id.to_string(),
            manifest: m.clone(),
            manifest_hash: manifest_hash(m),
            output_hash: None,
            status: ExperimentStatus::Failed,
            started_at,
            finished_at: Some(finished),
            algorithms: BTreeMap::new(),
            metrics: vec![],
            calibration: vec![],
            tables: vec![],
            notes: vec![],
            error: Some(e),
            disclaimer: nc_model::LAB_DISCLAIMER.into(),
        },
    }
}

fn metric(name: &str, value: f64, n: u64, params: &[(&str, &str)]) -> MetricValue {
    MetricValue {
        name: name.into(),
        value: (value * 1e6).round() / 1e6,
        ci_low: None,
        ci_high: None,
        n,
        params: params.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect(),
    }
}

fn with_ci(mut m: MetricValue, lo: f64, hi: f64) -> MetricValue {
    m.ci_low = Some((lo * 1e6).round() / 1e6);
    m.ci_high = Some((hi * 1e6).round() / 1e6);
    m
}

fn home_cfg(g: &serde_json::Value) -> HomeConfig {
    let mut c = HomeConfig::default();
    if let Some(d) = g.get("devices").and_then(|v| v.as_array())
        && let (Some(a), Some(b)) = (d.first().and_then(|x| x.as_u64()), d.get(1).and_then(|x| x.as_u64()))
    {
        c.devices = (a as u32, b as u32);
    }
    if let Some(s) = g.get("randomized_mac_share").and_then(|v| v.as_f64()) {
        c.randomized_mac_share = s;
    }
    c
}

fn tier_of(v: &serde_json::Value) -> Tier {
    match v.get("tier").and_then(|t| t.as_str()) {
        Some("observe") => Tier::Observe,
        Some("discover") => Tier::Discover,
        _ => Tier::Probe,
    }
}

// ---------------------------------------------------------------------------------------------
// Fingerprint: simulated devices → the same feature extraction the server does → classify.
// ---------------------------------------------------------------------------------------------

/// Features per truth device from simulated observations only (mirrors nc-server assess::fingerprint_network:
/// MAC/vendor, reply TTL, open TCP ports, announced names/services/attributes). The truth is used only to
/// group observations by device (which the real pipeline does via identity resolution) and for the vendor
/// an OUI database would return for a globally administered MAC.
pub fn features_from_observations(
    net: &LabNetwork,
    envs: &[ObservationEnvelope],
    truth_of: &BTreeMap<Ulid, String>,
) -> BTreeMap<String, DeviceFeatures> {
    let mut out: BTreeMap<String, DeviceFeatures> = BTreeMap::new();
    let gw = net.subnets.iter().find(|s| s.cidr.contains('.')).map(|s| s.gateway_ip.clone());
    for e in envs {
        let Some(dev) = truth_of.get(&e.observation_id) else { continue };
        let f = out.entry(dev.clone()).or_default();
        if e.kind == discovery_kinds::PROBE_RESULT {
            let Ok(p) = serde_json::from_value::<ProbeResult>(e.payload.clone()) else { continue };
            if p.outcome != ProbeOutcome::Reply {
                continue;
            }
            if let Some(mac) = &p.mac {
                f.mac.get_or_insert_with(|| mac.clone());
            }
            if p.method == ProbeMethod::Icmp {
                f.reply_ttl = p.ttl;
            }
            if p.method == ProbeMethod::Tcp
                && let Some(port) = p.port
                && !f.open_ports.contains(&port)
            {
                f.open_ports.push(port);
            }
            if gw.as_deref() == Some(p.target.as_str()) {
                f.is_gateway = true;
            }
        } else if e.kind == discovery_kinds::SERVICE_ANNOUNCEMENT {
            let Ok(a) = serde_json::from_value::<ServiceAnnouncement>(e.payload.clone()) else { continue };
            for n in a.names {
                if !f.names.contains(&n) {
                    f.names.push(n);
                }
            }
            for s in a.services {
                if !f.services.contains(&s) {
                    f.services.push(s);
                }
            }
            f.attributes.extend(a.attributes);
        }
    }
    for (id, f) in &mut out {
        f.open_ports.sort_unstable();
        if let Some(mac) = &f.mac {
            f.mac_randomized = u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).map(|b| b & 0x02 != 0).unwrap_or(false);
        }
        if !f.mac_randomized
            && let Some(d) = net.devices.iter().find(|d| &d.id == id)
        {
            f.oui_vendor = d.vendor.clone();
        }
    }
    out
}

fn fingerprint_experiment(m: &ExperimentManifest, progress: Progress<'_>) -> Outcome {
    let root = Rng::new(m.seed);
    let cfg = home_cfg(&m.generator);
    let plan = ScanPlan {
        tier: tier_of(&m.visibility),
        rounds: m.visibility.get("rounds").and_then(|v| v.as_u64()).unwrap_or(2) as u32,
        ..ScanPlan::default()
    };
    let reps = m.replicates.max(1);
    let (mut truth, mut pred, mut conf, mut correct, mut p_truth) = (vec![], vec![], vec![], vec![], vec![]);
    let mut committed = 0u64;
    let mut committed_ok = 0u64;
    let mut no_features = 0u64;
    for r in 0..reps {
        progress("fingerprint", u64::from(r), u64::from(reps));
        let net = generate::home(root.fork(u64::from(r)).next_u64(), m.start, &cfg);
        let mut srng = root.fork(10_000 + u64::from(r));
        let out = sim::simulate(&net, &Visibility::default(), &plan, &mut srng);
        let feats = features_from_observations(&net, &out.envelopes, &out.truth_of_observation);
        for d in &net.devices {
            let f = feats.get(&d.id).cloned().unwrap_or_default();
            if f == DeviceFeatures::default() {
                no_features += 1;
            }
            let fp = nc_engine::fingerprint::classify(&f);
            let best = fp.distribution.first().map(|c| (c.class, c.p)).unwrap_or((DeviceClass::Unknown, 0.0));
            truth.push(d.class);
            pred.push(fp.class);
            conf.push(best.1);
            correct.push(best.0 == d.class);
            let pt = fp.distribution.iter().find(|c| c.class == d.class).map(|c| c.p).unwrap_or(0.0);
            p_truth.push(pt);
            if fp.class != DeviceClass::Unknown {
                committed += 1;
                if fp.class == d.class {
                    committed_ok += 1;
                }
            }
        }
    }
    progress("fingerprint", u64::from(reps), u64::from(reps));
    let n = truth.len() as u64;
    let acc_all = metrics::classification::accuracy(&truth, &pred);
    let macro_f1 = metrics::classification::macro_f1(&truth, &pred);
    let ll = metrics::classification::log_loss(&p_truth, 1e-6);
    let calibration = metrics::calibration::reliability(&conf, &correct, 10);
    let ece = metrics::calibration::ece(&conf, &correct, 10);
    let cov = committed as f64 / n.max(1) as f64;
    let prec = committed_ok as f64 / committed.max(1) as f64;
    let (lo, hi) = metrics::intervals::wilson(committed_ok, committed, 1.96);

    // Per-class table.
    let mut rows = vec![];
    let classes: BTreeSet<DeviceClass> = truth.iter().copied().collect();
    for c in &classes {
        let idx: Vec<usize> = (0..truth.len()).filter(|i| truth[*i] == *c).collect();
        let k = idx.len();
        let ok = idx.iter().filter(|i| pred[**i] == *c).count();
        let unk = idx.iter().filter(|i| pred[**i] == DeviceClass::Unknown).count();
        rows.push(vec![
            format!("{c:?}"),
            k.to_string(),
            format!("{:.2}", ok as f64 / k.max(1) as f64),
            format!("{:.2}", unk as f64 / k.max(1) as f64),
        ]);
    }
    let mut algorithms = BTreeMap::new();
    algorithms.insert(nc_engine::fingerprint::ALGORITHM.0.to_string(), nc_engine::fingerprint::ALGORITHM.1.to_string());
    Outcome {
        metrics: vec![
            metric("accuracy_all", acc_all, n, &[]),
            metric("coverage_committed", cov, n, &[]),
            with_ci(metric("precision_when_committed", prec, committed, &[]), lo, hi),
            metric("macro_f1", macro_f1, n, &[]),
            metric("log_loss", ll, n, &[]),
            metric("ece", ece, n, &[]),
            metric("devices_without_features", no_features as f64 / n.max(1) as f64, n, &[]),
        ],
        calibration,
        tables: vec![ResultTable {
            title: "Per class: recall and abstention".into(),
            columns: vec!["class".into(), "devices".into(), "recall".into(), "unknown share".into()],
            rows,
        }],
        notes: vec![
            "Confidence = probability of the top class (also for 'unknown' abstentions); correct = top class equals the truth.".into(),
            "Devices with no observable features are expected to be 'unknown' (ADR 0006: abstain rather than guess).".into(),
        ],
        algorithms,
    }
}

// ---------------------------------------------------------------------------------------------
// Discovery: simulated observations replayed through the real store (identity resolution + graph).
// ---------------------------------------------------------------------------------------------

fn cell_visibility(cell: &str) -> (Visibility, bool) {
    let mut v = Visibility::default();
    let mut isolated = false;
    match cell {
        "sleepy" => v.sleep_scale = 2.0,
        "multicast_filtered" => v.multicast_filtered = true,
        "isolated" => isolated = true,
        "lossy_public" => {
            v.loss = 0.15;
            v.public_firewall_profile = true;
        }
        _ => {}
    }
    (v, isolated)
}

async fn replay(store: &Store, label: &str, net: &LabNetwork, out: &sim::SimOutput) -> Result<Ulid, String> {
    let e = |e: nc_store::StoreError| e.to_string();
    let observer = out.observer_id;
    store.upsert_observer(observer, "simulated", None, Some("nc-lab"), env!("CARGO_PKG_VERSION")).await.map_err(e)?;
    let network = store.upsert_network(&serde_json::json!({ "lab": label }), Some(label)).await.map_err(e)?;
    let _ = store.close_dangling_sessions(observer).await;
    let session = store.create_session(observer, Some(network), Tier::Probe).await.map_err(|x| format!("{x:?}"))?;
    let sid: Ulid = session.id.parse().map_err(|_| "bad session id".to_string())?;
    let envs: Vec<ObservationEnvelope> = out
        .envelopes
        .iter()
        .cloned()
        .map(|mut x| {
            x.session_id = sid;
            x
        })
        .collect();
    store.insert_observations(&envs).await.map_err(e)?;
    // Same identity resolution the discovery engine performs for each positive probe result.
    let mut anns: BTreeMap<String, ServiceAnnouncement> = BTreeMap::new();
    for x in &envs {
        if x.kind == discovery_kinds::SERVICE_ANNOUNCEMENT
            && let Ok(a) = serde_json::from_value::<ServiceAnnouncement>(x.payload.clone())
        {
            anns.insert(a.ip.clone(), a);
        }
    }
    for x in &envs {
        if x.kind != discovery_kinds::PROBE_RESULT {
            continue;
        }
        let Ok(p) = serde_json::from_value::<ProbeResult>(x.payload.clone()) else { continue };
        if p.outcome != ProbeOutcome::Reply {
            continue;
        }
        store.resolve_sighting(network, &p.target, p.mac.as_deref(), p.method, anns.get(&p.target), p.at).await.map_err(e)?;
    }
    let _ = store.end_session(sid, "lab replay finished").await;
    let _ = net;
    Ok(network)
}

async fn discovery_experiment(m: &ExperimentManifest, store: &Store, progress: Progress<'_>) -> Result<Outcome, String> {
    let root = Rng::new(m.seed);
    let cfg = home_cfg(&m.generator);
    let cells: Vec<String> = m
        .visibility
        .get("cells")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_else(|| vec!["clean".into()]);
    let rounds = m.visibility.get("rounds").and_then(|v| v.as_u64()).unwrap_or(3) as u32;
    let reps = m.replicates.max(1);
    let total = (cells.len() as u64) * u64::from(reps);
    let mut done = 0u64;
    let mut metrics_out = vec![];
    let mut rows = vec![];
    let label_base = format!("lab-{}", &manifest_hash(m)[..12]);
    for cell in &cells {
        let (vis, isolated) = cell_visibility(cell);
        let (mut recall_sum, mut phantom_sum, mut pf1_sum, mut b3_sum, mut edges_ev_ok) = (0.0, 0.0, 0.0, 0.0, 0u64);
        for r in 0..reps {
            progress(&format!("discovery:{cell}"), done, total);
            let mut net = generate::home(root.fork(u64::from(r)).next_u64(), m.start, &cfg);
            if isolated {
                for s in &mut net.subnets {
                    s.client_isolation = true;
                }
            }
            let plan = ScanPlan { tier: Tier::Probe, rounds, ..ScanPlan::default() };
            let mut srng = root.fork(1_000_000 + u64::from(r)).fork(cell.len() as u64);
            let out = sim::simulate(&net, &vis, &plan, &mut srng);
            let label = format!("{label_base}-{cell}-{r}");
            let network = replay(store, &label, &net, &out).await?;
            let devices = store.list_devices(Some(network), None).await.map_err(|e| e.to_string())?;
            // Truth: devices other than the observer.
            let truth_ids: BTreeSet<&str> = net.devices.iter().map(|d| d.id.as_str()).collect();
            // Map store devices → truth device via their MACs (the identity-resolution output).
            let mut found_truth: BTreeSet<String> = BTreeSet::new();
            let mut phantoms = 0usize;
            let (mut truth_labels, mut pred_labels) = (vec![], vec![]);
            for d in &devices {
                let Ok(id) = d.id.parse::<Ulid>() else { continue };
                let detail = store.device_detail(id).await.map_err(|e| e.to_string())?;
                let macs: Vec<String> =
                    detail.map(|x| x.identifiers.into_iter().filter(|i| i.kind == "mac").map(|i| i.value).collect()).unwrap_or_default();
                let mut owners: BTreeSet<String> = macs.iter().filter_map(|mac| out.ground_truth_mac_owner.get(mac).cloned()).collect();
                // A device stored without any MAC (e.g. the ARP reply was lost but ICMP answered) is not a
                // phantom when its address belongs to a truth device: fall back to the IP.
                if owners.is_empty()
                    && macs.is_empty()
                    && let Some(t) = d.current_ip.as_deref().and_then(|ip| net.devices.iter().find(|x| x.ip == ip))
                {
                    owners.insert(t.id.clone());
                }
                if owners.is_empty() {
                    phantoms += 1;
                }
                for mac in &macs {
                    if let Some(o) = out.ground_truth_mac_owner.get(mac) {
                        truth_labels.push(o.clone());
                        pred_labels.push(d.id.clone());
                    }
                }
                found_truth.extend(owners.into_iter().filter(|o| truth_ids.contains(o.as_str())));
            }
            recall_sum += found_truth.len() as f64 / truth_ids.len().max(1) as f64;
            phantom_sum += phantoms as f64 / devices.len().max(1) as f64;
            let (_, _, pf1) = metrics::clustering::pairwise_prf(&truth_labels, &pred_labels);
            let (_, _, b3) = metrics::clustering::b_cubed(&truth_labels, &pred_labels);
            pf1_sum += pf1;
            b3_sum += b3;
            // Real graph builder on the replayed evidence: every edge must carry evidence.
            if let Ok(g) = nc_engine::graph_build::build_and_store(store, network, "l3_connectivity").await
                && g.edges.iter().all(|e| e.evidence_count > 0)
            {
                edges_ev_ok += 1;
            }
            done += 1;
        }
        let k = f64::from(reps);
        let p = [("cell", cell.as_str())];
        metrics_out.push(metric("device_recall", recall_sum / k, u64::from(reps), &p));
        metrics_out.push(metric("phantom_rate", phantom_sum / k, u64::from(reps), &p));
        metrics_out.push(metric("identity_pairwise_f1", pf1_sum / k, u64::from(reps), &p));
        metrics_out.push(metric("identity_bcubed_f1", b3_sum / k, u64::from(reps), &p));
        metrics_out.push(metric("graph_edges_with_evidence", edges_ev_ok as f64 / k, u64::from(reps), &p));
        rows.push(vec![
            cell.clone(),
            format!("{:.2}", recall_sum / k),
            format!("{:.3}", phantom_sum / k),
            format!("{:.3}", pf1_sum / k),
            format!("{:.3}", b3_sum / k),
        ]);
    }
    progress("discovery", total, total);
    let mut algorithms = BTreeMap::new();
    algorithms.insert(nc_engine::graph_build::ALGORITHM.0.to_string(), nc_engine::graph_build::ALGORITHM.1.to_string());
    algorithms.insert("identity-resolution".into(), "nc-store resolve_sighting".into());
    Ok(Outcome {
        metrics: metrics_out,
        calibration: vec![],
        tables: vec![ResultTable {
            title: "Discovery and identity by visibility condition".into(),
            columns: vec!["condition".into(), "recall".into(), "phantom rate".into(), "identity pairwise F1".into(), "B-cubed F1".into()],
            rows,
        }],
        notes: vec![
            "Observations are replayed into a separate lab database through the same store code the server uses (insert + identity resolution + graph builder).".into(),
            "Recall counts truth devices that resolved to at least one stored device; sleeping devices that never answered in any round count as misses.".into(),
        ],
        algorithms,
    })
}

// ---------------------------------------------------------------------------------------------
// Graph validation on classic models.
// ---------------------------------------------------------------------------------------------

fn graph_experiment(m: &ExperimentManifest, progress: Progress<'_>) -> Outcome {
    use crate::generate::classic;
    let root = Rng::new(m.seed);
    let n = m.generator.get("n").and_then(|v| v.as_u64()).unwrap_or(150) as usize;
    let reps = m.replicates.max(1);
    let mut rows = vec![];
    let mut metrics_out = vec![];
    let models = ["erdos_renyi", "barabasi_albert", "watts_strogatz", "stochastic_block"];
    let total = (models.len() as u64) * u64::from(reps);
    let mut done = 0;
    for model in models {
        let (mut agree, mut checks, mut edges_sum, mut ap_sum) = (0u64, 0u64, 0usize, 0usize);
        for r in 0..reps {
            progress(&format!("graph:{model}"), done, total);
            let mut rng = root.fork(u64::from(r)).fork(model.len() as u64);
            let edges = match model {
                "erdos_renyi" => classic::erdos_renyi(n, 4.0 / n as f64, &mut rng),
                "barabasi_albert" => classic::barabasi_albert(n, 2, &mut rng),
                "watts_strogatz" => classic::watts_strogatz(n, 4, 0.1, &mut rng),
                _ => classic::stochastic_block(&[n / 3, n / 3, n - 2 * (n / 3)], 0.12, 0.005, &mut rng),
            };
            edges_sum += edges.len();
            let (ok, c, aps) = validate_articulation(n, &edges);
            agree += ok;
            checks += c;
            ap_sum += aps;
            done += 1;
        }
        let k = f64::from(reps);
        metrics_out.push(metric("articulation_agreement", agree as f64 / checks.max(1) as f64, checks, &[("model", model)]));
        rows.push(vec![model.to_string(), format!("{:.0}", edges_sum as f64 / k), format!("{:.1}", ap_sum as f64 / k), format!("{agree}/{checks}")]);
    }
    progress("graph", total, total);
    Outcome {
        metrics: metrics_out,
        calibration: vec![],
        tables: vec![ResultTable {
            title: "Classic models: articulation points (nc-graph Tarjan vs brute-force removal)".into(),
            columns: vec!["model".into(), "mean edges".into(), "mean articulation points".into(), "nodes agreeing".into()],
            rows,
        }],
        notes: vec!["Classic random graphs are negative controls: they validate algorithms, not realism (plan §8.1).".into()],
        algorithms: BTreeMap::from([("nc-graph".to_string(), "articulation_points".to_string())]),
    }
}

/// Compare nc-graph articulation points against brute force (remove each node, count components).
/// Returns (nodes agreeing, nodes checked, articulation points found).
fn validate_articulation(n: usize, edges: &[(usize, usize)]) -> (u64, u64, usize) {
    let g = nc_graph::Graph::from_edges(n, false, edges.iter().map(|&(a, b)| (a, b, 1.0)));
    let fast: BTreeSet<usize> = nc_graph::articulation_points(&g).into_iter().collect();
    let comps = |skip: Option<usize>| -> usize {
        let mut adj = vec![vec![]; n];
        for &(a, b) in edges {
            if Some(a) != skip && Some(b) != skip {
                adj[a].push(b);
                adj[b].push(a);
            }
        }
        let mut seen = vec![false; n];
        let mut c = 0;
        for s in 0..n {
            if Some(s) == skip || seen[s] {
                continue;
            }
            c += 1;
            let mut st = vec![s];
            seen[s] = true;
            while let Some(u) = st.pop() {
                for &v in &adj[u] {
                    if !seen[v] {
                        seen[v] = true;
                        st.push(v);
                    }
                }
            }
        }
        c
    };
    let base = comps(None);
    let mut agree = 0;
    for v in 0..n {
        let isolated = !edges.iter().any(|&(a, b)| a == v || b == v);
        // Removing an isolated vertex lowers the count by one; a cut vertex raises it.
        let after = comps(Some(v));
        let brute = !isolated && after > base;
        if brute == fast.contains(&v) {
            agree += 1;
        }
    }
    (agree, n as u64, fast.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_hash_is_stable_and_sensitive() {
        let p = presets();
        assert_eq!(manifest_hash(&p[0]), manifest_hash(&p[0].clone()));
        let mut q = p[0].clone();
        q.seed = 2;
        assert_ne!(manifest_hash(&p[0]), manifest_hash(&q));
    }

    #[tokio::test]
    async fn nat_and_fingerprint_are_reproducible() {
        for kind in [ExperimentKind::NatCalibration, ExperimentKind::Fingerprint, ExperimentKind::GraphValidation, ExperimentKind::Presence] {
            let mut m = presets().into_iter().find(|p| p.kind == kind).unwrap();
            m.replicates = 3;
            let a = run(Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
            let b = run(Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
            assert_eq!(a.status, ExperimentStatus::Completed, "{kind:?}: {:?}", a.error);
            assert_eq!(a.output_hash, b.output_hash, "{kind:?} not reproducible");
            m.seed = 99;
            let c = run(Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
            assert_ne!(a.output_hash, c.output_hash, "{kind:?} ignores the seed");
        }
    }

    #[test]
    fn brute_force_articulation_on_a_path() {
        // 0-1-2: node 1 is the only cut vertex.
        let (agree, checked, _) = validate_articulation(3, &[(0, 1), (1, 2)]);
        assert_eq!((agree, checked), (3, 3));
    }
}
