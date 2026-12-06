//! Observation simulator (plan section 8.2): truth + vantage + visibility → the same `ObservationEnvelope`s the
//! real collectors produce (interface snapshot, probe results, announcements, traceroutes, public IP, Wi-Fi
//! survey), in simulated time from `net.start`. Deterministic: same network, visibility, plan and RNG state give
//! byte-identical output.
//!
//! Mirrors nc-server's discovery engine: only *positive* probe results are stored (Reply, and TCP Refused,
//! which proves the host is alive); announcements are stored as `service_announcement` without a probe result.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};
use nc_model::{
    ENVELOPE_SCHEMA_VERSION, Method, ObservationEnvelope, PrivacyClass, Source, SubjectHints, TCP_PORTS, Tier, kinds, upstream_kinds, wifi_kinds,
};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthDevice, Visibility};

mod discovery;
mod radio;
mod upstream;

pub use upstream::stun_mappings;

pub const COLLECTOR: &str = "nc-lab/sim";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanPlan {
    pub tier: Tier,
    pub rounds: u32,
    pub round_interval_s: u32,
    pub ports: Vec<u16>,
    pub traceroute: bool,
    pub stun: bool,
    pub wifi_scan: bool,
}

impl Default for ScanPlan {
    fn default() -> Self {
        Self { tier: Tier::Probe, rounds: 1, round_interval_s: 300, ports: TCP_PORTS.to_vec(), traceroute: true, stun: true, wifi_scan: true }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimOutput {
    pub observer_id: Ulid,
    pub session_id: Ulid,
    /// Sorted by (observed_at, observation_id).
    pub envelopes: Vec<ObservationEnvelope>,
    /// observation_id → truth device id, for observations about one device.
    pub truth_of_observation: BTreeMap<Ulid, String>,
    /// Every MAC a device (or the observer) ever used → its truth id.
    pub ground_truth_mac_owner: BTreeMap<String, String>,
}

/// Envelope sink shared by the simulator parts.
pub(crate) struct Ctx {
    observer_id: Ulid,
    session_id: Ulid,
    ids: Rng,
    envelopes: Vec<ObservationEnvelope>,
    truth: BTreeMap<Ulid, String>,
}

impl Ctx {
    pub(crate) fn emit<T: Serialize>(&mut self, at: DateTime<Utc>, kind: &str, payload: &T, privacy_class: PrivacyClass, about: Option<&str>) {
        let observation_id = self.ids.ulid(at);
        self.envelopes.push(ObservationEnvelope {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            observation_id,
            observer_id: self.observer_id,
            session_id: self.session_id,
            observed_at: at,
            source: Source { collector: COLLECTOR.into(), collector_version: env!("CARGO_PKG_VERSION").into(), platform: "simulated".into() },
            method: Method::Synthetic,
            kind: kind.into(),
            subject_hints: SubjectHints::default(),
            payload: serde_json::to_value(payload).unwrap_or_default(),
            privacy_class,
        });
        if let Some(d) = about {
            self.truth.insert(observation_id, d.to_string());
        }
    }
}

/// MAC a device shows at time `t` (its MAC timeline; rotations are ≥ 24 h apart by construction).
pub(crate) fn mac_at(d: &TruthDevice, t: DateTime<Utc>) -> String {
    d.macs.iter().rev().find(|(from, _)| *from <= t).or(d.macs.first()).map_or_else(|| d.hw_mac.clone(), |m| m.1.clone())
}

/// Fixed part of the observer's link RTT (ms): Wi-Fi airtime floor vs wired.
pub(crate) fn link_base_ms(vis: &Visibility) -> f64 {
    if vis.vantage == "wired" { 0.3 } else { 1.0 }
}

/// One RTT sample over the observer's own link: base + heavy-tailed jitter (median/p95 from `vis`).
pub(crate) fn link_rtt_ms(vis: &Visibility, r: &mut Rng) -> f64 {
    link_base_ms(vis) + r.lognormal_median_p95(vis.jitter_median_ms, vis.jitter_p95_ms)
}

pub(crate) fn ip_key(ip: &str) -> u32 {
    ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX)
}

/// Simulate one observation session of `plan` against `net` under `vis`.
pub fn simulate(net: &LabNetwork, vis: &Visibility, plan: &ScanPlan, rng: &mut Rng) -> SimOutput {
    let mut ids = rng.fork(0x1D5);
    let mut r_disc = rng.fork(0xD15C);
    let mut r_up = rng.fork(0x0975);
    let mut r_air = rng.fork(0xA1E);
    // Advance the caller's stream so consecutive simulations with the same RNG differ.
    let _ = rng.next_u64();
    let observer_id = ids.ulid(net.start);
    let session_id = ids.ulid(net.start);
    let mut ctx = Ctx { observer_id, session_id, ids, envelopes: vec![], truth: BTreeMap::new() };
    let t0 = net.start;
    let subnet = net.subnets.iter().find(|s| s.id == net.observer.subnet).or(net.subnets.first());
    let gw = subnet.and_then(|s| net.devices.iter().find(|d| d.ip == s.gateway_ip));
    let wifi = vis.vantage != "wired";

    let snap = radio::snapshot(net, vis, subnet, t0 + Duration::seconds(1), &mut r_air);
    ctx.emit(snap.observed_at, kinds::INTERFACE_SNAPSHOT, &snap, PrivacyClass::Normal, None);
    if plan.wifi_scan && wifi {
        let survey = radio::survey(net, t0 + Duration::seconds(2), &mut r_air);
        ctx.emit(survey.at, wifi_kinds::WIFI_SURVEY, &survey, PrivacyClass::ThirdPartyIdentifier, None);
    }

    if let Some(subnet) = subnet {
        let mut hosts: Vec<&TruthDevice> = net.devices.iter().filter(|d| d.subnet == subnet.id && d.ip != net.observer.ip).collect();
        hosts.sort_by_key(|d| ip_key(&d.ip));
        for round in 0..plan.rounds {
            let rs = t0 + Duration::seconds(5) + Duration::seconds(i64::from(round) * i64::from(plan.round_interval_s.max(1)));
            discovery::round(&mut ctx, &mut r_disc, net, vis, plan, subnet, gw, &hosts, rs);
        }
    }

    let t_up = t0 + Duration::seconds(65);
    if plan.traceroute {
        let gw_ip = subnet.map(|s| s.gateway_ip.clone()).unwrap_or_default();
        for (i, target) in ["8.8.8.8", "1.1.1.1"].into_iter().enumerate() {
            let tr = upstream::traceroute(net, vis, &gw_ip, target, t_up + Duration::seconds(3 * i as i64), &mut r_up);
            ctx.emit(tr.at, upstream_kinds::TRACEROUTE, &tr, PrivacyClass::Normal, None);
        }
    }
    if plan.stun {
        let p = upstream::public_ip(net, t_up + Duration::seconds(8));
        ctx.emit(p.at, upstream_kinds::PUBLIC_IP, &p, PrivacyClass::Normal, None);
    }

    let Ctx { mut envelopes, truth, .. } = ctx;
    envelopes.sort_by(|a, b| a.observed_at.cmp(&b.observed_at).then(a.observation_id.cmp(&b.observation_id)));
    let mut owners = BTreeMap::new();
    for d in net.devices.iter().chain(std::iter::once(&net.observer)) {
        owners.insert(d.hw_mac.clone(), d.id.clone());
        for (_, m) in &d.macs {
            owners.insert(m.clone(), d.id.clone());
        }
    }
    SimOutput { observer_id, session_id, envelopes, truth_of_observation: truth, ground_truth_mac_owner: owners }
}

#[cfg(test)]
mod tests;
