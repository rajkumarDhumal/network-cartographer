//! Identity linking across MAC rotation: Fellegi–Sunter record linkage with EM-fitted m/u (plan Phase 9b).
//!
//! Phones, tablets and laptops use randomized ("private") MAC addresses that may change per network, per
//! connection or per day, so one physical device shows up as several device records over time. This module
//! scores pairs of records and **proposes** "same device" links; it never merges anything (the owner reviews).
//!
//! **Blocking** (which pairs are compared at all): the MACs differ, at least one MAC is randomized (two
//! different globally unique MACs are two NICs), and the lifetimes do not overlap by more than
//! [`BLOCK_OVERLAP_MIN`] minutes (one radio cannot hold two addresses at once). Smaller overlaps are compared
//! but disagree strongly on the `concurrent` field.
//!
//! **Fields** (each Agree / Disagree / Missing): `hostname` (normalized; generic names such as "iPhone" or
//! "android" count as missing), `dhcp_params` (DHCP option 55 list), `vendor_class` (option 60), `mdns_names`
//! (any shared announced name), `services` (services + open ports, Jaccard ≥ 0.5), `ttl`, `vendor` (OUI; only
//! when neither MAC is randomized), `device_class`, `adjacent` (one record appears within 10 minutes after the
//! other disappears) and `concurrent` (Agree = never online together, Disagree = overlapping presence).
//!
//! **Weights**: log2(m/u) on agreement, log2((1−m)/(1−u)) on disagreement, 0 when missing; the total weight plus
//! the prior log-odds of a match among candidate pairs gives the posterior. m/u/prevalence are fitted by EM
//! (Winkler) with Beta pseudo-counts toward the defaults, clamped to [0.01, 0.99], and reverted to the defaults
//! when a field's fit inverts (m ≤ u) or there are too few candidate pairs.
//!
//! **Dependence corrections** (conditional independence is badly violated within a household):
//! - DHCP option 55, option 60, services/ports and TTL all follow from the OS build: among those, only the
//!   strongest agreement counts (every disagreement still counts), in EM and in scoring alike.
//! - Names (hostname / mDNS) that are generic ("iPhone", phone model names such as "Galaxy-S23") or that two
//!   records carried while online at the same time ([`ambiguous_names`]) are treated as missing.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use nc_model::{Agreement, FieldComparison, IdentityLink, LinkDecision, ReviewState};

pub const ALGORITHM: (&str, &str) = ("identity-fs", "0.1.0");

/// Lifetimes overlapping by more than this many minutes are never compared (blocked).
pub const BLOCK_OVERLAP_MIN: i64 = 30;
/// Overlap above this many minutes counts as concurrent presence (field `concurrent` disagrees).
pub const CONCURRENT_MIN: i64 = 2;
/// One record appearing within this many minutes after the other disappears counts as adjacent.
pub const ADJACENT_MIN: i64 = 10;
/// EM keeps the default parameters below this many candidate pairs.
pub const MIN_EM_PAIRS: usize = 30;
/// Beta pseudo-count pulling each fitted m/u toward its default (MAP-EM).
const PSEUDO: f64 = 8.0;

pub const FIELDS: [&str; 10] =
    ["hostname", "dhcp_params", "vendor_class", "mdns_names", "services", "ttl", "vendor", "device_class", "adjacent", "concurrent"];

/// Hostnames that many unrelated devices share: agreement on them is no evidence.
const GENERIC_HOSTNAMES: [&str; 14] = [
    "iphone",
    "ipad",
    "android",
    "localhost",
    "unknown",
    "galaxy",
    "pixel",
    "espressif",
    "esp32",
    "esp8266",
    "macbook",
    "macbook-pro",
    "macbook-air",
    "windows",
];

/// One device record as the store knows it (one MAC address over its lifetime).
#[derive(Debug, Clone)]
pub struct Record {
    pub device_id: String,
    pub label: String,
    pub mac: Option<String>,
    pub mac_randomized: bool,
    pub hostname: Option<String>,
    pub dhcp_params: Option<String>,
    pub vendor_class: Option<String>,
    pub mdns_names: Vec<String>,
    pub services: Vec<String>,
    pub open_ports: BTreeSet<u16>,
    pub ttl: Option<u8>,
    pub vendor: Option<String>,
    pub device_class: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Per-field P(agree | match) = m and P(agree | non-match) = u.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldParams {
    pub m: f64,
    pub u: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FsModel {
    /// Keyed by the names in [`FIELDS`].
    pub fields: BTreeMap<String, FieldParams>,
    /// P(match) among candidate pairs (after blocking).
    pub prevalence: f64,
    /// Posterior P(match) at or above which a pair is proposed as a Link.
    pub upper_p: f64,
    /// Posterior P(match) at or above which a pair is shown as Possible.
    pub lower_p: f64,
    /// Candidate pairs the last EM fit used (0 = defaults).
    pub fitted_pairs: usize,
    pub em_iterations: usize,
    /// Normalized host/mDNS names carried by two records that were online at the same time: two devices share
    /// the name (e.g. a phone model name), so agreement on it is no evidence. Filled by `fit_em` and `link`.
    pub ambiguous_names: BTreeSet<String>,
}

impl Default for FsModel {
    fn default() -> Self {
        let defaults: [(&str, f64, f64); 10] = [
            ("hostname", 0.95, 0.05),
            ("dhcp_params", 0.97, 0.35),
            ("vendor_class", 0.97, 0.4),
            ("mdns_names", 0.9, 0.03),
            ("services", 0.85, 0.15),
            ("ttl", 0.99, 0.6),
            ("vendor", 0.97, 0.25),
            ("device_class", 0.9, 0.35),
            ("adjacent", 0.4, 0.05),
            ("concurrent", 0.99, 0.6),
        ];
        Self {
            fields: defaults.iter().map(|(k, m, u)| ((*k).to_string(), FieldParams { m: *m, u: *u })).collect(),
            prevalence: 0.05,
            upper_p: 0.9,
            lower_p: 0.5,
            fitted_pairs: 0,
            ambiguous_names: BTreeSet::new(),
            em_iterations: 0,
        }
    }
}

impl FsModel {
    /// Total weight (log2) at which the posterior reaches `p` under the model's prevalence.
    pub fn weight_for(&self, p: f64) -> f64 {
        let p = p.clamp(1e-9, 1.0 - 1e-9);
        let prev = self.prevalence.clamp(1e-9, 1.0 - 1e-9);
        (p / (1.0 - p)).log2() - (prev / (1.0 - prev)).log2()
    }
    /// Weight threshold for Link.
    pub fn upper(&self) -> f64 {
        self.weight_for(self.upper_p)
    }
    /// Weight threshold for Possible.
    pub fn lower(&self) -> f64 {
        self.weight_for(self.lower_p)
    }
    /// Posterior P(match) for a total weight.
    pub fn probability(&self, weight: f64) -> f64 {
        let prev = self.prevalence.clamp(1e-9, 1.0 - 1e-9);
        let lo = weight + (prev / (1.0 - prev)).log2();
        1.0 / (1.0 + (-lo).exp2())
    }
    fn params(&self, field: &str) -> FieldParams {
        self.fields.get(field).copied().unwrap_or(FieldParams { m: 0.5, u: 0.5 })
    }
}

pub fn link_id(a: &str, b: &str) -> String {
    if a <= b { format!("{a}~{b}") } else { format!("{b}~{a}") }
}

fn norm_host(h: &str) -> String {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = h.strip_suffix(".local").or_else(|| h.strip_suffix(".lan")).or_else(|| h.strip_suffix(".home")).unwrap_or(&h);
    h.split('.').next().unwrap_or("").replace(['_', ' ', '\''], "-")
}

/// Phone model names (the default Android device name is the model): shared by every phone of that model.
const MODEL_PREFIXES: [&str; 10] = ["galaxy-", "pixel-", "redmi-", "oneplus-", "xiaomi-", "huawei-", "oppo-", "vivo-", "moto-", "sm-"];

fn generic_host(h: &str) -> bool {
    let t = h.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '(' || c == ')');
    GENERIC_HOSTNAMES.contains(&t) || MODEL_PREFIXES.iter().any(|p| h.starts_with(p))
}

fn minutes(d: Duration) -> i64 {
    d.num_minutes()
}

/// Overlap of the two lifetimes in minutes (negative = gap).
fn overlap_min(a: &Record, b: &Record) -> i64 {
    minutes(a.last_seen.min(b.last_seen) - a.first_seen.max(b.first_seen))
}

/// The blocking rule: is this pair compared at all?
pub fn candidate(a: &Record, b: &Record) -> bool {
    if a.device_id == b.device_id {
        return false;
    }
    if let (Some(x), Some(y)) = (&a.mac, &b.mac) {
        if x.eq_ignore_ascii_case(y) {
            return false;
        }
        if !a.mac_randomized && !b.mac_randomized {
            return false;
        }
    }
    overlap_min(a, b) <= BLOCK_OVERLAP_MIN
}

fn agree(x: bool) -> Agreement {
    if x { Agreement::Agree } else { Agreement::Disagree }
}

fn opt_eq(a: &Option<String>, b: &Option<String>) -> Agreement {
    match (a, b) {
        (Some(x), Some(y)) if !x.trim().is_empty() && !y.trim().is_empty() => agree(x.trim().eq_ignore_ascii_case(y.trim())),
        _ => Agreement::Missing,
    }
}

fn service_set(r: &Record) -> BTreeSet<String> {
    r.services
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .chain(r.open_ports.iter().map(|p| format!("tcp/{p}")))
        .filter(|s| !s.is_empty())
        .collect()
}

/// (agreements in [`FIELDS`] order, evidence notes).
fn compare_fields(a: &Record, b: &Record, ambiguous: &BTreeSet<String>) -> (Vec<Agreement>, Vec<String>) {
    let mut notes = vec![];
    let hostname = match (a.hostname.as_deref().map(norm_host), b.hostname.as_deref().map(norm_host)) {
        (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => {
            if x == y && (generic_host(&x) || ambiguous.contains(&x)) {
                notes.push(format!("Both are named '{x}', but that name is too common (or used by two devices at once) to count."));
                Agreement::Missing
            } else {
                if x == y {
                    notes.push(format!("Same hostname '{x}'."));
                }
                agree(x == y)
            }
        }
        _ => Agreement::Missing,
    };
    let dhcp = opt_eq(&a.dhcp_params, &b.dhcp_params);
    if dhcp == Agreement::Agree {
        notes.push("Same DHCP parameter request list (same OS build family).".into());
    }
    let vc = opt_eq(&a.vendor_class, &b.vendor_class);
    let names = |r: &Record| -> BTreeSet<String> {
        r.mdns_names.iter().map(|n| norm_host(n)).filter(|n| !n.is_empty() && !generic_host(n) && !ambiguous.contains(n)).collect()
    };
    let (an, bn) = (names(a), names(b));
    let mdns = if an.is_empty() || bn.is_empty() {
        Agreement::Missing
    } else {
        let shared = an.intersection(&bn).next();
        if let Some(n) = shared {
            notes.push(format!("Both announce the name '{n}' over mDNS."));
        }
        agree(shared.is_some())
    };
    let (sa, sb) = (service_set(a), service_set(b));
    let services = if sa.is_empty() || sb.is_empty() {
        Agreement::Missing
    } else {
        let j = sa.intersection(&sb).count() as f64 / sa.union(&sb).count() as f64;
        if j >= 0.5 {
            notes.push(format!("Similar services/ports (Jaccard {j:.2})."));
        }
        agree(j >= 0.5)
    };
    let ttl = match (a.ttl, b.ttl) {
        (Some(x), Some(y)) => agree(x == y),
        _ => Agreement::Missing,
    };
    let vendor = if a.mac_randomized || b.mac_randomized { Agreement::Missing } else { opt_eq(&a.vendor, &b.vendor) };
    let class = match (a.device_class.as_deref(), b.device_class.as_deref()) {
        (Some(x), Some(y)) if !x.eq_ignore_ascii_case("unknown") && !y.eq_ignore_ascii_case("unknown") => agree(x.eq_ignore_ascii_case(y)),
        _ => Agreement::Missing,
    };
    let (first, second) = if a.first_seen <= b.first_seen { (a, b) } else { (b, a) };
    let gap = minutes(second.first_seen - first.last_seen);
    let adjacent = (-CONCURRENT_MIN..=ADJACENT_MIN).contains(&gap);
    if adjacent {
        notes.push(format!("'{}' appeared {} after '{}' was last seen.", second.label, fmt_gap(gap), first.label));
    }
    let ov = overlap_min(a, b);
    let concurrent = ov > CONCURRENT_MIN;
    if concurrent {
        notes.push(format!("Both were online at the same time for {ov} min, which one device cannot do."));
    } else {
        notes.push("Never online at the same time.".into());
    }
    if a.mac_randomized || b.mac_randomized {
        notes.push("At least one MAC address is randomized (a private Wi-Fi address that can change).".into());
    }
    (vec![hostname, dhcp, vc, mdns, services, ttl, vendor, class, agree(adjacent), agree(!concurrent)], notes)
}

fn fmt_gap(min: i64) -> String {
    if min <= 0 { "immediately".into() } else { format!("{min} min") }
}

fn field_weight(p: FieldParams, a: Agreement) -> f64 {
    match a {
        Agreement::Agree => (p.m / p.u).log2(),
        Agreement::Disagree => ((1.0 - p.m) / (1.0 - p.u)).log2(),
        Agreement::Missing => 0.0,
    }
}

/// Indices (in [`FIELDS`]) of fields that all follow from the OS build (DHCP option 55, option 60, services/ports,
/// reply TTL):
/// agreement on them is strongly correlated, so only the strongest agreement counts (disagreements all count).
const OS_GROUP: [usize; 4] = [1, 2, 4, 5];

/// Per-field weights with the OS-group dependence correction.
fn weights(model: &FsModel, ags: &[Agreement]) -> Vec<f64> {
    let mut w: Vec<f64> = FIELDS.iter().zip(ags).map(|(f, a)| field_weight(model.params(f), *a)).collect();
    let best = OS_GROUP.iter().copied().filter(|i| ags[*i] == Agreement::Agree).max_by(|a, b| w[*a].total_cmp(&w[*b]).then(b.cmp(a)));
    for i in OS_GROUP {
        if ags[i] == Agreement::Agree && Some(i) != best {
            w[i] = 0.0;
        }
    }
    w
}

/// Names (normalized hostnames and mDNS names) carried by two records that were online at the same time.
pub fn ambiguous_names(records: &[Record]) -> BTreeSet<String> {
    let names =
        |r: &Record| -> BTreeSet<String> { r.hostname.iter().chain(r.mdns_names.iter()).map(|n| norm_host(n)).filter(|n| !n.is_empty()).collect() };
    let sets: Vec<BTreeSet<String>> = records.iter().map(names).collect();
    let mut out = BTreeSet::new();
    for i in 0..records.len() {
        for j in i + 1..records.len() {
            if sets[i].is_empty() || sets[j].is_empty() || overlap_min(&records[i], &records[j]) <= CONCURRENT_MIN {
                continue;
            }
            out.extend(sets[i].intersection(&sets[j]).cloned());
        }
    }
    out
}

fn candidate_pairs(records: &[Record]) -> Vec<(usize, usize)> {
    let mut out = vec![];
    for i in 0..records.len() {
        for j in i + 1..records.len() {
            if candidate(&records[i], &records[j]) {
                out.push((i, j));
            }
        }
    }
    out
}

/// EM over the candidate pairs (binary Fellegi–Sunter with conditional independence; missing fields skipped).
/// Keeps the current parameters when there are fewer than [`MIN_EM_PAIRS`] pairs.
pub fn fit_em(records: &[Record], model: &mut FsModel, iterations: usize) {
    let pairs = candidate_pairs(records);
    if pairs.len() < MIN_EM_PAIRS {
        return;
    }
    model.ambiguous_names.extend(ambiguous_names(records));
    let defaults = model.clone();
    let vecs: Vec<Vec<Agreement>> = pairs.iter().map(|(i, j)| compare_fields(&records[*i], &records[*j], &model.ambiguous_names).0).collect();
    let mut done = 0;
    for _ in 0..iterations {
        // E-step (same dependence-corrected weights as scoring).
        let g: Vec<f64> = vecs.iter().map(|v| model.probability(weights(model, v).iter().sum())).collect();
        // M-step with Beta pseudo-counts toward the defaults.
        let gsum: f64 = g.iter().sum();
        let n = g.len() as f64;
        let prev = ((gsum + PSEUDO * defaults.prevalence) / (n + PSEUDO)).clamp(0.001, 0.5);
        let mut next = model.clone();
        for (k, f) in FIELDS.iter().enumerate() {
            let d = defaults.params(f);
            let (mut am, mut nm, mut au, mut nu) = (0.0, 0.0, 0.0, 0.0);
            for (v, gi) in vecs.iter().zip(&g) {
                match v[k] {
                    Agreement::Agree => {
                        am += gi;
                        nm += gi;
                        au += 1.0 - gi;
                        nu += 1.0 - gi;
                    }
                    Agreement::Disagree => {
                        nm += gi;
                        nu += 1.0 - gi;
                    }
                    Agreement::Missing => {}
                }
            }
            let m = ((am + PSEUDO * d.m) / (nm + PSEUDO)).clamp(0.01, 0.99);
            let u = ((au + PSEUDO * d.u) / (nu + PSEUDO)).clamp(0.01, 0.99);
            // Label-switching / degenerate guard: agreement must stay evidence for a match.
            let p = if m > u { FieldParams { m, u } } else { d };
            next.fields.insert((*f).to_string(), p);
        }
        next.prevalence = prev;
        let delta: f64 =
            FIELDS.iter().map(|f| (next.params(f).m - model.params(f).m).abs() + (next.params(f).u - model.params(f).u).abs()).sum::<f64>()
                + (next.prevalence - model.prevalence).abs();
        *model = next;
        done += 1;
        if delta < 1e-6 {
            break;
        }
    }
    model.fitted_pairs = pairs.len();
    model.em_iterations = done;
}

/// Score one pair (None when blocked). Uses `model.ambiguous_names` as is (`link` adds the names it finds).
pub fn compare(a: &Record, b: &Record, model: &FsModel) -> Option<IdentityLink> {
    if !candidate(a, b) {
        return None;
    }
    let (ags, mut notes) = compare_fields(a, b, &model.ambiguous_names);
    let ws = weights(model, &ags);
    let comparisons: Vec<FieldComparison> =
        FIELDS.iter().zip(&ags).zip(&ws).map(|((f, ag), w)| FieldComparison { field: (*f).to_string(), agreement: *ag, weight: *w }).collect();
    if OS_GROUP.iter().filter(|i| ags[**i] == Agreement::Agree).count() > 1 {
        notes.push("DHCP options, services and TTL agree, but they all reflect the OS build: counted once.".into());
    }
    let weight: f64 = comparisons.iter().map(|c| c.weight).sum();
    let probability = model.probability(weight);
    let decision = if probability >= model.upper_p {
        LinkDecision::Link
    } else if probability >= model.lower_p {
        LinkDecision::Possible
    } else {
        LinkDecision::NonLink
    };
    let disagree: Vec<&str> =
        comparisons.iter().filter(|c| c.agreement == Agreement::Disagree && c.field != "adjacent").map(|c| c.field.as_str()).collect();
    if !disagree.is_empty() {
        notes.push(format!("Differs on: {}.", disagree.join(", ")));
    }
    notes.push(format!(
        "Match probability {:.0}% (weight {weight:.1} bits). Proposed only: nothing is merged without your review.",
        probability * 100.0
    ));
    let (x, y) = if a.device_id <= b.device_id { (a, b) } else { (b, a) };
    Some(IdentityLink {
        id: link_id(&a.device_id, &b.device_id),
        a_device_id: x.device_id.clone(),
        b_device_id: y.device_id.clone(),
        a_label: x.label.clone(),
        b_label: y.label.clone(),
        weight,
        probability,
        decision,
        comparisons,
        review: None,
        evidence: notes,
    })
}

/// Link and Possible pairs (plus any pair the owner has reviewed), sorted by weight, highest first. The decision
/// is always the computed one; an owner review is reported in `review` (a Rejected link stays listed so the
/// decision can be reversed).
pub fn link(records: &[Record], model: &FsModel, reviews: &BTreeMap<String, ReviewState>) -> Vec<IdentityLink> {
    let mut model = model.clone();
    model.ambiguous_names.extend(ambiguous_names(records));
    let mut out: Vec<IdentityLink> = candidate_pairs(records)
        .into_iter()
        .filter_map(|(i, j)| compare(&records[i], &records[j], &model))
        .filter_map(|mut l| {
            l.review = reviews.get(&l.id).copied();
            (l.decision != LinkDecision::NonLink || l.review.is_some()).then_some(l)
        })
        .collect();
    out.sort_by(|a, b| b.weight.total_cmp(&a.weight).then_with(|| a.id.cmp(&b.id)));
    out
}

/// Clusters induced by the links (transitive closure), merging in weight order and refusing a merge that would
/// put two concurrently-present records in one cluster. Links count when they are Link decisions not rejected
/// by the owner, or Accepted by the owner. Returns device_id → cluster representative (smallest id).
pub fn clusters(records: &[Record], links: &[IdentityLink]) -> BTreeMap<String, String> {
    let idx: BTreeMap<&str, usize> = records.iter().enumerate().map(|(i, r)| (r.device_id.as_str(), i)).collect();
    let mut parent: Vec<usize> = (0..records.len()).collect();
    let mut members: Vec<Vec<usize>> = (0..records.len()).map(|i| vec![i]).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let mut ls: Vec<&IdentityLink> = links
        .iter()
        .filter(|l| match l.review {
            Some(ReviewState::Accepted) => true,
            Some(ReviewState::Rejected) => false,
            None => l.decision == LinkDecision::Link,
        })
        .collect();
    ls.sort_by(|a, b| b.weight.total_cmp(&a.weight).then_with(|| a.id.cmp(&b.id)));
    for l in ls {
        let (Some(&i), Some(&j)) = (idx.get(l.a_device_id.as_str()), idx.get(l.b_device_id.as_str())) else { continue };
        let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
        if ri == rj {
            continue;
        }
        let clash = members[ri].iter().any(|x| members[rj].iter().any(|y| overlap_min(&records[*x], &records[*y]) > CONCURRENT_MIN));
        if clash && l.review != Some(ReviewState::Accepted) {
            continue;
        }
        parent[rj] = ri;
        let moved = std::mem::take(&mut members[rj]);
        members[ri].extend(moved);
    }
    let mut rep: BTreeMap<usize, String> = BTreeMap::new();
    for (i, rec) in records.iter().enumerate() {
        let r = find(&mut parent, i);
        let e = rep.entry(r).or_insert_with(|| rec.device_id.clone());
        if rec.device_id < *e {
            e.clone_from(&rec.device_id);
        }
    }
    records.iter().enumerate().map(|(i, rec)| (rec.device_id.clone(), rep[&find(&mut parent, i)].clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(h: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_767_600_000, 0).unwrap() + Duration::minutes(h)
    }

    fn rec(id: &str, from: i64, to: i64) -> Record {
        Record {
            device_id: id.into(),
            label: id.into(),
            mac: Some(format!("02:00:{id}")),
            mac_randomized: true,
            hostname: None,
            dhcp_params: None,
            vendor_class: None,
            mdns_names: vec![],
            services: vec![],
            open_ports: BTreeSet::new(),
            ttl: None,
            vendor: None,
            device_class: None,
            first_seen: t(from),
            last_seen: t(to),
        }
    }

    fn phone(id: &str, from: i64, to: i64, host: &str) -> Record {
        Record {
            hostname: Some(host.into()),
            dhcp_params: Some("1,121,3,6,15,108,114,119,252".into()),
            mdns_names: vec![format!("{host}.local")],
            ttl: Some(64),
            device_class: Some("phone".into()),
            ..rec(id, from, to)
        }
    }

    #[test]
    fn link_id_is_ordered() {
        assert_eq!(link_id("b", "a"), "a~b");
        assert_eq!(link_id("a", "b"), "a~b");
    }

    #[test]
    fn blocking_rules() {
        let a = rec("a", 0, 100);
        assert!(!candidate(&a, &rec("b", 50, 200)), "50 min concurrent overlap is blocked");
        assert!(candidate(&a, &rec("b", 105, 200)));
        let mut x = rec("x", 0, 10);
        let mut y = rec("y", 500, 600);
        x.mac_randomized = false;
        y.mac_randomized = false;
        assert!(!candidate(&x, &y), "two different global MACs are two NICs");
        y.mac_randomized = true;
        assert!(candidate(&x, &y));
    }

    #[test]
    fn same_phone_after_rotation_links_and_other_phone_does_not() {
        let a = phone("r1", 0, 600, "Alices-iPhone");
        let b = phone("r2", 603, 1200, "alices-iphone.local");
        let c = phone("r3", 1500, 1700, "Bobs-iPhone");
        let m = FsModel::default();
        let l = compare(&a, &b, &m).unwrap();
        assert_eq!(l.decision, LinkDecision::Link, "{l:?}");
        assert_eq!(l.id, "r1~r2");
        assert!(l.evidence.iter().any(|e| e.contains("Same hostname")));
        let n = compare(&b, &c, &m).unwrap();
        assert_eq!(n.decision, LinkDecision::NonLink, "{n:?}");
        let ls = link(&[a.clone(), b.clone(), c.clone()], &m, &BTreeMap::new());
        assert_eq!(ls.len(), 1);
        let cl = clusters(&[a, b, c], &ls);
        assert_eq!(cl["r2"], "r1");
        assert_eq!(cl["r3"], "r3");
    }

    #[test]
    fn generic_hostnames_do_not_count() {
        let a = Record { hostname: Some("iPhone".into()), ..rec("a", 0, 10) };
        let b = Record { hostname: Some("iphone".into()), ..rec("b", 500, 600) };
        let l = compare(&a, &b, &FsModel::default()).unwrap();
        assert_eq!(l.comparisons[0].agreement, Agreement::Missing);
        assert_eq!(l.comparisons[0].weight, 0.0);
    }

    #[test]
    fn concurrency_disagrees_strongly_and_reviews_are_kept() {
        let a = phone("a", 0, 100, "Alices-iPhone");
        let b = phone("b", 90, 300, "Alices-iPhone");
        let l = compare(&a, &b, &FsModel::default()).unwrap();
        let c = l.comparisons.iter().find(|c| c.field == "concurrent").unwrap();
        assert_eq!(c.agreement, Agreement::Disagree);
        assert!(c.weight < -4.0);
        let mut reviews = BTreeMap::new();
        let a2 = phone("a2", 102, 300, "Alices-iPhone");
        reviews.insert(link_id("a", "a2"), ReviewState::Rejected);
        let ls = link(&[a.clone(), a2.clone()], &FsModel::default(), &reviews);
        assert_eq!(ls.len(), 1);
        assert_eq!(ls[0].review, Some(ReviewState::Rejected));
        assert_eq!(ls[0].decision, LinkDecision::Link);
        // A rejected link does not merge clusters.
        assert_eq!(clusters(&[a, a2], &ls)["a2"], "a2");
    }

    #[test]
    fn em_guards() {
        // Too few pairs: defaults kept.
        let mut m = FsModel::default();
        fit_em(&[phone("a", 0, 10, "x"), phone("b", 20, 30, "x")], &mut m, 20);
        assert_eq!(m, FsModel::default());
        // Many pairs: parameters stay in range and agreement stays evidence for a match.
        let mut recs = vec![];
        for d in 0..6 {
            for k in 0..5 {
                let s = (k * 6 + d) * 100;
                recs.push(phone(&format!("d{d}k{k}"), s, s + 90, &format!("host-{d}")));
            }
        }
        let mut m = FsModel::default();
        fit_em(&recs, &mut m, 50);
        assert!(m.fitted_pairs >= MIN_EM_PAIRS);
        for p in m.fields.values() {
            assert!((0.01..=0.99).contains(&p.m) && (0.01..=0.99).contains(&p.u) && p.m > p.u, "{p:?}");
        }
        assert!(m.prevalence > 0.0 && m.prevalence <= 0.5);
        let ls = link(&recs, &m, &BTreeMap::new());
        let links: Vec<&IdentityLink> = ls.iter().filter(|l| l.decision == LinkDecision::Link).collect();
        assert!(!links.is_empty());
        // Same hostname suffix ⇒ same device.
        assert!(links.iter().all(|l| l.a_device_id[..2] == l.b_device_id[..2]), "{:?}", links.iter().map(|l| &l.id).collect::<Vec<_>>());
    }

    #[test]
    fn thresholds_are_consistent() {
        let m = FsModel::default();
        assert!((m.probability(m.upper()) - m.upper_p).abs() < 1e-9);
        assert!(m.upper() > m.lower());
    }
}
