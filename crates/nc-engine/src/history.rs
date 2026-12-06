//! Phase 10 history (plan M10): session-to-session diff and device appearance / disappearance events.
//!
//! The diff is Observed (it compares two stored views). Appearances are Observed (a first sighting is a
//! fact); disappearances are Inferred (absence of evidence after a regular presence).
//!
//! Privacy: BSSID values are redacted to their first three octets (the OUI) in diff output.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use nc_model::{ChangeDirection, ChangeEvent, Detector, DeviceDelta, DeviceRef, DeviceSummary, Epistemic, SessionDiff};

pub const ALGORITHM: (&str, &str) = ("history-diff", "0.1.0");

/// Series name used for appearance events.
pub const DEVICES_SERIES: &str = "devices";
/// A regularly seen device is reported as disappeared after this much silence.
pub const ABSENCE_THRESHOLD_H: i64 = 24;
/// "Regular" = known for at least this long before its last sighting.
pub const REGULAR_TENURE_DAYS: i64 = 2;

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    pub device_id: String,
    pub label: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub names: Vec<String>,
    pub services: Vec<String>,
    pub class: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionView {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub devices: Vec<DeviceState>,
    /// e.g. "gateway", "dns", "ssid", "bssid", "public_ip", "nat" → value
    pub config: BTreeMap<String, String>,
}

/// True for a locally administered (typically randomized) unicast MAC.
fn mac_is_local(mac: &str) -> bool {
    let first: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).take(2).collect();
    u8::from_str_radix(&first, 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}

/// Keep the OUI (first three octets), mask the rest.
fn redact_bssid(v: &str) -> String {
    let parts: Vec<&str> = v.split([':', '-']).collect();
    if parts.len() == 6 { format!("{}:{}:{}:**:**:**", parts[0], parts[1], parts[2]).to_ascii_lowercase() } else { "(redacted)".to_owned() }
}

fn set_string(v: &[String]) -> Option<String> {
    let s: BTreeSet<&str> = v.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if s.is_empty() { None } else { Some(s.into_iter().collect::<Vec<_>>().join(", ")) }
}

fn dref(d: &DeviceState) -> DeviceRef {
    DeviceRef { device_id: d.device_id.clone(), label: d.label.clone(), ip: d.ip.clone() }
}

/// What differs in `b` relative to `a`. Devices are matched by `device_id` (the identity layer's stable id).
pub fn diff(a: &SessionView, b: &SessionView) -> SessionDiff {
    let am: BTreeMap<&str, &DeviceState> = a.devices.iter().map(|d| (d.device_id.as_str(), d)).collect();
    let bm: BTreeMap<&str, &DeviceState> = b.devices.iter().map(|d| (d.device_id.as_str(), d)).collect();

    let mut added: Vec<DeviceRef> = bm.iter().filter(|(k, _)| !am.contains_key(*k)).map(|(_, d)| dref(d)).collect();
    let mut removed: Vec<DeviceRef> = am.iter().filter(|(k, _)| !bm.contains_key(*k)).map(|(_, d)| dref(d)).collect();
    added.sort_by(|x, y| (&x.label, &x.device_id).cmp(&(&y.label, &y.device_id)));
    removed.sort_by(|x, y| (&x.label, &x.device_id).cmp(&(&y.label, &y.device_id)));

    let mut changed = Vec::new();
    let mut unchanged = 0u32;
    for (id, da) in &am {
        let Some(db) = bm.get(id) else { continue };
        let fields: [(&str, Option<String>, Option<String>); 5] = [
            ("ip", da.ip.clone(), db.ip.clone()),
            ("name", set_string(&da.names), set_string(&db.names)),
            ("services", set_string(&da.services), set_string(&db.services)),
            ("class", da.class.clone(), db.class.clone()),
            ("mac", da.mac.as_ref().map(|m| m.to_ascii_lowercase()), db.mac.as_ref().map(|m| m.to_ascii_lowercase())),
        ];
        let before = changed.len();
        for (field, x, y) in fields {
            if x != y {
                changed.push(DeviceDelta { device_id: db.device_id.clone(), label: db.label.clone(), field: field.to_owned(), before: x, after: y });
            }
        }
        if changed.len() == before {
            unchanged += 1;
        }
    }
    changed.sort_by(|x, y| (&x.label, &x.device_id, &x.field).cmp(&(&y.label, &y.device_id, &y.field)));

    let mut notes = Vec::new();
    let mut config = Vec::new();
    let keys: BTreeSet<&String> = a.config.keys().chain(b.config.keys()).collect();
    for k in keys {
        let (x, y) = (a.config.get(k), b.config.get(k));
        if x == y {
            continue;
        }
        let is_bssid = k.eq_ignore_ascii_case("bssid");
        let show = |v: Option<&String>| v.map(|s| if is_bssid { redact_bssid(s) } else { s.clone() });
        let (before, after) = (show(x), show(y));
        if is_bssid && before == after {
            notes.push("BSSID changed within the same vendor prefix: likely roaming between radios/APs of one system.".into());
        }
        config.push(DeviceDelta { device_id: "config".into(), label: k.clone(), field: k.clone(), before, after });
    }

    let rand_mac =
        |r: &DeviceRef, m: &BTreeMap<&str, &DeviceState>| m.get(r.device_id.as_str()).and_then(|d| d.mac.as_deref()).is_some_and(mac_is_local);
    if added.iter().any(|r| rand_mac(r, &bm)) || removed.iter().any(|r| rand_mac(r, &am)) {
        notes.push("Devices with randomized MACs may appear as removed + added when the MAC rotates.".into());
    }
    // Same IP or same name on a removed and an added device: probably one device re-identified.
    for r in &removed {
        let da = am[r.device_id.as_str()];
        for ad in &added {
            let db = bm[ad.device_id.as_str()];
            let same_ip = da.ip.is_some() && da.ip == db.ip;
            let same_name = da.names.iter().any(|n| !n.is_empty() && db.names.contains(n));
            if same_ip || same_name {
                notes.push(format!(
                    "\"{}\" (removed) and \"{}\" (added) share {}: possibly the same device under a new identity.",
                    r.label,
                    ad.label,
                    if same_name { "a name" } else { "an IP address" }
                ));
            }
        }
    }
    if b.started_at < a.started_at {
        notes.push("Session b started before session a: the diff reads backwards in time.".into());
    }
    notes.push(format!("{} {}", ALGORITHM.0, ALGORITHM.1));

    SessionDiff {
        a: a.id.clone(),
        b: b.id.clone(),
        a_started: a.started_at,
        b_started: b.started_at,
        added,
        removed,
        changed,
        unchanged,
        config,
        notes,
    }
}

fn event_id(device_id: &str, at: DateTime<Utc>) -> String {
    format!("{DEVICES_SERIES}@{device_id}@{}", at.timestamp())
}

fn label(d: &DeviceSummary) -> String {
    d.label.clone().unwrap_or_else(|| d.display_name.clone())
}

/// Appearance / disappearance events in the window `[since, now]`.
///
/// - Appeared: `first_seen ∈ [since, now]`, `at = first_seen` (Observed).
/// - Disappeared: device known ≥ [`REGULAR_TENURE_DAYS`] before its last sighting and silent ≥
///   [`ABSENCE_THRESHOLD_H`]; `at = last_seen`, emitted while the *detection time* (`last_seen + threshold`)
///   or `last_seen` itself lies in the window, so sliding windows never skip one. Ids are deterministic:
///   callers dedupe by id.
pub fn appearance_events(devices: &[DeviceSummary], since: DateTime<Utc>, now: DateTime<Utc>) -> Vec<ChangeEvent> {
    let absence = Duration::hours(ABSENCE_THRESHOLD_H);
    let tenure = Duration::days(REGULAR_TENURE_DAYS);
    let mut out = Vec::new();
    for d in devices {
        let name = label(d);
        if d.first_seen >= since && d.first_seen <= now {
            let mut evidence = vec![format!("first seen {} as {name}", d.first_seen.format("%Y-%m-%d %H:%M UTC"))];
            if let Some(ip) = &d.current_ip {
                evidence.push(format!("address {ip}"));
            }
            if let Some(v) = &d.vendor {
                evidence.push(format!("vendor {v}"));
            }
            if !d.seen_by.is_empty() {
                let by: Vec<String> = d.seen_by.iter().map(|m| format!("{m:?}")).collect();
                evidence.push(format!("seen by {}", by.join(", ")));
            }
            let mut confidence = 0.95;
            if d.mac_randomized {
                confidence = 0.6;
                evidence.push("randomized MAC: may be a known device that rotated its address".into());
            }
            out.push(ChangeEvent {
                id: event_id(&d.id, d.first_seen),
                series: DEVICES_SERIES.into(),
                detector: Detector::Appearance,
                at: d.first_seen,
                detected_at: d.first_seen,
                direction: ChangeDirection::Appeared,
                before: None,
                after: None,
                confidence,
                epistemic: Epistemic::Observed,
                suppressed: None,
                device_id: Some(d.id.clone()),
                evidence,
            });
        }
        let silent = now - d.last_seen;
        let regular = d.last_seen - d.first_seen >= tenure;
        if regular && silent >= absence && d.last_seen + absence >= since {
            let days_known = (d.last_seen - d.first_seen).num_hours() as f64 / 24.0;
            let silent_h = silent.num_hours();
            // Longer silence relative to the threshold → more confident; 0.6 at the threshold, 0.9 after a week.
            let extra = ((silent - absence).num_minutes() as f64 / (6.0 * 24.0 * 60.0)).clamp(0.0, 1.0);
            let mut confidence = 0.6 + 0.3 * extra;
            let mut evidence = vec![
                format!("known for {days_known:.1} days ({} → {})", d.first_seen.format("%Y-%m-%d"), d.last_seen.format("%Y-%m-%d %H:%M UTC")),
                format!("not seen for {silent_h} h (threshold {ABSENCE_THRESHOLD_H} h)"),
            ];
            if d.mac_randomized {
                confidence *= 0.6;
                evidence.push("randomized MAC: the device may still be here under a rotated address".into());
            }
            out.push(ChangeEvent {
                id: event_id(&d.id, d.last_seen),
                series: DEVICES_SERIES.into(),
                detector: Detector::Appearance,
                at: d.last_seen,
                detected_at: (d.last_seen + absence).min(now),
                direction: ChangeDirection::Disappeared,
                before: None,
                after: None,
                confidence,
                epistemic: Epistemic::Inferred,
                suppressed: None,
                device_id: Some(d.id.clone()),
                evidence,
            });
        }
    }
    out.sort_by(|x, y| (x.at, &x.id).cmp(&(y.at, &y.id)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(day: u32, hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, day, hour, 0, 0).unwrap()
    }

    fn st(id: &str, ip: &str, names: &[&str]) -> DeviceState {
        DeviceState {
            device_id: id.into(),
            label: id.to_uppercase(),
            ip: Some(ip.into()),
            mac: Some("00:11:22:33:44:55".into()),
            names: names.iter().map(|s| s.to_string()).collect(),
            services: vec!["http".into()],
            class: Some("phone".into()),
        }
    }

    fn view(id: &str, at: DateTime<Utc>, devices: Vec<DeviceState>, cfg: &[(&str, &str)]) -> SessionView {
        SessionView { id: id.into(), started_at: at, devices, config: cfg.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    #[test]
    fn diff_devices_and_config() {
        let a = view(
            "s1",
            t(1, 10),
            vec![st("a", "192.168.1.10", &["tv"]), st("b", "192.168.1.11", &["nas"]), st("c", "192.168.1.12", &[])],
            &[("gateway", "192.168.1.1"), ("bssid", "AA:BB:CC:11:22:33"), ("ssid", "Home")],
        );
        let mut b2 = st("b", "192.168.1.20", &["nas", "nas.local"]);
        b2.services.push("smb".into());
        let mut d = st("d", "192.168.1.30", &[]);
        d.mac = Some("02:aa:bb:cc:dd:ee".into());
        let b = view(
            "s2",
            t(2, 10),
            vec![st("a", "192.168.1.10", &["tv"]), b2, d],
            &[("gateway", "192.168.1.1"), ("bssid", "AA:BB:CC:44:55:66"), ("public_ip", "203.0.113.5")],
        );
        let r = diff(&a, &b);
        assert_eq!(r.added.len(), 1);
        assert_eq!(r.added[0].device_id, "d");
        assert_eq!(r.removed[0].device_id, "c");
        assert_eq!(r.unchanged, 1);
        let fields: Vec<&str> = r.changed.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, vec!["ip", "name", "services"]);
        assert_eq!(r.changed[1].after.as_deref(), Some("nas, nas.local"));
        // config: bssid (redacted, same OUI), public_ip added, ssid removed; gateway unchanged.
        let keys: Vec<&str> = r.config.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(keys, vec!["bssid", "public_ip", "ssid"]);
        assert_eq!(r.config[0].before.as_deref(), Some("aa:bb:cc:**:**:**"));
        assert!(!format!("{r:?}").to_ascii_lowercase().contains("44:55:66"));
        assert_eq!(r.config[2].after, None);
        assert!(r.notes.iter().any(|n| n.contains("randomized MAC")));
        assert!(r.notes.iter().any(|n| n.contains("same vendor prefix")));
    }

    #[test]
    fn diff_flags_reidentified_device() {
        let a = view("s1", t(1, 0), vec![st("old", "192.168.1.50", &["Pixel-7"])], &[]);
        let b = view("s2", t(2, 0), vec![st("new", "192.168.1.51", &["Pixel-7"])], &[]);
        let r = diff(&a, &b);
        assert!(r.notes.iter().any(|n| n.contains("possibly the same device")));
        assert_eq!(r.unchanged, 0);
    }

    fn dev(id: &str, first: DateTime<Utc>, last: DateTime<Utc>, randomized: bool) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            network_id: "n".into(),
            label: None,
            display_name: id.into(),
            current_ip: Some("192.168.1.9".into()),
            mac: None,
            mac_randomized: randomized,
            vendor: None,
            names: vec![],
            services: vec![],
            first_seen: first,
            last_seen: last,
            seen_by: vec![],
            status: "active".into(),
            fingerprint: None,
        }
    }

    #[test]
    fn appearance_and_disappearance() {
        let now = t(10, 12);
        let since = t(9, 12);
        let devices = vec![
            dev("new", t(10, 1), t(10, 11), false),
            dev("newr", t(10, 2), t(10, 11), true),
            dev("gone", t(1, 0), t(8, 20), false),  // silent 39.6 h, regular
            dev("brief", t(8, 0), t(8, 20), false), // not regular
            dev("present", t(1, 0), t(10, 11), false),
            dev("long_gone", t(1, 0), t(3, 0), false), // outside window
        ];
        let ev = appearance_events(&devices, since, now);
        let ids: Vec<&str> = ev.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ev.len(), 3, "{ids:?}");
        let gone = ev.iter().find(|e| e.device_id.as_deref() == Some("gone")).unwrap();
        assert_eq!(gone.direction, ChangeDirection::Disappeared);
        assert_eq!(gone.epistemic, Epistemic::Inferred);
        assert_eq!(gone.at, t(8, 20));
        assert_eq!(gone.id, format!("devices@gone@{}", t(8, 20).timestamp()));
        let newr = ev.iter().find(|e| e.device_id.as_deref() == Some("newr")).unwrap();
        assert_eq!(newr.direction, ChangeDirection::Appeared);
        assert_eq!(newr.epistemic, Epistemic::Observed);
        assert!(newr.confidence < 0.95);
        assert!(ev.windows(2).all(|w| w[0].at <= w[1].at));
    }
}
