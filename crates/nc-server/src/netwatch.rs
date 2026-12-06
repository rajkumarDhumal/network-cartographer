//! Network watcher (Phase 13, reliability): which network this computer is on right now, and whether it just
//! woke from sleep. The presence monitor, passive capture and the history loop follow it so that Wi-Fi off,
//! sleep/resume and switching networks never attribute readings to the wrong network.
//!
//! Sources: IP Helper change notifications (debounced) plus a 20 s poll of the egress interface snapshot (local
//! API calls only: nothing is transmitted). A wall-clock jump between polls larger than [`RESUME_GAP`] counts as
//! a resume from sleep (tokio timers do not see the suspended time reliably on Windows).
use std::time::Duration;

use chrono::{DateTime, Utc};
use nc_model::{InterfaceSnapshot, Network};
use nc_store::Store;
use serde_json::json;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};
use ulid::Ulid;

const POLL: Duration = Duration::from_secs(20);
const DEBOUNCE: Duration = Duration::from_secs(3);
/// A wall-clock gap this much longer than the expected interval means the machine was suspended.
pub const RESUME_GAP: chrono::Duration = chrono::Duration::seconds(90);

/// Where this computer is connected, as far as the monitors are concerned.
#[derive(Debug, Clone, PartialEq)]
pub enum Link {
    /// Not probed yet (startup), or no watcher on this platform.
    Pending,
    /// No egress interface or no IPv4 gateway: Wi-Fi off, cable out, adapter gone, or still acquiring DHCP.
    Down,
    /// Connected; `network` is the stored network with this fingerprint, if one was ever observed.
    Up { fingerprint: serde_json::Value, ssid: Option<String>, network: Option<Ulid> },
}

impl Link {
    /// The stored network we are connected to, if known.
    pub fn network(&self) -> Option<Ulid> {
        match self {
            Link::Up { network, .. } => *network,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetNow {
    pub link: Link,
    /// Bumped whenever `link` changes.
    pub change_epoch: u64,
    /// Bumped on every detected resume from sleep.
    pub resume_epoch: u64,
    pub since: DateTime<Utc>,
}

impl Default for NetNow {
    fn default() -> Self {
        Self { link: Link::Pending, change_epoch: 0, resume_epoch: 0, since: Utc::now() }
    }
}

pub type NetRx = watch::Receiver<NetNow>;

/// Identifies "the same network": gateway + SSID + subnet (MAC randomization of clients doesn't matter here).
pub fn network_fingerprint(s: &InterfaceSnapshot) -> serde_json::Value {
    let subnet = s.ipv4.first().map(|a| subnet_of(a)).unwrap_or_default();
    json!({
        "gateway": s.gateways.iter().find(|g| !g.contains(':')),
        "ssid": s.wlan.as_ref().and_then(|w| w.ssid.clone()),
        "subnet": subnet,
    })
}

/// "192.168.1.34/24" -> "192.168.1.0/24"
pub fn subnet_of(cidr: &str) -> String {
    let Some((ip, len)) = cidr.split_once('/') else { return cidr.to_string() };
    let (Ok(ip), Ok(len)) = (ip.parse::<std::net::Ipv4Addr>(), len.parse::<u32>()) else { return cidr.to_string() };
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
    format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(ip) & mask))
}

/// The link a snapshot describes (without the stored-network lookup).
pub fn link_of(s: Option<&InterfaceSnapshot>) -> Link {
    match s {
        Some(s) if s.gateways.iter().any(|g| !g.contains(':')) => {
            Link::Up { fingerprint: network_fingerprint(s), ssid: s.wlan.as_ref().and_then(|w| w.ssid.clone()), network: None }
        }
        _ => Link::Down,
    }
}

/// The stored network whose fingerprint contains every key/value of `fp` (same rule as `upsert_network`'s
/// `fingerprint @> $1`). Most recently seen wins.
pub fn find_network(networks: &[Network], fp: &serde_json::Value) -> Option<Ulid> {
    let want = fp.as_object()?;
    networks
        .iter()
        .filter(|n| n.fingerprint.as_object().is_some_and(|have| want.iter().all(|(k, v)| have.get(k) == Some(v))))
        .max_by_key(|n| n.last_seen)
        .and_then(|n| n.id.parse().ok())
}

#[derive(Debug)]
pub enum PickError {
    Down,
    Unknown,
    Store(String),
}

/// (network, session) a monitor started now should attribute its data to: the network we are connected to and
/// the open session on it, else that network's latest session. `Ok(None)` = no watcher information (Pending):
/// the caller falls back to its previous rule.
pub async fn bound_target(store: &Store, observer: Ulid, link: &Link) -> Result<Option<(Ulid, Ulid)>, PickError> {
    let e = |x: nc_store::StoreError| PickError::Store(x.to_string());
    match link {
        Link::Pending => Ok(None),
        Link::Down => Err(PickError::Down),
        Link::Up { network: None, .. } => Err(PickError::Unknown),
        Link::Up { network: Some(n), .. } => {
            if let Some(s) = store.current_session(observer).await.map_err(e)?
                && s.network_id.as_deref().and_then(|x| x.parse::<Ulid>().ok()) == Some(*n)
                && let Ok(id) = s.id.parse::<Ulid>()
            {
                return Ok(Some((*n, id)));
            }
            match store.latest_session_for_network(*n).await.map_err(e)? {
                Some(s) => Ok(Some((*n, s))),
                None => Err(PickError::Unknown),
            }
        }
    }
}

/// Detects suspended time from wall-clock jumps between periodic checks.
#[derive(Debug, Clone)]
pub struct GapDetector {
    last: Option<DateTime<Utc>>,
    expected: chrono::Duration,
}

impl GapDetector {
    pub fn new(expected: Duration) -> Self {
        Self { last: None, expected: chrono::Duration::from_std(expected).unwrap_or(chrono::Duration::seconds(60)) }
    }

    /// Record a check at `now`; true when the time since the previous check exceeds the expected interval by
    /// more than [`RESUME_GAP`] (a suspend), or the clock went backwards by more than that.
    pub fn check(&mut self, now: DateTime<Utc>) -> bool {
        let gap = self.last.map(|l| now - l);
        self.last = Some(now);
        gap.is_some_and(|g| g > self.expected + RESUME_GAP || g < -RESUME_GAP)
    }
}

/// Start the watcher task; the receiver always holds the latest state.
pub fn spawn(store: Option<Store>) -> NetRx {
    let (tx, rx) = watch::channel(NetNow::default());
    tokio::spawn(run(store, tx));
    rx
}

async fn lookup(store: Option<&Store>, link: Link) -> Link {
    match (link, store) {
        (Link::Up { fingerprint, ssid, .. }, Some(store)) => {
            let network = match store.list_networks().await {
                Ok(nets) => find_network(&nets, &fingerprint),
                Err(e) => {
                    warn!("network lookup failed: {e}");
                    None
                }
            };
            Link::Up { fingerprint, ssid, network }
        }
        (l, _) => l,
    }
}

async fn run(store: Option<Store>, tx: watch::Sender<NetNow>) {
    let (sig_tx, mut sig_rx) = mpsc::unbounded_channel();
    #[cfg(windows)]
    let _watcher = match nc_observe::host::Watcher::start(sig_tx) {
        Ok(w) => Some(w),
        Err(e) => {
            warn!("network change notifications unavailable, polling only: {e}");
            None
        }
    };
    #[cfg(not(windows))]
    {
        // No egress snapshot off Windows: stay Pending (monitors keep their previous behaviour).
        drop(sig_tx);
        let _ = (&store, &tx);
        std::future::pending::<()>().await;
    }
    let mut poll = tokio::time::interval(POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut gaps = GapDetector::new(POLL);
    let mut pending_change: Option<tokio::time::Instant> = None;
    let mut signals_open = true;
    loop {
        let debounce = async {
            match pending_change {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            s = sig_rx.recv(), if signals_open => {
                if s.is_none() {
                    // Watcher gone: rely on the poll only (never spin on a closed channel).
                    signals_open = false;
                } else if pending_change.is_none() {
                    pending_change = Some(tokio::time::Instant::now() + DEBOUNCE);
                }
                continue;
            }
            _ = debounce => { pending_change = None; }
            _ = poll.tick() => {}
        }
        let resumed = gaps.check(Utc::now());
        let snap = tokio::task::spawn_blocking(nc_observe::host::egress_snapshot).await.ok().flatten();
        let mut link = link_of(snap.as_ref());
        let cur = tx.borrow().clone();
        // Re-resolve the stored network when the fingerprint changed, or while it is still unknown (a session
        // may have just been started on it).
        let same_fp = matches!((&cur.link, &link), (Link::Up { fingerprint: a, .. }, Link::Up { fingerprint: b, .. }) if a == b);
        link = match (&cur.link, same_fp) {
            (Link::Up { network: Some(n), ssid, fingerprint }, true) => Link::Up { fingerprint: fingerprint.clone(), ssid: ssid.clone(), network: Some(*n) },
            _ => lookup(store.as_ref(), link).await,
        };
        let changed = link != cur.link;
        if changed || resumed {
            if resumed {
                info!("resumed after a pause in wall-clock time (sleep/hibernate)");
            }
            if changed {
                match &link {
                    Link::Down => info!("network: disconnected"),
                    Link::Up { network: Some(n), .. } => info!(network = %n, "network: connected to a known network"),
                    Link::Up { network: None, .. } => info!("network: connected to a network not observed yet"),
                    Link::Pending => {}
                }
            }
            tx.send_modify(|s| {
                if changed {
                    s.link = link;
                    s.change_epoch += 1;
                    s.since = Utc::now();
                }
                if resumed {
                    s.resume_epoch += 1;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn net(id: Ulid, fp: serde_json::Value, last_seen_s: i64) -> Network {
        Network {
            id: id.to_string(),
            label: None,
            fingerprint: fp,
            first_seen: Utc.timestamp_opt(0, 0).unwrap(),
            last_seen: Utc.timestamp_opt(last_seen_s, 0).unwrap(),
            active_authorization: None,
        }
    }

    fn snap(gw: &[&str], ssid: Option<&str>, ip: &str) -> InterfaceSnapshot {
        serde_json::from_value(json!({
            "observed_at": "2026-12-06T00:00:00Z", "interface": "Wi-Fi", "description": "x", "if_type": 71, "mac": null,
            "mac_randomized": false, "ipv4": [ip], "ipv6": [], "gateways": gw, "dns": [], "category": "private",
            "wlan": ssid.map(|s| json!({ "ssid": s })),
        }))
        .unwrap_or_else(|e| panic!("snapshot fixture: {e}"))
    }

    #[test]
    fn subnet_masking() {
        assert_eq!(subnet_of("192.168.1.34/24"), "192.168.1.0/24");
        assert_eq!(subnet_of("10.20.30.40/16"), "10.20.0.0/16");
        assert_eq!(subnet_of("garbage"), "garbage");
    }

    #[test]
    fn find_network_matches_fingerprint_and_prefers_latest() {
        let (a, b, c) = (Ulid::generate(), Ulid::generate(), Ulid::generate());
        let home = json!({ "gateway": "192.168.1.1", "ssid": "Home", "subnet": "192.168.1.0/24" });
        let cafe = json!({ "gateway": "10.0.0.1", "ssid": "Cafe", "subnet": "10.0.0.0/24" });
        let nets = vec![net(a, home.clone(), 10), net(b, cafe.clone(), 20), net(c, home.clone(), 30)];
        assert_eq!(find_network(&nets, &home), Some(c));
        assert_eq!(find_network(&nets, &cafe), Some(b));
        // Same SSID name, different gateway: a different network.
        let other = json!({ "gateway": "192.168.0.1", "ssid": "Home", "subnet": "192.168.0.0/24" });
        assert_eq!(find_network(&nets, &other), None);
        assert_eq!(find_network(&nets, &json!(null)), None);
    }

    #[test]
    fn link_needs_an_ipv4_gateway() {
        assert_eq!(link_of(None), Link::Down);
        // DHCP not finished / IPv6-only gateway: treated as down, not as a new network.
        assert_eq!(link_of(Some(&snap(&[], Some("Home"), "169.254.3.4/16"))), Link::Down);
        assert_eq!(link_of(Some(&snap(&["fe80::1"], Some("Home"), "192.168.1.5/24"))), Link::Down);
        let l = link_of(Some(&snap(&["192.168.1.1"], Some("Home"), "192.168.1.5/24")));
        assert_eq!(l, Link::Up {
            fingerprint: json!({ "gateway": "192.168.1.1", "ssid": "Home", "subnet": "192.168.1.0/24" }),
            ssid: Some("Home".into()),
            network: None
        });
        // Matches what the session manager stores for the network.
        let s = snap(&["192.168.1.1"], Some("Home"), "192.168.1.5/24");
        assert_eq!(network_fingerprint(&s), json!({ "gateway": "192.168.1.1", "ssid": "Home", "subnet": "192.168.1.0/24" }));
    }

    #[test]
    fn gap_detector_flags_suspends_only() {
        let t0 = Utc.timestamp_opt(1_000_000, 0).unwrap();
        let mut g = GapDetector::new(Duration::from_secs(20));
        assert!(!g.check(t0));
        assert!(!g.check(t0 + chrono::Duration::seconds(20)));
        // A slow poll (busy machine) is not a suspend.
        assert!(!g.check(t0 + chrono::Duration::seconds(80)));
        // 8 hours asleep.
        assert!(g.check(t0 + chrono::Duration::hours(8)));
        assert!(!g.check(t0 + chrono::Duration::hours(8) + chrono::Duration::seconds(20)));
        // Clock set back an hour.
        assert!(g.check(t0 + chrono::Duration::hours(7)));
    }
}
