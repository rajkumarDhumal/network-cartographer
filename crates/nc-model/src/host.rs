//! Host observation payloads (plan M1). These are stored as observation payloads and served by the API.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::FirewallProfile;

/// Observation kinds produced by the host collector.
pub mod kinds {
    pub const INTERFACE_SNAPSHOT: &str = "interface_snapshot";
    pub const NEIGHBOR_TABLE: &str = "neighbor_table";
    pub const CONNECTION_TABLE: &str = "connection_table";
    pub const CONFIG_CHANGE: &str = "config_change";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct BssLoad {
    pub stations: u16,
    pub utilization_pct: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WlanInfo {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub signal_quality: Option<u32>,
    pub channel: Option<u32>,
    pub rx_rate_kbps: Option<u32>,
    pub tx_rate_kbps: Option<u32>,
    pub phy: Option<String>,
    pub bss_load: Option<BssLoad>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InterfaceSnapshot {
    pub observed_at: DateTime<Utc>,
    pub interface: String,
    pub description: String,
    pub if_type: u32,
    pub mac: Option<String>,
    pub mac_randomized: bool,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub category: FirewallProfile,
    pub wlan: Option<WlanInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Neighbor {
    pub ip: String,
    pub mac: Option<String>,
    pub mac_randomized: bool,
    pub state: String,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Connection {
    pub proto: Proto,
    pub local: String,
    pub remote: Option<String>,
    pub state: Option<String>,
    pub pid: u32,
    pub process: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConfigChange {
    pub at: DateTime<Utc>,
    /// interface_up | interface_down | address_changed | route_changed | network_changed | ssid_changed | dns_changed
    pub kind: String,
    pub summary: String,
}

/// Compare two snapshots and describe meaningful configuration changes.
pub fn diff_snapshots(prev: Option<&InterfaceSnapshot>, next: Option<&InterfaceSnapshot>, at: DateTime<Utc>) -> Vec<ConfigChange> {
    let mut out = vec![];
    let mut push = |kind: &str, summary: String| out.push(ConfigChange { at, kind: kind.into(), summary });
    match (prev, next) {
        (None, None) => {}
        (None, Some(n)) => push("interface_up", format!("Connected via {} ({})", n.interface, n.ipv4.join(", "))),
        (Some(p), None) => push("interface_down", format!("Lost connectivity on {}", p.interface)),
        (Some(p), Some(n)) => {
            if p.interface != n.interface {
                push("network_changed", format!("Egress interface changed: {} → {}", p.interface, n.interface));
            }
            let ssid = |s: &InterfaceSnapshot| s.wlan.as_ref().and_then(|w| w.ssid.clone());
            if ssid(p) != ssid(n) {
                push("ssid_changed", format!("Wi-Fi network changed: {:?} → {:?}", ssid(p), ssid(n)));
            }
            if p.gateways != n.gateways {
                push("network_changed", format!("Gateway changed: {:?} → {:?}", p.gateways, n.gateways));
            }
            if p.ipv4 != n.ipv4 || p.ipv6 != n.ipv6 {
                push("address_changed", format!("Addresses changed: {:?} → {:?}", p.ipv4, n.ipv4));
            }
            if p.dns != n.dns {
                push("dns_changed", format!("DNS servers changed: {:?} → {:?}", p.dns, n.dns));
            }
            let bssid = |s: &InterfaceSnapshot| s.wlan.as_ref().and_then(|w| w.bssid.clone());
            if ssid(p) == ssid(n) && bssid(p) != bssid(n) {
                push("roamed", format!("Roamed to access point {:?}", bssid(n)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(ip: &str, ssid: &str, bssid: &str) -> InterfaceSnapshot {
        InterfaceSnapshot {
            observed_at: Utc::now(),
            interface: "Wi-Fi".into(),
            description: "test".into(),
            if_type: 71,
            mac: None,
            mac_randomized: false,
            ipv4: vec![ip.into()],
            ipv6: vec![],
            gateways: vec!["192.0.2.1".into()],
            dns: vec!["192.0.2.1".into()],
            category: FirewallProfile::Public,
            wlan: Some(WlanInfo {
                ssid: Some(ssid.into()),
                bssid: Some(bssid.into()),
                rssi_dbm: None,
                signal_quality: None,
                channel: None,
                rx_rate_kbps: None,
                tx_rate_kbps: None,
                phy: None,
                bss_load: None,
            }),
        }
    }

    #[test]
    fn detects_address_and_roam_changes() {
        let a = snap("192.0.2.10", "home", "aa");
        let b = snap("192.0.2.11", "home", "bb");
        let kinds: Vec<_> = diff_snapshots(Some(&a), Some(&b), Utc::now()).into_iter().map(|c| c.kind).collect();
        assert_eq!(kinds, vec!["address_changed", "roamed"]);
    }

    #[test]
    fn identical_snapshots_produce_no_changes() {
        let a = snap("192.0.2.10", "home", "aa");
        assert!(diff_snapshots(Some(&a), Some(&a.clone()), Utc::now()).is_empty());
    }

    #[test]
    fn connect_and_disconnect() {
        let a = snap("192.0.2.10", "home", "aa");
        assert_eq!(diff_snapshots(None, Some(&a), Utc::now())[0].kind, "interface_up");
        assert_eq!(diff_snapshots(Some(&a), None, Utc::now())[0].kind, "interface_down");
    }
}
