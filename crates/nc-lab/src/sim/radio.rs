//! Interface snapshot and Wi-Fi survey of the observer.
use chrono::{DateTime, Utc};
use nc_model::{BssEntry, BssLoad, FirewallProfile, InterfaceSnapshot, PmfMode, SecurityMode, WifiBand, WifiSurvey, WlanInfo};

use super::mac_at;
use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthBss, TruthSubnet, Visibility};

fn noisy_rssi(b: &TruthBss, r: &mut Rng) -> i32 {
    (f64::from(b.rssi_dbm) + 3.0 * r.normal()).round().clamp(-100.0, -20.0) as i32
}

/// Windows link quality 0–100 from RSSI (linear between −100 and −50 dBm).
fn quality(rssi: i32) -> u32 {
    (2 * (rssi + 100)).clamp(0, 100) as u32
}

fn center_freq(band: WifiBand, ch: u32) -> u32 {
    match band {
        WifiBand::Ghz2_4 if ch == 14 => 2484,
        WifiBand::Ghz2_4 => 2407 + 5 * ch,
        WifiBand::Ghz6 => 5950 + 5 * ch,
        _ => 5000 + 5 * ch,
    }
}

fn akms(s: SecurityMode) -> Vec<String> {
    let v: &[&str] = match s {
        SecurityMode::Wpa2Personal | SecurityMode::Wpa => &["psk"],
        SecurityMode::Wpa3Transition => &["psk", "sae"],
        SecurityMode::Wpa3Personal => &["sae"],
        SecurityMode::Wpa2Enterprise | SecurityMode::Wpa3Enterprise => &["8021x"],
        SecurityMode::Owe => &["owe"],
        _ => &[],
    };
    v.iter().map(|x| (*x).to_string()).collect()
}

fn pmf(b: &TruthBss) -> Option<PmfMode> {
    match b.security {
        SecurityMode::Open | SecurityMode::Wep => None,
        SecurityMode::Wpa3Personal | SecurityMode::Wpa3Enterprise | SecurityMode::Owe => Some(PmfMode::Required),
        _ if b.pmf => Some(PmfMode::Capable),
        _ => Some(PmfMode::Disabled),
    }
}

fn load(b: &TruthBss) -> Option<BssLoad> {
    b.stations.map(|stations| BssLoad { stations, utilization_pct: b.utilization_pct.unwrap_or(0.0) })
}

fn connected_bss(net: &LabNetwork) -> Option<&TruthBss> {
    let want = net.observer.attributes.get("connected_bssid")?;
    net.aps.iter().flat_map(|a| a.bss.iter()).find(|b| &b.bssid == want)
}

pub(super) fn snapshot(net: &LabNetwork, vis: &Visibility, subnet: Option<&TruthSubnet>, at: DateTime<Utc>, r: &mut Rng) -> InterfaceSnapshot {
    let obs = &net.observer;
    let wifi = vis.vantage != "wired";
    let mac = mac_at(obs, at);
    let local = u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).map(|b| b & 0x02 != 0).unwrap_or(false);
    let prefix = subnet.and_then(|s| s.cidr.split_once('/')).map_or("24", |x| x.1);
    let gw: Vec<String> = subnet.map(|s| vec![s.gateway_ip.clone()]).unwrap_or_default();
    let wlan = if wifi {
        connected_bss(net).map(|b| {
            let rssi = noisy_rssi(b, r);
            let rate = if b.band == WifiBand::Ghz2_4 { 144_400 } else { 866_700 };
            WlanInfo {
                ssid: b.ssid.clone(),
                bssid: Some(b.bssid.clone()),
                rssi_dbm: Some(rssi),
                signal_quality: Some(quality(rssi)),
                channel: Some(b.channel),
                rx_rate_kbps: Some(rate),
                tx_rate_kbps: Some(rate),
                phy: Some("802.11ax".into()),
                bss_load: load(b),
            }
        })
    } else {
        None
    };
    InterfaceSnapshot {
        observed_at: at,
        interface: if wifi { "Wi-Fi".into() } else { "Ethernet".into() },
        description: if wifi { "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter".into() } else { "Intel(R) Ethernet Connection (16) I219-LM".into() },
        if_type: if wifi { 71 } else { 6 },
        mac: Some(mac),
        mac_randomized: local,
        ipv4: vec![format!("{}/{prefix}", obs.ip)],
        ipv6: vec![],
        gateways: gw.clone(),
        dns: gw,
        category: if vis.public_firewall_profile { FirewallProfile::Public } else { FirewallProfile::Private },
        wlan,
    }
}

pub(super) fn survey(net: &LabNetwork, at: DateTime<Utc>, r: &mut Rng) -> WifiSurvey {
    let connected = connected_bss(net).map(|b| b.bssid.clone());
    let own = net.aps.iter().flat_map(|a| a.bss.iter().map(|b| (b, true)));
    let foreign = net.foreign_bss.iter().map(|b| (b, false));
    let entries = own
        .chain(foreign)
        .map(|(b, is_own)| {
            let rssi = noisy_rssi(b, r);
            let phy = match (is_own, b.band) {
                (true, _) | (false, WifiBand::Ghz6) => "802.11ax",
                (false, WifiBand::Ghz2_4) => "802.11n",
                _ => "802.11ac",
            };
            BssEntry {
                bssid: b.bssid.clone(),
                ssid: b.ssid.clone(),
                rssi_dbm: rssi,
                link_quality: quality(rssi),
                channel: b.channel,
                band: b.band,
                center_freq_mhz: center_freq(b.band, b.channel),
                channel_width_mhz: Some(b.width_mhz),
                phy: phy.into(),
                security: b.security,
                ciphers: b.ciphers.clone(),
                akms: akms(b.security),
                pmf: pmf(b),
                wps: b.wps,
                bss_load: load(b),
                vendor_ouis: b.vendor_ouis.clone(),
                beacon_interval_tu: 100,
                connected: connected.as_deref() == Some(b.bssid.as_str()),
            }
        })
        .collect();
    WifiSurvey { at, interface: "Wi-Fi".into(), connected_bssid: connected, entries, notes: vec![] }
}
