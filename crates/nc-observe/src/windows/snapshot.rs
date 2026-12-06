//! Interface snapshot of the egress adapter, including Wi-Fi details from the native WLAN API.
use std::net::IpAddr;
use std::ptr;

use chrono::Utc;
use nc_model::{BssLoad, InterfaceSnapshot, WlanInfo};
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::core::GUID;

use super::capabilities::{current_ssid, firewall_profile};
use super::egress::{Adapter, IF_TYPE_IEEE80211, all_adapters, best_interface_to_internet, sockaddr_to_ip};
use crate::{mac_is_local, mac_str};

/// Snapshot of the egress interface, or None if there is no route to the internet.
pub fn egress_snapshot() -> Option<InterfaceSnapshot> {
    let idx = best_interface_to_internet()?;
    let adapter = all_adapters().into_iter().find(|a| a.if_index == idx)?;
    Some(snapshot_of(&adapter))
}

pub fn snapshot_of(a: &Adapter) -> InterfaceSnapshot {
    let (ipv4, ipv6) = addresses(a.if_index);
    InterfaceSnapshot {
        observed_at: Utc::now(),
        interface: a.friendly_name.clone(),
        description: a.description.clone(),
        if_type: a.if_type,
        mac: a.mac.map(|m| mac_str(&m)),
        mac_randomized: a.mac.map(|m| mac_is_local(&m)).unwrap_or(false),
        ipv4,
        ipv6,
        gateways: a.gateways.iter().map(|g| g.to_string()).collect(),
        dns: a.dns.iter().map(|d| d.to_string()).collect(),
        category: firewall_profile(),
        wlan: if a.if_type == IF_TYPE_IEEE80211 { wlan_info(&a.adapter_name) } else { None },
    }
}

/// All unicast addresses of the interface (the Adapter struct keeps only the first IPv4).
fn addresses(if_index: u32) -> (Vec<String>, Vec<String>) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR};
    let mut v4 = vec![];
    let mut v6 = vec![];
    // SAFETY: table allocated by the API and freed with FreeMibTable.
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC as _, &mut t) == NO_ERROR {
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
            for r in rows.iter().filter(|r| r.InterfaceIndex == if_index) {
                match sockaddr_to_ip(&r.Address as *const _ as *const SOCKADDR) {
                    Some(IpAddr::V4(a)) => v4.push(format!("{a}/{}", r.OnLinkPrefixLength)),
                    Some(IpAddr::V6(a)) => v6.push(format!("{a}/{}", r.OnLinkPrefixLength)),
                    None => {}
                }
            }
            FreeMibTable(t as _);
        }
    }
    (v4, v6)
}

fn guid_string(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    )
}

fn phy_name(p: i32) -> String {
    match p {
        4 => "802.11a",
        5 => "802.11b",
        6 => "802.11g",
        7 => "802.11n",
        8 => "802.11ac",
        9 => "802.11ad",
        10 => "802.11ax",
        11 => "802.11be",
        _ => "other",
    }
    .to_string()
}

/// Parse BSS Load (IE 11) from a beacon IE blob.
pub fn parse_bss_load(ies: &[u8]) -> Option<BssLoad> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        if i + 2 + len > ies.len() {
            break;
        }
        if id == 11 && len >= 5 {
            let b = &ies[i + 2..];
            return Some(BssLoad { stations: u16::from_le_bytes([b[0], b[1]]), utilization_pct: (b[2] as f32 / 255.0 * 1000.0).round() / 10.0 });
        }
        i += 2 + len;
    }
    None
}

/// Wi-Fi details for the adapter. Location-gated calls degrade to `None` fields (Phase 0 / ADR 0002).
fn wlan_info(adapter_name: &str) -> Option<WlanInfo> {
    let mut info = WlanInfo {
        ssid: current_ssid(),
        bssid: None,
        rssi_dbm: None,
        signal_quality: None,
        channel: None,
        rx_rate_kbps: None,
        tx_rate_kbps: None,
        phy: None,
        bss_load: None,
    };
    // SAFETY: WLAN handle/memory managed per API contract; all buffers freed with WlanFreeMemory.
    unsafe {
        let mut ver = 0u32;
        let mut h: HANDLE = ptr::null_mut();
        if WlanOpenHandle(2, ptr::null(), &mut ver, &mut h) != NO_ERROR {
            return Some(info);
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        if WlanEnumInterfaces(h, ptr::null(), &mut list) == NO_ERROR {
            let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize);
            if let Some(wi) = infos.iter().find(|i| guid_string(&i.InterfaceGuid).eq_ignore_ascii_case(adapter_name)) {
                let guid = wi.InterfaceGuid;
                let mut size = 0u32;
                let mut data: *mut core::ffi::c_void = ptr::null_mut();
                let mut bssid_raw: Option<[u8; 6]> = None;
                if WlanQueryInterface(h, &guid, wlan_intf_opcode_current_connection, ptr::null(), &mut size, &mut data, ptr::null_mut()) == NO_ERROR {
                    let a = &(*(data as *const WLAN_CONNECTION_ATTRIBUTES)).wlanAssociationAttributes;
                    bssid_raw = Some(a.dot11Bssid);
                    info.bssid = Some(mac_str(&a.dot11Bssid));
                    info.signal_quality = Some(a.wlanSignalQuality);
                    info.rx_rate_kbps = Some(a.ulRxRate);
                    info.tx_rate_kbps = Some(a.ulTxRate);
                    info.phy = Some(phy_name(a.dot11PhyType));
                    if info.ssid.is_none() {
                        let n = (a.dot11Ssid.uSSIDLength as usize).min(32);
                        info.ssid = Some(String::from_utf8_lossy(&a.dot11Ssid.ucSSID[..n]).into_owned());
                    }
                    WlanFreeMemory(data);
                }
                let mut data: *mut core::ffi::c_void = ptr::null_mut();
                if WlanQueryInterface(h, &guid, wlan_intf_opcode_rssi, ptr::null(), &mut size, &mut data, ptr::null_mut()) == NO_ERROR {
                    info.rssi_dbm = Some(*(data as *const i32));
                    WlanFreeMemory(data);
                }
                let mut data: *mut core::ffi::c_void = ptr::null_mut();
                if WlanQueryInterface(h, &guid, wlan_intf_opcode_channel_number, ptr::null(), &mut size, &mut data, ptr::null_mut()) == NO_ERROR {
                    info.channel = Some(*(data as *const u32));
                    WlanFreeMemory(data);
                }
                if let Some(bssid) = bssid_raw {
                    let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
                    if WlanGetNetworkBssList(h, &guid, ptr::null(), dot11_BSS_type_any, 0, ptr::null(), &mut bss) == NO_ERROR {
                        let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), (*bss).dwNumberOfItems as usize);
                        if let Some(e) = entries.iter().find(|e| e.dot11Bssid == bssid) {
                            let ie = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                            info.bss_load = parse_bss_load(std::slice::from_raw_parts(ie, e.ulIeSize as usize));
                        }
                        WlanFreeMemory(bss as _);
                    }
                }
            }
            WlanFreeMemory(list as _);
        }
        WlanCloseHandle(h, ptr::null());
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bss_load_ie() {
        // SSID IE (id 0, len 3) followed by BSS Load (id 11, len 5): 6 stations, util 15/255, cap 0
        let ies = [0, 3, b'a', b'b', b'c', 11, 5, 6, 0, 15, 0, 0];
        let l = parse_bss_load(&ies).unwrap();
        assert_eq!(l.stations, 6);
        assert!((l.utilization_pct - 5.9).abs() < 0.01);
    }

    #[test]
    fn truncated_ie_is_ignored() {
        assert!(parse_bss_load(&[11, 5, 1]).is_none());
    }
}
