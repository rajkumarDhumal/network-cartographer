//! S2: Wi-Fi information - WinRT SSID (no location), location-capability status,
//! WLAN API current connection / RSSI / BSS list + beacon IE parsing (BSS Load, vendor IEs).
use std::ptr;

use nc_spikes::*;
use windows::Networking::Connectivity::NetworkInformation;
use windows::Security::Authorization::AppCapabilityAccess::{AppCapability, AppCapabilityAccessStatus};
use windows::core::HSTRING;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;

fn winrt_part() {
    println!("-- WinRT NetworkInformation --");
    match NetworkInformation::GetInternetConnectionProfile() {
        Ok(p) => {
            let name = p.ProfileName().map(|s| s.to_string_lossy()).unwrap_or_default();
            let is_wlan = p.IsWlanConnectionProfile().unwrap_or(false);
            let level = p.GetNetworkConnectivityLevel().map(|l| l.0).unwrap_or(-1);
            println!("profile='{name}' isWlan={is_wlan} connectivityLevel={level} (3=InternetAccess)");
            if is_wlan {
                match p.WlanConnectionProfileDetails().and_then(|d| d.GetConnectedSsid()) {
                    Ok(ssid) => verdict("SSID via WinRT (no location)", !ssid.is_empty(), &format!("'{}'", ssid.to_string_lossy())),
                    Err(e) => verdict("SSID via WinRT (no location)", false, &format!("{e}")),
                }
            }
        }
        Err(e) => verdict("GetInternetConnectionProfile", false, &format!("{e}")),
    }

    println!("\n-- Location / wiFiControl capability --");
    match AppCapability::Create(&HSTRING::from("wiFiControl")).and_then(|c| c.CheckAccess()) {
        Ok(s) => {
            let label = match s {
                AppCapabilityAccessStatus::Allowed => "Allowed",
                AppCapabilityAccessStatus::DeniedByUser => "DeniedByUser",
                AppCapabilityAccessStatus::DeniedBySystem => "DeniedBySystem",
                AppCapabilityAccessStatus::NotDeclaredByApp => "NotDeclaredByApp",
                AppCapabilityAccessStatus::UserPromptRequired => "UserPromptRequired",
                _ => "Other",
            };
            println!("AppCapability(wiFiControl).CheckAccess() = {label}");
        }
        Err(e) => println!("AppCapability check failed: {e}"),
    }
}

/// Parse 802.11 information elements: SSID, BSS Load (11), Cisco AP name (133), vendor OUIs (221).
fn parse_ies(ies: &[u8]) -> String {
    let mut i = 0;
    let mut out = vec![];
    let mut vendors = vec![];
    while i + 2 <= ies.len() {
        let id = ies[i];
        let len = ies[i + 1] as usize;
        if i + 2 + len > ies.len() {
            break;
        }
        let body = &ies[i + 2..i + 2 + len];
        match id {
            11 if len >= 5 => {
                let sta = u16::from_le_bytes([body[0], body[1]]);
                let util = body[2] as f32 / 255.0 * 100.0;
                out.push(format!("BSSLoad(stations={sta}, util={util:.0}%)"));
            }
            133 if len >= 26 => {
                let name: String = body[10..26].iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
                out.push(format!("CiscoAPName='{name}'"));
            }
            221 if len >= 3 => vendors.push(format!("{:02x}{:02x}{:02x}", body[0], body[1], body[2])),
            _ => {}
        }
        i += 2 + len;
    }
    vendors.sort();
    vendors.dedup();
    out.push(format!("vendorOUIs={vendors:?}"));
    out.join(" ")
}

fn wlan_part() {
    println!("\n-- Native WLAN API --");
    unsafe {
        let mut ver = 0u32;
        let mut h: HANDLE = ptr::null_mut();
        if WlanOpenHandle(2, ptr::null(), &mut ver, &mut h) != NO_ERROR {
            verdict("WlanOpenHandle", false, "failed");
            return;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        if WlanEnumInterfaces(h, ptr::null(), &mut list) != NO_ERROR {
            verdict("WlanEnumInterfaces", false, "failed");
            WlanCloseHandle(h, ptr::null());
            return;
        }
        let n = (*list).dwNumberOfItems as usize;
        let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
        println!("WLAN interfaces: {n}");
        for info in infos {
            let desc = wide_to_string(info.strInterfaceDescription.as_ptr());
            println!("interface '{desc}' state={}", info.isState);
            let guid = info.InterfaceGuid;

            // current connection (location-gated on 24H2+)
            let mut size = 0u32;
            let mut data: *mut core::ffi::c_void = ptr::null_mut();
            let rc = WlanQueryInterface(h, &guid, wlan_intf_opcode_current_connection, ptr::null(), &mut size, &mut data, ptr::null_mut());
            if rc == NO_ERROR {
                let a = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                let assoc = &a.wlanAssociationAttributes;
                verdict(
                    "WlanQueryInterface(current_connection)",
                    true,
                    &format!(
                        "bssid={} signalQuality={} rx={}kbps tx={}kbps phy={}",
                        mac_str(&assoc.dot11Bssid),
                        assoc.wlanSignalQuality,
                        assoc.ulRxRate,
                        assoc.ulTxRate,
                        assoc.dot11PhyType
                    ),
                );
                WlanFreeMemory(data);
            } else {
                verdict("WlanQueryInterface(current_connection)", false, &format!("error {rc} (5 = ACCESS_DENIED -> location consent needed)"));
            }

            // RSSI opcode (not on the gated list?)
            let mut data: *mut core::ffi::c_void = ptr::null_mut();
            let rc = WlanQueryInterface(h, &guid, wlan_intf_opcode_rssi, ptr::null(), &mut size, &mut data, ptr::null_mut());
            if rc == NO_ERROR {
                verdict("WlanQueryInterface(rssi)", true, &format!("{} dBm", *(data as *const i32)));
                WlanFreeMemory(data);
            } else {
                verdict("WlanQueryInterface(rssi)", false, &format!("error {rc}"));
            }
            let mut data: *mut core::ffi::c_void = ptr::null_mut();
            let rc = WlanQueryInterface(h, &guid, wlan_intf_opcode_channel_number, ptr::null(), &mut size, &mut data, ptr::null_mut());
            if rc == NO_ERROR {
                verdict("WlanQueryInterface(channel)", true, &format!("channel {}", *(data as *const u32)));
                WlanFreeMemory(data);
            } else {
                verdict("WlanQueryInterface(channel)", false, &format!("error {rc}"));
            }

            // BSS list (cached scan results, location-gated)
            let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
            let rc = WlanGetNetworkBssList(h, &guid, ptr::null(), dot11_BSS_type_any, 0, ptr::null(), &mut bss);
            if rc == NO_ERROR {
                let cnt = (*bss).dwNumberOfItems as usize;
                let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), cnt);
                verdict("WlanGetNetworkBssList", true, &format!("{cnt} BSS entries"));
                for e in entries.iter().take(30) {
                    let ssid_len = e.dot11Ssid.uSSIDLength as usize;
                    let ssid = String::from_utf8_lossy(&e.dot11Ssid.ucSSID[..ssid_len.min(32)]);
                    let ie_ptr = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                    let ies = std::slice::from_raw_parts(ie_ptr, e.ulIeSize as usize);
                    println!(
                        "  {} {:<24} rssi={:>4} freq={}MHz ie={}B {}",
                        mac_str(&e.dot11Bssid),
                        ssid,
                        e.lRssi,
                        e.ulChCenterFrequency / 1000,
                        ies.len(),
                        parse_ies(ies)
                    );
                }
                WlanFreeMemory(bss as _);
            } else {
                verdict("WlanGetNetworkBssList", false, &format!("error {rc} (5 = ACCESS_DENIED -> location consent needed)"));
            }
        }
        WlanFreeMemory(list as _);
        WlanCloseHandle(h, ptr::null());
    }
}

fn main() {
    banner("S2 Wi-Fi: WinRT SSID, location capability, WLAN API, beacon IEs");
    winrt_part();
    wlan_part();
}

