//! WLAN scan + BSS list to WifiSurvey (Phase 6, agent A).
//!
//! Asks Windows for a fresh scan (an ordinary client operation, the same one the Wi-Fi flyout
//! triggers), waits up to 4 s for the ACM scan-complete notification, then reads the BSS list.
use std::ptr;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use chrono::Utc;
use nc_model::{BssEntry, WifiSurvey};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::core::GUID;

use super::egress::{IF_TYPE_IEEE80211, all_adapters, best_interface_to_internet};
use crate::mac_str;
use crate::wifi_ie::{channel_from_freq_mhz, parse_ies};

const SCAN_WAIT: Duration = Duration::from_secs(4);

/// WLAN client handle, closed on drop (closing also waits for in-flight notification callbacks).
struct Client(HANDLE);

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful WlanOpenHandle and is closed exactly once.
        unsafe { WlanCloseHandle(self.0, ptr::null()) };
    }
}

/// Context handed to the notification callback; outlives the registration (see `wait_for_scan`).
struct ScanWait {
    guid: GUID,
    tx: SyncSender<i32>,
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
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

unsafe extern "system" fn on_notify(data: *mut L2_NOTIFICATION_DATA, ctx: *mut core::ffi::c_void) {
    if data.is_null() || ctx.is_null() {
        return;
    }
    // SAFETY: WLAN passes a valid notification for the duration of the call; ctx is the ScanWait
    // registered by `wait_for_scan`, which stays alive until after deregistration and handle close.
    let (d, w) = unsafe { (&*data, &*(ctx as *const ScanWait)) };
    let code = d.NotificationCode as i32;
    if d.NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM
        && guid_eq(&d.InterfaceGuid, &w.guid)
        && (code == wlan_notification_acm_scan_complete || code == wlan_notification_acm_scan_fail)
    {
        let _ = w.tx.try_send(code);
    }
}

/// Wi-Fi survey from the egress Wi-Fi adapter (else the first WLAN interface).
/// None only when there is no WLAN interface (or the WLAN service is unavailable).
pub fn survey() -> Option<WifiSurvey> {
    let mut ver = 0u32;
    let mut h: HANDLE = ptr::null_mut();
    // SAFETY: out-pointers are valid locals.
    if unsafe { WlanOpenHandle(2, ptr::null(), &mut ver, &mut h) } != NO_ERROR {
        return None;
    }
    let client = Client(h);

    // Pick the interface.
    let egress = best_interface_to_internet()
        .and_then(|idx| all_adapters().into_iter().find(|a| a.if_index == idx))
        .filter(|a| a.if_type == IF_TYPE_IEEE80211);
    let egress_guid = egress.as_ref().map(|a| a.adapter_name.clone());
    let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
    // SAFETY: valid handle and out-pointer; the list is freed below.
    if unsafe { WlanEnumInterfaces(client.0, ptr::null(), &mut list) } != NO_ERROR || list.is_null() {
        return None;
    }
    let picked = {
        // SAFETY: the API returned a list with dwNumberOfItems entries in a trailing array.
        let infos = unsafe { std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize) };
        let chosen = egress_guid
            .as_deref()
            .and_then(|g| infos.iter().find(|i| guid_string(&i.InterfaceGuid).eq_ignore_ascii_case(g)))
            .or_else(|| infos.first());
        chosen.map(|i| {
            let d = &i.strInterfaceDescription;
            let n = d.iter().position(|&c| c == 0).unwrap_or(d.len());
            (i.InterfaceGuid, String::from_utf16_lossy(&d[..n]))
        })
    };
    // SAFETY: allocated by WlanEnumInterfaces; not used after this point.
    unsafe { WlanFreeMemory(list as _) };
    let (guid, description) = picked?;

    let mut notes = vec![];
    let interface = match egress {
        Some(a) if guid_string(&guid).eq_ignore_ascii_case(&a.adapter_name) => a.friendly_name,
        _ => description,
    };

    scan_and_wait(&client, guid, &mut notes);
    let connected_bssid = current_bssid(&client, &guid);
    let entries = bss_list(&client, &guid, connected_bssid.as_deref(), &mut notes);
    if entries.is_empty() && notes.is_empty() {
        notes.push("No Wi-Fi networks were reported nearby (the radio may be off).".into());
    }
    drop(client);

    Some(WifiSurvey { at: Utc::now(), interface, connected_bssid, entries, notes })
}

fn scan_and_wait(client: &Client, guid: GUID, notes: &mut Vec<String>) {
    let (tx, rx) = sync_channel::<i32>(4);
    let ctx = Box::new(ScanWait { guid, tx });
    let ctx_ptr = &*ctx as *const ScanWait as *const core::ffi::c_void;
    // SAFETY: callback and context are valid until deregistration below; ctx is dropped after that.
    let registered =
        unsafe { WlanRegisterNotification(client.0, WLAN_NOTIFICATION_SOURCE_ACM, 1, Some(on_notify), ctx_ptr, ptr::null(), ptr::null_mut()) }
            == NO_ERROR;

    // SAFETY: valid handle and GUID; no SSID / IE filter.
    let rc = unsafe { WlanScan(client.0, &guid, ptr::null(), ptr::null(), ptr::null()) };
    if rc == NO_ERROR {
        if registered {
            match rx.recv_timeout(SCAN_WAIT) {
                Ok(code) if code == wlan_notification_acm_scan_fail => {
                    notes.push("Windows reported that the fresh scan failed; showing the networks it last knew about.".into())
                }
                Ok(_) => {}
                Err(_) => notes.push("The scan did not finish within 4 seconds; the list may be partly from an earlier scan.".into()),
            }
        } else {
            std::thread::sleep(SCAN_WAIT);
        }
    } else if rc == ERROR_ACCESS_DENIED {
        notes.push("Windows did not allow a fresh scan (location access for desktop apps is probably off); the list may be out of date.".into());
    } else {
        notes.push(format!("Windows refused a fresh scan (error {rc}); showing the networks it last knew about."));
    }

    if registered {
        // SAFETY: deregisters the callback; WLAN guarantees no further calls after this returns.
        unsafe { WlanRegisterNotification(client.0, WLAN_NOTIFICATION_SOURCE_NONE, 1, None, ptr::null(), ptr::null(), ptr::null_mut()) };
    }
    drop(ctx);
}

fn current_bssid(client: &Client, guid: &GUID) -> Option<String> {
    let mut size = 0u32;
    let mut data: *mut core::ffi::c_void = ptr::null_mut();
    // SAFETY: valid handle/GUID and out-pointers; buffer freed with WlanFreeMemory.
    unsafe {
        if WlanQueryInterface(client.0, guid, wlan_intf_opcode_current_connection, ptr::null(), &mut size, &mut data, ptr::null_mut()) != NO_ERROR
            || data.is_null()
        {
            return None;
        }
        let a = &(*(data as *const WLAN_CONNECTION_ATTRIBUTES)).wlanAssociationAttributes;
        let b = a.dot11Bssid;
        WlanFreeMemory(data);
        (b != [0u8; 6]).then(|| mac_str(&b))
    }
}

fn bss_list(client: &Client, guid: &GUID, connected: Option<&str>, notes: &mut Vec<String>) -> Vec<BssEntry> {
    let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
    // SAFETY: valid handle/GUID and out-pointer; list freed below.
    let rc = unsafe { WlanGetNetworkBssList(client.0, guid, ptr::null(), dot11_BSS_type_any, 0, ptr::null(), &mut bss) };
    if rc != NO_ERROR || bss.is_null() {
        notes.push(if rc == ERROR_ACCESS_DENIED {
            "Windows withheld the list of nearby networks. Turn on Location services and \"Let desktop apps access your location\" in Settings > Privacy & security > Location.".into()
        } else {
            format!("Windows could not provide the list of nearby networks (error {rc}).")
        });
        return vec![];
    }
    // SAFETY: the list holds dwNumberOfItems entries; each entry's IEs live at ulIeOffset from the
    // entry start for ulIeSize bytes, inside the same allocation.
    let mut out: Vec<BssEntry> = unsafe {
        let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), (*bss).dwNumberOfItems as usize);
        entries
            .iter()
            .map(|e| {
                let ie = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                let ies = std::slice::from_raw_parts(ie, e.ulIeSize as usize);
                to_entry(e, ies, connected)
            })
            .collect()
    };
    // SAFETY: allocated by WlanGetNetworkBssList; the slices above are no longer used.
    unsafe { WlanFreeMemory(bss as _) };
    out.sort_by(|a, b| b.rssi_dbm.cmp(&a.rssi_dbm).then_with(|| a.bssid.cmp(&b.bssid)));
    out
}

fn to_entry(e: &WLAN_BSS_ENTRY, ies: &[u8], connected: Option<&str>) -> BssEntry {
    let p = parse_ies(ies, e.usCapabilityInformation & 0x0010 != 0);
    let center_freq_mhz = e.ulChCenterFrequency / 1000;
    let (channel, band) = channel_from_freq_mhz(center_freq_mhz);
    let bssid = mac_str(&e.dot11Bssid);
    let ssid = p.ssid.or_else(|| {
        let n = (e.dot11Ssid.uSSIDLength as usize).min(32);
        let raw = &e.dot11Ssid.ucSSID[..n];
        raw.iter().any(|&b| b != 0).then(|| String::from_utf8_lossy(raw).into_owned())
    });
    BssEntry {
        connected: connected == Some(bssid.as_str()),
        bssid,
        ssid,
        rssi_dbm: e.lRssi,
        link_quality: e.uLinkQuality,
        channel,
        band,
        center_freq_mhz,
        channel_width_mhz: p.channel_width_mhz,
        phy: phy_name(e.dot11BssPhyType),
        security: p.security,
        ciphers: p.ciphers,
        akms: p.akms,
        pmf: p.pmf,
        wps: p.wps,
        bss_load: p.bss_load,
        vendor_ouis: p.vendor_ouis,
        beacon_interval_tu: e.usBeaconPeriod,
    }
}

#[cfg(test)]
mod tests {
    /// Live scan, run by hand: `cargo test -p nc-observe -- --ignored --nocapture live_wifi_survey`.
    /// Prints a redacted summary (first three BSSID octets, SSID length only).
    #[test]
    #[ignore]
    fn live_wifi_survey() {
        let Some(s) = crate::host::wifi_survey() else {
            println!("no WLAN interface");
            return;
        };
        let redact = |b: &str| format!("{}:xx:xx:xx", b.get(..8).unwrap_or(b));
        println!("entries: {}  connected: {:?}", s.entries.len(), s.connected_bssid.as_deref().map(redact));
        println!("notes: {:?}", s.notes);
        let mut bands: Vec<_> = s.entries.iter().map(|e| e.band).collect();
        bands.sort();
        bands.dedup();
        println!("bands: {bands:?}");
        for e in &s.entries {
            println!(
                "{} ssid_len={:?} ch={} {:?} w={:?} rssi={} {:?} ciphers={:?} akms={:?} pmf={:?} wps={} load={:?} ouis={} conn={}",
                redact(&e.bssid),
                e.ssid.as_ref().map(|x| x.len()),
                e.channel,
                e.band,
                e.channel_width_mhz,
                e.rssi_dbm,
                e.security,
                e.ciphers,
                e.akms,
                e.pmf,
                e.wps,
                e.bss_load.as_ref().map(|l| (l.stations, l.utilization_pct)),
                e.vendor_ouis.len(),
                e.connected
            );
        }
    }
}
