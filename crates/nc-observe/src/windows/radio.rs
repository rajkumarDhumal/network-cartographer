//! Radio reader for the connected AP (plan Phase 9; spikes X4 + X5).
//!
//! While associated, Windows refreshes the connected BSS's `WLAN_BSS_ENTRY` from every received beacon, so
//! reading `WlanGetNetworkBssList` every couple of seconds gives the AP's latest BSS Load (element 11: station
//! count, channel utilisation) and TIM (element 5: AIDs of sleeping stations with buffered frames).
//! **No scan is triggered and nothing is transmitted**: this is a read of state the WLAN service already holds.
//!
//! Caveats (see doc/research/phase0_results.md, X4/X5):
//! - The entry holds whichever frame came last, beacon or probe response. Only a beacon carries TIM, so
//!   `tim_present` is the "this was a beacon" tell.
//! - Entries for the AP's other radios (siblings) refresh only when some scan runs; `age_ms` says how stale.
//! - IE blobs are untrusted input; the parsers never panic.
use std::ptr;

use chrono::Utc;
use nc_model::RadioSample;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::core::GUID;

use crate::mac_str;
use crate::wifi_ie::{channel_from_freq_mhz, parse_ies, parse_tim};

/// Reusable WLAN client handle bound to the connected (else first) Wi-Fi interface. Blocking calls.
pub struct RadioReader {
    h: HANDLE,
    guid: GUID,
}

// SAFETY: the WLAN client handle may be used from any thread (the API is thread-safe per handle); the reader
// is moved to one blocking thread and used there.
unsafe impl Send for RadioReader {}

impl Drop for RadioReader {
    fn drop(&mut self) {
        // SAFETY: the handle came from WlanOpenHandle and is closed exactly once.
        unsafe { WlanCloseHandle(self.h, ptr::null()) };
    }
}

/// One read: the connected BSS (if associated) plus the AP's sibling radios (same first five BSSID octets).
#[derive(Debug, Clone, Default)]
pub struct RadioRead {
    pub connected: Option<RadioSample>,
    pub siblings: Vec<RadioSample>,
}

impl RadioReader {
    /// None when there is no WLAN interface or the WLAN service is unavailable.
    pub fn new() -> Option<Self> {
        let mut ver = 0u32;
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: valid out-pointers.
        if unsafe { WlanOpenHandle(2, ptr::null(), &mut ver, &mut h) } != NO_ERROR {
            return None;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        // SAFETY: valid handle and out-pointer; the list is freed below.
        if unsafe { WlanEnumInterfaces(h, ptr::null(), &mut list) } != NO_ERROR || list.is_null() {
            // SAFETY: handle from WlanOpenHandle.
            unsafe { WlanCloseHandle(h, ptr::null()) };
            return None;
        }
        // SAFETY: the list holds dwNumberOfItems entries in a trailing array; freed right after.
        let guid = unsafe {
            let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize);
            let g = infos.iter().find(|i| i.isState == wlan_interface_state_connected).or(infos.first()).map(|i| i.InterfaceGuid);
            WlanFreeMemory(list as _);
            g
        };
        match guid {
            Some(guid) => Some(Self { h, guid }),
            None => {
                // SAFETY: handle from WlanOpenHandle.
                unsafe { WlanCloseHandle(h, ptr::null()) };
                None
            }
        }
    }

    /// BSSID of the current association, if connected.
    pub fn connected_bssid(&self) -> Option<[u8; 6]> {
        let mut size = 0u32;
        let mut data: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: valid handle/GUID and out-pointers; buffer freed with WlanFreeMemory.
        unsafe {
            if WlanQueryInterface(self.h, &self.guid, wlan_intf_opcode_current_connection, ptr::null(), &mut size, &mut data, ptr::null_mut())
                != NO_ERROR
                || data.is_null()
            {
                return None;
            }
            let b = (*(data as *const WLAN_CONNECTION_ATTRIBUTES)).wlanAssociationAttributes.dot11Bssid;
            WlanFreeMemory(data);
            (b != [0u8; 6]).then_some(b)
        }
    }

    /// Read the latest beacon state of the connected BSS and its sibling radios. No scan, no traffic.
    pub fn read(&self) -> RadioRead {
        let Some(conn) = self.connected_bssid() else {
            return RadioRead::default();
        };
        let now = Utc::now();
        let now_ft = (now.timestamp() * 10_000_000 + i64::from(now.timestamp_subsec_nanos() / 100) + 116_444_736_000_000_000) as u64;
        let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
        // SAFETY: valid handle/GUID and out-pointer; list freed below.
        if unsafe { WlanGetNetworkBssList(self.h, &self.guid, ptr::null(), dot11_BSS_type_any, 0, ptr::null(), &mut bss) } != NO_ERROR
            || bss.is_null()
        {
            return RadioRead::default();
        }
        let mut out = RadioRead::default();
        // SAFETY: entries and their IE blobs (ulIeOffset/ulIeSize from each entry) live inside the allocation,
        // which is freed only after this block.
        unsafe {
            let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), (*bss).dwNumberOfItems as usize);
            for e in entries {
                let is_conn = e.dot11Bssid == conn;
                if !is_conn && e.dot11Bssid[..5] != conn[..5] {
                    continue;
                }
                let ie = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                let ies = std::slice::from_raw_parts(ie, e.ulIeSize as usize);
                let s = sample(now, now_ft, e, ies);
                if is_conn {
                    out.connected = Some(s);
                } else {
                    out.siblings.push(s);
                }
            }
            WlanFreeMemory(bss as _);
        }
        out
    }
}

fn sample(at: chrono::DateTime<Utc>, now_ft: u64, e: &WLAN_BSS_ENTRY, ies: &[u8]) -> RadioSample {
    let p = parse_ies(ies, e.usCapabilityInformation & 0x0010 != 0);
    let tim = parse_tim(ies);
    let (channel, _) = channel_from_freq_mhz(e.ulChCenterFrequency / 1000);
    RadioSample {
        at,
        bssid: mac_str(&e.dot11Bssid),
        channel,
        stations: p.bss_load.as_ref().map(|l| l.stations),
        utilization_pct: p.bss_load.as_ref().map(|l| l.utilization_pct),
        tim_present: tim.is_some(),
        dtim_period: tim.as_ref().map(|t| t.dtim_period),
        multicast_buffered: tim.as_ref().is_some_and(|t| t.multicast),
        tim_aids: tim.map(|t| t.aids).unwrap_or_default(),
        age_ms: (now_ft as i64 - e.ullHostTimestamp as i64) / 10_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run: cargo test -p nc-observe radio::tests::live_radio -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_radio() {
        let r = RadioReader::new().expect("WLAN interface");
        for _ in 0..5 {
            let s = r.read();
            let c = s.connected.as_ref().expect("connected");
            println!(
                "stations {:?} util {:?} tim {} aids {:?} age {} ms | siblings {}",
                c.stations,
                c.utilization_pct,
                c.tim_present,
                c.tim_aids,
                c.age_ms,
                s.siblings.len()
            );
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
}
