//! X5 spike: does the BSS Load station count (element 11) track joins/leaves, so that MAC-rotation
//! events ("one MAC leaves, another joins, count unchanged") could be linked?
//!
//! Passive: WlanScan every `scan_s` (an ordinary client scan), BSS-list reads every `read_s` (no
//! traffic: reads what the WLAN service already holds), OS neighbour table every `scan_s`.
//! Output: JSON lines on stdout, MACs/BSSIDs redacted to 3 octets (plus a per-run pseudonym so
//! appear/disappear can be followed). Usage: x5_station_conservation [dur_s=600] [scan_s=10] [read_s=2] [--no-scan]
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ptr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use nc_observe::wifi_ie::{channel_from_freq_mhz, parse_ies};
use serde_json::json;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::core::GUID;

static SCANS: Mutex<u64> = Mutex::new(0);
static SCANS_CV: Condvar = Condvar::new();

unsafe extern "system" fn on_notify(d: *mut L2_NOTIFICATION_DATA, _ctx: *mut core::ffi::c_void) {
    if d.is_null() {
        return;
    }
    // SAFETY: valid for the duration of the callback.
    let d = unsafe { &*d };
    if d.NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM
        && (d.NotificationCode as i32 == wlan_notification_acm_scan_complete
            || d.NotificationCode as i32 == wlan_notification_acm_scan_fail)
    {
        *SCANS.lock().unwrap() += 1;
        SCANS_CV.notify_all();
    }
}

fn red(m: &[u8]) -> String {
    format!("{:02x}:{:02x}:{:02x}:xx:xx:xx", m[0], m[1], m[2])
}

fn now_filetime() -> u64 {
    let t = chrono::Utc::now();
    (t.timestamp() * 10_000_000 + i64::from(t.timestamp_subsec_nanos() / 100) + 116_444_736_000_000_000) as u64
}

struct Bss {
    bssid: [u8; 6],
    ssid: Vec<u8>,
    freq_mhz: u32,
    tsf: u64,
    host_ts: u64,
    cap: u16,
    ies: Vec<u8>,
}

struct Wlan {
    h: HANDLE,
    guid: GUID,
}

impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: handle from WlanOpenHandle.
        unsafe { WlanCloseHandle(self.h, ptr::null()) };
    }
}

impl Wlan {
    fn open() -> Option<Wlan> {
        let mut ver = 0u32;
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: valid out-pointers.
        if unsafe { WlanOpenHandle(2, ptr::null(), &mut ver, &mut h) } != NO_ERROR {
            return None;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        // SAFETY: valid handle; list freed below.
        if unsafe { WlanEnumInterfaces(h, ptr::null(), &mut list) } != NO_ERROR || list.is_null() {
            return None;
        }
        // SAFETY: list of dwNumberOfItems entries.
        let guid = unsafe {
            let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), (*list).dwNumberOfItems as usize);
            let g = infos.iter().find(|i| i.isState == wlan_interface_state_connected).or(infos.first()).map(|i| i.InterfaceGuid);
            WlanFreeMemory(list as _);
            g
        }?;
        // SAFETY: static callback, no context; deregistered by WlanCloseHandle.
        unsafe { WlanRegisterNotification(h, WLAN_NOTIFICATION_SOURCE_ACM, 0, Some(on_notify), ptr::null(), ptr::null(), ptr::null_mut()) };
        Some(Wlan { h, guid })
    }

    fn scan(&self) -> bool {
        let before = *SCANS.lock().unwrap();
        // SAFETY: valid handle/guid.
        if unsafe { WlanScan(self.h, &self.guid, ptr::null(), ptr::null(), ptr::null()) } != NO_ERROR {
            return false;
        }
        let g = SCANS.lock().unwrap();
        let (g, _) = SCANS_CV.wait_timeout_while(g, Duration::from_secs(4), |n| *n == before).unwrap();
        *g != before
    }

    fn connection(&self) -> Option<([u8; 6], Vec<u8>)> {
        let mut size = 0u32;
        let mut data: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: valid handle/guid, freed below.
        unsafe {
            if WlanQueryInterface(self.h, &self.guid, wlan_intf_opcode_current_connection, ptr::null(), &mut size, &mut data, ptr::null_mut())
                != NO_ERROR
                || data.is_null()
            {
                return None;
            }
            let a = &(*(data as *const WLAN_CONNECTION_ATTRIBUTES)).wlanAssociationAttributes;
            let r = (a.dot11Bssid, a.dot11Ssid.ucSSID[..(a.dot11Ssid.uSSIDLength as usize).min(32)].to_vec());
            WlanFreeMemory(data);
            Some(r)
        }
    }

    fn bss_list(&self) -> Vec<Bss> {
        let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
        // SAFETY: valid handle/guid; list freed below.
        if unsafe { WlanGetNetworkBssList(self.h, &self.guid, ptr::null(), dot11_BSS_type_any, 0, ptr::null(), &mut bss) } != NO_ERROR
            || bss.is_null()
        {
            return vec![];
        }
        // SAFETY: entries + IE blobs live inside the allocation.
        unsafe {
            let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), (*bss).dwNumberOfItems as usize);
            let v = entries
                .iter()
                .map(|e| {
                    let ie = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                    Bss {
                        bssid: e.dot11Bssid,
                        ssid: e.dot11Ssid.ucSSID[..(e.dot11Ssid.uSSIDLength as usize).min(32)].to_vec(),
                        freq_mhz: e.ulChCenterFrequency / 1000,
                        tsf: e.ullTimestamp,
                        host_ts: e.ullHostTimestamp,
                        cap: e.usCapabilityInformation,
                        ies: std::slice::from_raw_parts(ie, e.ulIeSize as usize).to_vec(),
                    }
                })
                .collect();
            WlanFreeMemory(bss as _);
            v
        }
    }
}

/// TIM AIDs (element 5), for cross-checking against the station count.
fn tim_aids(ies: &[u8]) -> Option<Vec<u16>> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        if i + 2 + len > ies.len() {
            break;
        }
        let b = &ies[i + 2..i + 2 + len];
        if id == 5 && b.len() >= 4 {
            let n1 = u16::from(b[2] & 0xfe);
            let mut aids = vec![];
            for (j, &byte) in b[3..].iter().enumerate() {
                for bit in 0..8 {
                    if byte & (1 << bit) != 0 && (n1 + j as u16) * 8 + bit != 0 {
                        aids.push((n1 + j as u16) * 8 + bit);
                    }
                }
            }
            return Some(aids);
        }
        i += 2 + len;
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dur = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(600u64);
    let scan_s = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10u64);
    let read_s = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(2u64);
    let no_scan = args.iter().any(|a| a == "--no-scan");

    let w = Wlan::open().expect("no WLAN interface");
    let (conn, conn_ssid) = w.connection().expect("not connected");
    let if_index = nc_observe::host::egress_if_index().expect("no egress interface");
    println!("{}", json!({"kind": "start", "connected": red(&conn), "if_index": if_index, "dur": dur, "scan_s": scan_s, "read_s": read_s}));

    // Pseudonyms for full MACs so the report can follow identities without printing them.
    let mut pseudo: HashMap<String, String> = HashMap::new();
    let mut name = |mac: &str| -> String {
        let n = pseudo.len();
        pseudo.entry(mac.to_string()).or_insert_with(|| format!("{}#{}", &mac[..8], n)).clone()
    };

    let mut last_count: BTreeMap<[u8; 6], (u16, f64)> = BTreeMap::new(); // bssid -> (stations, t)
    let mut count_series: BTreeMap<String, Vec<(f64, u16, f32)>> = BTreeMap::new();
    let mut count_changes: Vec<serde_json::Value> = vec![];
    let mut nb_prev: Option<BTreeMap<String, String>> = None; // pseudo -> state
    let mut nb_events: Vec<(f64, String, String)> = vec![]; // (t, "join"/"leave", pseudo)
    let mut nb_sizes: Vec<usize> = vec![];
    let mut tim_aid_union: BTreeSet<u16> = BTreeSet::new();
    let mut host_ts_prev: BTreeMap<[u8; 6], u64> = BTreeMap::new();
    let (mut host_changed, mut host_same) = (0u64, 0u64);
    let mut bl_same_as_prev_read = 0u64;
    let mut bl_reads = 0u64;
    let mut last_bl_raw: BTreeMap<[u8; 6], Vec<u8>> = BTreeMap::new();

    let t0 = Instant::now();
    let mut next_scan = Instant::now();
    while t0.elapsed() < Duration::from_secs(dur) {
        let loop_start = Instant::now();
        let mut scanned = false;
        if loop_start >= next_scan {
            next_scan += Duration::from_secs(scan_s);
            scanned = if no_scan { false } else { w.scan() };
            // Neighbour table on the scan cadence.
            let t = t0.elapsed().as_secs_f64();
            let nb = nc_observe::host::neighbors(if_index);
            let cur: BTreeMap<String, String> =
                nb.iter().filter_map(|n| n.mac.as_ref().map(|m| (name(m), n.state.clone()))).collect();
            nb_sizes.push(cur.len());
            if let Some(prev) = &nb_prev {
                for k in cur.keys().filter(|k| !prev.contains_key(*k)) {
                    nb_events.push((t, "join".into(), k.clone()));
                    println!("{}", json!({"kind": "nb_join", "t": t, "mac": k, "state": cur[k]}));
                }
                for k in prev.keys().filter(|k| !cur.contains_key(*k)) {
                    nb_events.push((t, "leave".into(), k.clone()));
                    println!("{}", json!({"kind": "nb_leave", "t": t, "mac": k}));
                }
                for (k, s) in &cur {
                    if let Some(ps) = prev.get(k).filter(|ps| *ps != s) {
                        println!("{}", json!({"kind": "nb_state", "t": t, "mac": k, "from": ps, "to": s}));
                    }
                }
            } else {
                println!("{}", json!({"kind": "nb_initial", "t": t, "n": cur.len(), "entries": cur}));
            }
            nb_prev = Some(cur);
        }

        let t = t0.elapsed().as_secs_f64();
        let now_ft = now_filetime();
        let (cur_bssid, _) = w.connection().unwrap_or((conn, conn_ssid.clone()));
        for b in w.bss_list().iter().filter(|b| b.bssid == cur_bssid || b.ssid == conn_ssid || b.bssid[..3] == conn[..3]) {
            let p = parse_ies(&b.ies, b.cap & 0x10 != 0);
            let key = format!("{} ch{}", red(&b.bssid), channel_from_freq_mhz(b.freq_mhz).0);
            match host_ts_prev.insert(b.bssid, b.host_ts) {
                Some(h) if h == b.host_ts => host_same += 1,
                Some(_) => host_changed += 1,
                None => {}
            }
            if let Some(a) = tim_aids(&b.ies) {
                tim_aid_union.extend(a);
            }
            let Some(l) = p.bss_load else { continue };
            bl_reads += 1;
            // Raw BSS Load body, to tell "identical element" from "re-sent same count".
            let raw: Vec<u8> = {
                let mut i = 0;
                let mut out = vec![];
                while i + 2 <= b.ies.len() {
                    let (id, len) = (b.ies[i], b.ies[i + 1] as usize);
                    if i + 2 + len > b.ies.len() {
                        break;
                    }
                    if id == 11 {
                        out = b.ies[i + 2..i + 2 + len].to_vec();
                        break;
                    }
                    i += 2 + len;
                }
                out
            };
            if last_bl_raw.insert(b.bssid, raw.clone()) == Some(raw) {
                bl_same_as_prev_read += 1;
            }
            count_series.entry(key.clone()).or_default().push((t, l.stations, l.utilization_pct));
            let age_ms = (now_ft as i64 - b.host_ts as i64) / 10_000;
            if let Some((prev, pt)) = last_count.insert(b.bssid, (l.stations, t)) {
                if prev != l.stations {
                    let ev = json!({"kind": "count_change", "t": t, "bss": key, "from": prev, "to": l.stations, "prev_t": pt,
                        "util_pct": l.utilization_pct, "host_age_ms": age_ms, "tsf": b.tsf});
                    println!("{ev}");
                    count_changes.push(ev);
                }
            }
            println!(
                "{}",
                json!({"kind": "bss", "t": t, "scanned": scanned, "bss": key, "connected": b.bssid == cur_bssid,
                       "stations": l.stations, "util_pct": l.utilization_pct, "host_age_ms": age_ms})
            );
        }

        let el = loop_start.elapsed();
        if el < Duration::from_secs(read_s) {
            std::thread::sleep(Duration::from_secs(read_s) - el);
        }
    }

    // Correlate each station-count change with neighbour joins/leaves within +-30 s.
    let corr: Vec<serde_json::Value> = count_changes
        .iter()
        .map(|c| {
            let t = c["t"].as_f64().unwrap();
            let near: Vec<_> = nb_events
                .iter()
                .filter(|(et, _, _)| (et - t).abs() <= 30.0)
                .map(|(et, k, m)| json!({"dt": et - t, "ev": k, "mac": m}))
                .collect();
            json!({"t": t, "bss": c["bss"], "from": c["from"], "to": c["to"], "nb_events_within_30s": near})
        })
        .collect();
    let series_summary: BTreeMap<String, serde_json::Value> = count_series
        .iter()
        .map(|(k, v)| {
            let counts: BTreeSet<u16> = v.iter().map(|x| x.1).collect();
            let mut runs = vec![];
            for (t, s, _) in v {
                if runs.last().map(|(_, ls): &(f64, u16)| *ls != *s).unwrap_or(true) {
                    runs.push((*t, *s));
                }
            }
            let utils: Vec<f32> = v.iter().map(|x| x.2).collect();
            let umax = utils.iter().cloned().fold(0.0f32, f32::max);
            let umin = utils.iter().cloned().fold(100.0f32, f32::min);
            (k.clone(), json!({"samples": v.len(), "distinct_counts": counts, "runs(t,stations)": runs, "util_min": umin, "util_max": umax}))
        })
        .collect();
    println!(
        "{}",
        json!({
            "kind": "summary", "elapsed_s": t0.elapsed().as_secs(), "series": series_summary,
            "count_changes": count_changes.len(), "correlation": corr,
            "nb_events": nb_events.iter().map(|(t, k, m)| json!([t, k, m])).collect::<Vec<_>>(),
            "nb_size_min": nb_sizes.iter().min(), "nb_size_max": nb_sizes.iter().max(), "nb_distinct_macs": pseudo.len(),
            "tim_aid_union": tim_aid_union, "host_ts_changed": host_changed, "host_ts_same": host_same,
            "bss_load_reads": bl_reads, "bss_load_raw_identical_to_prev_read": bl_same_as_prev_read,
        })
    );
}
