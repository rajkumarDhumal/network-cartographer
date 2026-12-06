//! X4 spike: do the IE blobs Windows returns (WlanGetNetworkBssList) contain the TIM element (ID 5)?
//!
//! Passive: only WlanScan (the same ordinary scan the Wi-Fi flyout triggers) and reads of what the
//! WLAN service already holds. Output: JSON lines on stdout (BSSIDs redacted to 3 octets), then a
//! summary line. Usage: x4_tim [duration_s=600] [period_s=10] [--no-scan]
use std::collections::{BTreeMap, BTreeSet};
use std::ptr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use nc_observe::wifi_ie::{channel_from_freq_mhz, parse_ies};
use serde_json::json;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::core::GUID;

// ---------- notifications ----------
struct Notes {
    scan_done: u64,
    counts: BTreeMap<String, u64>,
}
static NOTES: Mutex<Notes> = Mutex::new(Notes { scan_done: 0, counts: BTreeMap::new() });
static NOTES_CV: Condvar = Condvar::new();

unsafe extern "system" fn on_notify(d: *mut L2_NOTIFICATION_DATA, _ctx: *mut core::ffi::c_void) {
    if d.is_null() {
        return;
    }
    // SAFETY: valid for the duration of the callback.
    let d = unsafe { &*d };
    let src = match d.NotificationSource {
        WLAN_NOTIFICATION_SOURCE_ACM => "acm",
        WLAN_NOTIFICATION_SOURCE_MSM => "msm",
        _ => "other",
    };
    let mut n = NOTES.lock().unwrap();
    *n.counts.entry(format!("{src}:{}", d.NotificationCode)).or_default() += 1;
    if d.NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM
        && (d.NotificationCode as i32 == wlan_notification_acm_scan_complete
            || d.NotificationCode as i32 == wlan_notification_acm_scan_fail)
    {
        n.scan_done += 1;
        NOTES_CV.notify_all();
    }
}

// ---------- helpers ----------
fn red(m: &[u8]) -> String {
    format!("{:02x}:{:02x}:{:02x}:xx:xx:xx", m[0], m[1], m[2])
}

fn now_filetime() -> u64 {
    let t = chrono::Utc::now();
    (t.timestamp() as i64 * 10_000_000 + i64::from(t.timestamp_subsec_nanos() / 100) + 116_444_736_000_000_000) as u64
}

fn elements(ies: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = vec![];
    let mut i = 0;
    while i + 2 <= ies.len() {
        let id = ies[i];
        let len = ies[i + 1] as usize;
        if i + 2 + len > ies.len() {
            break;
        }
        out.push((id, &ies[i + 2..i + 2 + len]));
        i += 2 + len;
    }
    out
}

fn ie_label(id: u8, body: &[u8]) -> String {
    if id == 255 {
        format!("255/{}", body.first().copied().unwrap_or(0))
    } else if id == 221 && body.len() >= 4 {
        format!("221/{:02x}{:02x}{:02x}-{}", body[0], body[1], body[2], body[3])
    } else {
        id.to_string()
    }
}

#[derive(Debug, Clone)]
struct Tim {
    dtim_count: u8,
    dtim_period: u8,
    group_buffered: bool,
    aids: Vec<u16>,
}

fn parse_tim(b: &[u8]) -> Option<Tim> {
    if b.len() < 4 {
        return None;
    }
    let ctl = b[2];
    let n1 = u16::from(ctl & 0xfe); // Bitmap Offset (bits 1-7) * 2 = N1, in octets
    let mut aids = vec![];
    for (j, &byte) in b[3..].iter().enumerate() {
        for bit in 0..8 {
            if byte & (1 << bit) != 0 {
                let aid = (n1 + j as u16) * 8 + bit;
                if aid != 0 {
                    aids.push(aid);
                }
            }
        }
    }
    Some(Tim { dtim_count: b[0], dtim_period: b[1], group_buffered: ctl & 1 != 0, aids })
}

struct Bss {
    bssid: [u8; 6],
    ssid: Vec<u8>,
    freq_mhz: u32,
    rssi: i32,
    tsf: u64,
    host_ts: u64,
    cap: u16,
    beacon_period: u16,
    ies: Vec<u8>,
}

struct Wlan {
    h: HANDLE,
    guid: GUID,
}

impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: handle from WlanOpenHandle; closing deregisters callbacks.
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
        Some(Wlan { h, guid })
    }

    fn register(&self) {
        // SAFETY: static callback, no context.
        unsafe {
            WlanRegisterNotification(
                self.h,
                WLAN_NOTIFICATION_SOURCE_ACM | WLAN_NOTIFICATION_SOURCE_MSM,
                0,
                Some(on_notify),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
    }

    /// Returns (WlanScan rc, completed-within-4s).
    fn scan(&self) -> (u32, bool) {
        let before = NOTES.lock().unwrap().scan_done;
        // SAFETY: valid handle/guid.
        let rc = unsafe { WlanScan(self.h, &self.guid, ptr::null(), ptr::null(), ptr::null()) };
        if rc != NO_ERROR {
            return (rc, false);
        }
        let g = NOTES.lock().unwrap();
        let (g, _) = NOTES_CV.wait_timeout_while(g, Duration::from_secs(4), |n| n.scan_done == before).unwrap();
        (rc, g.scan_done != before)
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

    fn bss_list(&self, ssid: Option<&[u8]>) -> Result<Vec<Bss>, u32> {
        let mut bss: *mut WLAN_BSS_LIST = ptr::null_mut();
        let mut s: DOT11_SSID = unsafe { std::mem::zeroed() };
        let (ps, ty, sec) = match ssid {
            Some(x) => {
                s.uSSIDLength = x.len() as u32;
                s.ucSSID[..x.len()].copy_from_slice(x);
                (&s as *const DOT11_SSID, dot11_BSS_type_infrastructure, 1)
            }
            None => (ptr::null(), dot11_BSS_type_any, 0),
        };
        // SAFETY: valid handle/guid; list freed below.
        let rc = unsafe { WlanGetNetworkBssList(self.h, &self.guid, ps, ty, sec, ptr::null(), &mut bss) };
        if rc != NO_ERROR || bss.is_null() {
            return Err(rc);
        }
        // SAFETY: entries + IE blobs live inside the allocation.
        let out = unsafe {
            let entries = std::slice::from_raw_parts((*bss).wlanBssEntries.as_ptr(), (*bss).dwNumberOfItems as usize);
            let v = entries
                .iter()
                .map(|e| {
                    let ie = (e as *const WLAN_BSS_ENTRY as *const u8).add(e.ulIeOffset as usize);
                    Bss {
                        bssid: e.dot11Bssid,
                        ssid: e.dot11Ssid.ucSSID[..(e.dot11Ssid.uSSIDLength as usize).min(32)].to_vec(),
                        freq_mhz: e.ulChCenterFrequency / 1000,
                        rssi: e.lRssi,
                        tsf: e.ullTimestamp,
                        host_ts: e.ullHostTimestamp,
                        cap: e.usCapabilityInformation,
                        beacon_period: e.usBeaconPeriod,
                        ies: std::slice::from_raw_parts(ie, e.ulIeSize as usize).to_vec(),
                    }
                })
                .collect();
            WlanFreeMemory(bss as _);
            v
        };
        Ok(out)
    }

    fn opcode_sweep(&self) -> Vec<serde_json::Value> {
        let mut ops: Vec<u32> = (1..=40).collect();
        ops.extend(0x1000_0100..0x1000_0110); // msm range
        ops.extend(0x2001_0000..0x2001_0008); // security range
        ops.extend(0x3000_0000..0x3000_0008); // ihv range
        let mut out = vec![];
        for op in ops {
            let mut size = 0u32;
            let mut data: *mut core::ffi::c_void = ptr::null_mut();
            let mut vt: WLAN_OPCODE_VALUE_TYPE = 0;
            // SAFETY: valid handle/guid; freed below.
            let rc = unsafe { WlanQueryInterface(self.h, &self.guid, op as _, ptr::null(), &mut size, &mut data, &mut vt) };
            if rc == NO_ERROR {
                // Look for an IE-looking blob: a TIM (05 len dtimcount dtimperiod) or SSID element.
                let bytes = if data.is_null() { vec![] } else { unsafe { std::slice::from_raw_parts(data as *const u8, size as usize).to_vec() } };
                out.push(json!({"op": format!("{op:#x}"), "rc": rc, "size": size, "value_type": vt,
                    "head": bytes.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()}));
                if !data.is_null() {
                    unsafe { WlanFreeMemory(data) };
                }
            } else if rc != 50 && rc != 87 && rc != 1 {
                out.push(json!({"op": format!("{op:#x}"), "rc": rc}));
            }
        }
        out
    }
}

fn is_home(b: &Bss, conn: &[u8; 6], ssid: &[u8]) -> bool {
    // Same SSID, or same vendor OUI as the connected BSSID (the sibling radio may use another SSID).
    b.bssid == *conn || (!ssid.is_empty() && b.ssid == ssid) || b.bssid[..3] == conn[..3]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dur = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(600u64);
    let period = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10u64);
    let no_scan = args.iter().any(|a| a == "--no-scan");

    let w = Wlan::open().expect("no WLAN interface");
    w.register();
    let (conn, conn_ssid) = w.connection().expect("not connected");
    println!("{}", json!({"kind": "start", "connected": red(&conn), "ssid_len": conn_ssid.len(), "dur": dur, "period": period, "scan": !no_scan}));

    // Fallback check: WlanQueryInterface opcode sweep.
    println!("{}", json!({"kind": "opcode_sweep", "ok": w.opcode_sweep()}));

    // Global stats.
    let mut reads = 0u64;
    let mut home_samples = 0u64;
    let mut home_with_tim = 0u64;
    let mut all_bss_seen = 0u64;
    let mut all_bss_with_tim = 0u64;
    let mut aid_set: BTreeSet<u16> = BTreeSet::new();
    let mut id_orders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut last_host: BTreeMap<[u8; 6], (u64, u64)> = BTreeMap::new();
    let mut host_changes: BTreeMap<String, (u64, u64)> = BTreeMap::new(); // bssid -> (changed, unchanged)
    let mut ages_ms: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut scan_rcs: BTreeMap<String, u64> = BTreeMap::new();

    let t0 = Instant::now();
    let mut tick = 0u64;
    while t0.elapsed() < Duration::from_secs(dur) {
        let tick_start = Instant::now();
        tick += 1;
        for phase in ["post_scan", "mid"] {
            let (rc, done) = if phase == "post_scan" && !no_scan { w.scan() } else { (u32::MAX, false) };
            if phase == "post_scan" && !no_scan {
                *scan_rcs.entry(format!("rc={rc} done={done}")).or_default() += 1;
            }
            let now_ft = now_filetime();
            let (cur, _) = w.connection().unwrap_or((conn, conn_ssid.clone()));
            let list = match w.bss_list(None) {
                Ok(l) => l,
                Err(rc) => {
                    println!("{}", json!({"kind": "bss_err", "rc": rc}));
                    continue;
                }
            };
            reads += 1;
            for b in &list {
                all_bss_seen += 1;
                if elements(&b.ies).iter().any(|(id, _)| *id == 5) {
                    all_bss_with_tim += 1;
                }
            }
            for b in list.iter().filter(|b| is_home(b, &cur, &conn_ssid)) {
                home_samples += 1;
                let els = elements(&b.ies);
                let order: Vec<String> = els.iter().map(|(i, body)| ie_label(*i, body)).collect();
                let tim = els.iter().find(|(i, _)| *i == 5).and_then(|(_, body)| parse_tim(body));
                if let Some(t) = &tim {
                    home_with_tim += 1;
                    aid_set.extend(t.aids.iter().copied());
                }
                let key = red(&b.bssid) + &format!(" ch{}", channel_from_freq_mhz(b.freq_mhz).0);
                id_orders.entry(key.clone()).or_default().insert(order.join(","));
                let prev = last_host.insert(b.bssid, (b.host_ts, b.tsf));
                let hc = host_changes.entry(key.clone()).or_default();
                match prev {
                    Some((h, _)) if h == b.host_ts => hc.1 += 1,
                    Some(_) => hc.0 += 1,
                    None => {}
                }
                let age_ms = (now_ft as i64 - b.host_ts as i64) / 10_000;
                ages_ms.entry(key.clone()).or_default().push(age_ms);
                let p = parse_ies(&b.ies, b.cap & 0x10 != 0);
                println!(
                    "{}",
                    json!({
                        "kind": "home", "tick": tick, "phase": phase, "t": t0.elapsed().as_secs_f32(),
                        "bssid": red(&b.bssid), "connected": b.bssid == cur, "ssid_match": b.ssid == conn_ssid,
                        "last3_xor": format!("{:02x}{:02x}{:02x}", b.bssid[3] ^ cur[3], b.bssid[4] ^ cur[4], b.bssid[5] ^ cur[5]), "ch": channel_from_freq_mhz(b.freq_mhz).0,
                        "rssi": b.rssi, "tsf": b.tsf, "host_ts": b.host_ts, "host_age_ms": age_ms,
                        "tsf_prev_delta_us": prev.map(|(_, t)| b.tsf as i64 - t as i64),
                        "cap": format!("{:#06x}", b.cap), "beacon_tu": b.beacon_period, "ie_len": b.ies.len(),
                        "ids": order,
                        "tim": tim.as_ref().map(|t| json!({"dtim_count": t.dtim_count, "dtim_period": t.dtim_period, "group": t.group_buffered, "aids": t.aids})),
                        "bss_load": p.bss_load.as_ref().map(|l| json!({"stations": l.stations, "util_pct": l.utilization_pct})),
                    })
                );
            }
            if phase == "post_scan" {
                // Second read ~half a period later, without scanning, to see whether entries refresh between scans.
                std::thread::sleep(Duration::from_secs(period / 2));
            }
        }
        let el = tick_start.elapsed();
        if el < Duration::from_secs(period) {
            std::thread::sleep(Duration::from_secs(period) - el);
        }
    }

    // SSID-filtered list variant (infrastructure, security enabled): same IE source?
    let filtered: Vec<serde_json::Value> = w
        .bss_list(Some(&conn_ssid))
        .map(|l| {
            l.iter()
                .map(|b| json!({"bssid": red(&b.bssid), "ids": elements(&b.ies).iter().map(|(i, body)| ie_label(*i, body)).collect::<Vec<_>>()}))
                .collect()
        })
        .unwrap_or_default();
    let ages: BTreeMap<String, serde_json::Value> = ages_ms
        .iter()
        .map(|(k, v)| {
            let mut s = v.clone();
            s.sort();
            (k.clone(), json!({"n": s.len(), "min": s.first(), "median": s.get(s.len() / 2), "max": s.last()}))
        })
        .collect();
    println!(
        "{}",
        json!({
            "kind": "summary", "elapsed_s": t0.elapsed().as_secs(), "reads": reads, "scan_results": scan_rcs,
            "home_samples": home_samples, "home_with_tim": home_with_tim, "distinct_aids": aid_set,
            "all_bss_samples": all_bss_seen, "all_bss_with_tim": all_bss_with_tim,
            "home_ie_orders": id_orders, "host_ts_changed_unchanged": host_changes, "host_age_ms": ages,
            "ssid_filtered_list": filtered,
            "notifications": NOTES.lock().unwrap().counts.clone(),
        })
    );
}
