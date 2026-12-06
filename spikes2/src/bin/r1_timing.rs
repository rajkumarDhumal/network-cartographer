//! R1 spike (Phase 12): timing substrate. How fine and how stable are the clocks and timestamps this
//! laptop can use for µs-scale RTT work (serialization-delay hop counting, R2)?
//!
//! Usage:
//!   r1_timing qpc                                  QPC / precise system time: resolution, read cost, jitter
//!   r1_timing caps                                 Windows interface timestamp capabilities + Npcap tstamp types
//!   r1_timing sio [gw_tx_n=20]                     SIO_TIMESTAMPING: UDP loopback echo (RX/TX) + Wi-Fi TX test
//!   r1_timing rtt <gw|lo> <out.csv> <batches> <per_size> <sizes,..> [tstamp_type|-] [rate_hz=20]
//!   r1_timing analyze <out.json> <csv>...           stats over one or more rtt CSVs
//!
//! Safety: probes only 127.0.0.1 and the default gateway; ≤ 20 probes/s; the capture uses a BPF filter
//! for our own ICMP to that one host, snaplen 128, and keeps only timestamps + our 2-byte probe index.
//! No MAC/BSSID is printed or written.
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libloading::os::windows::{LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, GetInterfaceActiveTimestampCapabilities, GetInterfaceHardwareTimestampCapabilities,
    GetInterfaceSupportedTimestampCapabilities, ICMP_ECHO_REPLY, INTERFACE_TIMESTAMP_CAPABILITIES, IP_OPTION_INFORMATION,
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    CMSGHDR, LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_GET_TX_TIMESTAMP, SIO_TIMESTAMPING, SO_TIMESTAMP,
    SO_TIMESTAMP_ID, SOCKET, SOL_SOCKET, TIMESTAMPING_CONFIG, TIMESTAMPING_FLAG_RX, TIMESTAMPING_FLAG_TX, WSABUF,
    WSAGetLastError, WSAID_WSARECVMSG, WSAIoctl, WSAMSG, getsockopt, setsockopt,
};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

const MAGIC: [u8; 2] = [0x52, 0x31]; // "R1"
const MAX_RATE_HZ: f64 = 20.0;

// ---------------------------------------------------------------- clocks

fn qpc() -> i64 {
    let mut v = 0i64;
    // SAFETY: valid out-pointer.
    unsafe { QueryPerformanceCounter(&mut v) };
    v
}

fn qpf() -> i64 {
    let mut v = 0i64;
    // SAFETY: valid out-pointer.
    unsafe { QueryPerformanceFrequency(&mut v) };
    v
}

fn precise_ft() -> u64 {
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: valid out-pointer.
    unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let i = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

fn summary(v: &[f64]) -> Value {
    let mut s: Vec<f64> = v.iter().copied().filter(|x| x.is_finite()).collect();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if s.is_empty() {
        return json!({"n": 0});
    }
    let n = s.len() as f64;
    let mean = s.iter().sum::<f64>() / n;
    let sd = (s.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0)).sqrt();
    json!({"n": s.len(), "min": s[0], "p1": pct(&s, 1.0), "p5": pct(&s, 5.0), "p50": pct(&s, 50.0),
           "p95": pct(&s, 95.0), "p99": pct(&s, 99.0), "max": s[s.len()-1], "mean": mean, "sd": sd})
}

fn cmd_qpc() -> Value {
    let f = qpf();
    let tick_ns = 1e9 / f as f64;
    const N: usize = 1_000_000;
    let mut v = vec![0i64; N];
    let t = Instant::now();
    for x in v.iter_mut() {
        *x = qpc();
    }
    let qpc_cost_ns = t.elapsed().as_nanos() as f64 / N as f64;
    let d: Vec<f64> = v.windows(2).map(|w| (w[1] - w[0]) as f64 * tick_ns).collect();
    let zero = d.iter().filter(|&&x| x == 0.0).count() as f64 / d.len() as f64;
    let nz: Vec<f64> = d.iter().copied().filter(|&x| x > 0.0).collect();
    let big = d.iter().filter(|&&x| x > 10_000.0).count();

    let mut w = vec![0u64; N];
    let t = Instant::now();
    for x in w.iter_mut() {
        *x = precise_ft();
    }
    let ft_cost_ns = t.elapsed().as_nanos() as f64 / N as f64;
    let fd: Vec<f64> = w.windows(2).map(|w| (w[1] - w[0]) as f64 * 100.0).collect();
    let fnz: Vec<f64> = fd.iter().copied().filter(|&x| x > 0.0).collect();

    let t = Instant::now();
    let mut acc = 0u128;
    for _ in 0..N {
        acc = acc.wrapping_add(Instant::now().elapsed().as_nanos());
    }
    let instant_cost_ns = t.elapsed().as_nanos() as f64 / N as f64 / 2.0;

    // Sleep jitter: how late does a 1 ms sleep wake (affects probe pacing, not measurement).
    let mut late = vec![];
    for _ in 0..200 {
        let a = qpc();
        std::thread::sleep(Duration::from_millis(1));
        late.push((qpc() - a) as f64 * tick_ns / 1000.0 - 1000.0);
    }
    let out = json!({
        "qpf_hz": f, "qpc_tick_ns": tick_ns,
        "qpc_read_cost_ns": qpc_cost_ns,
        "qpc_back_to_back_delta_ns": summary(&d),
        "qpc_back_to_back_zero_fraction": zero,
        "qpc_nonzero_delta_ns": summary(&nz),
        "qpc_gaps_over_10us_per_1e6": big,
        "precise_systime_unit_ns": 100, "precise_systime_read_cost_ns": ft_cost_ns,
        "precise_systime_nonzero_delta_ns": summary(&fnz),
        "instant_now_cost_ns": instant_cost_ns, "_acc": (acc % 2) as u64,
        "sleep_1ms_overshoot_us": summary(&late),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    out
}

// ---------------------------------------------------------------- Npcap (own minimal loader)

#[repr(C)]
struct PcapPkthdr {
    sec: i32,
    frac: i32,
    caplen: u32,
    len: u32,
}
#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    recv: c_uint,
    drop: c_uint,
    ifdrop: c_uint,
    capt: c_uint,
    sent: c_uint,
    netdrop: c_uint,
}

type P = *mut c_void;
struct Pcap {
    _lib: Library,
    version: unsafe extern "C" fn() -> *const c_char,
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> P,
    set_int: [unsafe extern "C" fn(P, c_int) -> c_int; 5], // snaplen, promisc, timeout, immediate, buffer
    list_tstamp_types: unsafe extern "C" fn(P, *mut *mut c_int) -> c_int,
    free_tstamp_types: unsafe extern "C" fn(*mut c_int),
    tstamp_name: unsafe extern "C" fn(c_int) -> *const c_char,
    tstamp_desc: unsafe extern "C" fn(c_int) -> *const c_char,
    set_tstamp_type: unsafe extern "C" fn(P, c_int) -> c_int,
    set_tstamp_precision: unsafe extern "C" fn(P, c_int) -> c_int,
    get_tstamp_precision: unsafe extern "C" fn(P) -> c_int,
    activate: unsafe extern "C" fn(P) -> c_int,
    datalink: unsafe extern "C" fn(P) -> c_int,
    compile: unsafe extern "C" fn(P, *mut BpfProgram, *const c_char, c_int, u32) -> c_int,
    setfilter: unsafe extern "C" fn(P, *mut BpfProgram) -> c_int,
    freecode: unsafe extern "C" fn(*mut BpfProgram),
    next_ex: unsafe extern "C" fn(P, *mut *mut PcapPkthdr, *mut *const u8) -> c_int,
    stats: unsafe extern "C" fn(P, *mut PcapStat) -> c_int,
    geterr: unsafe extern "C" fn(P) -> *const c_char,
    close: unsafe extern "C" fn(P),
}

fn cs(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: NUL-terminated string from libpcap.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

impl Pcap {
    fn load() -> Result<Pcap, String> {
        let path = nc_observe::capture::ffi::candidate_paths().into_iter().find(|p| p.is_file()).ok_or("wpcap.dll not found")?;
        // SAFETY: system Npcap DLL from an absolute System32 path; restricted dependency search.
        let lib = unsafe { Library::load_with_flags(&path, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| e.to_string())?;
        macro_rules! s {
            ($n:literal) => {{
                // SAFETY: declared types follow pcap.h prototypes; lib outlives the pointers (stored in self).
                *unsafe { lib.get(concat!($n, "\0").as_bytes()) }.map_err(|e| format!("{}: {e}", $n))?
            }};
        }
        Ok(Pcap {
            version: s!("pcap_lib_version"),
            create: s!("pcap_create"),
            set_int: [s!("pcap_set_snaplen"), s!("pcap_set_promisc"), s!("pcap_set_timeout"), s!("pcap_set_immediate_mode"), s!("pcap_set_buffer_size")],
            list_tstamp_types: s!("pcap_list_tstamp_types"),
            free_tstamp_types: s!("pcap_free_tstamp_types"),
            tstamp_name: s!("pcap_tstamp_type_val_to_name"),
            tstamp_desc: s!("pcap_tstamp_type_val_to_description"),
            set_tstamp_type: s!("pcap_set_tstamp_type"),
            set_tstamp_precision: s!("pcap_set_tstamp_precision"),
            get_tstamp_precision: s!("pcap_get_tstamp_precision"),
            activate: s!("pcap_activate"),
            datalink: s!("pcap_datalink"),
            compile: s!("pcap_compile"),
            setfilter: s!("pcap_setfilter"),
            freecode: s!("pcap_freecode"),
            next_ex: s!("pcap_next_ex"),
            stats: s!("pcap_stats"),
            geterr: s!("pcap_geterr"),
            close: s!("pcap_close"),
            _lib: lib,
        })
    }

    fn create_handle(&self, dev: &str) -> Result<P, String> {
        let c = CString::new(dev).unwrap();
        let mut eb = [0 as c_char; 256];
        // SAFETY: NUL-terminated name, 256-byte errbuf.
        let p = unsafe { (self.create)(c.as_ptr(), eb.as_mut_ptr()) };
        if p.is_null() { Err(cs(eb.as_ptr())) } else { Ok(p) }
    }

    fn tstamp_types(&self, p: P) -> Value {
        let mut arr: *mut c_int = std::ptr::null_mut();
        // SAFETY: created handle, valid out-pointer; the list is freed with pcap_free_tstamp_types.
        let n = unsafe { (self.list_tstamp_types)(p, &mut arr) };
        let mut out = vec![];
        if n > 0 && !arr.is_null() {
            for i in 0..n as usize {
                // SAFETY: `arr` has `n` entries.
                let t = unsafe { *arr.add(i) };
                // SAFETY: static strings.
                let (nm, ds) = unsafe { (cs((self.tstamp_name)(t)), cs((self.tstamp_desc)(t))) };
                out.push(json!({"val": t, "name": nm, "desc": ds}));
            }
            // SAFETY: allocated by pcap_list_tstamp_types.
            unsafe { (self.free_tstamp_types)(arr) };
        }
        json!({"rc": n, "types": out})
    }
}

/// Open `dev` with optional tstamp type and nano precision; returns handle + report.
fn open_capture(pc: &Pcap, dev: &str, ttype: Option<c_int>, filter: Option<&str>) -> Result<(P, Value), String> {
    let p = pc.create_handle(dev)?;
    let types = pc.tstamp_types(p);
    // SAFETY (whole block): `p` is a live handle from pcap_create; calls follow the libpcap state machine
    // (set_* before activate, filter after).
    unsafe {
        for (f, v) in pc.set_int.iter().zip([128, 0, 50, 1, 1 << 20]) {
            f(p, v);
        }
        let tt_rc = ttype.map(|t| (pc.set_tstamp_type)(p, t));
        let prec_rc = (pc.set_tstamp_precision)(p, 1); // PCAP_TSTAMP_PRECISION_NANO
        let act = (pc.activate)(p);
        if act < 0 {
            let e = cs((pc.geterr)(p));
            (pc.close)(p);
            return Err(format!("activate {act}: {e}"));
        }
        let prec = (pc.get_tstamp_precision)(p);
        let dlt = (pc.datalink)(p);
        let mut frc = None;
        if let Some(fs) = filter {
            let cf = CString::new(fs).unwrap();
            let mut prog = BpfProgram { bf_len: 0, bf_insns: std::ptr::null_mut() };
            let rc = (pc.compile)(p, &mut prog, cf.as_ptr(), 1, 0xffff_ffff);
            if rc != 0 {
                let e = cs((pc.geterr)(p));
                (pc.close)(p);
                return Err(format!("compile: {e}"));
            }
            frc = Some((pc.setfilter)(p, &mut prog));
            (pc.freecode)(&mut prog);
        }
        let rep = json!({"tstamp_types": types, "set_tstamp_type": ttype, "set_tstamp_type_rc": tt_rc,
            "set_precision_nano_rc": prec_rc, "activate_rc": act, "precision_after_activate": if prec == 1 {"nano"} else {"micro"},
            "datalink": dlt, "setfilter_rc": frc});
        Ok((p, rep))
    }
}

/// (probe index, is_reply, ts_ns since epoch) parsed from one of our ICMP echo frames.
fn parse_frame(dlt: c_int, d: &[u8]) -> Option<(u16, bool)> {
    let ip = match dlt {
        1 => {
            let mut off = 14;
            let mut et = u16::from_be_bytes([*d.get(12)?, *d.get(13)?]);
            if et == 0x8100 {
                et = u16::from_be_bytes([*d.get(16)?, *d.get(17)?]);
                off = 18;
            }
            if et != 0x0800 {
                return None;
            }
            off
        }
        0 | 108 => 4,
        12 | 101 => 0,
        _ => return None,
    };
    let v = *d.get(ip)?;
    if v >> 4 != 4 || *d.get(ip + 9)? != 1 {
        return None;
    }
    let icmp = ip + usize::from(v & 0xf) * 4;
    let ty = *d.get(icmp)?;
    let data = icmp + 8;
    if d.get(data..data + 2)? != MAGIC {
        return None;
    }
    let idx = u16::from_be_bytes([*d.get(data + 2)?, *d.get(data + 3)?]);
    match ty {
        8 => Some((idx, false)),
        0 => Some((idx, true)),
        _ => None,
    }
}

struct SendP(P);
// SAFETY: the handle is used by exactly one thread at a time (moved into the capture thread, then back).
unsafe impl Send for SendP {}

// ---------------------------------------------------------------- caps

fn luid_caps(luid: u64) -> Value {
    let l = NET_LUID_LH { Value: luid };
    let mut out = serde_json::Map::new();
    type F = unsafe extern "system" fn(*const NET_LUID_LH, *mut INTERFACE_TIMESTAMP_CAPABILITIES) -> u32;
    for (name, f) in [
        ("active", GetInterfaceActiveTimestampCapabilities as F),
        ("supported", GetInterfaceSupportedTimestampCapabilities as F),
        ("hardware", GetInterfaceHardwareTimestampCapabilities as F),
    ] {
        let mut c = INTERFACE_TIMESTAMP_CAPABILITIES::default();
        // SAFETY: valid LUID and out struct.
        let rc = unsafe { f(&l, &mut c) };
        let h = c.HardwareCapabilities;
        let s = c.SoftwareCapabilities;
        out.insert(
            name.into(),
            if rc == 0 {
                json!({"rc": 0, "hw_clock_hz": c.HardwareClockFrequencyHz, "cross_ts": c.SupportsCrossTimestamp,
                   "hw": {"all_rx": h.AllReceive, "all_tx": h.AllTransmit, "tagged_tx": h.TaggedTransmit,
                          "ptp_v4_event_rx": h.PtpV2OverUdpIPv4EventMessageReceive, "ptp_v4_event_tx": h.PtpV2OverUdpIPv4EventMessageTransmit},
                   "sw": {"all_rx": s.AllReceive, "all_tx": s.AllTransmit, "tagged_tx": s.TaggedTransmit}})
            } else {
                json!({"rc": rc})
            },
        );
    }
    Value::Object(out)
}

fn cmd_caps() -> Value {
    let mut ifs = vec![];
    for a in nc_observe::windows::egress::all_adapters() {
        ifs.push(json!({"name": a.friendly_name, "desc": a.description, "if_type": a.if_type, "caps": luid_caps(a.luid)}));
    }
    let mut l = NET_LUID_LH { Value: 0 };
    // SAFETY: valid out-pointer; ifindex 1 is the loopback pseudo-interface.
    if unsafe { ConvertInterfaceIndexToLuid(1, &mut l) } == 0 {
        // SAFETY: union read of the plain u64 view.
        ifs.push(json!({"name": "Loopback Pseudo-Interface 1", "caps": luid_caps(unsafe { l.Value })}));
    }
    let mut npcap = json!(null);
    if let Ok(pc) = Pcap::load() {
        // SAFETY: static string.
        let ver = cs(unsafe { (pc.version)() });
        let mut devs = vec![];
        let eg = nc_observe::windows::egress::egress_adapter();
        let wifi_dev = eg.as_ref().map(|a| nc_observe::capture::live::device_name_for_guid(&a.adapter_name));
        for (label, dev) in [("wifi_egress", wifi_dev), ("loopback", Some(r"\Device\NPF_Loopback".to_string()))] {
            let Some(dev) = dev else { continue };
            match open_capture(&pc, &dev, None, None) {
                Ok((p, rep)) => {
                    devs.push(json!({"dev": label, "report": rep}));
                    // SAFETY: activated handle closed once.
                    unsafe { (pc.close)(p) };
                }
                Err(e) => devs.push(json!({"dev": label, "error": e})),
            }
        }
        npcap = json!({"version": ver, "devices": devs});
    }
    let out = json!({"interfaces": ifs, "npcap": npcap});
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    out
}

// ---------------------------------------------------------------- SIO_TIMESTAMPING

fn wsa_err() -> i32 {
    // SAFETY: trivial.
    unsafe { WSAGetLastError() }
}

fn enable_ts(s: SOCKET) -> (i32, i32) {
    let cfg = TIMESTAMPING_CONFIG { Flags: TIMESTAMPING_FLAG_RX | TIMESTAMPING_FLAG_TX, TxTimestampsBuffered: 16 };
    let mut br = 0u32;
    // SAFETY: valid socket, in-buffer of the documented type.
    let rc = unsafe {
        WSAIoctl(s, SIO_TIMESTAMPING, &cfg as *const _ as _, size_of::<TIMESTAMPING_CONFIG>() as u32, std::ptr::null_mut(), 0, &mut br, std::ptr::null_mut(), None)
    };
    (rc, if rc != 0 { wsa_err() } else { 0 })
}

fn next_tx_id(s: SOCKET) -> Option<u32> {
    // The documented flow sets the ID of the next send with setsockopt(SO_TIMESTAMP_ID).
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1000);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    // SAFETY: 4-byte in buffer.
    let rc = unsafe { setsockopt(s, SOL_SOCKET, SO_TIMESTAMP_ID as i32, &id as *const u32 as _, 4) };
    if rc != 0 {
        let e = wsa_err();
        let mut g = 0u32;
        let mut len = 4i32;
        // SAFETY: 4-byte out buffer.
        let rc2 = unsafe { getsockopt(s, SOL_SOCKET, SO_TIMESTAMP_ID as i32, &mut g as *mut u32 as _, &mut len) };
        if rc2 == 0 {
            return Some(g);
        }
        static ONCE: AtomicBool = AtomicBool::new(false);
        if !ONCE.swap(true, Ordering::Relaxed) {
            eprintln!("SO_TIMESTAMP_ID set err {e}, get err {} (reported once)", wsa_err());
        }
        return None;
    }
    Some(id)
}

fn tx_ts(s: SOCKET, id: u32) -> Result<u64, i32> {
    let mut ts = 0u64;
    let mut br = 0u32;
    // SAFETY: documented in/out buffers (u32 id, u64 timestamp).
    let rc = unsafe { WSAIoctl(s, SIO_GET_TX_TIMESTAMP, &id as *const u32 as _, 4, &mut ts as *mut u64 as _, 8, &mut br, std::ptr::null_mut(), None) };
    if rc == 0 { Ok(ts) } else { Err(wsa_err()) }
}

fn recvmsg_fn(s: SOCKET) -> LPFN_WSARECVMSG {
    let mut f: LPFN_WSARECVMSG = None;
    let mut br = 0u32;
    let g = WSAID_WSARECVMSG;
    // SAFETY: documented extension-function lookup.
    unsafe {
        WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g as *const _ as _, size_of_val(&g) as u32, &mut f as *mut _ as _, size_of::<LPFN_WSARECVMSG>() as u32, &mut br, std::ptr::null_mut(), None)
    };
    f
}

/// Receive one datagram; returns (bytes, rx timestamp in QPC ticks if a SO_TIMESTAMP cmsg came back).
fn recv_ts(f: LPFN_WSARECVMSG, s: SOCKET) -> Result<(u32, Option<u64>), i32> {
    let mut buf = [0u8; 2048];
    let mut ctl = [0u64; 32];
    let mut wb = WSABUF { len: buf.len() as u32, buf: buf.as_mut_ptr() };
    let mut msg = WSAMSG {
        name: std::ptr::null_mut(),
        namelen: 0,
        lpBuffers: &mut wb,
        dwBufferCount: 1,
        Control: WSABUF { len: 256, buf: ctl.as_mut_ptr() as *mut u8 },
        dwFlags: 0,
    };
    let mut n = 0u32;
    // SAFETY: buffers live for the call; blocking socket (SO_RCVTIMEO set by caller).
    let rc = unsafe { f.unwrap()(s, &mut msg, &mut n, std::ptr::null_mut(), None) };
    if rc != 0 {
        return Err(wsa_err());
    }
    let clen = msg.Control.len as usize;
    let base = ctl.as_ptr() as *const u8;
    let mut off = 0usize;
    let hdr = size_of::<CMSGHDR>();
    let mut ts = None;
    while off + hdr <= clen {
        // SAFETY: within the control buffer, 8-aligned.
        let h = unsafe { &*(base.add(off) as *const CMSGHDR) };
        if h.cmsg_len < hdr {
            break;
        }
        if h.cmsg_level == SOL_SOCKET && h.cmsg_type == SO_TIMESTAMP as i32 && h.cmsg_len >= hdr + 8 {
            // SAFETY: data follows the aligned header.
            ts = Some(unsafe { std::ptr::read_unaligned(base.add(off + hdr) as *const u64) });
        }
        off += (h.cmsg_len + 7) & !7;
    }
    Ok((n, ts))
}

fn cmd_sio(gw_n: usize) -> Value {
    let tick_us = 1e6 / qpf() as f64;
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    for s in [&a, &b] {
        s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    }
    let (sa, sb) = (a.as_raw_socket() as SOCKET, b.as_raw_socket() as SOCKET);
    let ena = enable_ts(sa);
    let enb = enable_ts(sb);
    let rm = recvmsg_fn(sa);
    let (bad, aad) = (b.local_addr().unwrap(), a.local_addr().unwrap());
    let (mut rtt, mut rx_b_minus_tx, mut rx_rtt) = (vec![], vec![], vec![]);
    let (mut n_rx_ts, mut n_tx_ts, mut tx_errs) = (0, 0, HashMap::<i32, usize>::new());
    let (mut n_rx_zero, mut raw_rx) = (0, vec![]);
    let payload = [0x5au8; 64];
    const N: usize = 200;
    for _ in 0..N {
        let id = next_tx_id(sa);
        let t0 = qpc();
        a.send_to(&payload, bad).unwrap();
        let rb = recv_ts(rm, sb);
        b.send_to(&payload, aad).unwrap();
        let ra = recv_ts(rm, sa);
        let t1 = qpc();
        rtt.push((t1 - t0) as f64 * tick_us);
        let txr = id.map(|i| tx_ts(sa, i));
        match txr {
            Some(Ok(t)) => {
                n_tx_ts += 1;
                if let Ok((_, Some(r))) = rb {
                    rx_b_minus_tx.push((r as i64 - t as i64) as f64 * tick_us);
                }
            }
            Some(Err(e)) => *tx_errs.entry(e).or_default() += 1,
            None => *tx_errs.entry(-1).or_default() += 1,
        }
        if let (Ok((_, Some(x))), Ok((_, Some(y)))) = (rb, ra) {
            n_rx_ts += 1;
            if x == 0 || y == 0 {
                n_rx_zero += 1;
            } else if raw_rx.len() < 4 {
                raw_rx.push((x, y));
            }
            rx_rtt.push((y as i64 - x as i64) as f64 * tick_us);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let lo = json!({"enable_rc_a": ena, "enable_rc_b": enb, "n": N, "rx_ts_cmsg_pairs": n_rx_ts, "rx_ts_zero_valued": n_rx_zero, "rx_ts_nonzero_examples": format!("{raw_rx:?}"), "tx_ts_ok": n_tx_ts,
        "tx_ts_errors": tx_errs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
        "qpc_rtt_us": summary(&rtt), "rx_b_minus_tx_a_us": summary(&rx_b_minus_tx), "rx_to_rx_us": summary(&rx_rtt)});

    // Wi-Fi TX timestamps: tiny datagrams to the gateway's discard port (no reply expected).
    let mut wifi = json!(null);
    if let Some(eg) = nc_observe::windows::egress::egress_adapter()
        && let (Some(ip), Some(gw)) = (eg.ipv4, eg.ipv4_gateway())
    {
        let s = UdpSocket::bind(SocketAddr::from((ip, 0))).unwrap();
        let rs = s.as_raw_socket() as SOCKET;
        let en = enable_ts(rs);
        let (mut ok, mut errs, mut lat) = (0, HashMap::<i32, usize>::new(), vec![]);
        for _ in 0..gw_n {
            let id = next_tx_id(rs);
            let t0 = qpc();
            let _ = s.send_to(b"r1", SocketAddr::from((gw, 9)));
            std::thread::sleep(Duration::from_millis(60)); // ≤ 20/s
            match id.map(|i| tx_ts(rs, i)) {
                Some(Ok(t)) => {
                    ok += 1;
                    lat.push((t as i64 - t0) as f64 * tick_us);
                }
                Some(Err(e)) => *errs.entry(e).or_default() += 1,
                None => *errs.entry(-1).or_default() += 1,
            }
        }
        wifi = json!({"enable_rc": en, "sent": gw_n, "tx_ts_ok": ok,
            "tx_ts_errors": errs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
            "tx_ts_minus_send_call_us": summary(&lat), "dst": "default gateway udp/9"});
    }
    let out = json!({"loopback_udp": lo, "wifi_udp_tx": wifi, "qpc_tick_us": tick_us});
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    out
}

// ---------------------------------------------------------------- RTT runs

fn cmd_rtt(args: &[String]) {
    let target = args[0].as_str();
    let out = PathBuf::from(&args[1]);
    let batches: usize = args[2].parse().unwrap();
    let per_size: usize = args[3].parse().unwrap();
    let sizes: Vec<usize> = args[4].split(',').map(|s| s.parse().unwrap()).collect();
    let ttype: Option<c_int> = args.get(5).filter(|s| *s != "-").map(|s| s.parse().unwrap());
    let rate: f64 = args.get(6).map(|s| s.parse().unwrap()).unwrap_or(MAX_RATE_HZ).min(MAX_RATE_HZ);
    assert!(sizes.iter().all(|&s| (64..=1472).contains(&s)));

    let eg = nc_observe::windows::egress::egress_adapter().expect("egress adapter");
    let (dst, dev) = match target {
        "gw" => (eg.ipv4_gateway().expect("gateway"), nc_observe::capture::live::device_name_for_guid(&eg.adapter_name)),
        "lo" => (Ipv4Addr::LOCALHOST, r"\Device\NPF_Loopback".to_string()),
        _ => panic!("target must be gw or lo"),
    };
    let total = batches * per_size * sizes.len();
    assert!(total <= 1500, "probe budget per run");
    println!("target={target} probes={total} rate={rate}/s est {:.0}s", total as f64 / rate);

    let pc = Arc::new(Pcap::load().expect("npcap"));
    let filter = format!("icmp and host {dst}");
    let (p, rep) = open_capture(&pc, &dev, ttype, Some(&filter)).expect("open capture");
    println!("capture: {rep}");
    let nano = rep["precision_after_activate"] == "nano";
    let dlt = rep["datalink"].as_i64().unwrap() as c_int;

    let stop = Arc::new(AtomicBool::new(false));
    let caught: Arc<Mutex<Vec<(u16, bool, u64, i64)>>> = Arc::new(Mutex::new(vec![]));
    let th = {
        let (pc, stop, caught, hp) = (pc.clone(), stop.clone(), caught.clone(), SendP(p));
        std::thread::spawn(move || {
            let hp = hp;
            while !stop.load(Ordering::Relaxed) {
                let mut h: *mut PcapPkthdr = std::ptr::null_mut();
                let mut d: *const u8 = std::ptr::null();
                // SAFETY: activated handle owned by this thread now.
                let rc = unsafe { (pc.next_ex)(hp.0, &mut h, &mut d) };
                if rc != 1 || h.is_null() {
                    if rc < 0 {
                        break;
                    }
                    continue;
                }
                let q = qpc();
                // SAFETY: valid until the next call.
                let (hd, bytes) = unsafe { (&*h, std::slice::from_raw_parts(d, (*h).caplen as usize)) };
                let frac = if nano { hd.frac as u64 } else { hd.frac as u64 * 1000 };
                let ts = u64::from(hd.sec as u32) * 1_000_000_000 + frac;
                if let Some((idx, rep)) = parse_frame(dlt, bytes) {
                    caught.lock().unwrap().push((idx, rep, ts, q));
                }
            }
            hp
        })
    };
    std::thread::sleep(Duration::from_millis(300));

    // SAFETY: handle closed at the end of this function.
    let h = unsafe { IcmpCreateFile() };
    assert!(!h.is_null());
    let tick_ns = 1e9 / qpf() as f64;
    let mut rows = vec![];
    let start = Instant::now();
    let spacing = Duration::from_secs_f64(1.0 / rate);
    let mut k = 0u32;
    for b in 0..batches {
        for i in 0..per_size {
            for (si, &size) in sizes.iter().enumerate() {
                // alternate order per pair so neither size always goes first
                let size = if i % 2 == 0 { size } else { sizes[sizes.len() - 1 - si] };
                let due = start + spacing * k;
                if let Some(d) = due.checked_duration_since(Instant::now()) {
                    std::thread::sleep(d);
                }
                let idx = k as u16;
                let dlen = size - 28;
                let mut data = vec![0xa5u8; dlen];
                data[..2].copy_from_slice(&MAGIC);
                data[2..4].copy_from_slice(&idx.to_be_bytes());
                let mut reply = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + dlen + 64];
                let info = IP_OPTION_INFORMATION { Ttl: 64, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
                let t0 = qpc();
                // SAFETY: buffers sized for one reply plus payload; synchronous call.
                let n = unsafe {
                    IcmpSendEcho2(h, std::ptr::null_mut(), None, std::ptr::null(), u32::from_ne_bytes(dst.octets()), data.as_ptr() as _, dlen as u16, &info, reply.as_mut_ptr() as _, reply.len() as u32, 1000)
                };
                let t1 = qpc();
                // SAFETY: reply buffer holds an ICMP_ECHO_REPLY when n > 0.
                let (ok, ms) = if n > 0 {
                    let r = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
                    (r.Status == 0, r.RoundTripTime)
                } else {
                    (false, 0)
                };
                rows.push((b, idx, size, ok, ms, ((t1 - t0) as f64 * tick_ns) as u64, t0, t1));
                k += 1;
            }
        }
        println!("batch {b} done at {:.1}s", start.elapsed().as_secs_f64());
    }
    // SAFETY: handle from IcmpCreateFile.
    unsafe { IcmpCloseHandle(h) };
    std::thread::sleep(Duration::from_millis(500));
    stop.store(true, Ordering::Relaxed);
    let hp = th.join().unwrap();
    let mut st = PcapStat::default();
    // SAFETY: activated handle, then closed once.
    let src = unsafe { (pc.stats)(hp.0, &mut st) };
    unsafe { (pc.close)(hp.0) };

    let cap = caught.lock().unwrap();
    let mut req: HashMap<u16, (u64, i64)> = HashMap::new();
    let mut rep_: HashMap<u16, (u64, i64)> = HashMap::new();
    for &(i, r, ts, q) in cap.iter() {
        let m = if r { &mut rep_ } else { &mut req };
        m.entry(i).or_insert((ts, q));
    }
    let mut f = std::fs::File::create(&out).unwrap();
    writeln!(f, "target,batch,idx,size,ok,icmp_ms,qpc_ns,pcap_req_ns,pcap_rep_ns,deliv_req_ns,deliv_rep_ns").unwrap();
    let mut matched = 0;
    for (b, idx, size, ok, ms, qns, t0, t1) in rows {
        let rq = req.get(&idx);
        let rp = rep_.get(&idx);
        if rq.is_some() && rp.is_some() {
            matched += 1;
        }
        // delivery latency: QPC when pcap_next_ex returned minus the QPC send/return instants
        let dq = rq.map(|x| ((x.1 - t0) as f64 * tick_ns) as i64).map(|v| v.to_string()).unwrap_or_default();
        let dp = rp.map(|x| ((x.1 - t1) as f64 * tick_ns) as i64).map(|v| v.to_string()).unwrap_or_default();
        writeln!(f, "{target},{b},{idx},{size},{},{ms},{qns},{},{},{dq},{dp}", ok as u8,
            rq.map(|x| x.0.to_string()).unwrap_or_default(), rp.map(|x| x.0.to_string()).unwrap_or_default()).unwrap();
    }
    let meta = json!({"target": target, "probes": total, "rate_hz": rate, "capture": rep, "frames_matched": cap.len(),
        "probes_with_both_ts": matched, "pcap_stats_rc": src, "ps_recv": st.recv, "ps_drop": st.drop, "ps_ifdrop": st.ifdrop,
        "elapsed_s": start.elapsed().as_secs_f64()});
    std::fs::write(out.with_extension("meta.json"), serde_json::to_string_pretty(&meta).unwrap()).unwrap();
    println!("{meta}");
}

// ---------------------------------------------------------------- analysis

struct Row {
    batch: usize,
    size: usize,
    ok: bool,
    icmp_ms: f64,
    qpc_us: f64,
    pcap_us: Option<f64>,
    req_ns: Option<u64>,
    rep_ns: Option<u64>,
    deliv_req_us: Option<f64>,
    deliv_rep_us: Option<f64>,
}

fn load_csv(p: &str) -> (String, Vec<Row>) {
    let s = std::fs::read_to_string(p).unwrap();
    let mut tgt = String::new();
    let rows = s
        .lines()
        .skip(1)
        .map(|l| {
            let c: Vec<&str> = l.split(',').collect();
            tgt = c[0].to_string();
            let o = |i: usize| c.get(i).and_then(|x| x.parse::<u64>().ok());
            let oi = |i: usize| c.get(i).and_then(|x| x.parse::<i64>().ok()).map(|v| v as f64 / 1000.0);
            let (rq, rp) = (o(7), o(8));
            Row {
                batch: c[1].parse().unwrap(),
                size: c[3].parse().unwrap(),
                ok: c[4] == "1",
                icmp_ms: c[5].parse().unwrap(),
                qpc_us: c[6].parse::<f64>().unwrap() / 1000.0,
                pcap_us: match (rq, rp) {
                    (Some(a), Some(b)) if b >= a => Some((b - a) as f64 / 1000.0),
                    _ => None,
                },
                req_ns: rq,
                rep_ns: rp,
                deliv_req_us: oi(9),
                deliv_rep_us: oi(10),
            }
        })
        .collect();
    (tgt, rows)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn sd(v: &[f64]) -> f64 {
    let m = v.iter().sum::<f64>() / v.len() as f64;
    (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0).max(1.0)).sqrt()
}

/// Resampled min-of-k estimator: SD, and bias vs pooled min.
fn min_k(v: &[f64], k: usize, rng: &mut Rng) -> Vec<f64> {
    (0..2000).map(|_| (0..k).map(|_| v[(rng.next() % v.len() as u64) as usize]).fold(f64::INFINITY, f64::min)).collect()
}

fn cmd_analyze(out: &str, csvs: &[String]) {
    let mut res = serde_json::Map::new();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for p in csvs {
        let (tgt, rows) = load_csv(p);
        let name = std::path::Path::new(p).file_stem().unwrap().to_string_lossy().to_string();
        let mut r = serde_json::Map::new();
        r.insert("target".into(), json!(tgt));
        r.insert("probes".into(), json!(rows.len()));
        r.insert("ok".into(), json!(rows.iter().filter(|x| x.ok).count()));
        // timestamp granularity
        let ts: Vec<u64> = rows.iter().flat_map(|x| [x.req_ns, x.rep_ns]).flatten().collect();
        if let Some(&t0) = ts.iter().min() {
            let g = ts.iter().fold(0u64, |g, &t| gcd(g, t - t0));
            let mut s = ts.clone();
            s.sort();
            let min_step = s.windows(2).map(|w| w[1] - w[0]).filter(|&d| d > 0).min();
            let pd: Vec<f64> = rows.iter().filter_map(|x| x.pcap_us).collect();
            let pd_g = rows.iter().filter_map(|x| Some(x.rep_ns? - x.req_ns?)).fold(0u64, gcd);
            r.insert("pcap_ts_gcd_ns".into(), json!(g));
            r.insert("pcap_rtt_gcd_ns".into(), json!(pd_g));
            r.insert("pcap_min_nonzero_step_ns".into(), json!(min_step));
            let mut dv: Vec<i64> = pd.iter().map(|x| (x * 1000.0).round() as i64).collect();
            dv.sort();
            dv.dedup();
            r.insert("pcap_rtt_distinct_values".into(), json!(dv.len()));
        }
        let mut sizes: Vec<usize> = rows.iter().map(|x| x.size).collect();
        sizes.sort();
        sizes.dedup();
        let nb = rows.iter().map(|x| x.batch).max().unwrap_or(0) + 1;
        let mut per_size = serde_json::Map::new();
        let mut pooled: HashMap<(usize, &str), Vec<f64>> = HashMap::new();
        let mut batch_min: HashMap<(usize, &str), Vec<f64>> = HashMap::new();
        for &sz in &sizes {
            let sel: Vec<&Row> = rows.iter().filter(|x| x.size == sz && x.ok).collect();
            let mut m = serde_json::Map::new();
            for (meth, get) in [
                ("icmp_api_ms_as_us", Box::new(|x: &Row| Some(x.icmp_ms * 1000.0)) as Box<dyn Fn(&Row) -> Option<f64>>),
                ("qpc_us", Box::new(|x: &Row| Some(x.qpc_us))),
                ("npcap_us", Box::new(|x: &Row| x.pcap_us)),
                ("host_overhead_us", Box::new(|x: &Row| x.pcap_us.map(|p| x.qpc_us - p))),
                ("deliv_req_us", Box::new(|x: &Row| x.deliv_req_us)),
                ("deliv_rep_us", Box::new(|x: &Row| x.deliv_rep_us)),
            ] {
                let v: Vec<f64> = sel.iter().filter_map(|x| get(x)).collect();
                let mut e = summary(&v).as_object().unwrap().clone();
                if meth == "qpc_us" || meth == "npcap_us" {
                    let mins: Vec<f64> = (0..nb)
                        .filter_map(|b| {
                            let bv: Vec<f64> = sel.iter().filter(|x| x.batch == b).filter_map(|x| get(x)).collect();
                            (!bv.is_empty()).then(|| bv.iter().copied().fold(f64::INFINITY, f64::min))
                        })
                        .collect();
                    e.insert("batch_mins".into(), json!(mins.iter().map(|x| (x * 10.0).round() / 10.0).collect::<Vec<_>>()));
                    e.insert("batch_min_sd".into(), json!(sd(&mins)));
                    e.insert("batch_min_range".into(), json!(mins.iter().cloned().fold(f64::MIN, f64::max) - mins.iter().cloned().fold(f64::MAX, f64::min)));
                    e.insert("batch_size".into(), json!(v.len() / nb.max(1)));
                    let mut ks = serde_json::Map::new();
                    for k in [1usize, 5, 10, 25, 50, 100, 200, 400] {
                        if k > v.len() {
                            continue;
                        }
                        let mk = min_k(&v, k, &mut rng);
                        let gmin = v.iter().copied().fold(f64::INFINITY, f64::min);
                        let mean = mk.iter().sum::<f64>() / mk.len() as f64;
                        ks.insert(k.to_string(), json!({"sd": sd(&mk), "bias_vs_pooled_min": mean - gmin}));
                    }
                    e.insert("resampled_min_of_k".into(), Value::Object(ks));
                    pooled.insert((sz, meth), v.clone());
                    batch_min.insert((sz, meth), mins);
                }
                m.insert(meth.into(), Value::Object(e));
            }
            per_size.insert(sz.to_string(), Value::Object(m));
        }
        r.insert("by_size".into(), Value::Object(per_size));
        if sizes.len() >= 2 {
            let (s0, s1) = (sizes[0], sizes[sizes.len() - 1]);
            let mut sl = serde_json::Map::new();
            for meth in ["qpc_us", "npcap_us"] {
                let (Some(a), Some(b)) = (pooled.get(&(s0, meth)), pooled.get(&(s1, meth))) else { continue };
                if a.is_empty() || b.is_empty() {
                    continue;
                }
                let ma = a.iter().copied().fold(f64::INFINITY, f64::min);
                let mb = b.iter().copied().fold(f64::INFINITY, f64::min);
                let (ba, bb) = (&batch_min[&(s0, meth)], &batch_min[&(s1, meth)]);
                let bd: Vec<f64> = ba.iter().zip(bb).map(|(x, y)| y - x).collect();
                let mut xs = a.clone();
                xs.sort_by(|p, q| p.partial_cmp(q).unwrap());
                let mut ys = b.clone();
                ys.sort_by(|p, q| p.partial_cmp(q).unwrap());
                let med_d = pct(&ys, 50.0) - pct(&xs, 50.0);
                let mut ks = serde_json::Map::new();
                for k in [5usize, 10, 25, 50, 100, 200, 400] {
                    if k > a.len().min(b.len()) {
                        continue;
                    }
                    let d: Vec<f64> = min_k(b, k, &mut rng).iter().zip(min_k(a, k, &mut rng)).map(|(y, x)| y - x).collect();
                    ks.insert(format!("{}_probes_total({k}/size)", 2 * k), json!({"sd": sd(&d), "mean": d.iter().sum::<f64>() / d.len() as f64}));
                }
                sl.insert(meth.into(), json!({
                    "sizes": [s0, s1], "pooled_min_small": ma, "pooled_min_large": mb, "delta_min_us": mb - ma,
                    "slope_ns_per_byte_rtt": (mb - ma) * 1000.0 / (s1 - s0) as f64,
                    "batch_delta_mins": bd.iter().map(|x| (x * 10.0).round() / 10.0).collect::<Vec<_>>(),
                    "batch_delta_sd": sd(&bd),
                    "median_delta_us": med_d,
                    "resampled_delta_of_mins": Value::Object(ks)}));
            }
            r.insert("size_slope".into(), Value::Object(sl));
        }
        let meta_p = std::path::Path::new(p).with_extension("meta.json");
        if let Ok(m) = std::fs::read_to_string(meta_p) {
            r.insert("meta".into(), serde_json::from_str(&m).unwrap_or(Value::Null));
        }
        res.insert(name, Value::Object(r));
    }
    let v = Value::Object(res);
    std::fs::write(out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("qpc") => {
            cmd_qpc();
        }
        Some("caps") => {
            cmd_caps();
        }
        Some("sio") => {
            cmd_sio(a.get(1).and_then(|s| s.parse().ok()).unwrap_or(20).min(40));
        }
        Some("rtt") => cmd_rtt(&a[1..]),
        Some("analyze") => cmd_analyze(&a[1], &a[2..]),
        _ => eprintln!("usage: r1_timing qpc|caps|sio|rtt|analyze ..."),
    }
}
