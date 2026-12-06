//! Live capture on the egress adapter (Phase 7, ADR 0005/0006).
//!
//! The adapter is opened **non-promiscuously** (no monitor mode either): on Wi-Fi promiscuous mode adds
//! nothing and upsets some drivers. We see our own unicast plus the broadcast/multicast the AP forwards.
use std::ffi::{CString, c_char, c_int};
use std::net::IpAddr;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use super::ffi::{self, CaptureError, DLT_EN10MB, PCAP_ERRBUF_SIZE, PcapPkthdr, PcapStat, PcapT, Wpcap};
use super::{Frame, LocalIdentity, PcapStats};

/// Read timeout: bounds how long `next` blocks, and so how quickly a stop request is noticed.
pub const READ_TIMEOUT_MS: c_int = 250;
/// Kernel buffer size.
pub const BUFFER_BYTES: c_int = 4 * 1024 * 1024;
const TICK: Duration = Duration::from_secs(1);

/// Npcap device name for an adapter GUID (`Adapter.adapter_name`). Braces are added if missing.
pub fn device_name_for_guid(guid: &str) -> String {
    let g = guid.trim();
    if g.starts_with('{') { format!(r"\Device\NPF_{g}") } else { format!(r"\Device\NPF_{{{g}}}") }
}

/// GUID in `{...}` form, for comparing with `Adapter.adapter_name`.
fn braced(guid: &str) -> String {
    let g = guid.trim();
    if g.starts_with('{') { g.to_string() } else { format!("{{{g}}}") }
}

/// Capture devices as (name, description).
pub fn list_devices() -> Result<Vec<(String, String)>, CaptureError> {
    let w = ffi::wpcap()?;
    let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
    let mut head: *mut ffi::PcapIf = ptr::null_mut();
    // SAFETY: out-pointer and an errbuf of PCAP_ERRBUF_SIZE bytes, both valid for the call.
    let rc = unsafe { (w.findalldevs)(&mut head, errbuf.as_mut_ptr()) };
    if rc != 0 {
        return Err(CaptureError::Read(format!("pcap_findalldevs: {}", ffi::errbuf_text(&errbuf))));
    }
    let mut out = vec![];
    let mut p = head;
    // SAFETY: `head` is a list allocated by pcap_findalldevs, valid until pcap_freealldevs below; each
    // name/description is NUL-terminated or null.
    unsafe {
        while !p.is_null() {
            out.push((ffi::cstr_lossy((*p).name), ffi::cstr_lossy((*p).description)));
            p = (*p).next;
        }
        if !head.is_null() {
            (w.freealldevs)(head);
        }
    }
    Ok(out)
}

/// pcap timestamp → UTC. Windows' `long` tv_sec is 32-bit; it is read as unsigned so dates after 2038
/// still convert (capture timestamps are never before 1970). Out-of-range microseconds are clamped.
pub fn timeval_to_utc(tv: ffi::Timeval) -> DateTime<Utc> {
    let secs = i64::from(tv.tv_sec as u32);
    let usec = tv.tv_usec.clamp(0, 999_999) as u32;
    DateTime::from_timestamp(secs, usec * 1000).unwrap_or(DateTime::UNIX_EPOCH)
}

/// pcap_activate result: 0 ok, >0 warning (accepted), <0 error.
fn check_activate(rc: c_int, err: impl FnOnce() -> String) -> Result<(), CaptureError> {
    if rc < 0 { Err(CaptureError::Open(format!("pcap_activate ({rc}): {}", err()))) } else { Ok(()) }
}

fn check_datalink(dlt: c_int) -> Result<(), CaptureError> {
    if dlt == DLT_EN10MB { Ok(()) } else { Err(CaptureError::Datalink(dlt)) }
}

/// What a pcap_next_ex return code means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextEx {
    Packet,
    Timeout,
    Error,
    Eof,
}

fn classify_next_ex(rc: c_int) -> NextEx {
    match rc {
        1 => NextEx::Packet,
        0 => NextEx::Timeout,
        -2 => NextEx::Eof,
        _ => NextEx::Error,
    }
}

fn stats_from(s: &PcapStat) -> PcapStats {
    PcapStats { received: u64::from(s.ps_recv), dropped: u64::from(s.ps_drop), if_dropped: u64::from(s.ps_ifdrop) }
}

/// An activated, non-promiscuous pcap handle on one adapter.
pub struct LiveCapture {
    w: &'static Wpcap,
    p: NonNull<PcapT>,
    pub device: String,
}

// SAFETY: a pcap_t may be moved between threads; libpcap only forbids concurrent use of one handle. All
// methods take &self/&mut self on the single owner, and run_capture drives it from one thread at a time,
// so moving the handle to the capture thread is sound. It is deliberately not Sync.
unsafe impl Send for LiveCapture {}

impl LiveCapture {
    /// Open `\Device\NPF_{guid}` (snaplen, promisc 0, 250 ms timeout, immediate mode, 4 MiB buffer).
    pub fn open(adapter_guid: &str, snaplen: u32) -> Result<Self, CaptureError> {
        let w = ffi::wpcap()?;
        let wanted = device_name_for_guid(adapter_guid);
        let device = list_devices()?
            .into_iter()
            .map(|(n, _)| n)
            .find(|n| n.eq_ignore_ascii_case(&wanted))
            .ok_or_else(|| CaptureError::DeviceNotFound(wanted.clone()))?;
        let cname = CString::new(device.clone()).map_err(|_| CaptureError::DeviceNotFound(device.clone()))?;
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: NUL-terminated device name and an errbuf of PCAP_ERRBUF_SIZE bytes.
        let raw = unsafe { (w.create)(cname.as_ptr(), errbuf.as_mut_ptr()) };
        let p = NonNull::new(raw).ok_or_else(|| CaptureError::Open(format!("pcap_create: {}", ffi::errbuf_text(&errbuf))))?;
        // From here Drop closes the handle on every error path.
        let cap = LiveCapture { w, p, device };
        let snap = c_int::try_from(snaplen).unwrap_or(c_int::MAX).max(64);
        let settings: [(&str, ffi::PcapSetInt, c_int); 5] = [
            ("pcap_set_snaplen", w.set_snaplen, snap),
            ("pcap_set_promisc", w.set_promisc, 0),
            ("pcap_set_timeout", w.set_timeout, READ_TIMEOUT_MS),
            ("pcap_set_immediate_mode", w.set_immediate_mode, 1),
            ("pcap_set_buffer_size", w.set_buffer_size, BUFFER_BYTES),
        ];
        for (name, f, v) in settings {
            // SAFETY: `cap.p` is a live, not-yet-activated handle from pcap_create.
            let rc = unsafe { f(cap.p.as_ptr(), v) };
            if rc != 0 {
                return Err(CaptureError::Open(format!("{name} ({rc}): {}", cap.last_error())));
            }
        }
        // SAFETY: live handle, configured above.
        let rc = unsafe { (w.activate)(cap.p.as_ptr()) };
        check_activate(rc, || cap.last_error())?;
        if rc > 0 {
            tracing::warn!(rc, warning = %cap.last_error(), "pcap_activate warning");
        }
        // SAFETY: activated handle.
        check_datalink(unsafe { (w.datalink)(cap.p.as_ptr()) })?;
        Ok(cap)
    }

    fn last_error(&self) -> String {
        // SAFETY: live handle; pcap_geterr returns a NUL-terminated buffer owned by the handle.
        unsafe { ffi::cstr_lossy((self.w.geterr)(self.p.as_ptr())) }
    }

    /// Next frame, or None when the read timeout (250 ms) elapsed with no packet.
    /// The frame borrows the library's buffer, valid until the next call.
    #[allow(clippy::should_implement_trait, reason = "lending read: the frame borrows &mut self, so not an Iterator")]
    pub fn next(&mut self) -> Result<Option<Frame<'_>>, CaptureError> {
        let mut hdr: *mut PcapPkthdr = ptr::null_mut();
        let mut data: *const u8 = ptr::null();
        // SAFETY: activated handle and valid out-pointers.
        let rc = unsafe { (self.w.next_ex)(self.p.as_ptr(), &mut hdr, &mut data) };
        match classify_next_ex(rc) {
            NextEx::Timeout => Ok(None),
            NextEx::Eof => Err(CaptureError::Read("pcap_next_ex: no more packets (-2)".into())),
            NextEx::Error => Err(CaptureError::Read(format!("pcap_next_ex ({rc}): {}", self.last_error()))),
            NextEx::Packet => {
                if hdr.is_null() || data.is_null() {
                    return Ok(None);
                }
                // SAFETY: on rc == 1 libpcap sets `hdr` and `data` to a header and `caplen` bytes that stay
                // valid until the next pcap_next_ex/pcap_close on this handle; `&mut self` ties the slice's
                // lifetime to that.
                let (h, bytes) = unsafe {
                    let h = *hdr;
                    (h, std::slice::from_raw_parts(data, h.caplen as usize))
                };
                Ok(Some(Frame { ts: timeval_to_utc(h.ts), data: bytes, orig_len: h.len }))
            }
        }
    }

    /// Cumulative pcap_stats (None if the driver refuses).
    pub fn stats(&self) -> Option<PcapStats> {
        let mut s = PcapStat::default();
        // SAFETY: activated handle; `s` is at least as large as the Windows pcap_stat.
        let rc = unsafe { (self.w.stats)(self.p.as_ptr(), &mut s) };
        (rc == 0).then(|| stats_from(&s))
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        // SAFETY: the handle came from pcap_create and is closed exactly once here.
        unsafe { (self.w.close)(self.p.as_ptr()) }
    }
}

/// Capture until `stop` is set. `on_frame` gets each frame; `on_tick` gets stats about once per second and
/// once more on stop. The 250 ms read timeout bounds the stop latency.
pub fn run_capture(
    adapter_guid: &str,
    snaplen: u32,
    stop: &AtomicBool,
    mut on_frame: impl FnMut(Frame<'_>),
    mut on_tick: impl FnMut(Option<PcapStats>),
) -> Result<(), CaptureError> {
    let mut cap = LiveCapture::open(adapter_guid, snaplen)?;
    let mut last_tick = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(frame) = cap.next()? {
            on_frame(frame);
        }
        if last_tick.elapsed() >= TICK {
            last_tick = Instant::now();
            on_tick(cap.stats());
        }
    }
    on_tick(cap.stats());
    Ok(())
}

/// The adapter's MAC and unicast addresses (all scopes, IPv6 link-local included).
pub fn local_identity(adapter_guid: &str) -> LocalIdentity {
    use crate::windows::egress::{all_adapters, sockaddr_to_ip};
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR};

    let want = braced(adapter_guid);
    let Some(ad) = all_adapters().into_iter().find(|a| a.adapter_name.eq_ignore_ascii_case(&want)) else {
        return LocalIdentity::default();
    };
    let mut id = LocalIdentity { macs: ad.mac.into_iter().collect(), ..Default::default() };
    // SAFETY: the table is allocated by GetUnicastIpAddressTable, read within NumEntries, and freed once
    // with FreeMibTable; each row's Address is a SOCKADDR_INET whose family field is checked by
    // sockaddr_to_ip.
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC as _, &mut t) == NO_ERROR && !t.is_null() {
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
            for r in rows.iter().filter(|r| r.InterfaceIndex == ad.if_index) {
                match sockaddr_to_ip(&r.Address as *const _ as *const SOCKADDR) {
                    Some(IpAddr::V4(a)) => id.ipv4.push(a),
                    Some(IpAddr::V6(a)) => id.ipv6.push(a),
                    None => {}
                }
            }
            FreeMibTable(t as _);
        }
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_name_formatting() {
        let g = "{01234567-89AB-CDEF-0123-456789ABCDEF}";
        assert_eq!(device_name_for_guid(g), r"\Device\NPF_{01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(device_name_for_guid("01234567-89AB-CDEF-0123-456789ABCDEF"), device_name_for_guid(g));
        assert_eq!(braced("abc"), "{abc}");
        assert_eq!(braced("{abc}"), "{abc}");
    }

    #[test]
    fn timeval_conversion() {
        let t = timeval_to_utc(ffi::Timeval { tv_sec: 1_700_000_000, tv_usec: 123_456 });
        assert_eq!(t.timestamp(), 1_700_000_000);
        assert_eq!(t.timestamp_subsec_micros(), 123_456);
        // Past 2038: the 32-bit field wraps negative; read as unsigned.
        let t = timeval_to_utc(ffi::Timeval { tv_sec: (2_200_000_000u32) as i32, tv_usec: 0 });
        assert_eq!(t.timestamp(), 2_200_000_000);
        // Garbage microseconds are clamped, not a panic.
        let t = timeval_to_utc(ffi::Timeval { tv_sec: 0, tv_usec: 5_000_000 });
        assert_eq!(t.timestamp_subsec_micros(), 999_999);
    }

    #[test]
    fn error_mapping() {
        assert_eq!(classify_next_ex(1), NextEx::Packet);
        assert_eq!(classify_next_ex(0), NextEx::Timeout);
        assert_eq!(classify_next_ex(-1), NextEx::Error);
        assert_eq!(classify_next_ex(-2), NextEx::Eof);
        assert_eq!(classify_next_ex(-99), NextEx::Error);
        assert!(check_activate(0, || unreachable!()).is_ok());
        assert!(check_activate(2, || unreachable!()).is_ok()); // PCAP_WARNING_PROMISC_NOTSUP etc.
        assert_eq!(check_activate(-8, || "no such device".into()), Err(CaptureError::Open("pcap_activate (-8): no such device".into())));
        assert!(check_datalink(1).is_ok());
        assert_eq!(check_datalink(105), Err(CaptureError::Datalink(105)));
        let s = stats_from(&PcapStat { ps_recv: 10, ps_drop: 2, ps_ifdrop: 1, ..Default::default() });
        assert_eq!(s, PcapStats { received: 10, dropped: 2, if_dropped: 1 });
    }

    /// Passive, non-promiscuous 10 s capture on the egress adapter. Run with
    /// `cargo test -p nc-observe --lib -- --ignored --nocapture live_capture_egress`.
    #[test]
    #[ignore = "live capture: needs Npcap and a network"]
    fn live_capture_egress() {
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let idx = crate::windows::egress::best_interface_to_internet().expect("no egress interface");
        let ad = crate::windows::egress::all_adapters().into_iter().find(|a| a.if_index == idx).expect("egress adapter");
        let guid = ad.adapter_name.clone();
        let me = local_identity(&guid);
        println!("npcap: {:?}", ffi::npcap_info().map(|i| (i.version, i.dll_path)));
        println!("adapter if_type={} macs={} ipv4={} ipv6={}", ad.if_type, me.macs.len(), me.ipv4.len(), me.ipv6.len());
        assert_eq!(me.macs.len(), 1);
        let my_mac = me.macs[0];

        #[derive(Default, Debug)]
        struct Counts {
            frames: u64,
            bytes: u64,
            bcast_mcast: u64,
            ours: u64,
            foreign_src: BTreeSet<[u8; 6]>,
            ticks: u32,
            last_stats: Option<PcapStats>,
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let h = std::thread::spawn(move || {
            let mut c = Counts::default();
            let mut ticks = 0u32;
            let mut last = None;
            let r = run_capture(
                &guid,
                256,
                &stop2,
                |f| {
                    // Header layout sanity: 32-bit timeval → plausible clock and caplen <= len.
                    assert!((Utc::now() - f.ts).num_seconds().abs() < 60, "bad ts {}", f.ts);
                    assert!(f.data.len() as u64 <= u64::from(f.orig_len) && f.data.len() <= 256);
                    c.frames += 1;
                    c.bytes += u64::from(f.orig_len);
                    if f.data.len() >= 12 {
                        let dst: [u8; 6] = f.data[0..6].try_into().unwrap();
                        let src: [u8; 6] = f.data[6..12].try_into().unwrap();
                        if dst[0] & 1 == 1 {
                            c.bcast_mcast += 1;
                        }
                        if src == my_mac || dst == my_mac {
                            c.ours += 1;
                        }
                        if src != my_mac {
                            c.foreign_src.insert(src);
                        }
                    }
                },
                |s| {
                    ticks += 1;
                    last = s;
                },
            );
            c.ticks = ticks;
            c.last_stats = last;
            (r, c, Instant::now())
        });
        std::thread::sleep(Duration::from_secs(10));
        let t_stop = Instant::now();
        stop.store(true, Ordering::Relaxed);
        let (r, c, t_returned) = h.join().unwrap();
        let joined = t_stop.elapsed();
        r.expect("run_capture");
        let redacted: Vec<String> = c.foreign_src.iter().take(5).map(|m| format!("{:02x}:{:02x}:{:02x}:xx:xx:xx", m[0], m[1], m[2])).collect();
        println!("frames={} bytes={} bcast/mcast={} ours(src|dst)={}", c.frames, c.bytes, c.bcast_mcast, c.ours);
        println!("foreign source MACs: {} distinct; first: {redacted:?}", c.foreign_src.len());
        println!("ticks={} pcap stats={:?}", c.ticks, c.last_stats);
        println!(
            "stop latency: run_capture returned {:?} after stop, thread joined {:?} after stop",
            t_returned.saturating_duration_since(t_stop),
            joined
        );
        assert!(joined < Duration::from_millis(400), "stop took {joined:?}");
    }
}
