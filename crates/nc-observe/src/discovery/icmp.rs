//! ICMP echo via IcmpSendEcho2 (unprivileged). Probe tier.
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;
use nc_model::{ProbeMethod, ProbeOutcome, ProbeResult};
use windows_sys::Win32::NetworkManagement::IpHelper::{ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2};

use super::RateLimiter;

const IP_SUCCESS: u32 = 0;

/// Reply buffer for `IcmpSendEcho2`, aligned for `ICMP_ECHO_REPLY`.
///
/// The reply struct holds a pointer (`Data`), so it needs 8-byte alignment on x64; a `Vec<u8>` only guarantees 1,
/// and turning a misaligned pointer into a reference is undefined behaviour. Backing the buffer with `u64`s fixes
/// the alignment. Size: one reply + the request payload + 8 bytes for an ICMP error + an `IO_STATUS_BLOCK`
/// (16 bytes on x64), as the IcmpSendEcho2 documentation requires, plus slack.
pub(crate) struct ReplyBuf {
    words: Vec<u64>,
}

const _: () = assert!(std::mem::align_of::<ICMP_ECHO_REPLY>() <= std::mem::align_of::<u64>());

impl ReplyBuf {
    pub(crate) fn new(payload_len: usize) -> Self {
        let bytes = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload_len + 8 + 16 + 32;
        Self { words: vec![0u64; bytes.div_ceil(8)] }
    }
    pub(crate) fn as_mut_ptr(&mut self) -> *mut core::ffi::c_void {
        self.words.as_mut_ptr().cast()
    }
    pub(crate) fn len_bytes(&self) -> u32 {
        (self.words.len() * 8) as u32
    }
    /// Copy of the first reply. Only meaningful after `IcmpSendEcho2` returned a non-zero reply count.
    pub(crate) fn first_reply(&self) -> ICMP_ECHO_REPLY {
        // SAFETY: the buffer is at least size_of::<ICMP_ECHO_REPLY>() bytes, aligned for it (const assert above),
        // and fully initialised (zeroed, then written by the API). ICMP_ECHO_REPLY is plain old data, so any bit
        // pattern is a valid value; its `Data` pointer is copied but never dereferenced by callers.
        unsafe { std::ptr::read(self.words.as_ptr().cast::<ICMP_ECHO_REPLY>()) }
    }
}

/// One echo; returns (outcome, wall-clock RTT Âµs, reply TTL).
pub fn echo(dst: Ipv4Addr, ttl: u8, timeout_ms: u32) -> (ProbeOutcome, Option<u64>, Option<u8>) {
    // SAFETY: no arguments; the result is checked before use and closed below.
    let h = unsafe { IcmpCreateFile() };
    if h.is_null() || h as isize == -1 {
        return (ProbeOutcome::Error, None, None);
    }
    let payload = [0x4eu8; 32];
    let mut reply = ReplyBuf::new(payload.len());
    let info = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
    let t0 = Instant::now();
    // SAFETY: valid ICMP handle; no event/APC (synchronous call); request and reply buffers are live locals whose
    // lengths are passed exactly; `info` outlives the call.
    let n = unsafe {
        IcmpSendEcho2(
            h,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            u32::from_ne_bytes(dst.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            &info,
            reply.as_mut_ptr(),
            reply.len_bytes(),
            timeout_ms,
        )
    };
    let rtt = t0.elapsed().as_micros() as u64;
    // SAFETY: handle from IcmpCreateFile above, closed exactly once.
    unsafe { IcmpCloseHandle(h) };
    if n == 0 {
        return (ProbeOutcome::Timeout, None, None);
    }
    let r = reply.first_reply();
    if r.Status == IP_SUCCESS { (ProbeOutcome::Reply, Some(rtt), Some(r.Options.Ttl)) } else { (ProbeOutcome::Filtered, None, None) }
}
pub fn ping(targets: &[Ipv4Addr], limiter: &RateLimiter, threads: usize, timeout_ms: u32, on_result: &(dyn Fn(ProbeResult) + Sync)) {
    let queue = Mutex::new(targets.to_vec());
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, 64) {
            s.spawn(|| {
                loop {
                    let Some(ip) = queue.lock().expect("queue").pop() else { break };
                    if !limiter.acquire() {
                        break;
                    }
                    let (outcome, rtt_us, ttl) = echo(ip, 64, timeout_ms);
                    on_result(ProbeResult {
                        target: ip.to_string(),
                        method: ProbeMethod::Icmp,
                        outcome,
                        mac: None,
                        rtt_us,
                        ttl,
                        port: None,
                        at: Utc::now(),
                    });
                }
            });
        }
    });
}
