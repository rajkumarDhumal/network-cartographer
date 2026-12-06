//! S7: precise timing substrate — interface timestamp capabilities, Winsock UDP RX timestamping
//! (SIO_TIMESTAMPING + WSARecvMsg/SO_TIMESTAMP), compared with user-space QPC timing.
//! Probe: DNS query to the configured resolver (usually the router) over UDP.
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::ptr;
use std::time::Duration;

use nc_spikes::*;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetInterfaceActiveTimestampCapabilities, GetInterfaceSupportedTimestampCapabilities,
    INTERFACE_TIMESTAMP_CAPABILITIES,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::core::GUID;

const SIO_TIMESTAMPING_: u32 = 0x9800_00EB; // _WSAIOW(IOC_VENDOR, 235)
const TIMESTAMPING_FLAG_RX: u32 = 0x1;
const SO_TIMESTAMP_: i32 = 0x300A;

#[repr(C)]
struct TimestampingConfig {
    flags: u32,
    tx_timestamps_buffered: u16,
}

fn qpc() -> i64 {
    let mut v = 0i64;
    unsafe { QueryPerformanceCounter(&mut v) };
    v
}
fn qpf() -> f64 {
    let mut v = 0i64;
    unsafe { QueryPerformanceFrequency(&mut v) };
    v as f64
}

fn caps(luid: u64) {
    let l = NET_LUID_LH { Value: luid };
    for (label, active) in [("supported", false), ("active", true)] {
        let mut c: INTERFACE_TIMESTAMP_CAPABILITIES = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            if active { GetInterfaceActiveTimestampCapabilities(&l, &mut c) } else { GetInterfaceSupportedTimestampCapabilities(&l, &mut c) }
        };
        if rc == 0 {
            let s = &c.SoftwareCapabilities;
            let h = &c.HardwareCapabilities;
            println!(
                "{label:>9}: sw(allRx={} allTx={} taggedTx={}) hw(allRx={} allTx={} taggedTx={}) hwClockHz={} crossTs={}",
                s.AllReceive, s.AllTransmit, s.TaggedTransmit, h.AllReceive, h.AllTransmit, h.TaggedTransmit, c.HardwareClockFrequencyHz, c.SupportsCrossTimestamp
            );
        } else {
            println!("{label:>9}: error {rc}");
        }
    }
}

fn dns_probe(id: u16) -> Vec<u8> {
    let mut p = id.to_be_bytes().to_vec();
    p.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for l in ["example", "com"] {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    p
}

fn main() {
    banner("S7 timing substrate: Winsock RX timestamping vs user-space QPC");
    let Some(ctx) = egress_context() else { return };
    println!("-- interface timestamp capabilities (luid {:#x}) --", ctx.luid);
    caps(ctx.luid);

    let resolver = ctx.dns.iter().find(|d| d.is_ipv4()).copied().or(ctx.ipv4_gateway().map(IpAddr::V4));
    let Some(resolver) = resolver else { return };
    println!("\n-- UDP DNS probes to {resolver}:53 --");
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(ctx.ipv4.unwrap()), 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(1000))).ok();
    let raw = sock.as_raw_socket() as SOCKET;

    // enable RX timestamping
    let cfg = TimestampingConfig { flags: TIMESTAMPING_FLAG_RX, tx_timestamps_buffered: 0 };
    let mut ret = 0u32;
    let rc = unsafe {
        WSAIoctl(raw, SIO_TIMESTAMPING_, &cfg as *const _ as _, std::mem::size_of::<TimestampingConfig>() as u32, ptr::null_mut(), 0, &mut ret, ptr::null_mut(), None)
    };
    let ts_enabled = rc == 0;
    verdict("SIO_TIMESTAMPING (RX) accepted", ts_enabled, &format!("rc={rc} wsaerr={}", unsafe { WSAGetLastError() }));

    // get WSARecvMsg
    let guid: GUID = WSAID_WSARECVMSG;
    let mut func: LPFN_WSARECVMSG = None;
    let rc = unsafe {
        WSAIoctl(
            raw,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &guid as *const _ as _,
            std::mem::size_of::<GUID>() as u32,
            &mut func as *mut _ as _,
            std::mem::size_of::<LPFN_WSARECVMSG>() as u32,
            &mut ret,
            ptr::null_mut(),
            None,
        )
    };
    let Some(recvmsg) = func.filter(|_| rc == 0) else {
        verdict("WSARecvMsg pointer", false, "unavailable");
        return;
    };

    let f = qpf();
    let mut user_rtts = vec![];
    let mut kernel_rtts = vec![];
    let mut got_ts = 0;
    for i in 0..50u16 {
        let q = dns_probe(0x4e00 + i);
        let t_send = qpc();
        if sock.send_to(&q, SocketAddr::new(resolver, 53)).is_err() {
            continue;
        }
        let mut buf = [0u8; 1500];
        let mut ctl = [0u8; 256];
        let mut wbuf = WSABUF { len: buf.len() as u32, buf: buf.as_mut_ptr() };
        let mut from: SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
        let mut msg = WSAMSG {
            name: &mut from as *mut _ as *mut SOCKADDR,
            namelen: std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
            lpBuffers: &mut wbuf,
            dwBufferCount: 1,
            Control: WSABUF { len: ctl.len() as u32, buf: ctl.as_mut_ptr() },
            dwFlags: 0,
        };
        let mut n = 0u32;
        let rc = unsafe { recvmsg(raw, &mut msg, &mut n, ptr::null_mut(), None) };
        let t_user_rx = qpc();
        if rc != 0 {
            continue;
        }
        user_rtts.push((t_user_rx - t_send) as f64 / f * 1e6);
        // walk control messages for SOL_SOCKET/SO_TIMESTAMP
        let mut off = 0usize;
        let clen = msg.Control.len as usize;
        while off + std::mem::size_of::<CMSGHDR>() <= clen {
            let h = unsafe { &*(ctl.as_ptr().add(off) as *const CMSGHDR) };
            if h.cmsg_len == 0 {
                break;
            }
            let data_off = off + ((std::mem::size_of::<CMSGHDR>() + 7) & !7);
            if h.cmsg_level == SOL_SOCKET && h.cmsg_type == SO_TIMESTAMP_ && data_off + 8 <= clen {
                let ts = u64::from_ne_bytes(ctl[data_off..data_off + 8].try_into().unwrap()) as i64;
                if i < 5 || i == 49 {
                    println!("  raw: t_send_qpc={t_send} rx_ts={ts} t_user_rx_qpc={t_user_rx} cmsg_len={}", h.cmsg_len);
                }
                kernel_rtts.push((ts - t_send) as f64 / f * 1e6);
                got_ts += 1;
            }
            off += (h.cmsg_len + 7) & !7;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stats = |v: &mut Vec<f64>| -> String {
        if v.is_empty() {
            return "n=0".into();
        }
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        format!("n={} min={:.1} p50={:.1} p90={:.1} us", v.len(), v[0], v[v.len() / 2], v[(v.len() - 1) * 9 / 10])
    };
    println!("user-space RTT (QPC send→recv return): {}", stats(&mut user_rtts));
    println!("kernel RX timestamp RTT (QPC send→RX ts): {}", stats(&mut kernel_rtts));
    verdict("RX timestamps delivered", got_ts > 0, &format!("{got_ts}/50 replies carried SO_TIMESTAMP"));
    println!("QPC frequency: {:.0} Hz (resolution {:.1} ns)", f, 1e9 / f);
}
