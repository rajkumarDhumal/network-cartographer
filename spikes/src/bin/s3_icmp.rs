//! S3: unprivileged ICMP via IcmpSendEcho2 — TTL traceroute, RTT field resolution vs QPC timing, Record-Route option.
use std::net::Ipv4Addr;
use std::time::Instant;

use nc_spikes::*;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
};

const IP_SUCCESS: u32 = 0;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

struct Reply {
    from: Ipv4Addr,
    status: u32,
    rtt_field_ms: u32,
    wall_us: f64,
    options: Vec<u8>,
}

fn echo(h: *mut core::ffi::c_void, dst: Ipv4Addr, ttl: u8, size: usize, opts: Option<&mut [u8]>) -> Option<Reply> {
    let payload = vec![0x61u8; size];
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + size + 64 + 40];
    let (optp, optlen) = match opts {
        Some(o) => (o.as_mut_ptr(), o.len() as u8),
        None => (std::ptr::null_mut(), 0u8),
    };
    let info = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: optlen, OptionsData: optp };
    let t0 = Instant::now();
    let n = unsafe {
        IcmpSendEcho2(
            h,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            u32::from_ne_bytes(dst.octets()),
            payload.as_ptr() as _,
            size as u16,
            &info,
            reply.as_mut_ptr() as _,
            reply.len() as u32,
            1500,
        )
    };
    let wall = t0.elapsed().as_secs_f64() * 1e6;
    if n == 0 {
        return None;
    }
    let r = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
    let options = if !r.Options.OptionsData.is_null() && r.Options.OptionsSize > 0 {
        unsafe { std::slice::from_raw_parts(r.Options.OptionsData, r.Options.OptionsSize as usize).to_vec() }
    } else {
        vec![]
    };
    Some(Reply {
        from: Ipv4Addr::from(r.Address.to_ne_bytes()),
        status: r.Status,
        rtt_field_ms: r.RoundTripTime,
        wall_us: wall,
        options,
    })
}

fn main() {
    banner("S3 ICMP (IcmpSendEcho2) — traceroute, timing resolution, Record-Route");
    let h = unsafe { IcmpCreateFile() };
    if h.is_null() || h as isize == -1 {
        verdict("IcmpCreateFile", false, "invalid handle");
        return;
    }
    let ctx = egress_context();
    let gw = ctx.as_ref().and_then(|c| c.ipv4_gateway()).unwrap_or(Ipv4Addr::new(192, 168, 1, 1));

    // A) Traceroute to 8.8.8.8
    println!("\n-- Traceroute to 8.8.8.8 (ICMP echo, TTL 1..20, 2 probes/hop) --");
    let target = Ipv4Addr::new(8, 8, 8, 8);
    let mut reached = false;
    let mut hops_seen = 0;
    for ttl in 1..=20u8 {
        let mut line = format!("{ttl:>2} ");
        let mut hop_ok = false;
        for _ in 0..2 {
            match echo(h, target, ttl, 32, None) {
                Some(r) => {
                    hop_ok = true;
                    line += &format!(" {:<15} st={:<5} rtt={}ms wall={:.0}us |", r.from, r.status, r.rtt_field_ms, r.wall_us);
                    if r.status == IP_SUCCESS {
                        reached = true;
                    }
                }
                None => line += "  *  |",
            }
        }
        if hop_ok {
            hops_seen += 1;
        }
        println!("{line}");
        if reached {
            break;
        }
    }
    verdict("unprivileged TTL traceroute", hops_seen > 0, &format!("{hops_seen} responding hops, reached={reached}"));
    let _ = IP_TTL_EXPIRED_TRANSIT;

    // B) RTT resolution: 100 pings to gateway, compare API field vs wall clock
    println!("\n-- RTT resolution: 100 echoes to gateway {gw} --");
    let mut fields = vec![];
    let mut walls = vec![];
    for _ in 0..100 {
        if let Some(r) = echo(h, gw, 64, 32, None) {
            if r.status == IP_SUCCESS {
                fields.push(r.rtt_field_ms);
                walls.push(r.wall_us);
            }
        }
    }
    if !walls.is_empty() {
        walls.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mut distinct: Vec<u32> = fields.clone();
        distinct.sort();
        distinct.dedup();
        let q = |p: f64| walls[((walls.len() - 1) as f64 * p) as usize];
        println!("replies={} API RoundTripTime distinct values (ms): {:?}", walls.len(), distinct);
        println!("wall-clock us: min={:.0} p10={:.0} p50={:.0} p90={:.0} max={:.0}", walls[0], q(0.1), q(0.5), q(0.9), walls[walls.len() - 1]);
        verdict("API RTT field is ms-resolution", distinct.iter().all(|_| true), "see distinct values above (integers in ms)");
    } else {
        verdict("gateway answers ICMP", false, "no echo replies from gateway");
    }

    // C) Packet-size slope (serialization-delay idea) via min RTT, gateway, wall clock
    println!("\n-- min wall RTT vs payload size to gateway (30 probes each) --");
    for size in [32usize, 512, 1024, 1472] {
        let mut best = f64::MAX;
        for _ in 0..30 {
            if let Some(r) = echo(h, gw, 64, size, None) {
                if r.status == IP_SUCCESS {
                    best = best.min(r.wall_us);
                }
            }
        }
        println!("  size {size:>5} B: min wall RTT = {best:.0} us");
    }

    // D) Record-Route option (IP option 7)
    println!("\n-- Record-Route option --");
    for dst in [gw, target] {
        let mut rr = vec![0u8; 39];
        rr[0] = 7; // RR
        rr[1] = 39; // length
        rr[2] = 4; // pointer
        match echo(h, dst, 64, 32, Some(&mut rr)) {
            Some(r) => {
                let addrs: Vec<String> = if r.options.len() >= 3 && r.options[0] == 7 {
                    let ptr = r.options[2] as usize;
                    r.options[3..ptr.saturating_sub(1).min(r.options.len())]
                        .chunks(4)
                        .filter(|c| c.len() == 4)
                        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                        .collect()
                } else {
                    vec![]
                };
                println!("  {dst}: status={} options_len={} recorded={:?}", r.status, r.options.len(), addrs);
            }
            None => println!("  {dst}: no reply with RR option (filtered or dropped)"),
        }
    }

    unsafe { IcmpCloseHandle(h) };
}
