//! Neighbour table (ARP/NDP cache) and own-process connection tables.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::ptr;

use chrono::Utc;
use nc_model::{Connection, Neighbor, Proto};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetExtendedUdpTable, GetIpNetTable2, MIB_IPNET_TABLE2, MIB_TCPROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

use super::egress::{sockaddr_to_ip, wide_to_string};
use crate::{mac_is_local, mac_str};

fn neighbor_state(s: i32) -> &'static str {
    match s {
        0 => "unreachable",
        1 => "incomplete",
        2 => "probe",
        3 => "delay",
        4 => "stale",
        5 => "reachable",
        6 => "permanent",
        _ => "unknown",
    }
}

/// Unicast neighbours on one interface (multicast/broadcast and MAC-less entries excluded).
pub fn neighbors(if_index: u32) -> Vec<Neighbor> {
    let now = Utc::now();
    let mut out = vec![];
    // SAFETY: table allocated by the API and freed with FreeMibTable.
    unsafe {
        let mut t: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
        if GetIpNetTable2(AF_UNSPEC as _, &mut t) != NO_ERROR {
            return out;
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows.iter().filter(|r| r.InterfaceIndex == if_index) {
            let Some(ip) = sockaddr_to_ip(&r.Address as *const _ as *const SOCKADDR) else { continue };
            let unicast = match ip {
                IpAddr::V4(v) => !v.is_multicast() && !v.is_broadcast() && v.octets()[3] != 255,
                IpAddr::V6(v) => !v.is_multicast(),
            };
            let mac = &r.PhysicalAddress[..(r.PhysicalAddressLength as usize).min(32)];
            let has_mac = mac.len() == 6 && mac.iter().any(|b| *b != 0);
            if !unicast || (!has_mac && r.State != 1) {
                continue;
            }
            out.push(Neighbor {
                ip: ip.to_string(),
                mac: has_mac.then(|| mac_str(mac)),
                mac_randomized: has_mac && mac_is_local(mac),
                state: neighbor_state(r.State).to_string(),
                last_seen: now,
            });
        }
        FreeMibTable(t as _);
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

fn process_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    // SAFETY: toolhelp snapshot iterated per API contract and closed.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return map;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                map.insert(e.th32ProcessID, wide_to_string(e.szExeFile.as_ptr()));
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_received",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    }
}

fn endpoint(addr: u32, port: u32) -> String {
    let ip = Ipv4Addr::from(addr.to_ne_bytes());
    let port = u16::from_be((port & 0xFFFF) as u16);
    format!("{ip}:{port}")
}

/// Fetch an "extended" IP Helper table into an 8-byte-aligned buffer, retrying on growth.
fn fetch_table(f: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32) -> Option<Vec<u64>> {
    let mut size = 0u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let rc = f(buf.as_mut_ptr() as _, &mut size);
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

/// IPv4 TCP and UDP endpoints of local processes (IPv6 arrives later; Phase 0 verified PIDs unelevated).
pub fn connections() -> Vec<Connection> {
    let names = process_names();
    let mut out = vec![];
    let tcp = fetch_table(|p, s| unsafe { GetExtendedTcpTable(p, s, 1, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) });
    if let Some(buf) = tcp {
        // SAFETY: buffer holds MIB_TCPTABLE_OWNER_PID: u32 count followed by rows.
        unsafe {
            let n = *(buf.as_ptr() as *const u32) as usize;
            let rows = std::slice::from_raw_parts((buf.as_ptr() as *const u8).add(4) as *const MIB_TCPROW_OWNER_PID, n);
            for r in rows {
                let listening = r.dwState == 2;
                out.push(Connection {
                    proto: Proto::Tcp,
                    local: endpoint(r.dwLocalAddr, r.dwLocalPort),
                    remote: (!listening).then(|| endpoint(r.dwRemoteAddr, r.dwRemotePort)),
                    state: Some(tcp_state(r.dwState).to_string()),
                    pid: r.dwOwningPid,
                    process: names.get(&r.dwOwningPid).cloned(),
                });
            }
        }
    }
    let udp = fetch_table(|p, s| unsafe { GetExtendedUdpTable(p, s, 1, AF_INET as u32, UDP_TABLE_OWNER_PID, 0) });
    if let Some(buf) = udp {
        // SAFETY: buffer holds MIB_UDPTABLE_OWNER_PID: u32 count followed by rows.
        unsafe {
            let n = *(buf.as_ptr() as *const u32) as usize;
            let rows = std::slice::from_raw_parts((buf.as_ptr() as *const u8).add(4) as *const MIB_UDPROW_OWNER_PID, n);
            for r in rows {
                out.push(Connection {
                    proto: Proto::Udp,
                    local: endpoint(r.dwLocalAddr, r.dwLocalPort),
                    remote: None,
                    state: None,
                    pid: r.dwOwningPid,
                    process: names.get(&r.dwOwningPid).cloned(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_formats_network_order_port() {
        // 192.168.1.10:443 as stored by IP Helper (address and port in network byte order)
        let addr = u32::from_ne_bytes([192, 168, 1, 10]);
        let port = u32::from(443u16.to_be());
        assert_eq!(endpoint(addr, port), "192.168.1.10:443");
    }
}
