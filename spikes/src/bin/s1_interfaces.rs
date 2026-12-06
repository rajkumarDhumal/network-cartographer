//! S1: interface selection, IP Helper tables (adapters, if-table flags, routes, neighbours).
use std::net::IpAddr;
use std::ptr;

use nc_spikes::*;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetIpForwardTable2, GetIpNetTable2, MIB_IF_TABLE2,
    MIB_IPFORWARD_TABLE2, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR};

const IF_TYPE_IEEE80211: u32 = 71;
const NDIS_PHYSICAL_MEDIUM_NATIVE_802_11: i32 = 9;

fn main() {
    banner("S1 interfaces / routes / neighbours");

    // 1. All adapters
    let adapters = all_adapters();
    println!("Adapters reported by GetAdaptersAddresses: {}", adapters.len());

    // 2. GetIfTable2 hardware flags
    let mut hw_count = 0;
    let mut hw_luids = vec![];
    unsafe {
        let mut t: *mut MIB_IF_TABLE2 = ptr::null_mut();
        if GetIfTable2(&mut t) == NO_ERROR {
            let n = (*t).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), n);
            for r in rows {
                let hw = (r.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
                if hw {
                    hw_count += 1;
                    hw_luids.push((r.InterfaceLuid.Value, r.PhysicalMediumType));
                }
            }
            println!("GetIfTable2 rows: {n}, HardwareInterface=true: {hw_count}");
            FreeMibTable(t as _);
        } else {
            println!("GetIfTable2 failed");
        }
    }

    // 3. Egress selection
    let best = best_interface_to_internet();
    println!("GetBestInterfaceEx(8.8.8.8) -> ifIndex {best:?}");
    let Some(ctx) = egress_context() else {
        verdict("egress interface", false, "no route to internet / no adapter");
        return;
    };
    let hw = hw_luids.iter().find(|(l, _)| *l == ctx.luid);
    let is_wifi_type = ctx.if_type == IF_TYPE_IEEE80211;
    let is_native_wifi_medium = hw.map(|(_, m)| *m == NDIS_PHYSICAL_MEDIUM_NATIVE_802_11).unwrap_or(false);
    println!("Egress: '{}' ({})", ctx.friendly_name, ctx.description);
    println!("  ifIndex={} luid={:#x} ifType={} hardware={} native802.11={}", ctx.if_index, ctx.luid, ctx.if_type, hw.is_some(), is_native_wifi_medium);
    println!("  mac={} randomized={}", ctx.mac.map(|m| mac_str(&m)).unwrap_or_default(), ctx.mac.map(|m| mac_is_local(&m)).unwrap_or(false));
    println!("  ipv4={:?}/{} gateways={:?}", ctx.ipv4, ctx.prefix_len, ctx.gateways);
    println!("  dns={:?}", ctx.dns);
    verdict(
        "egress = hardware Wi-Fi adapter",
        hw.is_some() && is_wifi_type,
        &format!("hardware={} ifType71={}", hw.is_some(), is_wifi_type),
    );

    // 4. Routes (IPv4)
    unsafe {
        let mut t: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        if GetIpForwardTable2(AF_INET as _, &mut t) == NO_ERROR {
            let n = (*t).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), n);
            let defaults: Vec<_> = rows
                .iter()
                .filter(|r| r.DestinationPrefix.PrefixLength == 0)
                .map(|r| (r.InterfaceIndex, sockaddr_to_ip(&r.NextHop as *const _ as *const SOCKADDR), r.Metric))
                .collect();
            println!("IPv4 routes: {n}; default routes: {defaults:?}");
            verdict("route table readable", n > 0, &format!("{n} routes"));
            FreeMibTable(t as _);
        }
    }

    // 5. Neighbour table on egress interface
    unsafe {
        let mut t: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
        if GetIpNetTable2(AF_INET as _, &mut t) == NO_ERROR {
            let n = (*t).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), n);
            let mut shown = 0;
            let mut on_if = 0;
            for r in rows.iter().filter(|r| r.InterfaceIndex == ctx.if_index) {
                on_if += 1;
                let ip = sockaddr_to_ip(&r.Address as *const _ as *const SOCKADDR);
                let mac = &r.PhysicalAddress[..r.PhysicalAddressLength as usize];
                let is_unicast = matches!(ip, Some(IpAddr::V4(v)) if !v.is_multicast() && !v.is_broadcast() && v.octets()[3] != 255);
                if is_unicast && mac.iter().any(|b| *b != 0) && shown < 40 {
                    println!("  neighbour {:<15} {} state={} randomized={}", ip.map(|i| i.to_string()).unwrap_or_default(), mac_str(mac), r.State, mac_is_local(mac));
                    shown += 1;
                }
            }
            verdict("neighbour table readable", true, &format!("{on_if} entries on egress interface, {shown} unicast with MAC"));
            FreeMibTable(t as _);
        }
    }
}
