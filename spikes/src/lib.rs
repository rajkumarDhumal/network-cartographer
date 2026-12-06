//! Shared helpers for Phase 0 spikes. Throwaway code: correctness over elegance.
#![allow(clippy::missing_safety_doc)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetBestInterfaceEx, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

/// Context of the interface Windows would use to reach the internet.
#[derive(Debug, Clone)]
pub struct EgressContext {
    pub if_index: u32,
    pub luid: u64,
    pub friendly_name: String,
    pub description: String,
    pub if_type: u32,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub network_guid: String,
    pub adapter_name: String,
}

impl EgressContext {
    pub fn ipv4_gateway(&self) -> Option<Ipv4Addr> {
        self.gateways.iter().find_map(|g| match g {
            IpAddr::V4(v) => Some(*v),
            _ => None,
        })
    }

    /// All host addresses of the connected IPv4 subnet (excluding network/broadcast and self).
    pub fn subnet_hosts(&self) -> Vec<Ipv4Addr> {
        let Some(ip) = self.ipv4 else { return vec![] };
        let p = self.prefix_len as u32;
        if !(16..=30).contains(&p) {
            return vec![];
        }
        let ipn = u32::from(ip);
        let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
        let net = ipn & mask;
        let bcast = net | !mask;
        ((net + 1)..bcast)
            .map(Ipv4Addr::from)
            .filter(|a| *a != ip)
            .collect()
    }
}

pub fn mac_str(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// True if the locally-administered (randomized) bit is set.
pub fn mac_is_local(m: &[u8]) -> bool {
    !m.is_empty() && (m[0] & 0x02) != 0
}

pub unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family {
            f if f == AF_INET => {
                let sin = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes())))
            }
            f if f == AF_INET6 => {
                let sin6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

pub fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

/// Interface index Windows uses to reach 8.8.8.8.
pub fn best_interface_to_internet() -> Option<u32> {
    let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sin.sin_family = AF_INET;
    sin.sin_addr.S_un.S_addr = u32::from_ne_bytes([8, 8, 8, 8]);
    let mut idx = 0u32;
    let rc = unsafe { GetBestInterfaceEx(&sin as *const _ as *const SOCKADDR, &mut idx) };
    (rc == NO_ERROR).then_some(idx)
}

/// Walk GetAdaptersAddresses and return every adapter (owned copies).
pub fn all_adapters() -> Vec<EgressContext> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8>;
    loop {
        buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as _,
                GAA_FLAG_INCLUDE_GATEWAYS,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != NO_ERROR {
            eprintln!("GetAdaptersAddresses failed: {rc}");
            return vec![];
        }
        break;
    }
    let mut out = vec![];
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    unsafe {
        while !a.is_null() {
            let ad = &*a;
            let mut ctx = EgressContext {
                if_index: ad.Anonymous1.Anonymous.IfIndex,
                luid: ad.Luid.Value,
                friendly_name: wide_to_string(ad.FriendlyName),
                description: wide_to_string(ad.Description),
                if_type: ad.IfType,
                mac: (ad.PhysicalAddressLength == 6).then(|| {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&ad.PhysicalAddress[..6]);
                    m
                }),
                ipv4: None,
                prefix_len: 0,
                gateways: vec![],
                dns: vec![],
                network_guid: format!("{:?}", ad.NetworkGuid.data1),
                adapter_name: {
                    let p = ad.AdapterName;
                    if p.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(p as *const i8).to_string_lossy().into_owned()
                    }
                },
            };
            let mut u = ad.FirstUnicastAddress;
            while !u.is_null() {
                if let Some(IpAddr::V4(v4)) = sockaddr_to_ip((*u).Address.lpSockaddr) {
                    if ctx.ipv4.is_none() {
                        ctx.ipv4 = Some(v4);
                        ctx.prefix_len = (*u).OnLinkPrefixLength;
                    }
                }
                u = (*u).Next;
            }
            let mut g = ad.FirstGatewayAddress;
            while !g.is_null() {
                if let Some(ip) = sockaddr_to_ip((*g).Address.lpSockaddr) {
                    ctx.gateways.push(ip);
                }
                g = (*g).Next;
            }
            let mut d = ad.FirstDnsServerAddress;
            while !d.is_null() {
                if let Some(ip) = sockaddr_to_ip((*d).Address.lpSockaddr) {
                    ctx.dns.push(ip);
                }
                d = (*d).Next;
            }
            out.push(ctx);
            a = ad.Next;
        }
    }
    out
}

/// Adapter used to reach the internet, if any.
pub fn egress_context() -> Option<EgressContext> {
    let idx = best_interface_to_internet()?;
    all_adapters().into_iter().find(|a| a.if_index == idx)
}

pub fn banner(name: &str) {
    println!("==================================================================");
    println!(" SPIKE: {name}");
    println!("==================================================================");
}

pub fn verdict(item: &str, ok: bool, detail: &str) {
    println!("[{}] {item}: {detail}", if ok { "PASS" } else { "FAIL" });
}
