//! Egress interface selection (plan §13): best route to a public IP, confirmed with adapter data.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetBestInterfaceEx, IP_ADAPTER_ADDRESSES_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

pub const IF_TYPE_IEEE80211: u32 = 71;

#[derive(Debug, Clone)]
pub struct Adapter {
    pub if_index: u32,
    pub luid: u64,
    pub adapter_name: String,
    pub friendly_name: String,
    pub description: String,
    pub if_type: u32,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
}

impl Adapter {
    pub fn ipv4_gateway(&self) -> Option<Ipv4Addr> {
        self.gateways.iter().find_map(|g| match g {
            IpAddr::V4(v) => Some(*v),
            IpAddr::V6(_) => None,
        })
    }
}

/// # Safety
/// `sa` must be null or point to a valid SOCKADDR of the family it declares.
pub unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: caller guarantees validity; family checked before the cast.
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

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string that stays valid for the call.
pub unsafe fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller (Win32 returns NUL-terminated UTF-16 strings).
    unsafe {
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

pub fn best_interface_to_internet() -> Option<u32> {
    // SAFETY: zeroed SOCKADDR_IN is valid; we fill family + address.
    let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sin.sin_family = AF_INET;
    sin.sin_addr.S_un.S_addr = u32::from_ne_bytes([8, 8, 8, 8]);
    let mut idx = 0u32;
    // SAFETY: valid pointers for the duration of the call.
    let rc = unsafe { GetBestInterfaceEx(&sin as *const _ as *const SOCKADDR, &mut idx) };
    (rc == NO_ERROR).then_some(idx)
}

pub fn all_adapters() -> Vec<Adapter> {
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64>; // u64 for alignment of IP_ADAPTER_ADDRESSES
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: buffer of `size` bytes, properly aligned.
        let rc = unsafe {
            GetAdaptersAddresses(AF_UNSPEC as _, GAA_FLAG_INCLUDE_GATEWAYS, ptr::null(), buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size)
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != NO_ERROR {
            tracing::warn!(rc, "GetAdaptersAddresses failed");
            return vec![];
        }
        break;
    }
    let mut out = vec![];
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    // SAFETY: linked list owned by `buf`, valid while `buf` lives.
    unsafe {
        while !a.is_null() {
            let ad = &*a;
            let mut ctx = Adapter {
                if_index: ad.Anonymous1.Anonymous.IfIndex,
                luid: ad.Luid.Value,
                adapter_name: if ad.AdapterName.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(ad.AdapterName as *const std::ffi::c_char).to_string_lossy().into_owned()
                },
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
            };
            let mut u = ad.FirstUnicastAddress;
            while !u.is_null() {
                if let Some(IpAddr::V4(v4)) = sockaddr_to_ip((*u).Address.lpSockaddr)
                    && ctx.ipv4.is_none()
                {
                    ctx.ipv4 = Some(v4);
                    ctx.prefix_len = (*u).OnLinkPrefixLength;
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

/// Adapter Windows uses to reach the internet, if any.
pub fn egress_adapter() -> Option<Adapter> {
    let idx = best_interface_to_internet()?;
    all_adapters().into_iter().find(|a| a.if_index == idx)
}
