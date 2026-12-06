//! Capability self-check (plan section 5, 13): what can this observer do right now?
use nc_model::{Capabilities, EgressInfo, FirewallProfile, LocationCapability, NpcapCapability, TimestampingCapability, WifiControlAccess};
use windows::Networking::Connectivity::NetworkInformation;
use windows::Security::Authorization::AppCapabilityAccess::{AppCapability, AppCapabilityAccessStatus};
use windows::Win32::Networking::NetworkListManager::{
    INetworkListManager, NLM_ENUM_NETWORK_CONNECTED, NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED, NLM_NETWORK_CATEGORY_PRIVATE,
    NLM_NETWORK_CATEGORY_PUBLIC, NetworkListManager,
};
use windows::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx};
use windows::core::HSTRING;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetInterfaceSupportedTimestampCapabilities, INTERFACE_TIMESTAMP_CAPABILITIES};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::egress::{IF_TYPE_IEEE80211, egress_adapter};
use crate::mac_is_local;

pub fn probe() -> Capabilities {
    let egress = egress_adapter();
    let ssid = current_ssid();
    Capabilities {
        platform: "windows".into(),
        elevated: is_elevated(),
        npcap: NpcapCapability { installed: npcap_installed() },
        location: LocationCapability { wifi_control: wifi_control_access() },
        firewall_profile: firewall_profile(),
        timestamping: TimestampingCapability { kernel_rx: egress.as_ref().map(|e| kernel_timestamping(e.luid)).unwrap_or(false) },
        egress: egress.map(|e| EgressInfo {
            interface: e.friendly_name.clone(),
            description: e.description.clone(),
            ipv4: e.ipv4.map(|v| v.to_string()),
            prefix_len: e.prefix_len,
            gateway: e.ipv4_gateway().map(|g| g.to_string()),
            ssid: if e.if_type == IF_TYPE_IEEE80211 { ssid } else { None },
            mac_randomized: e.mac.map(|m| mac_is_local(&m)).unwrap_or(false),
        }),
    }
}

fn is_elevated() -> bool {
    // SAFETY: standard token query on our own process; handle closed after use.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, &mut elev as *mut _ as _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len) != 0;
        CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

/// Installed = wpcap.dll loads and exports what capture needs (not merely that the file exists).
fn npcap_installed() -> bool {
    crate::capture::ffi::npcap_info().is_some()
}

pub(crate) fn current_ssid() -> Option<String> {
    let p = NetworkInformation::GetInternetConnectionProfile().ok()?;
    if !p.IsWlanConnectionProfile().ok()? {
        return None;
    }
    let s = p.WlanConnectionProfileDetails().ok()?.GetConnectedSsid().ok()?;
    Some(s.to_string_lossy())
}

fn wifi_control_access() -> WifiControlAccess {
    match AppCapability::Create(&HSTRING::from("wiFiControl")).and_then(|c| c.CheckAccess()) {
        Ok(AppCapabilityAccessStatus::Allowed) => WifiControlAccess::Allowed,
        Ok(AppCapabilityAccessStatus::DeniedByUser) | Ok(AppCapabilityAccessStatus::DeniedBySystem) => WifiControlAccess::Denied,
        Ok(AppCapabilityAccessStatus::UserPromptRequired) => WifiControlAccess::PromptRequired,
        _ => WifiControlAccess::Unknown,
    }
}

/// Category of the first connected network (Phase 1 simplification: one active network).
pub(crate) fn firewall_profile() -> FirewallProfile {
    // SAFETY: COM initialised for this (blocking) thread; S_FALSE/RPC_E_CHANGED_MODE are fine.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let Ok(nlm) = CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL) else {
            return FirewallProfile::Unknown;
        };
        let Ok(nets) = nlm.GetNetworks(NLM_ENUM_NETWORK_CONNECTED) else {
            return FirewallProfile::Unknown;
        };
        let mut items = [None];
        let mut fetched = 0u32;
        if nets.Next(&mut items, Some(&mut fetched)).is_ok()
            && fetched == 1
            && let Some(net) = items[0].take()
        {
            return match net.GetCategory() {
                Ok(c) if c == NLM_NETWORK_CATEGORY_PUBLIC => FirewallProfile::Public,
                Ok(c) if c == NLM_NETWORK_CATEGORY_PRIVATE => FirewallProfile::Private,
                Ok(c) if c == NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED => FirewallProfile::Domain,
                _ => FirewallProfile::Unknown,
            };
        }
        FirewallProfile::Unknown
    }
}

/// Phase 0 finding: drivers without NDIS timestamping return an error here.
fn kernel_timestamping(luid: u64) -> bool {
    let l = NET_LUID_LH { Value: luid };
    // SAFETY: zeroed struct is valid output storage.
    let mut c: INTERFACE_TIMESTAMP_CAPABILITIES = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers for the call.
    let rc = unsafe { GetInterfaceSupportedTimestampCapabilities(&l, &mut c) };
    rc == 0 && (c.SoftwareCapabilities.AllReceive != 0 || c.HardwareCapabilities.AllReceive != 0)
}
