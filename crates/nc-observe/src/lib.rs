//! Platform-specific observation. Only this crate talks to OS networking APIs.

use nc_model::Capabilities;

pub mod capture;
pub mod discovery;
pub mod load;
pub mod oui;
pub mod security;
pub mod upstream;
pub mod wifi_ie;
#[cfg(windows)]
pub mod windows;

/// Probe what this observer can currently do. Blocking (COM/Win32 calls): run on a blocking thread.
pub fn probe_capabilities() -> Capabilities {
    #[cfg(windows)]
    {
        windows::capabilities::probe()
    }
    #[cfg(not(windows))]
    {
        Capabilities::unknown(std::env::consts::OS)
    }
}

/// Npcap version (`pcap_lib_version`) when wpcap.dll can be loaded; None otherwise or off Windows.
pub fn npcap_version() -> Option<String> {
    #[cfg(windows)]
    {
        capture::ffi::npcap_info().map(|i| i.version)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Host observation (plan M1). Blocking calls: run on a blocking thread.
pub mod host {
    use nc_model::{Connection, InterfaceSnapshot, Neighbor};

    #[cfg(windows)]
    pub use crate::windows::notify::{NetSignal, Watcher};
    #[cfg(windows)]
    pub use crate::windows::radio::{RadioRead, RadioReader};

    /// Snapshot of the interface used to reach the internet (None = offline).
    pub fn egress_snapshot() -> Option<InterfaceSnapshot> {
        #[cfg(windows)]
        {
            crate::windows::snapshot::egress_snapshot()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Interface index of the egress interface.
    pub fn egress_if_index() -> Option<u32> {
        #[cfg(windows)]
        {
            crate::windows::egress::best_interface_to_internet()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn neighbors(if_index: u32) -> Vec<Neighbor> {
        #[cfg(windows)]
        {
            crate::windows::tables::neighbors(if_index)
        }
        #[cfg(not(windows))]
        {
            let _ = if_index;
            vec![]
        }
    }

    /// Wi-Fi survey (scan + BSS list) from the egress Wi-Fi adapter. None = no WLAN interface.
    /// Blocks for up to ~4 s while the scan runs.
    pub fn wifi_survey() -> Option<nc_model::WifiSurvey> {
        #[cfg(windows)]
        {
            crate::windows::wlan_scan::survey()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn connections() -> Vec<Connection> {
        #[cfg(windows)]
        {
            crate::windows::tables::connections()
        }
        #[cfg(not(windows))]
        {
            vec![]
        }
    }
}

/// Lowercase colon-separated MAC string.
pub fn mac_str(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// True if the locally-administered (randomized) bit is set.
pub fn mac_is_local(m: &[u8]) -> bool {
    !m.is_empty() && (m[0] & 0x02) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locally_administered_bit() {
        assert!(mac_is_local(&[0xa6, 0, 0, 0, 0, 1]));
        assert!(!mac_is_local(&[0x24, 0xb2, 0, 0, 0, 1]));
        assert_eq!(mac_str(&[0x24, 0xb2, 0x0f]), "24:b2:0f");
    }
}
