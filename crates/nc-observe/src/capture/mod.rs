//! Passive capture (plan M4/Phase 7, ADR 0005/0006). Npcap is loaded at runtime: the app starts and works
//! without it. Only header fields and parsed DNS/DHCP/ARP/ND metadata leave this module: never payload.
//!
//! - `ffi` / `live` (Windows): dynamic wpcap.dll loading, adapter open, packet loop, stats.
//! - `parse` / `aggregate` (portable, pure): frame parsing and per-window aggregation into nc-model types.
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};

pub mod aggregate;
#[cfg(windows)]
pub mod ffi;
#[cfg(windows)]
pub mod live;
pub mod parse;

/// One captured frame handed from the live loop to the aggregator. `data` may be truncated to the snaplen.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub ts: DateTime<Utc>,
    pub data: &'a [u8],
    /// Original length on the wire.
    pub orig_len: u32,
}

/// The observer's own addresses, to split own traffic from others'.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalIdentity {
    pub macs: Vec<[u8; 6]>,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
}

/// pcap_stats counters (cumulative since open).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcapStats {
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
}

/// A host heard passively, to be resolved into the device inventory (ProbeMethod::Passive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveSighting {
    pub at: DateTime<Utc>,
    pub mac: String,
    pub ipv4: Option<String>,
    pub names: Vec<String>,
    pub protocols: Vec<String>,
    /// e.g. dhcp_vendor_class, dhcp_fingerprint (option 55 as "1,3,6,15"), mdns services joined.
    pub attributes: BTreeMap<String, String>,
}
