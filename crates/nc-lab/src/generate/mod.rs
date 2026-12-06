//! Network generators (plan section 8.1): home, enterprise and classic graph models.
//! Every generator is a pure function of (seed, start, config): same inputs give an identical `LabNetwork`.
use nc_model::NatVerdict;
use serde::{Deserialize, Serialize};

use crate::rng::Rng;

pub mod classic;
mod enterprise;
mod home;
mod profiles;

pub use enterprise::enterprise;
pub use home::home;

/// Home network configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeConfig {
    /// Client devices (min, max), excluding the gateway, mesh nodes and the observer.
    pub devices: (u32, u32),
    /// Requested NAT verdict; None = drawn from the base rates (see [`NatScenario::BASE_RATES`]).
    pub nat: Option<NatVerdict>,
    pub mesh_nodes: u32,
    /// Wi-Fi client isolation on the home SSID.
    pub isolation: bool,
    /// Probability that a phone/tablet uses a randomized MAC (laptops use a fraction of it).
    pub randomized_mac_share: f64,
    /// Exact upstream scenario; overrides `nat` when set (lets sweeps pick a CGNAT numbering flavour).
    #[serde(default)]
    pub scenario: Option<NatScenario>,
}

impl Default for HomeConfig {
    fn default() -> Self {
        Self { devices: (3, 40), nat: None, mesh_nodes: 0, isolation: false, randomized_mac_share: 0.7, scenario: None }
    }
}

/// Enterprise network configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnterpriseConfig {
    pub sites: u32,
    /// Clamped to 1..=25 (VLAN ids are 10, 20, … ≤ 250 so they fit the third octet).
    pub vlans_per_site: u32,
    pub hosts_per_vlan: (u32, u32),
    pub guest_isolation: bool,
    /// Share of end hosts whose firewall drops ICMP echo and silently drops closed TCP ports.
    pub icmp_filtered_share: f64,
}

impl Default for EnterpriseConfig {
    fn default() -> Self {
        Self { sites: 1, vlans_per_site: 5, hosts_per_vlan: (10, 40), guest_isolation: true, icmp_filtered_share: 0.3 }
    }
}

/// Upstream (ISP) scenario of a home network. The NAT verdict is the ground truth for NAT calibration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatScenario {
    /// LAN is publicly addressed (only when explicitly requested).
    NoNat,
    SingleNat,
    /// ISP CPE + own router: two private hops, the second +0.5–1.5 ms.
    HomeDoubleNat,
    /// CGNAT with RFC 1918 numbering inside the ISP.
    CgnatRfc1918,
    /// CGNAT with RFC 6598 100.64/10 shared space.
    Cgnat100,
    /// CGNAT with 10/8 and 198.18/15 benchmark hops plus an anonymous hop (the Phase 0 home network shape).
    CgnatBenchmark,
}

impl NatScenario {
    pub const BASE_RATES: [(NatScenario, f64); 5] = [
        (NatScenario::SingleNat, 0.5),
        (NatScenario::CgnatRfc1918, 0.15),
        (NatScenario::Cgnat100, 0.1),
        (NatScenario::CgnatBenchmark, 0.1),
        (NatScenario::HomeDoubleNat, 0.15),
    ];

    pub fn verdict(self) -> NatVerdict {
        match self {
            NatScenario::NoNat => NatVerdict::NoNat,
            NatScenario::SingleNat => NatVerdict::SingleNat,
            NatScenario::HomeDoubleNat => NatVerdict::DoubleNat,
            NatScenario::CgnatRfc1918 | NatScenario::Cgnat100 | NatScenario::CgnatBenchmark => NatVerdict::Cgnat,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            NatScenario::NoNat => "no_nat",
            NatScenario::SingleNat => "single_nat",
            NatScenario::HomeDoubleNat => "home_double_nat",
            NatScenario::CgnatRfc1918 => "cgnat_rfc1918",
            NatScenario::Cgnat100 => "cgnat_100_64",
            NatScenario::CgnatBenchmark => "cgnat_198_18",
        }
    }

    /// Draw a scenario: base rates, restricted to the requested verdict if any (Inconclusive = unrestricted).
    pub fn draw(rng: &mut Rng, verdict: Option<NatVerdict>) -> NatScenario {
        match verdict {
            Some(NatVerdict::NoNat) => NatScenario::NoNat,
            Some(v) if v != NatVerdict::Inconclusive => {
                let cells: Vec<(NatScenario, f64)> = Self::BASE_RATES.iter().copied().filter(|(s, _)| s.verdict() == v).collect();
                *rng.weighted(&cells)
            }
            _ => *rng.weighted(&Self::BASE_RATES),
        }
    }

    /// Scenario encoded in a generated network's name ("home/<scenario>/<seed>").
    pub fn from_network_name(name: &str) -> Option<NatScenario> {
        let s = name.split('/').nth(1)?;
        [Self::NoNat, Self::SingleNat, Self::HomeDoubleNat, Self::CgnatRfc1918, Self::Cgnat100, Self::CgnatBenchmark]
            .into_iter()
            .find(|x| x.as_str() == s)
    }
}

/// A random public (classify_ipv4 = Public) unicast address in commonly allocated ranges.
pub(crate) fn public_ip(rng: &mut Rng) -> String {
    let a = *rng.pick(&[49u8, 59, 103, 106, 110, 117, 122, 139, 157, 182, 203]);
    format!("{a}.{}.{}.{}", rng.range(1, 254), rng.range(0, 255), rng.range(1, 254))
}
