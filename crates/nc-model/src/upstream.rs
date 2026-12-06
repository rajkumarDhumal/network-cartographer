//! Upstream / infrastructure intelligence (plan M5, Phase 5).
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub mod upstream_kinds {
    pub const TRACEROUTE: &str = "traceroute";
    pub const PUBLIC_IP: &str = "public_ip";
    pub const UPNP_WAN: &str = "upnp_wan";
    pub const RESOLVER_IDENTITY: &str = "resolver_identity";
    pub const UPSTREAM_REPORT: &str = "upstream_report";
}

/// Address class used for NAT reasoning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AddrClass {
    /// RFC 1918
    Private,
    /// RFC 6598 shared address space 100.64.0.0/10 (carrier-grade NAT)
    Cgnat,
    /// 198.18.0.0/15 benchmarking range (sometimes used inside ISPs)
    Benchmark,
    LinkLocal,
    Loopback,
    Public,
}

pub fn classify_ipv4(ip: std::net::Ipv4Addr) -> AddrClass {
    let o = ip.octets();
    match o {
        [10, ..] => AddrClass::Private,
        [172, b, ..] if (16..=31).contains(&b) => AddrClass::Private,
        [192, 168, ..] => AddrClass::Private,
        [100, b, ..] if (64..=127).contains(&b) => AddrClass::Cgnat,
        [198, 18 | 19, ..] => AddrClass::Benchmark,
        [169, 254, ..] => AddrClass::LinkLocal,
        [127, ..] => AddrClass::Loopback,
        _ => AddrClass::Public,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AsnInfo {
    pub asn: u32,
    pub name: String,
    pub country: Option<String>,
    pub prefix: Option<String>,
    /// Data source + version, e.g. "iptoasn.com ip2asn-v4 2026-12-05"
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Hop {
    pub ttl: u8,
    /// None = no reply ("*", anonymous hop)
    pub responder: Option<String>,
    pub rtt_ms: Vec<f64>,
    pub class: Option<AddrClass>,
    pub asn: Option<AsnInfo>,
    pub reverse_dns: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Traceroute {
    pub target: String,
    pub at: DateTime<Utc>,
    pub hops: Vec<Hop>,
    pub reached: bool,
    /// "icmp_echo_ttl" (unprivileged IcmpSendEcho2); interface-level path, not routers/cables.
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PublicIp {
    pub ip: String,
    /// "stun" | "upnp"
    pub source: String,
    pub server: Option<String>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NatVerdict {
    NoNat,
    SingleNat,
    DoubleNat,
    Cgnat,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NatAssessment {
    pub verdict: NatVerdict,
    /// Calibrated-by-design tiers from research note 12.4: 0.95 very high, 0.85 high, 0.6 medium, 0.3 low.
    pub confidence: f64,
    pub evidence: Vec<String>,
    pub alternatives: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Interception {
    None,
    Suspected,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ResolverIdentity {
    /// DNS servers configured on the interface.
    pub configured: Vec<String>,
    /// Egress IPs of the recursive resolver actually used (from whoami-style TXT lookups).
    pub egress_ips: Vec<String>,
    pub egress_asn: Option<AsnInfo>,
    pub interception: Interception,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MappingBehaviour {
    /// Same public ip:port towards both servers (RFC 4787 endpoint-independent mapping).
    EndpointIndependent,
    /// Different public port (or IP) per destination ("symmetric"-style); common on carrier-grade NAT.
    EndpointDependent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct StunMapping {
    pub server: String,
    /// Public ip:port the server saw.
    pub mapped: String,
}

/// STUN mapping-behaviour test (plan v1.1): one local UDP socket, two STUN servers. Observed facts + an interpretation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NatMappingTest {
    pub local_port: u16,
    pub mappings: Vec<StunMapping>,
    pub behaviour: MappingBehaviour,
    /// The public port equals the local port (port preservation).
    pub port_preserved: Option<bool>,
    pub evidence: Vec<String>,
    /// Port-allocation probe (Phase 9, spike X2): many fresh sockets → how the NAT picks public ports.
    #[serde(default)]
    pub port_block: Option<PortBlock>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PortAllocation {
    /// Public port = local port.
    Preserving,
    /// Consecutive mappings mostly +1 / small steps.
    Sequential,
    /// Random ports inside a narrow fixed range: a per-subscriber port block, typical of carrier-grade NAT.
    RandomInBlock,
    /// Random over a wide range.
    Random,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PortBlock {
    pub samples: u32,
    pub min_port: u16,
    pub max_port: u16,
    pub allocation: PortAllocation,
    /// Estimated block size (span corrected for sampling: span × (n+1)/(n−1)).
    pub estimated_block: Option<u32>,
    /// ≈ 64 512 / block: how many subscribers could share one public IP (upper estimate). Inferred.
    pub subscribers_per_ip_max: Option<u32>,
    pub distinct_public_ips: u32,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct UpstreamReport {
    pub at: DateTime<Utc>,
    pub network_id: String,
    pub observer_ip: Option<String>,
    pub gateway_ip: Option<String>,
    pub public_ip: Option<PublicIp>,
    pub upnp_wan_ip: Option<String>,
    pub public_asn: Option<AsnInfo>,
    pub traceroutes: Vec<Traceroute>,
    pub nat: NatAssessment,
    pub resolver: Option<ResolverIdentity>,
    /// Phase 6 / v1.1; absent in reports stored before it existed.
    #[serde(default)]
    pub mapping: Option<NatMappingTest>,
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ranges() {
        assert_eq!(classify_ipv4("10.174.0.1".parse().unwrap()), AddrClass::Private);
        assert_eq!(classify_ipv4("100.72.3.4".parse().unwrap()), AddrClass::Cgnat);
        assert_eq!(classify_ipv4("100.128.0.1".parse().unwrap()), AddrClass::Public);
        assert_eq!(classify_ipv4("198.19.76.6".parse().unwrap()), AddrClass::Benchmark);
        assert_eq!(classify_ipv4("172.32.0.1".parse().unwrap()), AddrClass::Public);
        assert_eq!(classify_ipv4("8.8.8.8".parse().unwrap()), AddrClass::Public);
    }
}
