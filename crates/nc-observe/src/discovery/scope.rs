//! Scope = the IPv4 networks a job may touch. Only private/link-local ranges; never public space.
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub net: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let (ip, len) = s.split_once('/')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        let len: u8 = len.parse().ok()?;
        if len > 32 {
            return None;
        }
        Some(Self { net: Ipv4Addr::from(u32::from(ip) & mask(len)), len })
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.len) == u32::from(self.net)
    }
    pub fn size(&self) -> u64 {
        1u64 << (32 - self.len as u32)
    }
    /// Usable host addresses (excludes network and broadcast for /0../30).
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> {
        let base = u32::from(self.net);
        let (first, last) = if self.len >= 31 { (base, base + self.size() as u32 - 1) } else { (base + 1, base + self.size() as u32 - 2) };
        (first..=last).map(Ipv4Addr::from)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.len)
    }
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

/// RFC 1918, CGNAT shared space and link-local only.
pub fn is_private_range(c: &Cidr) -> bool {
    const ALLOWED: &[(u32, u8)] = &[
        (0x0A00_0000, 8),  // 10.0.0.0/8
        (0xAC10_0000, 12), // 172.16.0.0/12
        (0xC0A8_0000, 16), // 192.168.0.0/16
        (0x6440_0000, 10), // 100.64.0.0/10
        (0xA9FE_0000, 16), // 169.254.0.0/16
    ];
    ALLOWED.iter().any(|(net, len)| c.len >= *len && (u32::from(c.net) & mask(*len)) == *net)
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub cidrs: Vec<Cidr>,
    /// Never probe these (e.g. ourselves).
    pub exclude: Vec<Ipv4Addr>,
}

impl Scope {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        !self.exclude.contains(&ip) && self.cidrs.iter().any(|c| c.contains(ip))
    }
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = self.cidrs.iter().flat_map(|c| c.hosts()).filter(|ip| !self.exclude.contains(ip)).collect();
        v.sort();
        v.dedup();
        v
    }
    pub fn host_count(&self) -> u64 {
        self.cidrs.iter().map(|c| c.size()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_contains() {
        let c = Cidr::parse("192.168.1.34/24").unwrap();
        assert_eq!(c.to_string(), "192.168.1.0/24");
        assert!(c.contains("192.168.1.200".parse().unwrap()));
        assert!(!c.contains("192.168.2.1".parse().unwrap()));
        assert_eq!(c.hosts().count(), 254);
    }

    #[test]
    fn private_only() {
        assert!(is_private_range(&Cidr::parse("192.168.1.0/24").unwrap()));
        assert!(is_private_range(&Cidr::parse("10.20.0.0/16").unwrap()));
        assert!(!is_private_range(&Cidr::parse("8.8.8.0/24").unwrap()));
        assert!(!is_private_range(&Cidr::parse("10.0.0.0/7").unwrap()));
    }

    #[test]
    fn empty_scope_contains_nothing() {
        let s = Scope::default();
        assert!(!s.contains("192.168.1.1".parse().unwrap()));
        assert!(s.hosts().is_empty());
    }

    #[test]
    fn public_and_oversized_ranges_are_not_private() {
        for c in ["0.0.0.0/0", "8.8.8.0/24", "1.1.1.1/32", "172.32.0.0/16", "192.169.0.0/16", "100.128.0.0/16", "224.0.0.0/4", "127.0.0.0/8"] {
            assert!(!is_private_range(&Cidr::parse(c).unwrap()), "{c}");
        }
        for c in ["10.0.0.0/8", "172.31.255.0/24", "192.168.0.0/16", "100.64.0.0/10", "169.254.1.0/24", "192.168.1.7/32"] {
            assert!(is_private_range(&Cidr::parse(c).unwrap()), "{c}");
        }
    }

    #[test]
    fn rejects_malformed_cidrs() {
        for c in ["192.168.1.0", "192.168.1.0/33", "192.168.1.0/-1", "x/24", "::1/128", ""] {
            assert!(Cidr::parse(c).is_none(), "{c}");
        }
    }

    #[test]
    fn scope_excludes_self() {
        let s = Scope { cidrs: vec![Cidr::parse("192.168.1.0/30").unwrap()], exclude: vec!["192.168.1.1".parse().unwrap()] };
        assert_eq!(s.hosts(), vec!["192.168.1.2".parse::<Ipv4Addr>().unwrap()]);
    }
}
