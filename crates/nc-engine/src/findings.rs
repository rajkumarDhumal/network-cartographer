//! Network-level findings (plan M12): new devices, DNS interception, UPnP IGD on the LAN. Pure rules.
use chrono::{DateTime, Utc};
use nc_model::{DeviceSummary, Epistemic, Finding, FindingCategory, Interception, Severity, UpstreamReport};

pub const ALGORITHM: (&str, &str) = ("network-findings", "0.1.0");

/// One Info finding per device first seen in this discovery run, only once a baseline exists
/// (the very first discovery would otherwise flag everything).
pub fn new_device_findings(new_devices: &[DeviceSummary], baseline_exists: bool, at: DateTime<Utc>) -> Vec<Finding> {
    if !baseline_exists {
        return vec![];
    }
    new_devices
        .iter()
        .map(|d| {
            let mut ev = vec![format!("First seen {} at {}.", d.current_ip.as_deref().unwrap_or("(no IP)"), d.first_seen.format("%Y-%m-%d %H:%M UTC"))];
            if !d.seen_by.is_empty() {
                let m: Vec<String> = d.seen_by.iter().map(|m| serde_json::to_value(m).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()).collect();
                ev.push(format!("Answered: {}.", m.join(", ")));
            }
            if !d.names.is_empty() {
                ev.push(format!("Names: {}.", d.names.join(", ")));
            }
            if d.mac_randomized {
                ev.push("Uses a randomized (private) MAC address, so it may be a known phone or laptop that changed its address.".into());
            }
            if let Some(fp) = &d.fingerprint {
                ev.push(format!("Looks like: {:?} (p = {:.2}).", fp.class, fp.confidence));
            }
            let mut f = Finding::new(
                format!("new-device:{}", d.id),
                FindingCategory::NewDevice,
                Severity::Info,
                format!("New device on your network: {}", d.display_name),
                d.current_ip.clone().unwrap_or_else(|| d.id.clone()),
                Epistemic::Observed,
                1.0,
                ev,
                "If you don't recognise it, give it a label once identified, or check your router's client list and change the Wi-Fi password if it shouldn't be there.",
                at,
            );
            f.device_id = Some(d.id.clone());
            f
        })
        .collect()
}

/// DNS interception suspicion from an upstream report (Inferred; the guard for Google forwarders already ran).
pub fn dns_findings(network: &str, r: &UpstreamReport) -> Vec<Finding> {
    let Some(res) = &r.resolver else { return vec![] };
    if res.interception != Interception::Suspected {
        return vec![];
    }
    let mut ev = res.evidence.clone();
    ev.push("Alternatives: your router or ISP transparently redirects DNS (common, often benign); a security product on this computer; a forwarding resolver not identified by the ASN database.".into());
    vec![Finding::new(
        format!("dns-interception:{network}"),
        FindingCategory::DnsInterception,
        Severity::Medium,
        "DNS queries to public resolvers seem to be answered by someone else",
        res.configured.join(", "),
        Epistemic::Inferred,
        0.6,
        ev,
        "If you didn't set this up, check the router's DNS settings and ask your ISP; using DNS-over-HTTPS in the browser or OS avoids transparent redirection.",
        r.at,
    )]
}

/// The LAN offers UPnP IGD (automatic port forwarding). Observed from SSDP announcements.
pub fn upnp_findings(devices: &[DeviceSummary], at: DateTime<Utc>) -> Vec<Finding> {
    devices
        .iter()
        .filter(|d| d.services.iter().any(|s| s.contains("InternetGatewayDevice") || s.contains("WANIPConnection") || s.contains("WANPPPConnection")))
        .map(|d| {
            let ip = d.current_ip.clone().unwrap_or_else(|| d.id.clone());
            let mut f = Finding::new(
                format!("upnp-igd:{ip}"),
                FindingCategory::Upnp,
                Severity::Low,
                format!("{} lets devices open ports to the internet automatically (UPnP)", d.display_name),
                ip,
                Epistemic::Observed,
                1.0,
                vec![format!("It announced: {}.", d.services.iter().filter(|s| s.contains("urn:")).cloned().collect::<Vec<_>>().join(", "))],
                "Convenient for games and calls, but any device or malware on the LAN can expose itself to the internet. Turn UPnP off in the router if you don't need it.",
                at,
            );
            f.device_id = Some(d.id.clone());
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_model::{NatAssessment, NatVerdict, ResolverIdentity};

    fn dev(id: &str, services: Vec<&str>) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            network_id: "n".into(),
            label: None,
            display_name: "Thing".into(),
            current_ip: Some("192.168.1.9".into()),
            mac: None,
            mac_randomized: true,
            vendor: None,
            names: vec![],
            services: services.into_iter().map(str::to_owned).collect(),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            seen_by: vec![],
            status: "active".into(),
            fingerprint: None,
        }
    }

    #[test]
    fn new_devices_only_after_baseline() {
        let d = [dev("d1", vec![])];
        assert!(new_device_findings(&d, false, Utc::now()).is_empty());
        let f = new_device_findings(&d, true, Utc::now());
        assert_eq!(f[0].key, "new-device:d1");
        assert_eq!(f[0].device_id.as_deref(), Some("d1"));
        assert!(f[0].evidence.iter().any(|e| e.contains("randomized")));
    }

    #[test]
    fn upnp_igd_detected_from_services() {
        let f =
            upnp_findings(&[dev("gw", vec!["urn:schemas-upnp-org:device:InternetGatewayDevice:1"]), dev("tv", vec!["_airplay._tcp"])], Utc::now());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, "upnp-igd:192.168.1.9");
    }

    #[test]
    fn dns_finding_only_when_suspected() {
        let mut r = UpstreamReport {
            at: Utc::now(),
            network_id: "n".into(),
            observer_ip: None,
            gateway_ip: None,
            public_ip: None,
            upnp_wan_ip: None,
            public_asn: None,
            traceroutes: vec![],
            nat: NatAssessment { verdict: NatVerdict::Inconclusive, confidence: 0.3, evidence: vec![], alternatives: vec![] },
            resolver: Some(ResolverIdentity {
                configured: vec!["192.168.1.1".into()],
                egress_ips: vec![],
                egress_asn: None,
                interception: Interception::None,
                evidence: vec![],
            }),
            mapping: None,
            notes: vec![],
        };
        assert!(dns_findings("n", &r).is_empty());
        r.resolver.as_mut().unwrap().interception = Interception::Suspected;
        let f = dns_findings("n", &r);
        assert_eq!((f[0].severity, f[0].epistemic), (Severity::Medium, Epistemic::Inferred));
    }
}
