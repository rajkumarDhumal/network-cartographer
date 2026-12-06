//! Vantage-point coverage report (ADR 0006): what this observer can and cannot see, with reasons.
use chrono::{DateTime, Utc};
use nc_model::{
    CoverageItem, CoverageReport, CoverageStatus, FirewallProfile, InterfaceSnapshot, Tier, UpstreamReport, VisibilityProfile, WifiSurvey,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct CoverageInputs<'a> {
    pub snapshot: Option<&'a InterfaceSnapshot>,
    pub visibility: Option<&'a VisibilityProfile>,
    pub upstream: Option<&'a UpstreamReport>,
    pub wifi: Option<&'a WifiSurvey>,
    /// Tier of the active authorization, if any.
    pub tier: Option<Tier>,
    /// Passive capture currently feeding observations (Phase 7).
    pub capture_active: bool,
}

fn item(area: &str, status: CoverageStatus, reason: impl Into<String>, improve: Option<&str>) -> CoverageItem {
    CoverageItem { area: area.into(), status, reason: reason.into(), improve: improve.map(str::to_owned) }
}

pub fn coverage(network_id: &str, i: &CoverageInputs, at: DateTime<Utc>) -> CoverageReport {
    use CoverageStatus::*;
    let on_wifi = i.snapshot.is_some_and(|s| s.wlan.is_some());
    let public_profile = i.snapshot.is_some_and(|s| s.category == FirewallProfile::Public);
    let mut items = vec![];

    // Local subnet.
    items.push(match (i.visibility, i.tier) {
        (_, None) => item(
            "local_subnet",
            Partial,
            "No discovery authorization: only devices already in this computer's neighbour cache are known.",
            Some("Grant the Discover or Probe tier for this network in Settings."),
        ),
        (None, Some(_)) => item("local_subnet", Unknown, "Discovery hasn't run on this network yet.", Some("Run discovery.")),
        (Some(v), Some(_)) if v.isolation_suspected => item(
            "local_subnet",
            Hidden,
            format!(
                "Only the gateway answered although the access point reports {} stations: client isolation is likely.",
                v.ap_reported_stations.unwrap_or(0)
            ),
            Some("Connect to a network without client isolation (e.g. not a guest network) or by cable."),
        ),
        (Some(v), Some(_)) => match v.unseen_estimate {
            Some(0) => item(
                "local_subnet",
                Visible,
                format!("Discovery found {} device(s), matching the access point's own station count.", v.hosts_found),
                None,
            ),
            Some(k) => item(
                "local_subnet",
                Partial,
                format!(
                    "Discovery found {} device(s); the access point reports about {k} more (asleep, firewalled or on another band).",
                    v.hosts_found
                ),
                Some("Re-run discovery later or with the Probe tier."),
            ),
            None => item(
                "local_subnet",
                Partial,
                format!("Discovery found {} device(s); there is no independent count to compare with.", v.hosts_found),
                None,
            ),
        },
    });

    items.push(item(
        "other_subnets",
        Hidden,
        "Only this computer's own subnet is discovered. Other subnets/VLANs are not probed in this version.",
        Some("Routed discovery arrives with enterprise support; until then, run a second observer inside the other subnet."),
    ));

    items.push(if on_wifi {
        item(
            "other_clients_unicast",
            Hidden,
            "On Wi-Fi a station only receives its own unicast traffic (plus broadcast/multicast); other clients' conversations are invisible.",
            Some("Not possible from a normal Wi-Fi client. A wired mirror (SPAN) port is required."),
        )
    } else {
        item(
            "other_clients_unicast",
            Hidden,
            "Switches deliver other devices' unicast only to them.",
            Some("Use a mirror (SPAN) port on a managed switch."),
        )
    });

    items.push(if i.capture_active {
        item("broadcast_multicast", Partial, "Passive capture is running; Wi-Fi delivers only some broadcast/multicast to stations.", None)
    } else {
        item(
            "broadcast_multicast",
            Partial,
            "Only replies to our own queries are seen; passive capture is not in use.",
            Some("Install Npcap to enable passive capture (later version)."),
        )
    });

    items.push(match i.visibility {
        Some(v) if v.announcements_seen && !public_profile => {
            item("announcements", Visible, "Devices answered service-discovery queries (mDNS/SSDP/WS-Discovery/NetBIOS).", None)
        }
        Some(v) if v.announcements_seen => item(
            "announcements",
            Partial,
            "Some devices answered, but Windows' Public firewall profile can drop replies to discovery queries.",
            Some("Set this network to Private in Windows settings if you trust it."),
        ),
        Some(_) if public_profile => item(
            "announcements",
            Hidden,
            "No service announcements were received; the Public firewall profile likely blocks them.",
            Some("Set this network to Private in Windows settings if you trust it."),
        ),
        Some(_) => {
            item("announcements", Partial, "No device answered service-discovery queries; names and models come only from active probes.", None)
        }
        None => item("announcements", Unknown, "Discovery hasn't run yet.", Some("Run discovery.")),
    });

    items.push(match i.upstream {
        None => item(
            "upstream_path",
            Unknown,
            "No infrastructure analysis yet.",
            Some("Run the Infrastructure analysis (needs Internet diagnostics enabled)."),
        ),
        Some(u) => {
            let anon: usize = u.traceroutes.iter().map(|t| t.hops.iter().filter(|h| h.responder.is_none()).count()).sum();
            let reached = u.traceroutes.iter().any(|t| t.reached);
            if reached && anon == 0 {
                item("upstream_path", Visible, "Traceroute reached its targets and every hop answered.", None)
            } else if reached {
                item(
                    "upstream_path",
                    Partial,
                    format!("Traceroute reached its targets but {anon} hop(s) didn't answer; those routers are unseen."),
                    None,
                )
            } else {
                item("upstream_path", Partial, "Traceroute did not reach its targets; the far part of the path is unknown.", None)
            }
        }
    });

    items.push(match i.upstream {
        Some(u) if u.upnp_wan_ip.is_some() => item("router_wan_view", Visible, "The router reports its internet-side address (UPnP IGD).", None),
        Some(_) => item(
            "router_wan_view",
            Hidden,
            "The router doesn't report its internet-side address, so NAT layers are inferred from traceroute and STUN.",
            Some("Enable UPnP status reporting on the router, or read its WAN address from its admin page."),
        ),
        None => item("router_wan_view", Unknown, "No infrastructure analysis yet.", None),
    });

    items.push(match (on_wifi, i.wifi) {
        (_, Some(w)) => item("radio_environment", Visible, format!("{} access point radio(s) heard in the last scan.", w.entries.len()), None),
        (true, None) => item("radio_environment", Unknown, "No Wi-Fi scan yet.", Some("Run a Wi-Fi scan.")),
        (false, None) => item("radio_environment", Hidden, "This computer is connected by cable; the radio environment needs a Wi-Fi adapter.", None),
    });

    CoverageReport { network_id: network_id.into(), at, items }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vis(found: u32, unseen: Option<u32>, iso: bool, ann: bool) -> VisibilityProfile {
        VisibilityProfile {
            at: Utc::now(),
            hosts_found: found,
            ap_reported_stations: Some(6),
            unseen_estimate: unseen,
            isolation_suspected: iso,
            proxy_arp_macs: vec![],
            announcements_seen: ann,
            captive_portal_suspected: false,
            notes: vec![],
        }
    }
    fn status(r: &CoverageReport, area: &str) -> CoverageStatus {
        r.items.iter().find(|i| i.area == area).unwrap().status
    }

    #[test]
    fn home_wifi_shape() {
        let v = vis(6, Some(0), false, true);
        let r = coverage("n", &CoverageInputs { visibility: Some(&v), tier: Some(Tier::Probe), ..Default::default() }, Utc::now());
        assert_eq!(status(&r, "local_subnet"), CoverageStatus::Visible);
        assert_eq!(status(&r, "other_clients_unicast"), CoverageStatus::Hidden);
        assert_eq!(status(&r, "upstream_path"), CoverageStatus::Unknown);
        assert_eq!(r.items.len(), 8);
        assert!(r.items.iter().all(|i| !i.reason.is_empty()));
    }

    #[test]
    fn isolation_hides_local_subnet() {
        let v = vis(1, Some(5), true, false);
        let r = coverage("n", &CoverageInputs { visibility: Some(&v), tier: Some(Tier::Discover), ..Default::default() }, Utc::now());
        assert_eq!(status(&r, "local_subnet"), CoverageStatus::Hidden);
    }

    #[test]
    fn no_authorization_is_partial() {
        let r = coverage("n", &CoverageInputs::default(), Utc::now());
        assert_eq!(status(&r, "local_subnet"), CoverageStatus::Partial);
    }
}
