//! Enterprise generator (simplified but structured): core → distribution → access per site, role VLANs
//! 10.<site>.<vlan>.0/24, AD-style names, controller-managed APs with many BSSIDs, guest isolation, ICMP
//! filtering, single NAT at the edge firewall.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{DeviceClass as C, MappingBehaviour, NatVerdict, SecurityMode, WifiBand};

use super::home::{CH5, CH24, foreign_bss, mac_family, with_nibble};
use super::profiles::{self, Os, Vendor};
use super::{EnterpriseConfig, public_ip};
use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthAp, TruthBss, TruthDevice, TruthHop, TruthLink, TruthSubnet, TruthUpstream};

const ROLES: [&str; 6] = ["staff", "guest", "servers", "iot", "mgmt", "voice"];
const DEPTS: [&str; 8] = ["FIN", "ENG", "HR", "OPS", "SAL", "MKT", "IT", "LEG"];

/// SSID per role (wired-only roles have none): (ssid, security, bands).
fn ssid_of(role: &str) -> Option<(&'static str, SecurityMode, &'static [WifiBand])> {
    match role {
        "staff" => Some(("CORP", SecurityMode::Wpa2Enterprise, &[WifiBand::Ghz2_4, WifiBand::Ghz5])),
        "guest" => Some(("CORP-GUEST", SecurityMode::Wpa2Personal, &[WifiBand::Ghz2_4, WifiBand::Ghz5])),
        "iot" => Some(("CORP-IOT", SecurityMode::Wpa2Personal, &[WifiBand::Ghz2_4])),
        _ => None,
    }
}

fn link(a: &str, b: &str, kind: &str) -> TruthLink {
    TruthLink { a: a.into(), b: b.into(), kind: kind.into() }
}

#[allow(clippy::too_many_arguments)]
fn infra(id: String, class: C, v: &Vendor, mac: String, ip: String, subnet: &str, host: String, start: DateTime<Utc>) -> TruthDevice {
    let mut d = profiles::blank(class);
    d.id = id;
    d.vendor = Some(v.name.into());
    d.macs = vec![(start, mac.clone())];
    d.hw_mac = mac;
    d.ip = ip;
    d.subnet = subnet.into();
    d.hostname = Some(host);
    d.open_ports = vec![22, 443];
    d.ttl = 255;
    d.sleep_prob = 0.0;
    d.wired = true;
    d
}

pub fn enterprise(seed: u64, start: DateTime<Utc>, cfg: &EnterpriseConfig) -> LabNetwork {
    let root = Rng::new(seed);
    let mut r = root.fork(1);
    let mut r_air = root.fork(4);
    let mut used: BTreeSet<String> = BTreeSet::new();
    let sites = cfg.sites.clamp(1, 250);
    let nvl = cfg.vlans_per_site.clamp(1, 25) as usize;
    let (hlo, hhi) = (cfg.hosts_per_vlan.0.min(cfg.hosts_per_vlan.1), cfg.hosts_per_vlan.0.max(cfg.hosts_per_vlan.1).min(240));
    let net_vendor = if r.bool(0.6) { profiles::CISCO } else { profiles::ARUBA };

    let mut devices: Vec<TruthDevice> = vec![];
    let mut subnets: Vec<TruthSubnet> = vec![];
    let mut links: Vec<TruthLink> = vec![];
    let mut aps: Vec<TruthAp> = vec![];

    // Core subnet (transit between core, distribution and the edge firewall).
    subnets.push(TruthSubnet {
        id: "core".into(),
        cidr: "10.0.0.0/16".into(),
        gateway_ip: "10.0.0.1".into(),
        vlan: None,
        role: "mgmt".into(),
        client_isolation: false,
    });
    let core_mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
    devices.push(infra("core-01".into(), C::Router, &net_vendor, core_mac, "10.0.0.1".into(), "core", "CORE-RTR-01".into(), start));
    let fw_mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
    let mut fw = infra("fw-01".into(), C::Router, &net_vendor, fw_mac, "10.0.0.2".into(), "core", "FW-EDGE-01".into(), start);
    fw.icmp = false;
    devices.push(fw);
    links.push(link("core-01", "fw-01", "wired"));

    let mut observer: Option<TruthDevice> = None;
    let mut stations: BTreeMap<(usize, &'static str, WifiBand), u16> = BTreeMap::new();
    let mut ap_bases: Vec<String> = vec![];

    for s in 1..=sites {
        let floors = r.range(1, 4);
        let dist_id = format!("s{s}-dist01");
        let dist_mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
        devices.push(infra(dist_id.clone(), C::Router, &net_vendor, dist_mac, format!("10.0.1.{s}"), "core", format!("DIST-SW-{s:02}-01"), start));
        links.push(link("core-01", &dist_id, "wired"));

        // VLAN plan for the site.
        let vlans: Vec<(u16, &str)> = (0..nvl).map(|i| (((i + 1) * 10) as u16, if i < ROLES.len() { ROLES[i] } else { "staff" })).collect();
        let mgmt_vlan = vlans.iter().find(|v| v.1 == "mgmt").map(|v| v.0);
        let mgmt_subnet = |v: u16| format!("s{s}-v{v}");
        // Host counts per VLAN (wired-switch sizing uses them).
        let counts: Vec<u32> =
            vlans.iter().map(|(_, role)| if *role == "mgmt" { 0 } else { r.range(u64::from(hlo), u64::from(hhi)) as u32 }).collect();
        let total: u32 = counts.iter().sum();
        let wifi_est = (total as f64 * 0.5).ceil() as u64;

        // Infrastructure addresses live in the mgmt VLAN when there is one, else in the core subnet.
        let mut mgmt_next = 10u64;
        let mut infra_ip = || -> (String, String) {
            mgmt_next = (mgmt_next + 1).min(254);
            match mgmt_vlan {
                Some(v) => (format!("10.{s}.{v}.{mgmt_next}"), mgmt_subnet(v)),
                None => (format!("10.0.{}.{mgmt_next}", 1 + s), "core".to_string()),
            }
        };

        // Subnets and SVI gateways.
        for (v, role) in &vlans {
            let sid = format!("s{s}-v{v}");
            subnets.push(TruthSubnet {
                id: sid.clone(),
                cidr: format!("10.{s}.{v}.0/24"),
                gateway_ip: format!("10.{s}.{v}.1"),
                vlan: Some(*v),
                role: (*role).into(),
                client_isolation: *role == "guest" && cfg.guest_isolation,
            });
            let mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
            let mut svi =
                infra(format!("{sid}-gw"), C::Router, &net_vendor, mac, format!("10.{s}.{v}.1"), &sid, format!("DIST-SW-{s:02}-01-Vlan{v}"), start);
            svi.hostname = None;
            svi.open_ports = vec![22];
            devices.push(svi);
            links.push(link(&format!("{sid}-gw"), &dist_id, "wired"));
        }

        // Access switches (one per 48 wired ports).
        let n_acc = (total / 48 + 1) as usize;
        let mut acc_ids = vec![];
        for k in 1..=n_acc {
            let (ip, sub) = infra_ip();
            let mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
            let id = format!("s{s}-acc{k:02}");
            devices.push(infra(id.clone(), C::Router, &net_vendor, mac, ip, &sub, format!("ACC-SW-{s:02}-{k:02}"), start));
            links.push(link(&dist_id, &id, "wired"));
            acc_ids.push(id);
        }

        // Controller-managed APs, 5 BSSIDs each (CORP 2.4/5, GUEST 2.4/5, IOT 2.4).
        let n_ap = (wifi_est / 12).max(2) as usize;
        let first_ap = aps.len();
        for k in 1..=n_ap {
            let (ip, sub) = infra_ip();
            let base = mac_family(&mut r, &mut used, net_vendor.ouis[1 % net_vendor.ouis.len()], 6);
            let floor = r.range(1, floors);
            let id = format!("s{s}-ap{k:02}");
            let mut ap = infra(id.clone(), C::AccessPoint, &net_vendor, with_nibble(&base, 0), ip, &sub, format!("AP-{s:02}-{floor}F-{k:02}"), start);
            ap.open_ports = vec![22, 80, 443];
            ap.ttl = 64;
            devices.push(ap);
            let acc = &acc_ids[(k - 1) % acc_ids.len()];
            links.push(link(&id, acc, "wired"));
            aps.push(TruthAp { id: id.clone(), vendor: net_vendor.name.into(), role: "controller_managed".into(), bss: vec![] });
            ap_bases.push(base);
        }
        if s == 1 {
            let (ip, sub) = infra_ip();
            let mac = profiles::unique_mac(&mut r, &mut used, Some(net_vendor.ouis[0]));
            let mut wlc = infra("s1-wlc01".into(), C::Server, &net_vendor, mac, ip, &sub, "WLC-01".into(), start);
            wlc.open_ports = vec![22, 443, 8443];
            devices.push(wlc);
            links.push(link("s1-wlc01", &acc_ids[0], "wired"));
        }

        // End hosts.
        let mut seq: BTreeMap<&str, u32> = BTreeMap::new();
        for ((v, role), count) in vlans.iter().zip(&counts) {
            let sid = format!("s{s}-v{v}");
            let mut addrs: Vec<u64> = (10..=250).collect();
            r.shuffle(&mut addrs);
            for (i, addr) in addrs.iter().take(*count as usize).enumerate() {
                let mut d = host(&mut r, role, s, floors, &mut seq, start, &mut used, cfg.icmp_filtered_share);
                d.id = format!("{sid}-h{i:03}");
                d.ip = format!("10.{s}.{v}.{addr}");
                d.subnet = sid.clone();
                profiles::finish(&mut d);
                attach(&mut r, &mut d, role, first_ap, n_ap, &aps, &acc_ids, &mut stations, &mut links);
                devices.push(d);
            }
            // The observer: a staff laptop on Wi-Fi at site 1.
            if s == 1 && *role == "staff" && observer.is_none() {
                let mut o = profiles::blank(C::Computer);
                profiles::computer(&mut o, &mut r, Os::Windows, 0.0, start, &mut used);
                o.id = "observer".into();
                o.hostname = Some("LAP-IT-0001".into());
                o.ip = format!("10.{s}.{v}.{}", addrs[*count as usize]);
                o.subnet = sid.clone();
                o.wired = false;
                o.announces = false;
                o.attached_ap = Some(aps[first_ap].id.clone());
                *stations.entry((first_ap, "CORP", WifiBand::Ghz5)).or_default() += 1;
                o.attributes = [("connected_bssid".to_string(), bssid_for(&ap_bases[first_ap], "CORP", WifiBand::Ghz5))].into_iter().collect();
                links.push(link("observer", &aps[first_ap].id, "wifi"));
                observer = Some(o);
            }
        }
    }

    // Radios: fill BSS lists now that station counts are known.
    let chip: &[&str] = if net_vendor.name == profiles::CISCO.name { &["00:40:96", "00:50:f2"] } else { &["00:0b:86", "00:50:f2"] };
    let mut vendor_ouis: Vec<String> = chip.iter().map(|s| (*s).to_string()).collect();
    vendor_ouis.sort();
    for (i, ap) in aps.iter_mut().enumerate() {
        let near = i == 0;
        let rssi5 = if near { -(r_air.range(45, 60) as i32) } else { -(r_air.range(65, 88) as i32) };
        let ch24 = *r_air.pick(&CH24[..3]);
        let ch5 = *r_air.pick(CH5);
        for role in ["staff", "guest", "iot"] {
            let Some((ssid, sec, bands)) = ssid_of(role) else { continue };
            for &band in bands {
                let st = stations.get(&(i, ssid, band)).copied().unwrap_or(0);
                let util = ((if band == WifiBand::Ghz2_4 { 15.0 } else { 5.0 } + 1.5 * f32::from(st)).min(90.0) * 10.0).round() / 10.0;
                ap.bss.push(TruthBss {
                    bssid: bssid_for(&ap_bases[i], ssid, band),
                    ssid: Some(ssid.into()),
                    band,
                    channel: if band == WifiBand::Ghz2_4 { ch24 } else { ch5 },
                    width_mhz: if band == WifiBand::Ghz2_4 { 20 } else { 40 },
                    security: sec,
                    ciphers: vec!["ccmp".into()],
                    wps: false,
                    pmf: sec == SecurityMode::Wpa2Enterprise,
                    vendor_ouis: vendor_ouis.clone(),
                    rssi_dbm: if band == WifiBand::Ghz2_4 { rssi5 + 5 } else { rssi5 },
                    stations: Some(st),
                    utilization_pct: Some(util),
                });
            }
        }
    }
    let nf = r_air.range(3, 8);
    let foreign = foreign_bss(&mut r_air, &mut used, nf);

    // Upstream: SVI → core → firewall (NAT) → ISP → transit.
    let pubip = public_ip(&mut r);
    let isp16: String = pubip.split('.').take(2).collect::<Vec<_>>().join(".");
    let mut hops = vec![
        TruthHop { ip: "10.0.0.1".into(), responds: true, added_ms: 0.3, nat: false, role: "isp_core".into() },
        TruthHop { ip: "10.0.0.2".into(), responds: !r.bool(0.3), added_ms: 0.4, nat: true, role: "cpe".into() },
        TruthHop {
            ip: format!("{isp16}.{}.1", r.range(0, 255)),
            responds: !r.bool(0.2),
            added_ms: 2.0 + 4.0 * r.f64(),
            nat: false,
            role: "isp_access".into(),
        },
    ];
    for _ in 0..r.range(1, 3) {
        hops.push(TruthHop { ip: public_ip(&mut r), responds: !r.bool(0.2), added_ms: 1.0 + 7.0 * r.f64(), nat: false, role: "transit".into() });
    }
    for h in &mut hops {
        h.added_ms = (h.added_ms * 1000.0).round() / 1000.0;
    }
    links.push(link("fw-01", &format!("upstream:{}", hops[2].ip), "wan"));
    let upstream = TruthUpstream {
        verdict: NatVerdict::SingleNat,
        hops,
        upnp: false,
        router_wan_ip: pubip.clone(),
        public_ip: pubip,
        mapping: if r.bool(0.5) { MappingBehaviour::EndpointDependent } else { MappingBehaviour::EndpointIndependent },
        pooled: r.bool(0.2),
    };

    let observer = observer.unwrap_or_else(|| {
        // vlans_per_site >= 1 always yields a staff VLAN at site 1, so this is unreachable; keep a valid fallback.
        let mut o = profiles::blank(C::Computer);
        o.id = "observer".into();
        o
    });

    LabNetwork {
        name: format!("enterprise/{sites}x{nvl}/{seed}"),
        seed,
        kind: "enterprise".into(),
        start,
        observer,
        devices,
        subnets,
        links,
        aps,
        foreign_bss: foreign,
        upstream,
    }
}

/// BSSID of an SSID/band on an AP: consecutive last nibbles (controller style).
fn bssid_for(base: &str, ssid: &str, band: WifiBand) -> String {
    let n = match (ssid, band) {
        ("CORP", WifiBand::Ghz2_4) => 1,
        ("CORP", _) => 2,
        ("CORP-GUEST", WifiBand::Ghz2_4) => 3,
        ("CORP-GUEST", _) => 4,
        _ => 5,
    };
    with_nibble(base, n)
}

#[allow(clippy::too_many_arguments)]
fn host(
    r: &mut Rng,
    role: &str,
    site: u32,
    floors: u64,
    seq: &mut BTreeMap<&'static str, u32>,
    start: DateTime<Utc>,
    used: &mut BTreeSet<String>,
    icmp_filtered: f64,
) -> TruthDevice {
    let mut next = |k: &'static str| {
        let e = seq.entry(k).or_insert(0);
        *e += 1;
        *e
    };
    let mut d;
    match role {
        "staff" => {
            let class = *r.weighted(&[(C::Computer, 0.65), (C::Phone, 0.25), (C::Printer, 0.1)]);
            match class {
                C::Computer => {
                    d = profiles::blank(C::Computer);
                    profiles::computer(&mut d, r, Os::Windows, 0.0, start, used);
                    let dept = *r.pick(&DEPTS);
                    let laptop = !d.wired;
                    d.hostname =
                        Some(format!("{}-{dept}-{:04}", if laptop { "LAP" } else { "PC" }, next(if laptop { "LAP" } else { "PC" }) + 30 * site));
                    d.open_ports = vec![135, 139, 445];
                    if r.bool(0.3) {
                        d.open_ports.push(3389);
                    }
                    d.attributes = [("workgroup".to_string(), "CORP".to_string())].into_iter().collect();
                }
                C::Phone => {
                    d = profiles::client(r, C::Phone, 0.8, start, used);
                    d.hostname = None;
                }
                _ => {
                    d = profiles::blank(C::Printer);
                    profiles::printer(&mut d, r, start, used);
                    d.wired = true;
                    d.hostname = Some(format!("PRN-{}F-{:02}", r.range(1, floors), next("PRN")));
                }
            }
        }
        "guest" => {
            let class = *r.weighted(&[(C::Phone, 0.6), (C::Computer, 0.3), (C::Tablet, 0.1)]);
            d = profiles::client(r, class, 0.85, start, used);
            d.wired = false;
        }
        "iot" => {
            let class = *r.weighted(&[(C::Camera, 0.4), (C::IotDevice, 0.35), (C::Tv, 0.25)]);
            d = profiles::client(r, class, 0.0, start, used);
            if class == C::Tv {
                d.hostname = Some(format!("MTG-{}F-DISPLAY-{:02}", r.range(1, floors), next("MTG")));
            }
            if class == C::Camera {
                d.wired = true;
                d.hostname = Some(format!("CAM-{}F-{:02}", r.range(1, floors), next("CAM")));
            }
        }
        "servers" => {
            d = profiles::blank(C::Server);
            let n = next("SRV");
            let (kind, ports, windows): (&str, &[u16], bool) = match n % 6 {
                1 => ("DC", &[53, 88, 135, 139, 389, 445, 3389], true),
                2 => ("FS", &[135, 139, 445, 3389], true),
                3 => ("APP", &[80, 135, 443, 3389], true),
                4 => ("SQL", &[135, 445, 1433, 3389], true),
                5 => ("WEB", &[22, 80, 443], false),
                _ => ("BKP", &[22, 443, 5000, 445], false),
            };
            let v = if r.bool(0.6) { profiles::VMWARE } else { profiles::DELL };
            profiles::assign_macs(&mut d, r, used, &v, false, start);
            d.hostname = Some(format!("SRV-{kind}-{:02}", n.div_ceil(6)));
            d.open_ports = ports.to_vec();
            d.ttl = if windows { 128 } else { 64 };
            d.sleep_prob = 0.0;
            d.wired = true;
            d.announces = windows && r.bool(0.5);
            d.attributes = [("workgroup".to_string(), "CORP".to_string())].into_iter().collect();
            if !windows {
                d.http_server = Some("nginx".into());
                d.http_title = Some("Intranet".into());
            }
        }
        "voice" => {
            d = profiles::blank(C::IotDevice);
            let v = *r.weighted(&[(profiles::CISCO, 0.5), (profiles::POLY, 0.25), (profiles::YEALINK, 0.25)]);
            profiles::assign_macs(&mut d, r, used, &v, false, start);
            d.hostname = Some(if v.name == profiles::CISCO.name {
                format!("SEP{}", d.hw_mac.replace(':', "").to_uppercase())
            } else {
                format!("VOIP-{:04}", next("VOIP"))
            });
            d.open_ports = vec![80, 443, 5060];
            d.sleep_prob = 0.0;
            d.wired = true;
            d.http_title = Some("IP Phone".into());
        }
        _ => {
            d = profiles::client(r, C::IotDevice, 0.0, start, used);
            d.wired = true;
        }
    }
    if d.class != C::Server && r.bool(icmp_filtered) {
        d.icmp = false;
    }
    d
}

#[allow(clippy::too_many_arguments)]
fn attach(
    r: &mut Rng,
    d: &mut TruthDevice,
    role: &str,
    first_ap: usize,
    n_ap: usize,
    aps: &[TruthAp],
    acc_ids: &[String],
    stations: &mut BTreeMap<(usize, &'static str, WifiBand), u16>,
    links: &mut Vec<TruthLink>,
) {
    let ssid = ssid_of(role);
    match (d.wired, ssid) {
        (false, Some((name, _, bands))) => {
            let ap = first_ap + r.range(0, n_ap as u64 - 1) as usize;
            let band = if bands.len() > 1 && d.class != C::IotDevice && r.bool(0.75) { WifiBand::Ghz5 } else { WifiBand::Ghz2_4 };
            *stations.entry((ap, name, band)).or_default() += 1;
            d.attached_ap = Some(aps[ap].id.clone());
            links.push(link(&d.id, &aps[ap].id, "wifi"));
        }
        _ => {
            d.wired = true;
            d.attached_ap = None;
            let acc = &acc_ids[r.range(0, acc_ids.len() as u64 - 1) as usize];
            links.push(link(&d.id, acc, "wired"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn net() -> LabNetwork {
        enterprise(42, t0(), &EnterpriseConfig { sites: 2, vlans_per_site: 6, ..EnterpriseConfig::default() })
    }

    #[test]
    fn deterministic() {
        let cfg = EnterpriseConfig::default();
        let a = serde_json::to_string(&enterprise(1, t0(), &cfg)).unwrap();
        assert_eq!(a, serde_json::to_string(&enterprise(1, t0(), &cfg)).unwrap());
        assert_ne!(a, serde_json::to_string(&enterprise(2, t0(), &cfg)).unwrap());
    }

    #[test]
    fn vlan_subnets_do_not_overlap_and_hosts_fit() {
        let n = net();
        let cidrs: BTreeSet<&str> = n.subnets.iter().map(|s| s.cidr.as_str()).collect();
        assert_eq!(cidrs.len(), n.subnets.len());
        assert_eq!(n.subnets.len(), 1 + 2 * 6);
        let ips: BTreeSet<&str> = n.devices.iter().chain(std::iter::once(&n.observer)).map(|d| d.ip.as_str()).collect();
        assert_eq!(ips.len(), n.devices.len() + 1, "duplicate IP");
        let inside = |ip: &str, cidr: &str| {
            let (net, len) = cidr.split_once('/').unwrap();
            let len: u32 = len.parse().unwrap();
            let a = u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap());
            let b = u32::from(net.parse::<std::net::Ipv4Addr>().unwrap());
            (a ^ b) >> (32 - len) == 0
        };
        for d in &n.devices {
            let s = n.subnets.iter().find(|s| s.id == d.subnet).expect("subnet");
            assert!(inside(&d.ip, &s.cidr), "{} not in {}", d.ip, s.cidr);
        }
        // Site VLANs are disjoint from each other and from the core range.
        for (i, a) in n.subnets.iter().enumerate() {
            for b in &n.subnets[i + 1..] {
                assert!(!inside(&a.gateway_ip, &b.cidr) && !inside(&b.gateway_ip, &a.cidr), "{} overlaps {}", a.cidr, b.cidr);
            }
        }
        for s in &n.subnets {
            assert!(n.devices.iter().any(|d| d.ip == s.gateway_ip), "no gateway for {}", s.id);
        }
        let macs: Vec<&str> = n.devices.iter().flat_map(|d| d.macs.iter().map(|m| m.1.as_str())).collect();
        assert_eq!(macs.iter().collect::<BTreeSet<_>>().len(), macs.len());
    }

    #[test]
    fn guest_isolation_roles_and_observer() {
        let n = net();
        for s in &n.subnets {
            assert_eq!(s.client_isolation, s.role == "guest");
        }
        let roles: BTreeSet<&str> = n.subnets.iter().map(|s| s.role.as_str()).collect();
        for r in ROLES {
            assert!(roles.contains(r));
        }
        let obs_sub = n.subnets.iter().find(|s| s.id == n.observer.subnet).unwrap();
        assert_eq!(obs_sub.role, "staff");
        assert!(!n.observer.wired);
        let off = enterprise(3, t0(), &EnterpriseConfig { guest_isolation: false, ..EnterpriseConfig::default() });
        assert!(off.subnets.iter().all(|s| !s.client_isolation));
    }

    #[test]
    fn ad_style_names_and_many_bssids() {
        let n = net();
        let names: Vec<&str> = n.devices.iter().filter_map(|d| d.hostname.as_deref()).collect();
        let re_like = |p: &str, digits: usize| {
            names.iter().any(|x| x.starts_with(p) && x.rsplit('-').next().is_some_and(|t| t.len() == digits && t.chars().all(|c| c.is_ascii_digit())))
        };
        assert!(re_like("PC-", 4) || re_like("LAP-", 4));
        assert!(re_like("SRV-", 2));
        assert!(names.iter().any(|x| x.starts_with("SRV-FS-")));
        assert!(names.iter().any(|x| x.starts_with("AP-")));
        let infra = n.devices.iter().filter(|d| matches!(d.class, C::Router | C::AccessPoint)).count();
        assert!(infra >= 6);
        assert!(n.aps.len() >= 4 && n.aps.iter().all(|a| a.bss.len() == 5));
        // Stations are consistent with Wi-Fi attachment.
        for ap in &n.aps {
            let attached = n.devices.iter().chain(std::iter::once(&n.observer)).filter(|d| d.attached_ap.as_deref() == Some(ap.id.as_str())).count();
            let st: usize = ap.bss.iter().map(|b| usize::from(b.stations.unwrap_or(0))).sum();
            assert_eq!(st, attached);
        }
    }

    #[test]
    fn icmp_filter_share_applies() {
        let all = enterprise(9, t0(), &EnterpriseConfig { icmp_filtered_share: 1.0, ..EnterpriseConfig::default() });
        let hosts: Vec<&TruthDevice> = all.devices.iter().filter(|d| d.id.contains("-h") && d.class != C::Server).collect();
        assert!(!hosts.is_empty() && hosts.iter().all(|d| !d.icmp));
    }
}
