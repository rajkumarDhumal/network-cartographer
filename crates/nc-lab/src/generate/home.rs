//! Home network generator: ISP path (optional CGNAT / CPE double NAT) → router/AP (optional mesh) → 3–40
//! clients with class profiles. Calibrated against the Phase 0 home network (doc/research/phase0_results.md).
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{DeviceClass as C, MappingBehaviour, SecurityMode, WifiBand};

use super::profiles::{self, Vendor};
use super::{HomeConfig, NatScenario, public_ip};
use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthAp, TruthBss, TruthDevice, TruthHop, TruthLink, TruthSubnet, TruthUpstream};

struct RouterKind {
    v: Vendor,
    weight: f64,
    title: &'static str,
    server: Option<&'static str>,
    ssid: &'static str,
    model: &'static str,
}

const ROUTERS: &[RouterKind] = &[
    RouterKind { v: profiles::TPLINK, weight: 0.3, title: "TP-Link Archer C6", server: None, ssid: "TP-Link_", model: "Archer C6" },
    RouterKind {
        v: Vendor { name: "zte corporation", ouis: &["34:4b:50", "c8:64:c7"] },
        weight: 0.2,
        title: "F670L",
        server: Some("Boa/0.93.15"),
        ssid: "JioFiber-",
        model: "F670L",
    },
    RouterKind {
        v: Vendor { name: "HUAWEI TECHNOLOGIES CO.,LTD", ouis: &["48:46:fb", "00:e0:fc"] },
        weight: 0.15,
        title: "HG8245H",
        server: Some("Mini web server 1.0"),
        ssid: "Airtel_",
        model: "HG8245H",
    },
    RouterKind {
        v: Vendor { name: "NETGEAR", ouis: &["a0:40:a0", "9c:3d:cf"] },
        weight: 0.1,
        title: "NETGEAR Router R6700",
        server: Some("uhttpd"),
        ssid: "NETGEAR",
        model: "R6700",
    },
    RouterKind {
        v: Vendor { name: "ASUSTek COMPUTER INC.", ouis: &["04:d9:f5", "2c:fd:a1"] },
        weight: 0.1,
        title: "ASUS Login",
        server: Some("httpd/2.0"),
        ssid: "ASUS_",
        model: "RT-AX55",
    },
    RouterKind {
        v: Vendor { name: "D-Link International", ouis: &["1c:7e:e5", "c4:a8:1d"] },
        weight: 0.1,
        title: "D-LINK",
        server: Some("lighttpd/1.4.35"),
        ssid: "D-Link_",
        model: "DIR-825",
    },
    RouterKind {
        v: Vendor { name: "AVM GmbH", ouis: &["3c:a6:2f", "c8:0e:14"] },
        weight: 0.05,
        title: "FRITZ!Box",
        server: None,
        ssid: "FRITZ!Box 7590 ",
        model: "FRITZ!Box 7590",
    },
];

/// Vendor-specific IE OUIs by Wi-Fi chipset (Broadcom, MediaTek, Qualcomm, Realtek) + Microsoft WMM/WPS.
pub(crate) const CHIPSETS: &[&[&str]] = &[&["00:10:18", "00:50:f2"], &["00:0c:e7", "00:50:f2"], &["00:03:7f", "00:50:f2"], &["00:e0:4c", "00:50:f2"]];

pub(crate) const CH24: &[u32] = &[1, 6, 11, 1, 6, 11, 3, 9];
pub(crate) const CH5: &[u32] = &[36, 40, 44, 48, 149, 153, 157, 161, 165];

/// Replace the low nibble of the last MAC byte.
pub(crate) fn with_nibble(mac: &str, n: u8) -> String {
    let (head, last) = mac.split_at(mac.len() - 2);
    let b = u8::from_str_radix(last, 16).unwrap_or(0);
    format!("{head}{:02x}", (b & 0xF0) | (n & 0x0F))
}

/// A base MAC whose nibble variants 0..count are all unused; reserves them.
pub(crate) fn mac_family(rng: &mut Rng, used: &mut BTreeSet<String>, oui: &str, count: u8) -> String {
    loop {
        let base = with_nibble(&rng.mac_with_oui(oui), 0);
        let fam: Vec<String> = (0..count).map(|i| with_nibble(&base, i)).collect();
        if fam.iter().all(|m| !used.contains(m)) {
            used.extend(fam);
            return base;
        }
    }
}

fn ms(r: &mut Rng, lo: f64, hi: f64) -> f64 {
    ((lo + (hi - lo) * r.f64()) * 1000.0).round() / 1000.0
}

fn hop(ip: String, responds: bool, added_ms: f64, nat: bool, role: &str) -> TruthHop {
    TruthHop { ip, responds, added_ms, nat, role: role.into() }
}

/// ISP path beyond the home gateway for a scenario.
pub(crate) fn build_upstream(r: &mut Rng, s: NatScenario, cpe_prefix: &str) -> TruthUpstream {
    let pubip = public_ip(r);
    let o: Vec<&str> = pubip.split('.').collect();
    let isp16 = format!("{}.{}", o[0], o[1]);
    let mut hops = vec![];
    let mut router_wan = pubip.clone();
    let p_anon = 0.2;
    match s {
        NatScenario::NoNat | NatScenario::SingleNat => {}
        NatScenario::HomeDoubleNat => {
            hops.push(hop(format!("{cpe_prefix}.1"), !r.bool(0.05), ms(r, 0.5, 1.5), true, "cpe"));
            router_wan = format!("{cpe_prefix}.{}", r.range(2, 254));
        }
        NatScenario::CgnatRfc1918 | NatScenario::CgnatBenchmark => {
            let (a, b) = (r.range(16, 250), r.range(0, 255));
            router_wan = format!("10.{a}.{b}.{}", r.range(2, 254));
            hops.push(hop(format!("10.{a}.{b}.1"), !r.bool(p_anon), ms(r, 3.0, 10.0), false, "isp_access"));
            hops.push(hop(
                format!("10.{}.{}.{}", r.range(16, 250), r.range(0, 255), r.range(1, 254)),
                !r.bool(p_anon),
                ms(r, 0.5, 2.0),
                false,
                "isp_core",
            ));
            if s == NatScenario::CgnatBenchmark {
                // Real shape: 10.x, 10.y, anonymous, 198.18/15, public.
                hops.push(hop(
                    format!("10.{}.{}.{}", r.range(16, 250), r.range(0, 255), r.range(1, 254)),
                    !r.bool(0.7),
                    ms(r, 0.5, 2.0),
                    true,
                    "cgnat",
                ));
                hops.push(hop(
                    format!("198.{}.{}.{}", r.range(18, 19), r.range(0, 255), r.range(1, 254)),
                    !r.bool(p_anon),
                    ms(r, 0.5, 2.0),
                    false,
                    "isp_core",
                ));
            } else {
                hops.push(hop(
                    format!("10.{}.{}.{}", r.range(16, 250), r.range(0, 255), r.range(1, 254)),
                    !r.bool(p_anon),
                    ms(r, 0.5, 2.0),
                    true,
                    "cgnat",
                ));
            }
        }
        NatScenario::Cgnat100 => {
            let (a, b) = (r.range(64, 127), r.range(0, 255));
            router_wan = format!("100.{a}.{b}.{}", r.range(2, 254));
            hops.push(hop(format!("100.{a}.{b}.1"), !r.bool(p_anon), ms(r, 3.0, 10.0), false, "isp_access"));
            hops.push(hop(
                format!("100.{}.{}.{}", r.range(64, 127), r.range(0, 255), r.range(1, 254)),
                !r.bool(p_anon),
                ms(r, 0.5, 2.0),
                true,
                "cgnat",
            ));
        }
    }
    let cgnat = s.verdict() == nc_model::NatVerdict::Cgnat;
    if cgnat {
        hops.push(hop(format!("{isp16}.{}.{}", r.range(0, 255), r.range(1, 254)), !r.bool(p_anon), ms(r, 0.5, 3.0), false, "isp_core"));
    } else {
        hops.push(hop(format!("{isp16}.{}.1", r.range(0, 255)), !r.bool(p_anon), ms(r, 3.0, 10.0), false, "isp_access"));
        if r.bool(0.6) {
            hops.push(hop(format!("{isp16}.{}.{}", r.range(0, 255), r.range(1, 254)), !r.bool(p_anon), ms(r, 0.5, 3.0), false, "isp_core"));
        }
    }
    for _ in 0..r.range(1, 3) {
        let ip = public_ip(r);
        hops.push(hop(ip, !r.bool(p_anon), ms(r, 1.0, 8.0), false, "transit"));
    }
    let (mapping, pooled) = if cgnat {
        (if r.bool(0.7) { MappingBehaviour::EndpointDependent } else { MappingBehaviour::EndpointIndependent }, r.bool(0.3))
    } else if s == NatScenario::NoNat {
        (MappingBehaviour::EndpointIndependent, false)
    } else {
        (if r.bool(0.85) { MappingBehaviour::EndpointIndependent } else { MappingBehaviour::EndpointDependent }, false)
    };
    let upnp = matches!(s, NatScenario::SingleNat | NatScenario::HomeDoubleNat) && r.bool(0.3);
    TruthUpstream { verdict: s.verdict(), hops, upnp, router_wan_ip: router_wan, public_ip: pubip, mapping, pooled }
}

#[allow(clippy::too_many_arguments)]
fn bss(
    bssid: String,
    ssid: Option<String>,
    band: WifiBand,
    channel: u32,
    width_mhz: u16,
    sec: &(SecurityMode, Vec<String>, bool, bool),
    ouis: &[&str],
    rssi_dbm: i32,
    stations: Option<u16>,
    utilization_pct: Option<f32>,
) -> TruthBss {
    let mut vendor_ouis: Vec<String> = ouis.iter().map(|s| (*s).to_string()).collect();
    vendor_ouis.sort();
    vendor_ouis.dedup();
    TruthBss {
        bssid,
        ssid,
        band,
        channel,
        width_mhz,
        security: sec.0,
        ciphers: sec.1.clone(),
        wps: sec.2,
        pmf: sec.3,
        vendor_ouis,
        rssi_dbm,
        stations,
        utilization_pct,
    }
}

fn util(r: &mut Rng, band: WifiBand, stations: u16) -> f32 {
    let base = if band == WifiBand::Ghz2_4 { r.range(8, 40) as f32 + 2.0 * f32::from(stations) } else { r.range(2, 15) as f32 + f32::from(stations) };
    (base.min(95.0) * 10.0).round() / 10.0
}

/// Neighbours' BSSes heard on air: ISP-style SSIDs, many still offering TKIP (8 of 13 on the real network), some hidden.
pub(crate) fn foreign_bss(r: &mut Rng, used: &mut BTreeSet<String>, count: u64) -> Vec<TruthBss> {
    let prefixes = [
        "JioFiber-",
        "Airtel_",
        "TP-Link_",
        "NETGEAR",
        "ACT_",
        "D-Link_",
        "Redmi Note 12",
        "DIRECT-",
        "Galaxy A54 ",
        "HomeNet_",
        "Excitel_",
        "ASUS_",
    ];
    let ouis = ["50:c7:bf", "34:4b:50", "48:46:fb", "a0:40:a0", "1c:7e:e5", "04:d9:f5"];
    let mut out = vec![];
    for _ in 0..count {
        let band = if r.bool(0.55) { WifiBand::Ghz2_4 } else { WifiBand::Ghz5 };
        let hotspot = r.bool(0.1);
        let oui = *r.pick(&ouis);
        let bssid = profiles::unique_mac(r, used, if hotspot { None } else { Some(oui) });
        let ssid = if r.bool(0.1) { None } else { Some(format!("{}{}", r.pick(&prefixes), profiles::alnum(r, 4))) };
        let security = *r.weighted(&[
            (SecurityMode::Wpa2Personal, 0.7),
            (SecurityMode::Wpa3Transition, 0.1),
            (SecurityMode::Open, 0.06),
            (SecurityMode::Wpa, 0.04),
            (SecurityMode::Wep, 0.02),
            (SecurityMode::Wpa2Enterprise, 0.03),
            (SecurityMode::Owe, 0.05),
        ]);
        let ciphers: Vec<String> = match security {
            SecurityMode::Open | SecurityMode::Wep => vec![],
            SecurityMode::Wpa => vec!["tkip".into()],
            SecurityMode::Wpa2Personal if r.bool(0.6) => vec!["tkip".into(), "ccmp".into()],
            _ => vec!["ccmp".into()],
        };
        let pmf = matches!(security, SecurityMode::Wpa3Transition | SecurityMode::Owe) || r.bool(0.05);
        let wps = matches!(security, SecurityMode::Wpa2Personal | SecurityMode::Wpa) && r.bool(0.4);
        let (channel, width) = if band == WifiBand::Ghz2_4 { (*r.pick(CH24), if r.bool(0.7) { 20 } else { 40 }) } else { (*r.pick(CH5), 80) };
        let rssi = if band == WifiBand::Ghz2_4 { -(r.range(55, 92) as i32) } else { -(r.range(62, 92) as i32) };
        let stations = r.bool(0.6).then(|| r.range(0, 12) as u16);
        let utilization = stations.map(|s| util(r, band, s));
        let chip = *r.pick(CHIPSETS);
        out.push(bss(bssid, ssid, band, channel, width, &(security, ciphers, wps, pmf), chip, rssi, stations, utilization));
    }
    out
}

fn prior_without_infra() -> Vec<(C, f64)> {
    nc_engine::fingerprint::PRIOR.iter().copied().filter(|(c, _)| !matches!(c, C::Router | C::AccessPoint)).collect()
}

pub fn home(seed: u64, start: DateTime<Utc>, cfg: &HomeConfig) -> LabNetwork {
    let root = Rng::new(seed);
    let mut r_net = root.fork(1);
    let mut r_dev = root.fork(2);
    let mut r_up = root.fork(3);
    let mut r_air = root.fork(4);
    let mut used: BTreeSet<String> = BTreeSet::new();

    // --- Scenario and addressing -------------------------------------------------------------------------
    let scenario = cfg.scenario.unwrap_or_else(|| NatScenario::draw(&mut r_net, cfg.nat));
    let lan_prefix = if scenario == NatScenario::NoNat {
        let p = public_ip(&mut r_net);
        p.rsplit_once('.').map(|(a, _)| a.to_string()).unwrap_or_default()
    } else if r_net.bool(0.75) {
        format!("192.168.{}", r_net.pick(&[0u8, 1, 1, 1, 0, 2, 10, 29, 31, 100, 178]))
    } else {
        "10.0.0".to_string()
    };
    let cpe_prefix = loop {
        let c = format!("192.168.{}", r_net.pick(&[0u8, 1, 8, 100]));
        if c != lan_prefix {
            break c;
        }
    };
    let gw_last: u64 = if r_net.bool(0.9) { 1 } else { 254 };
    let gw_ip = format!("{lan_prefix}.{gw_last}");
    let subnet = TruthSubnet {
        id: "lan".into(),
        cidr: format!("{lan_prefix}.0/24"),
        gateway_ip: gw_ip.clone(),
        vlan: None,
        role: "home".into(),
        client_isolation: cfg.isolation,
    };
    let mut upstream = build_upstream(&mut r_up, scenario, &cpe_prefix);

    // DHCP pool: random distinct addresses (pool start varies by router).
    let pool_start = *r_net.pick(&[2u64, 2, 10, 100]);
    let mut pool: Vec<u64> = (pool_start..=253).filter(|x| *x != gw_last).collect();
    r_net.shuffle(&mut pool);
    let mut next_ip = {
        let mut i = 0usize;
        let prefix = lan_prefix.clone();
        move || {
            let ip = format!("{prefix}.{}", pool[i % pool.len()]);
            i += 1;
            ip
        }
    };

    // --- Gateway (router-integrated AP) --------------------------------------------------------------------
    let weights: Vec<(usize, f64)> = ROUTERS.iter().enumerate().map(|(i, k)| (i, k.weight)).collect();
    let rk = &ROUTERS[*r_net.weighted(&weights)];
    let oui = *r_net.pick(rk.v.ouis);
    let base = mac_family(&mut r_net, &mut used, oui, 3);
    let mut gw = profiles::blank(C::Router);
    gw.id = "d000".into();
    gw.vendor = Some(rk.v.name.into());
    gw.hw_mac = with_nibble(&base, 0);
    gw.macs = vec![(start, gw.hw_mac.clone())];
    gw.ip = gw_ip.clone();
    gw.subnet = "lan".into();
    gw.open_ports = vec![53, 80];
    for (p, q) in [(443u16, 0.6), (21, 0.15), (23, 0.1)] {
        if r_net.bool(q) {
            gw.open_ports.push(p);
        }
    }
    if upstream.upnp {
        gw.open_ports.push(1900);
        gw.announces = true;
        gw.services = vec!["urn:schemas-upnp-org:device:InternetGatewayDevice:1".into()];
        gw.attributes =
            [("friendly_name", rk.model), ("manufacturer", rk.v.name), ("model", rk.model), ("server", "Linux/3.10 UPnP/1.0 miniupnpd/2.1")]
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
    }
    if rk.v.name == "AVM GmbH" {
        gw.open_ports.push(49000);
    }
    gw.ttl = 64;
    gw.icmp = true;
    gw.sleep_prob = 0.0;
    gw.http_title = Some(rk.title.into());
    gw.http_server = rk.server.map(str::to_string);
    gw.wired = true;
    profiles::finish(&mut gw);

    let ssid = format!("{}{}", rk.ssid, profiles::alnum(&mut r_air, 4));
    let chip = *r_air.pick(CHIPSETS);
    let security = if r_air.bool(0.8) { SecurityMode::Wpa2Personal } else { SecurityMode::Wpa3Transition };
    let ciphers: Vec<String> =
        if security == SecurityMode::Wpa2Personal && r_air.bool(0.35) { vec!["tkip".into(), "ccmp".into()] } else { vec!["ccmp".into()] };
    let wps = r_air.bool(0.5);
    let pmf = security == SecurityMode::Wpa3Transition || r_air.bool(0.1);
    let sec = (security, ciphers, wps, pmf);
    let ch24 = *r_air.pick(CH24);
    let w24: u16 = if r_air.bool(0.7) { 20 } else { 40 };
    let ch5 = *r_air.pick(CH5);
    let w5: u16 = if ch5 == 165 { 20 } else { 80 };

    // AP list: (ap id, device id, bssid base).
    let mut ap_hosts: Vec<(String, String, String)> = vec![("ap0".into(), gw.id.clone(), base.clone())];
    let mut devices: Vec<TruthDevice> = vec![gw];
    let mut links: Vec<TruthLink> = vec![TruthLink { a: "ap0".into(), b: "d000".into(), kind: "wired".into() }];
    let link = |a: &str, b: &str, kind: &str| TruthLink { a: a.into(), b: b.into(), kind: kind.into() };

    for i in 1..=cfg.mesh_nodes {
        let mbase = mac_family(&mut r_net, &mut used, oui, 3);
        let mut m = profiles::blank(C::AccessPoint);
        m.id = format!("d{:03}", devices.len());
        m.vendor = Some(rk.v.name.into());
        m.hw_mac = with_nibble(&mbase, 0);
        m.macs = vec![(start, m.hw_mac.clone())];
        m.ip = next_ip();
        m.subnet = "lan".into();
        m.open_ports = vec![80, 443];
        if r_net.bool(0.5) {
            m.open_ports.push(53);
        }
        m.sleep_prob = 0.0;
        m.http_title = Some(rk.title.into());
        m.http_server = rk.server.map(str::to_string);
        m.wired = r_net.bool(0.4);
        profiles::finish(&mut m);
        let ap_id = format!("ap{i}");
        links.push(link(&ap_id, &m.id, "wired"));
        links.push(link(&m.id, "d000", if m.wired { "backhaul_wired" } else { "backhaul_wifi" }));
        ap_hosts.push((ap_id, m.id.clone(), mbase));
        devices.push(m);
    }

    // --- Clients -------------------------------------------------------------------------------------------
    let (lo, hi) = (cfg.devices.0.min(cfg.devices.1), cfg.devices.0.max(cfg.devices.1));
    let cap = 250u32.saturating_sub(pool_start as u32).saturating_sub(cfg.mesh_nodes + 2).max(1);
    let n = (r_dev.range(u64::from(lo), u64::from(hi)) as u32).min(cap);
    let prior = prior_without_infra();
    // stations per (ap index, band index 0 = 2.4, 1 = 5)
    let mut stations: BTreeMap<(usize, usize), u16> = BTreeMap::new();
    let pick_ap = |r: &mut Rng| -> usize { if ap_hosts.len() == 1 || r.bool(0.5) { 0 } else { r.range(1, ap_hosts.len() as u64 - 1) as usize } };
    for _ in 0..n {
        let class = *r_dev.weighted(&prior);
        let mut d = profiles::client(&mut r_dev, class, cfg.randomized_mac_share, start, &mut used);
        if r_dev.bool(0.2) {
            profiles::strip_features(&mut d);
        }
        profiles::finish(&mut d);
        d.id = format!("d{:03}", devices.len());
        d.ip = next_ip();
        d.subnet = "lan".into();
        if d.wired {
            links.push(link(&d.id, "d000", "wired"));
        } else {
            let ap = pick_ap(&mut r_dev);
            let p5 = if matches!(d.class, C::IotDevice | C::Printer | C::Camera) { 0.15 } else { 0.65 };
            let band = usize::from(r_dev.bool(p5));
            *stations.entry((ap, band)).or_default() += 1;
            d.attached_ap = Some(ap_hosts[ap].0.clone());
            links.push(link(&d.id, &ap_hosts[ap].0, "wifi"));
        }
        devices.push(d);
    }

    // --- Observer: Windows laptop on Wi-Fi, attached to the router's AP ------------------------------------
    let mut obs = profiles::blank(C::Computer);
    profiles::computer(&mut obs, &mut r_dev, profiles::Os::Windows, 0.0, start, &mut used);
    obs.id = "observer".into();
    obs.wired = false;
    obs.ip = next_ip();
    obs.subnet = "lan".into();
    obs.hostname = Some(format!("LAPTOP-{}", profiles::alnum(&mut r_dev, 7)));
    obs.announces = false;
    let obs_band = usize::from(r_dev.bool(0.85));
    *stations.entry((0, obs_band)).or_default() += 1;
    obs.attached_ap = Some("ap0".into());
    obs.attributes = [("connected_bssid".to_string(), with_nibble(&base, 1 + obs_band as u8))].into_iter().collect();
    links.push(link("observer", "ap0", "wifi"));
    if scenario == NatScenario::NoNat {
        upstream.public_ip = obs.ip.clone();
    }

    // --- Radios ---------------------------------------------------------------------------------------------
    let mut aps = vec![];
    for (i, (ap_id, _, b)) in ap_hosts.iter().enumerate() {
        let near = i == 0;
        let rssi5 = if near { -(r_air.range(40, 62) as i32) } else { -(r_air.range(58, 78) as i32) };
        let rssi24 = rssi5 + r_air.range(3, 8) as i32;
        let s24 = stations.get(&(i, 0)).copied().unwrap_or(0);
        let s5 = stations.get(&(i, 1)).copied().unwrap_or(0);
        let u24 = util(&mut r_air, WifiBand::Ghz2_4, s24);
        let u5 = util(&mut r_air, WifiBand::Ghz5, s5);
        let ch24_i = if near { ch24 } else { *r_air.pick(CH24) };
        let ch5_i = if near { ch5 } else { *r_air.pick(CH5) };
        aps.push(TruthAp {
            id: ap_id.clone(),
            vendor: rk.v.name.into(),
            role: if near { "router".into() } else { "mesh_node".into() },
            bss: vec![
                bss(with_nibble(b, 1), Some(ssid.clone()), WifiBand::Ghz2_4, ch24_i, w24, &sec, chip, rssi24, Some(s24), Some(u24)),
                bss(
                    with_nibble(b, 2),
                    Some(ssid.clone()),
                    WifiBand::Ghz5,
                    ch5_i,
                    if ch5_i == 165 { 20 } else { w5.max(80) },
                    &sec,
                    chip,
                    rssi5,
                    Some(s5),
                    Some(u5),
                ),
            ],
        });
    }
    let nf = r_air.range(5, 15);
    let foreign = foreign_bss(&mut r_air, &mut used, nf);

    // --- WAN links ------------------------------------------------------------------------------------------
    let mut prev = "d000".to_string();
    for h in &upstream.hops {
        let id = format!("upstream:{}", h.ip);
        links.push(link(&prev, &id, "wan"));
        prev = id;
    }

    LabNetwork {
        name: format!("home/{}/{seed}", scenario.as_str()),
        seed,
        kind: "home".into(),
        start,
        observer: obs,
        devices,
        subnets: vec![subnet],
        links,
        aps,
        foreign_bss: foreign,
        upstream,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use nc_model::{AddrClass, NatVerdict, classify_ipv4};

    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn class_of(ip: &str) -> AddrClass {
        classify_ipv4(ip.parse::<Ipv4Addr>().unwrap())
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        let cfg = HomeConfig { mesh_nodes: 1, ..HomeConfig::default() };
        let a = serde_json::to_string(&home(7, t0(), &cfg)).unwrap();
        let b = serde_json::to_string(&home(7, t0(), &cfg)).unwrap();
        let c = serde_json::to_string(&home(8, t0(), &cfg)).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn invariants_hold_over_many_seeds() {
        for seed in 0..60 {
            let cfg = HomeConfig { mesh_nodes: (seed % 3) as u32, ..HomeConfig::default() };
            let net = home(seed, t0(), &cfg);
            let lan = &net.subnets[0];
            // Gateway present, at the subnet's gateway address.
            let gw = net.devices.iter().find(|d| d.ip == lan.gateway_ip).expect("gateway");
            assert_eq!(gw.class, C::Router);
            // Unique IPs and MACs (observer included).
            let all: Vec<&TruthDevice> = net.devices.iter().chain(std::iter::once(&net.observer)).collect();
            let ips: BTreeSet<&str> = all.iter().map(|d| d.ip.as_str()).collect();
            assert_eq!(ips.len(), all.len(), "seed {seed}: duplicate IP");
            let prefix = lan.cidr.trim_end_matches("0/24");
            assert!(all.iter().all(|d| d.ip.starts_with(prefix)));
            let macs: Vec<&str> = all.iter().flat_map(|d| d.macs.iter().map(|m| m.1.as_str())).collect();
            assert_eq!(macs.iter().collect::<BTreeSet<_>>().len(), macs.len(), "seed {seed}: duplicate MAC");
            // Client count range.
            let clients = net.devices.iter().filter(|d| !matches!(d.class, C::Router | C::AccessPoint)).count();
            assert!((3..=40).contains(&clients));
            // BSS Load stations ≥ Wi-Fi-attached devices, per AP.
            for ap in &net.aps {
                let attached = all.iter().filter(|d| d.attached_ap.as_deref() == Some(ap.id.as_str())).count();
                let st: u32 = ap.bss.iter().map(|b| u32::from(b.stations.unwrap_or(0))).sum();
                assert!(st as usize >= attached, "seed {seed}: {st} < {attached}");
                // Two radios of one AP: BSSIDs differ only in the last nibble.
                assert_eq!(ap.bss[0].bssid[..16], ap.bss[1].bssid[..16]);
            }
            assert!((5..=15).contains(&net.foreign_bss.len()));
            // Observer's connected BSSID exists.
            let cb = net.observer.attributes.get("connected_bssid").unwrap();
            assert!(net.aps.iter().any(|a| a.bss.iter().any(|b| &b.bssid == cb)));
            // NAT consistency.
            let up = &net.upstream;
            assert_eq!(class_of(&up.public_ip), AddrClass::Public);
            match up.verdict {
                NatVerdict::SingleNat => assert_eq!(up.router_wan_ip, up.public_ip),
                NatVerdict::DoubleNat => {
                    assert_eq!(class_of(&up.router_wan_ip), AddrClass::Private);
                    assert_eq!(class_of(&up.hops[0].ip), AddrClass::Private);
                    assert!((0.5..=1.5).contains(&up.hops[0].added_ms));
                }
                NatVerdict::Cgnat => {
                    assert!(!up.upnp);
                    assert!(matches!(class_of(&up.router_wan_ip), AddrClass::Private | AddrClass::Cgnat));
                    assert!(up.hops.iter().any(|h| h.nat && h.role == "cgnat"));
                }
                _ => {}
            }
            let scen = NatScenario::from_network_name(&net.name).unwrap();
            assert_eq!(scen.verdict(), up.verdict);
            if scen == NatScenario::Cgnat100 {
                assert!(up.hops.iter().any(|h| class_of(&h.ip) == AddrClass::Cgnat));
            }
            if scen == NatScenario::CgnatBenchmark {
                assert!(up.hops.iter().any(|h| class_of(&h.ip) == AddrClass::Benchmark));
            }
        }
    }

    #[test]
    fn requested_scenarios_are_honoured() {
        for v in [NatVerdict::SingleNat, NatVerdict::DoubleNat, NatVerdict::Cgnat, NatVerdict::NoNat] {
            let net = home(3, t0(), &HomeConfig { nat: Some(v), ..HomeConfig::default() });
            assert_eq!(net.upstream.verdict, v);
        }
        let net = home(3, t0(), &HomeConfig { scenario: Some(NatScenario::Cgnat100), ..HomeConfig::default() });
        assert_eq!(class_of(&net.upstream.router_wan_ip), AddrClass::Cgnat);
        let nn = home(4, t0(), &HomeConfig { nat: Some(NatVerdict::NoNat), ..HomeConfig::default() });
        assert_eq!(nn.upstream.public_ip, nn.observer.ip);
    }

    #[test]
    fn base_rates_roughly_match() {
        let mut counts: BTreeMap<NatScenario, u32> = BTreeMap::new();
        let mut r = Rng::new(11);
        for _ in 0..4000 {
            *counts.entry(NatScenario::draw(&mut r, None)).or_default() += 1;
        }
        for (s, p) in NatScenario::BASE_RATES {
            let f = f64::from(counts[&s]) / 4000.0;
            assert!((f - p).abs() < 0.03, "{s:?}: {f} vs {p}");
        }
    }

    #[test]
    fn hard_cases_and_randomized_macs_present() {
        let mut featureless = 0;
        let mut total = 0;
        let mut randomized_phones = 0;
        let mut phones = 0;
        for seed in 0..40 {
            let net = home(seed, t0(), &HomeConfig::default());
            for d in net.devices.iter().filter(|d| !matches!(d.class, C::Router | C::AccessPoint)) {
                total += 1;
                if d.open_ports.is_empty() && d.services.is_empty() && d.hostname.is_none() {
                    featureless += 1;
                }
                if d.class == C::Phone {
                    phones += 1;
                    if d.macs[0].1 != d.hw_mac {
                        randomized_phones += 1;
                        assert!(d.vendor.is_none());
                    }
                }
            }
        }
        let share = f64::from(featureless) / f64::from(total);
        assert!(share > 0.2 && share < 0.6, "featureless share {share}");
        let rs = f64::from(randomized_phones) / f64::from(phones);
        assert!((rs - 0.7).abs() < 0.12, "randomized phone share {rs}");
    }

    #[test]
    fn isolation_flag_sets_subnet() {
        let net = home(5, t0(), &HomeConfig { isolation: true, ..HomeConfig::default() });
        assert!(net.subnets[0].client_isolation);
    }
}
