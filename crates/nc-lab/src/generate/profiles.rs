//! Device class profiles shared by the home and enterprise generators: vendor/OUI, ports, services, names,
//! TTL, ICMP policy, sleep and announce probabilities. Calibrated against the Phase 0 home network (few devices
//! announce, most phones use randomized MACs and answer only ARP/ICMP) and vendor documentation.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use nc_model::DeviceClass as C;

use crate::rng::Rng;
use crate::truth::TruthDevice;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Vendor {
    pub name: &'static str,
    pub ouis: &'static [&'static str],
}

macro_rules! vendor {
    ($id:ident, $name:expr, [$($o:expr),+]) => {
        pub(crate) const $id: Vendor = Vendor { name: $name, ouis: &[$($o),+] };
    };
}

vendor!(APPLE, "Apple, Inc.", ["f0:18:98", "a4:83:e7", "3c:22:fb", "88:66:5a"]);
vendor!(SAMSUNG, "Samsung Electronics Co.,Ltd", ["8c:79:f5", "b4:79:a7", "5c:49:7d"]);
vendor!(XIAOMI, "Xiaomi Communications Co Ltd", ["64:09:80", "28:6c:07", "50:8f:4c"]);
vendor!(GOOGLE, "Google, Inc.", ["f4:f5:d8", "54:60:09", "3c:28:6d"]);
vendor!(AMAZON, "Amazon Technologies Inc.", ["f0:27:2d", "44:65:0d", "74:c2:46"]);
vendor!(INTEL, "Intel Corporate", ["8c:8d:28", "a4:c3:f0", "3c:a9:f4"]);
vendor!(REALTEK, "Realtek Semiconductor Corp.", ["00:e0:4c", "52:54:ab"]);
vendor!(DELL, "Dell Inc.", ["f8:b1:56", "f8:bc:12", "b0:83:fe"]);
vendor!(LENOVO, "LCFC(HeFei) Electronics Technology co., ltd", ["54:ee:75", "8c:16:45"]);
vendor!(HP, "HP Inc.", ["3c:52:82", "a0:d3:c1", "64:51:06"]);
vendor!(EPSON, "Seiko Epson Corporation", ["64:eb:8c", "38:1a:52"]);
vendor!(CANON, "Canon Inc.", ["00:1e:8f", "f4:81:39"]);
vendor!(BROTHER, "Brother industries, LTD.", ["00:80:77", "30:05:5c"]);
vendor!(LG, "LG Electronics (Mobile Communications)", ["a8:23:fe", "64:95:6c"]);
vendor!(SONY, "Sony Corporation", ["fc:f1:52", "04:5d:4b"]);
vendor!(TCL, "TCL King Electrical Appliances(Huizhou)Co.,Ltd", ["14:c9:13", "d8:47:8f"]);
vendor!(ROKU, "Roku, Inc", ["b0:a7:37", "d8:31:34"]);
vendor!(SONOS, "Sonos, Inc.", ["48:a6:b8", "94:9f:3e"]);
vendor!(HIKVISION, "Hangzhou Hikvision Digital Technology Co.,Ltd.", ["c0:56:e3", "44:19:b6"]);
vendor!(DAHUA, "Zhejiang Dahua Technology Co., Ltd.", ["3c:ef:8c", "e0:50:8b"]);
vendor!(TPLINK, "TP-LINK TECHNOLOGIES CO.,LTD.", ["50:c7:bf", "60:32:b1", "54:af:97"]);
vendor!(ESPRESSIF, "Espressif Inc.", ["24:0a:c4", "84:f3:eb", "cc:50:e3", "a4:cf:12"]);
vendor!(TUYA, "Tuya Smart Inc.", ["68:57:2d", "d8:1f:12", "10:5a:17"]);
vendor!(SIGNIFY, "Signify Netherlands B.V.", ["ec:b5:fa", "00:17:88"]);
vendor!(SYNOLOGY, "Synology Incorporated", ["00:11:32"]);
vendor!(QNAP, "QNAP Systems, Inc.", ["24:5e:be"]);
vendor!(SONY_IE, "Sony Interactive Entertainment Inc.", ["70:9e:29", "00:d9:d1"]);
vendor!(MICROSOFT, "Microsoft Corporation", ["7c:ed:8d", "c8:3f:26"]);
vendor!(NINTENDO, "Nintendo Co.,Ltd", ["98:41:5c", "7c:bb:8a"]);
vendor!(RPI, "Raspberry Pi Trading Ltd", ["b8:27:eb", "dc:a6:32", "e4:5f:01"]);
vendor!(CISCO, "Cisco Systems, Inc", ["00:1b:54", "58:97:bd", "a4:6c:2a"]);
vendor!(ARUBA, "Aruba, a Hewlett Packard Enterprise Company", ["20:4c:03", "94:b4:0f"]);
vendor!(POLY, "Polycom", ["00:04:f2", "64:16:7f"]);
vendor!(YEALINK, "Yealink(Xiamen) Network Technology Co.,Ltd.", ["80:5e:c0", "24:9a:d8"]);
vendor!(VMWARE, "VMware, Inc.", ["00:50:56"]);

/// Empty device of a class; the caller fills id/ip/subnet/attachment.
pub(crate) fn blank(class: C) -> TruthDevice {
    TruthDevice {
        id: String::new(),
        class,
        vendor: None,
        hw_mac: String::new(),
        macs: vec![],
        ip: String::new(),
        subnet: String::new(),
        hostname: None,
        services: vec![],
        attributes: BTreeMap::new(),
        open_ports: vec![],
        icmp: true,
        ttl: 64,
        sleep_prob: 0.1,
        announces: false,
        http_title: None,
        http_server: None,
        attached_ap: None,
        wired: false,
    }
}

/// A MAC with the vendor's OUI not used before in this network.
pub(crate) fn unique_mac(rng: &mut Rng, used: &mut BTreeSet<String>, oui: Option<&str>) -> String {
    loop {
        let m = match oui {
            Some(o) => rng.mac_with_oui(o),
            None => rng.random_mac(),
        };
        if used.insert(m.clone()) {
            return m;
        }
    }
}

/// Assign the hardware MAC and the MAC timeline. Randomizing devices either keep one per-SSID private address
/// (70%) or rotate it daily (30%) at a fixed time of day, so consecutive MACs are exactly 24 h apart.
pub(crate) fn assign_macs(d: &mut TruthDevice, rng: &mut Rng, used: &mut BTreeSet<String>, v: &Vendor, randomized: bool, start: DateTime<Utc>) {
    let oui = *rng.pick(v.ouis);
    d.hw_mac = unique_mac(rng, used, Some(oui));
    if randomized {
        d.vendor = None;
        let first = unique_mac(rng, used, None);
        d.macs = vec![(start, first)];
        if rng.bool(0.3) {
            let offset = Duration::seconds(rng.range(0, 86_399) as i64);
            for day in 1..=30 {
                let m = unique_mac(rng, used, None);
                d.macs.push((start + Duration::days(day) + offset, m));
            }
        }
    } else {
        d.vendor = Some(v.name.to_string());
        d.macs = vec![(start, d.hw_mac.clone())];
    }
}

/// Last three MAC bytes, uppercase, no separators ("3A1B2C").
pub(crate) fn mac_tail(mac: &str) -> String {
    mac.replace(':', "").to_uppercase().chars().skip(6).collect()
}

pub(crate) fn alnum(rng: &mut Rng, n: usize) -> String {
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    (0..n).map(|_| *rng.pick(A) as char).collect()
}

fn hexlower(rng: &mut Rng, n: usize) -> String {
    const H: &[u8] = b"0123456789abcdef";
    (0..n).map(|_| *rng.pick(H) as char).collect()
}

fn attrs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
}

fn svc(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

/// Operating-system flavour of a computer (affects TTL, ports, names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Os {
    Windows,
    Mac,
    Linux,
}

/// Build a client device of `class` with realistic features. `randomized_share` is the probability that a
/// phone/tablet uses a randomized MAC (laptops use a fraction of it). Returns the device with MACs assigned.
pub(crate) fn client(rng: &mut Rng, class: C, randomized_share: f64, start: DateTime<Utc>, used: &mut BTreeSet<String>) -> TruthDevice {
    let mut d = blank(class);
    match class {
        C::Phone | C::Tablet => mobile(&mut d, rng, randomized_share, start, used),
        C::Computer => {
            let os = *rng.weighted(&[(Os::Windows, 0.65), (Os::Mac, 0.25), (Os::Linux, 0.10)]);
            computer(&mut d, rng, os, randomized_share, start, used);
        }
        C::Printer => printer(&mut d, rng, start, used),
        C::Tv => tv(&mut d, rng, start, used),
        C::MediaStreamer => streamer(&mut d, rng, start, used),
        C::SmartSpeaker => speaker(&mut d, rng, start, used),
        C::Camera => camera(&mut d, rng, start, used),
        C::IotDevice => iot(&mut d, rng, start, used),
        C::Nas => nas(&mut d, rng, start, used),
        C::GameConsole => console(&mut d, rng, start, used),
        _ => home_server(&mut d, rng, start, used),
    }
    d
}

fn mobile(d: &mut TruthDevice, rng: &mut Rng, share: f64, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let tablet = d.class == C::Tablet;
    let v = if tablet {
        *rng.weighted(&[(APPLE, 0.6), (SAMSUNG, 0.25), (AMAZON, 0.15)])
    } else {
        *rng.weighted(&[(APPLE, 0.45), (SAMSUNG, 0.3), (XIAOMI, 0.15), (GOOGLE, 0.1)])
    };
    let randomized = rng.bool(share);
    assign_macs(d, rng, used, &v, randomized, start);
    d.ttl = 64;
    d.icmp = rng.bool(0.75);
    d.sleep_prob = if tablet { 0.5 } else { 0.4 };
    if v.name == APPLE.name {
        if rng.bool(0.35) {
            d.open_ports = vec![62078];
        }
        if rng.bool(0.5) {
            let base = if tablet { "iPad" } else { "iPhone" };
            d.hostname = Some(if rng.bool(0.5) { base.to_string() } else { format!("{base}-{}", rng.range(2, 9)) });
        }
        d.announces = rng.bool(0.12);
        d.services = svc(&["_companion-link._tcp", "_apple-mobdev2._tcp"]);
        d.attributes = attrs(&[("model", if tablet { "iPad13,18" } else { "iPhone15,2" })]);
    } else if rng.bool(0.4) {
        let names: &[&str] = if tablet { &["Galaxy-Tab-S8", "Fire-HD-10"] } else { &["Galaxy-S23", "Redmi-Note-12", "Pixel-7"] };
        d.hostname = Some(if rng.bool(0.5) { format!("android-{}", hexlower(rng, 16)) } else { (*rng.pick(names)).to_string() });
    }
}

pub(crate) fn computer(d: &mut TruthDevice, rng: &mut Rng, os: Os, share: f64, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let laptop = rng.bool(if os == Os::Mac { 0.8 } else { 0.7 });
    d.wired = !laptop;
    d.sleep_prob = 0.3;
    match os {
        Os::Windows => {
            let v = *rng.weighted(&[(INTEL, 0.4), (REALTEK, 0.2), (DELL, 0.15), (LENOVO, 0.15), (HP, 0.1)]);
            let randomized = laptop && rng.bool(share * 0.2);
            assign_macs(d, rng, used, &v, randomized, start);
            d.ttl = 128;
            d.icmp = rng.bool(0.35);
            d.hostname = Some(format!("{}-{}", if laptop { "LAPTOP" } else { "DESKTOP" }, alnum(rng, 7)));
            if rng.bool(0.45) {
                d.open_ports = vec![135, 139, 445];
            }
            if rng.bool(0.1) {
                d.open_ports.push(3389);
            }
            d.announces = rng.bool(0.35);
            d.services = svc(&["wsdp:Device", "pub:Computer"]);
            d.attributes = attrs(&[("workgroup", "WORKGROUP")]);
        }
        Os::Mac => {
            let randomized = laptop && rng.bool(share * 0.3);
            assign_macs(d, rng, used, &APPLE, randomized, start);
            d.ttl = 64;
            d.icmp = rng.bool(0.85);
            let model = *rng.pick(&["MacBook-Pro", "MacBook-Air", "iMac", "Mac-mini"]);
            d.hostname = Some(format!("{model}-{}", rng.range(2, 9)));
            for (p, q) in [(22u16, 0.1), (445, 0.15), (5900, 0.08)] {
                if rng.bool(q) {
                    d.open_ports.push(p);
                }
            }
            d.announces = rng.bool(0.5);
            d.services = svc(&["_companion-link._tcp", "_airplay._tcp"]);
            d.attributes = attrs(&[("model", if laptop { "MacBookPro18,1" } else { "Macmini9,1" })]);
        }
        Os::Linux => {
            let v = *rng.weighted(&[(INTEL, 0.6), (DELL, 0.4)]);
            assign_macs(d, rng, used, &v, false, start);
            d.ttl = 64;
            d.icmp = true;
            if rng.bool(0.6) {
                d.open_ports = vec![22];
            }
            d.hostname = Some((*rng.pick(&["ubuntu", "fedora", "debian-desktop", "archlinux"])).to_string());
            d.announces = rng.bool(0.4);
            d.services = svc(&["_workstation._tcp", "_ssh._tcp"]);
        }
    }
}

pub(crate) fn printer(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let v = *rng.weighted(&[(HP, 0.4), (EPSON, 0.25), (CANON, 0.2), (BROTHER, 0.15)]);
    assign_macs(d, rng, used, &v, false, start);
    let tail = mac_tail(&d.hw_mac);
    let (model, host, server) = match v.name {
        n if n == HP.name => ("HP LaserJet M110we", format!("HP{tail}"), "HP HTTP Server; HP LaserJet M110we"),
        n if n == EPSON.name => ("EPSON ET-2810 Series", format!("EPSON{tail}"), "EPSON_Linux UPnP/1.0 Epson UPnP SDK/1.0"),
        n if n == CANON.name => ("Canon G3010 series", format!("Canon{tail}"), "CANON HTTP Server"),
        _ => ("Brother HL-L2350DW series", format!("BRW{}", d.hw_mac.replace(':', "").to_uppercase()), "debut/1.30"),
    };
    d.wired = rng.bool(0.3);
    d.ttl = 64;
    d.icmp = true;
    d.sleep_prob = 0.15;
    d.open_ports = vec![80, 631, 9100];
    if rng.bool(0.6) {
        d.open_ports.push(443);
    }
    d.hostname = Some(host);
    d.services = svc(&["_ipp._tcp", "_pdl-datastream._tcp", "_http._tcp"]);
    d.attributes = attrs(&[("model", model), ("manufacturer", v.name), ("friendly_name", model)]);
    d.announces = rng.bool(0.85);
    d.http_title = Some(model.to_string());
    d.http_server = Some(server.to_string());
}

fn tv(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let v = *rng.weighted(&[(SAMSUNG, 0.35), (LG, 0.3), (SONY, 0.15), (TCL, 0.2)]);
    assign_macs(d, rng, used, &v, false, start);
    d.ttl = 64;
    d.icmp = rng.bool(0.8);
    d.sleep_prob = 0.5;
    d.wired = rng.bool(0.3);
    d.announces = rng.bool(0.7);
    match v.name {
        n if n == SAMSUNG.name => {
            d.open_ports = vec![8001, 8002, 9197];
            d.hostname = Some("Samsung-TV".into());
            d.services = svc(&["_airplay._tcp", "urn:schemas-upnp-org:device:MediaRenderer:1", "urn:dial-multiscreen-org:service:dial:1"]);
            d.attributes =
                attrs(&[("friendly_name", "[TV] Samsung Q60 Series (55)"), ("manufacturer", "Samsung Electronics"), ("model", "QE55Q60B")]);
        }
        n if n == LG.name => {
            d.open_ports = vec![3000, 3001];
            d.hostname = Some("LGwebOSTV".into());
            d.services = svc(&["_airplay._tcp", "urn:lge-com:service:webos-second-screen:1", "urn:schemas-upnp-org:device:MediaRenderer:1"]);
            d.attributes = attrs(&[("friendly_name", "LG webOS TV UQ7500"), ("manufacturer", "LG Electronics"), ("model", "55UQ75006LF")]);
        }
        _ => {
            d.open_ports = vec![8008, 8009, 8443];
            d.hostname = Some(if v.name == SONY.name { "BRAVIA-4K-GB".into() } else { "TCL-Smart-TV".into() });
            d.services = svc(&["_googlecast._tcp", "_androidtvremote2._tcp", "urn:dial-multiscreen-org:service:dial:1"]);
            d.attributes =
                attrs(&[("model", if v.name == SONY.name { "BRAVIA 4K GB" } else { "Smart TV Pro" }), ("friendly_name", "Living Room TV")]);
        }
    }
}

fn streamer(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let kind = *rng.weighted(&[(0u8, 0.4), (1, 0.25), (2, 0.2), (3, 0.15)]);
    d.ttl = 64;
    d.icmp = rng.bool(0.85);
    d.sleep_prob = 0.3;
    d.wired = rng.bool(0.2);
    d.announces = rng.bool(0.75);
    match kind {
        0 => {
            assign_macs(d, rng, used, &GOOGLE, false, start);
            d.open_ports = vec![8008, 8009, 8443];
            d.hostname = Some("Chromecast".into());
            d.services = svc(&["_googlecast._tcp"]);
            d.attributes = attrs(&[("model", "Chromecast"), ("friendly_name", "Bedroom TV")]);
        }
        1 => {
            assign_macs(d, rng, used, &AMAZON, false, start);
            d.open_ports = vec![8009];
            d.hostname = Some(format!("amazon-{}", hexlower(rng, 8)));
            d.services = svc(&["_amzn-wplay._tcp", "urn:dial-multiscreen-org:service:dial:1"]);
            d.attributes = attrs(&[("model", "AFTMM"), ("friendly_name", "Fire TV Stick 4K")]);
        }
        2 => {
            assign_macs(d, rng, used, &ROKU, false, start);
            d.open_ports = vec![8060, 9080];
            d.services = svc(&["roku:ecp", "urn:dial-multiscreen-org:service:dial:1"]);
            d.attributes = attrs(&[("server", "Roku/9.4.0 UPnP/1.0 Roku/9.4.0"), ("friendly_name", "Roku Express"), ("manufacturer", "Roku")]);
        }
        _ => {
            assign_macs(d, rng, used, &APPLE, false, start);
            d.open_ports = vec![7000, 49152];
            d.hostname = Some("Apple-TV".into());
            d.services = svc(&["_airplay._tcp", "_raop._tcp", "_companion-link._tcp"]);
            d.attributes = attrs(&[("model", "AppleTV11,1"), ("friendly_name", "Living Room")]);
        }
    }
}

fn speaker(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let kind = *rng.weighted(&[(0u8, 0.45), (1, 0.35), (2, 0.2)]);
    d.ttl = 64;
    d.icmp = true;
    d.sleep_prob = 0.05;
    match kind {
        0 => {
            assign_macs(d, rng, used, &AMAZON, false, start);
            d.announces = rng.bool(0.2);
            d.services = svc(&["_amzn-alexa._tcp"]);
        }
        1 => {
            assign_macs(d, rng, used, &GOOGLE, false, start);
            d.open_ports = vec![8008, 8009, 8443];
            d.services = svc(&["_googlecast._tcp"]);
            d.attributes = attrs(&[("model", "Google Nest Mini"), ("friendly_name", "Kitchen speaker")]);
            d.announces = rng.bool(0.7);
        }
        _ => {
            assign_macs(d, rng, used, &SONOS, false, start);
            d.open_ports = vec![1400, 1443];
            d.services = svc(&["_sonos._tcp", "_spotify-connect._tcp", "urn:schemas-upnp-org:device:ZonePlayer:1"]);
            d.attributes = attrs(&[("server", "Linux UPnP/1.0 Sonos/70.3-35220 (ZPS1)"), ("model", "Sonos One"), ("friendly_name", "Living Room")]);
            d.announces = rng.bool(0.85);
            d.wired = rng.bool(0.2);
        }
    }
}

pub(crate) fn camera(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let v = *rng.weighted(&[(HIKVISION, 0.3), (DAHUA, 0.2), (TPLINK, 0.3), (XIAOMI, 0.2)]);
    assign_macs(d, rng, used, &v, false, start);
    d.ttl = 64;
    d.icmp = true;
    d.sleep_prob = 0.02;
    d.wired = rng.bool(0.4);
    match v.name {
        n if n == HIKVISION.name => {
            d.open_ports = vec![80, 554, 8000];
            d.http_server = Some("App-webs/".into());
            d.http_title = Some("Login".into());
            d.services = svc(&["dn:NetworkVideoTransmitter"]);
            d.announces = rng.bool(0.3);
        }
        n if n == DAHUA.name => {
            d.open_ports = vec![80, 554, 37777];
            d.http_server = Some("Webs".into());
            d.http_title = Some("WEB SERVICE".into());
            d.services = svc(&["dn:NetworkVideoTransmitter"]);
            d.announces = rng.bool(0.3);
        }
        n if n == TPLINK.name => {
            d.open_ports = vec![443, 554, 2020];
            d.hostname = Some("Tapo_Camera".into());
        }
        _ => {
            if rng.bool(0.2) {
                d.open_ports = vec![554];
            }
        }
    }
}

pub(crate) fn iot(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let kind = *rng.weighted(&[(0u8, 0.4), (1, 0.3), (2, 0.1), (3, 0.2)]);
    d.sleep_prob = 0.1;
    d.icmp = rng.bool(0.85);
    d.ttl = 64;
    match kind {
        0 => {
            assign_macs(d, rng, used, &ESPRESSIF, false, start);
            if rng.bool(0.4) {
                d.ttl = 255;
            }
            for (p, q) in [(80u16, 0.5), (1883, 0.1), (6668, 0.2)] {
                if rng.bool(q) {
                    d.open_ports.push(p);
                }
            }
            if rng.bool(0.7) {
                d.hostname = Some(format!("ESP_{}", mac_tail(&d.hw_mac)));
            }
            d.services = svc(&["_esphomelib._tcp", "_http._tcp"]);
            d.announces = rng.bool(0.2);
        }
        1 => {
            assign_macs(d, rng, used, &TUYA, false, start);
            if rng.bool(0.85) {
                d.open_ports = vec![6668];
            }
        }
        2 => {
            assign_macs(d, rng, used, &SIGNIFY, false, start);
            d.open_ports = vec![80, 443];
            d.hostname = Some("Philips-hue".into());
            d.services = svc(&["_hue._tcp", "_hap._tcp", "urn:schemas-upnp-org:device:Basic:1"]);
            d.attributes = attrs(&[("model", "BSB002"), ("manufacturer", "Signify"), ("friendly_name", "Hue Bridge")]);
            d.http_title = Some("hue personal wireless lighting".into());
            d.announces = rng.bool(0.9);
            d.wired = true;
        }
        _ => assign_macs(d, rng, used, &XIAOMI, false, start),
    }
}

fn nas(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let v = *rng.weighted(&[(SYNOLOGY, 0.65), (QNAP, 0.35)]);
    assign_macs(d, rng, used, &v, false, start);
    d.wired = true;
    d.ttl = 64;
    d.icmp = true;
    d.sleep_prob = 0.02;
    d.open_ports = vec![80, 139, 443, 445, 5000, 5001];
    if rng.bool(0.3) {
        d.open_ports.push(22);
    }
    let synology = v.name == SYNOLOGY.name;
    d.hostname = Some(if synology { (*rng.pick(&["DS220plus", "DS920plus", "DiskStation"])).to_string() } else { "NAS-TS453D".into() });
    d.services = svc(&["_smb._tcp", "_http._tcp", "_afpovertcp._tcp", "urn:schemas-upnp-org:device:Basic:1"]);
    d.attributes = attrs(&[("model", if synology { "DS220+" } else { "TS-453D" }), ("manufacturer", if synology { "Synology" } else { "QNAP" })]);
    d.http_title = Some(if synology { "Synology DiskStation".into() } else { "QTS".into() });
    d.http_server = Some("nginx".into());
    d.announces = rng.bool(0.85);
}

fn console(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    let kind = *rng.weighted(&[(0u8, 0.45), (1, 0.35), (2, 0.2)]);
    d.sleep_prob = 0.55;
    d.wired = rng.bool(0.4);
    match kind {
        0 => {
            assign_macs(d, rng, used, &SONY_IE, false, start);
            d.ttl = 64;
            d.icmp = rng.bool(0.5);
            d.hostname = Some(format!("PS5-{}", rng.range(100, 999)));
            d.services = svc(&["urn:dial-multiscreen-org:service:dial:1"]);
            d.announces = rng.bool(0.2);
        }
        1 => {
            assign_macs(d, rng, used, &MICROSOFT, false, start);
            d.ttl = 128;
            d.icmp = rng.bool(0.3);
            d.hostname = Some("XBOX".into());
            d.services = svc(&["urn:schemas-upnp-org:device:MediaRenderer:1"]);
            d.attributes = attrs(&[("friendly_name", "Xbox Series X"), ("manufacturer", "Microsoft Corporation")]);
            d.announces = rng.bool(0.3);
        }
        _ => {
            assign_macs(d, rng, used, &NINTENDO, false, start);
            d.ttl = 64;
            d.icmp = rng.bool(0.6);
        }
    }
}

fn home_server(d: &mut TruthDevice, rng: &mut Rng, start: DateTime<Utc>, used: &mut BTreeSet<String>) {
    d.class = C::Server;
    assign_macs(d, rng, used, &RPI, false, start);
    d.wired = rng.bool(0.6);
    d.ttl = 64;
    d.icmp = true;
    d.sleep_prob = 0.01;
    d.open_ports = vec![22];
    match rng.range(0, 2) {
        0 => {
            d.hostname = Some("pihole".into());
            d.open_ports.extend([53, 80]);
            d.http_title = Some("Pi-hole".into());
            d.http_server = Some("lighttpd/1.4.59".into());
            d.services = svc(&["_ssh._tcp", "_workstation._tcp"]);
        }
        1 => {
            d.hostname = Some("homeassistant".into());
            d.open_ports.push(8123);
            d.http_title = Some("Home Assistant".into());
            d.services = svc(&["_home-assistant._tcp"]);
        }
        _ => {
            d.hostname = Some("raspberrypi".into());
            d.open_ports.push(32400);
            d.services = svc(&["_ssh._tcp", "_workstation._tcp"]);
        }
    }
    d.announces = rng.bool(0.6);
}

/// "Hard case": strip everything but L2/L3 presence (as on the real network, where most clients only answered
/// ARP/ICMP). Keeps class, MACs, TTL, ICMP policy and sleep.
pub(crate) fn strip_features(d: &mut TruthDevice) {
    d.open_ports.clear();
    d.services.clear();
    d.attributes.clear();
    d.hostname = None;
    d.http_title = None;
    d.http_server = None;
    d.announces = false;
}

/// Final consistency: a device with nothing to say does not announce; ports sorted.
pub(crate) fn finish(d: &mut TruthDevice) {
    d.open_ports.sort_unstable();
    d.open_ports.dedup();
    if d.services.is_empty() && d.hostname.is_none() && d.attributes.is_empty() {
        d.announces = false;
    }
}
