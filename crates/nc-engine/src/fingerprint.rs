//! Device classification: rules to tempered naive Bayes (Phase 6, agent B).
//!
//! Active-first (ADR 0006): the reply TTL, the open-port profile, HTTP title/server and the TLS subject come first,
//! then names and the OUI vendor (globally administered MACs only). Announcements (mDNS, SSDP) are strong when present.
//! No rule ever fires on an *absent* feature, so a silent device stays close to the prior and ends up `Unknown`.
//!
//! Model: every rule that fires supports one or more classes with a likelihood ratio (LR > 1). Within a rule
//! *group* (one piece of evidence seen several ways, e.g. printing ports 9100/515/631) only the strongest LR per
//! class counts. Then
//!
//! `log P(c | e) = log prior(c) + T · Σ_groups log LR_group(c) + const`, with temperature [`TEMPERATURE`],
//!
//! normalised with a softmax. The class is the arg-max only if its probability is at least
//! [`DECISION_THRESHOLD`]; otherwise it is `Unknown`, because a wrong guess is worse than no guess.
use std::collections::{BTreeMap, BTreeSet};

use nc_model::{ClassScore, DeviceClass, DeviceFeatures, Fingerprint, RuleHit};

use DeviceClass as C;

pub const ALGORITHM: (&str, &str) = ("fingerprint-tnb", "0.1.0");

/// Temperature applied to the summed log likelihood ratios. Naive Bayes assumes the rules are independent, but
/// they are not (a printer that answers on 9100 usually also has a printer name and a printer OUI); T < 1 damps
/// the resulting over-confidence. 0.6 ≈ treating three correlated hits like ~two independent ones.
pub const TEMPERATURE: f64 = 0.6;

/// Minimum posterior for a concrete class; below it the result is `Unknown`.
pub const DECISION_THRESHOLD: f64 = 0.5;

/// Number of classes in the distribution.
const TOP_N: usize = 5;

/// Prior over the classes: rough base rates of a home network (≈ 15–40 devices), from published household-device
/// surveys and the project's own field runs. Phones dominate, then laptops/PCs and the long tail of IoT.
///
/// | class | prior |
/// |---|---|
/// | phone | 0.22 |
/// | computer | 0.17 |
/// | IoT device | 0.16 |
/// | TV | 0.07 |
/// | smart speaker | 0.07 |
/// | tablet | 0.06 |
/// | media streamer | 0.05 |
/// | camera | 0.04 |
/// | printer | 0.03 |
/// | router | 0.03 |
/// | access point | 0.03 |
/// | game console | 0.03 |
/// | NAS | 0.02 |
/// | server | 0.02 |
pub const PRIOR: [(DeviceClass, f64); 14] = [
    (C::Phone, 0.22),
    (C::Computer, 0.17),
    (C::IotDevice, 0.16),
    (C::Tv, 0.07),
    (C::SmartSpeaker, 0.07),
    (C::Tablet, 0.06),
    (C::MediaStreamer, 0.05),
    (C::Camera, 0.04),
    (C::Printer, 0.03),
    (C::Router, 0.03),
    (C::AccessPoint, 0.03),
    (C::GameConsole, 0.03),
    (C::Nas, 0.02),
    (C::Server, 0.02),
];

/// Text pattern, matched case-insensitively.
#[derive(Debug, Clone, Copy)]
enum Pat {
    /// An alphanumeric token starts with this word ("iphone" matches "iPhone14").
    W(&'static str),
    /// An alphanumeric token equals this word (for short, ambiguous words like "tv").
    E(&'static str),
    /// Substring of the raw lowercase text (patterns with punctuation, e.g. "desktop-").
    S(&'static str),
    /// Substring of the text with all non-alphanumerics removed ("Apple TV" → "appletv").
    C(&'static str),
}

/// Rule predicate over the device features.
#[derive(Debug, Clone, Copy)]
enum Cond {
    Port(u16),
    AnyPort(&'static [u16]),
    /// The open-port list is non-empty and contains only these ports.
    OnlyPorts(&'static [u16]),
    /// Names, plus announcement attribute values (model, friendly name, …).
    Name(&'static [Pat]),
    /// mDNS service type, by its first label ("_ipp._tcp.local" → "_ipp").
    Mdns(&'static [&'static str]),
    /// Substring of an SSDP device / service URN (lowercase).
    Ssdp(&'static [&'static str]),
    /// HTTP titles and Server headers (also the SSDP SERVER attribute).
    Http(&'static [Pat]),
    Tls(&'static [Pat]),
    /// Substring of the lowercase OUI vendor.
    Oui(&'static [&'static str]),
    Gateway,
    Randomized,
    /// Reply TTL in 65..=128 (initial TTL 128).
    TtlWindows,
    /// Reply TTL above 128 (initial TTL 255).
    TtlEmbedded,
    And(&'static [Cond]),
    Not(&'static Cond),
}

struct Rule {
    id: &'static str,
    group: &'static str,
    when: Cond,
    supports: &'static [(DeviceClass, f64)],
    reason: &'static str,
}

const NOT_APPLE_FIRE_TV: Cond = Cond::Not(&Cond::Name(&[Pat::C("appletv"), Pat::C("firetv")]));

/// The rule table. LRs are P(evidence | class) / P(evidence | other classes), set from vendor documentation and
/// field experience; deterministic identifiers (e.g. "xbox" in a name) get LRs large enough to beat a small prior.
#[rustfmt::skip]
static RULES: &[Rule] = &[
    // ---- Active probes: ports -------------------------------------------------------------------------------
    Rule { id: "port.9100", group: "port.print", when: Cond::Port(9100), supports: &[(C::Printer, 600.0)],
        reason: "Port 9100 (raw/JetDirect printing) is open" },
    Rule { id: "port.515", group: "port.print", when: Cond::Port(515), supports: &[(C::Printer, 150.0)],
        reason: "Port 515 (LPD printing) is open" },
    Rule { id: "port.631", group: "port.print", when: Cond::Port(631),
        supports: &[(C::Printer, 50.0), (C::Server, 3.0), (C::Computer, 2.0)],
        reason: "Port 631 (IPP printing) is open" },
    Rule { id: "port.62078", group: "port.apple", when: Cond::Port(62078),
        supports: &[(C::Phone, 100.0), (C::Tablet, 100.0)],
        reason: "Port 62078 (Apple lockdown/sync service of iPhone and iPad) is open" },
    Rule { id: "port.cast", group: "port.cast", when: Cond::AnyPort(&[8008, 8009]),
        supports: &[(C::MediaStreamer, 40.0), (C::Tv, 30.0), (C::SmartSpeaker, 15.0)],
        reason: "Port 8008/8009 (Google Cast) is open" },
    Rule { id: "port.554", group: "port.camera", when: Cond::Port(554),
        supports: &[(C::Camera, 250.0), (C::Nas, 3.0), (C::MediaStreamer, 2.0)],
        reason: "Port 554 (RTSP video streaming, typical of IP cameras and NVRs) is open" },
    Rule { id: "port.camera_sdk", group: "port.camera", when: Cond::AnyPort(&[37777, 34567]),
        supports: &[(C::Camera, 150.0)],
        reason: "Port 37777/34567 (Dahua / XMEye camera SDK) is open" },
    Rule { id: "port.smb_netbios", group: "port.smb", when: Cond::And(&[Cond::Port(139), Cond::Port(445)]),
        supports: &[(C::Computer, 25.0), (C::Nas, 15.0), (C::Server, 8.0)],
        reason: "Ports 139 and 445 (Windows file sharing) are open" },
    Rule { id: "port.445", group: "port.smb", when: Cond::Port(445),
        supports: &[(C::Computer, 8.0), (C::Nas, 8.0), (C::Server, 5.0)],
        reason: "Port 445 (SMB file sharing) is open" },
    Rule { id: "port.135", group: "port.msrpc", when: Cond::Port(135),
        supports: &[(C::Computer, 20.0), (C::Server, 6.0)],
        reason: "Port 135 (Windows RPC) is open" },
    Rule { id: "port.3389", group: "port.remote", when: Cond::Port(3389),
        supports: &[(C::Computer, 15.0), (C::Server, 10.0)],
        reason: "Port 3389 (Remote Desktop) is open" },
    Rule { id: "port.5900", group: "port.remote", when: Cond::Port(5900),
        supports: &[(C::Computer, 5.0), (C::Server, 3.0)],
        reason: "Port 5900 (VNC screen sharing) is open" },
    Rule { id: "port.nas", group: "port.nas",
        when: Cond::And(&[Cond::AnyPort(&[5000, 5001]), Cond::AnyPort(&[139, 445])]),
        supports: &[(C::Nas, 120.0)],
        reason: "Ports 5000/5001 (NAS admin, e.g. Synology DSM) together with file sharing are open" },
    Rule { id: "port.548", group: "port.afp", when: Cond::Port(548),
        supports: &[(C::Nas, 10.0), (C::Computer, 3.0)],
        reason: "Port 548 (Apple file sharing) is open" },
    Rule { id: "port.router_gateway", group: "port.router",
        when: Cond::And(&[Cond::Port(53), Cond::AnyPort(&[80, 443]), Cond::Gateway]),
        supports: &[(C::Router, 50.0)],
        reason: "The default gateway serves DNS (53) and a web admin page (80/443)" },
    Rule { id: "port.dns_web", group: "port.router", when: Cond::And(&[Cond::Port(53), Cond::AnyPort(&[80, 443])]),
        supports: &[(C::Router, 10.0), (C::AccessPoint, 5.0), (C::Server, 3.0)],
        reason: "DNS (53) and a web page (80/443) are open, typical of routers and mesh nodes" },
    Rule { id: "port.ssh_only", group: "port.ssh", when: Cond::OnlyPorts(&[22]),
        supports: &[(C::Server, 8.0), (C::Computer, 2.0), (C::IotDevice, 1.5)],
        reason: "Only SSH (22) is open, typical of a Linux server" },
    Rule { id: "port.1900", group: "port.upnp", when: Cond::Port(1900),
        supports: &[(C::Router, 6.0), (C::Tv, 3.0), (C::MediaStreamer, 3.0)],
        reason: "Port 1900 (UPnP) is open" },
    Rule { id: "port.49000", group: "port.upnp", when: Cond::Port(49000),
        supports: &[(C::Router, 30.0)],
        reason: "Port 49000 (TR-064 router management, e.g. FRITZ!Box) is open" },
    Rule { id: "port.8443", group: "port.admin", when: Cond::Port(8443),
        supports: &[(C::AccessPoint, 4.0), (C::Router, 3.0), (C::Server, 3.0), (C::Nas, 2.0)],
        reason: "Port 8443 (HTTPS admin interface) is open" },
    Rule { id: "port.23", group: "port.telnet", when: Cond::Port(23),
        supports: &[(C::Router, 4.0), (C::IotDevice, 3.0), (C::Camera, 2.0)],
        reason: "Port 23 (Telnet), common on embedded devices, is open" },
    Rule { id: "port.6668", group: "port.iot", when: Cond::Port(6668),
        supports: &[(C::IotDevice, 50.0)],
        reason: "Port 6668 (Tuya smart-home protocol) is open" },
    Rule { id: "port.1883", group: "port.iot", when: Cond::Port(1883),
        supports: &[(C::Server, 4.0), (C::IotDevice, 2.0)],
        reason: "Port 1883 (MQTT) is open" },
    Rule { id: "port.7000", group: "port.airplay", when: Cond::Port(7000),
        supports: &[(C::MediaStreamer, 6.0), (C::SmartSpeaker, 4.0), (C::Tv, 4.0), (C::Computer, 2.0)],
        reason: "Port 7000 (AirPlay) is open" },
    Rule { id: "port.8060", group: "port.roku", when: Cond::Port(8060),
        supports: &[(C::MediaStreamer, 30.0), (C::Tv, 15.0)],
        reason: "Port 8060 (Roku external control) is open" },
    Rule { id: "port.1400", group: "port.sonos", when: Cond::Port(1400),
        supports: &[(C::SmartSpeaker, 40.0)],
        reason: "Port 1400 (Sonos control) is open" },
    Rule { id: "port.32400", group: "port.media_server", when: Cond::Port(32400),
        supports: &[(C::Server, 6.0), (C::Nas, 6.0), (C::Computer, 2.0)],
        reason: "Port 32400 (Plex Media Server) is open" },
    Rule { id: "port.8006", group: "port.hypervisor", when: Cond::Port(8006),
        supports: &[(C::Server, 30.0)],
        reason: "Port 8006 (Proxmox VE admin) is open" },
    // ---- Active probes: TTL, gateway, MAC ---------------------------------------------------------------------
    Rule { id: "ttl.128", group: "ttl", when: Cond::TtlWindows,
        supports: &[(C::Computer, 4.0), (C::GameConsole, 2.0), (C::Server, 2.0)],
        reason: "Reply TTL implies an initial TTL of 128 (Windows)" },
    Rule { id: "ttl.255", group: "ttl", when: Cond::TtlEmbedded,
        supports: &[(C::Router, 4.0), (C::AccessPoint, 4.0), (C::Printer, 2.5), (C::IotDevice, 2.0),
            (C::Camera, 2.0)],
        reason: "Reply TTL implies an initial TTL of 255 (network gear and embedded stacks)" },
    Rule { id: "gateway", group: "gateway", when: Cond::Gateway, supports: &[(C::Router, 1000.0)],
        reason: "The device is this observer's default gateway" },
    Rule { id: "mac.randomized", group: "mac", when: Cond::Randomized,
        supports: &[(C::Phone, 3.0), (C::Tablet, 2.0), (C::Computer, 1.6)],
        reason: "The MAC address is randomized (private Wi-Fi address), common on phones and tablets" },
    // ---- Names (hostnames, mDNS/NBNS/SSDP names, announcement attributes) ----------------------------------------
    Rule { id: "name.iphone", group: "name", when: Cond::Name(&[Pat::W("iphone")]), supports: &[(C::Phone, 100.0)],
        reason: "A name contains \"iPhone\"" },
    Rule { id: "name.ipad", group: "name", when: Cond::Name(&[Pat::W("ipad")]), supports: &[(C::Tablet, 300.0)],
        reason: "A name contains \"iPad\"" },
    Rule { id: "name.android", group: "name", when: Cond::Name(&[Pat::W("android")]),
        supports: &[(C::Phone, 15.0), (C::Tablet, 5.0)], reason: "A name contains \"android\"" },
    Rule { id: "name.galaxy", group: "name",
        when: Cond::And(&[Cond::Name(&[Pat::W("galaxy")]), Cond::Not(&Cond::Name(&[Pat::E("tab"), Pat::W("tab")]))]),
        supports: &[(C::Phone, 15.0), (C::Tablet, 4.0)], reason: "A name contains \"Galaxy\"" },
    Rule { id: "name.pixel", group: "name", when: Cond::Name(&[Pat::W("pixel")]), supports: &[(C::Phone, 30.0)],
        reason: "A name contains \"Pixel\"" },
    Rule { id: "name.tablet", group: "name", when: Cond::Name(&[Pat::W("tab"), Pat::W("kindle")]),
        supports: &[(C::Tablet, 150.0)], reason: "A name contains \"tab\"/\"tablet\"/\"Kindle\"" },
    Rule { id: "name.mac", group: "name", when: Cond::Name(&[Pat::W("macbook"), Pat::W("imac"), Pat::C("macmini"),
            Pat::C("macpro"), Pat::C("macstudio")]),
        supports: &[(C::Computer, 100.0)], reason: "A name contains \"MacBook\"/\"iMac\"/\"Mac mini\"" },
    Rule { id: "name.windows_default", group: "name", when: Cond::Name(&[Pat::S("desktop-"), Pat::S("laptop-")]),
        supports: &[(C::Computer, 100.0)], reason: "The name has Windows' default DESKTOP-/LAPTOP- form" },
    Rule { id: "name.pc", group: "name", when: Cond::Name(&[Pat::S("-pc"), Pat::W("laptop"), Pat::W("desktop"),
            Pat::W("notebook"), Pat::W("thinkpad")]),
        supports: &[(C::Computer, 20.0)], reason: "A name contains \"-PC\"/\"laptop\"/\"desktop\"" },
    Rule { id: "name.tv", group: "name",
        when: Cond::And(&[Cond::Name(&[Pat::E("tv"), Pat::W("bravia"), Pat::C("webos"), Pat::W("tizen"),
            Pat::C("smarttv"), Pat::C("androidtv")]), NOT_APPLE_FIRE_TV]),
        supports: &[(C::Tv, 120.0), (C::MediaStreamer, 5.0)], reason: "A name contains \"TV\"/\"BRAVIA\"/\"webOS\"" },
    Rule { id: "name.streamer", group: "name", when: Cond::Name(&[Pat::W("roku"), Pat::C("firetv"),
            Pat::W("chromecast"), Pat::C("appletv"), Pat::W("shield")]),
        supports: &[(C::MediaStreamer, 300.0), (C::Tv, 15.0)],
        reason: "A name contains \"Roku\"/\"Fire TV\"/\"Chromecast\"/\"Apple TV\"" },
    Rule { id: "name.speaker", group: "name", when: Cond::Name(&[Pat::E("echo"), Pat::W("alexa"), Pat::W("homepod"),
            Pat::C("nestmini"), Pat::C("nestaudio"), Pat::C("googlehome"), Pat::W("sonos")]),
        supports: &[(C::SmartSpeaker, 300.0)],
        reason: "A name contains \"Echo\"/\"Alexa\"/\"HomePod\"/\"Nest Mini\"/\"Sonos\"" },
    Rule { id: "name.camera", group: "name", when: Cond::Name(&[Pat::E("cam"), Pat::W("camera"), Pat::W("ipcam"),
            Pat::W("webcam"), Pat::W("ipc"), Pat::W("dvr"), Pat::W("nvr"), Pat::W("doorbell")]),
        supports: &[(C::Camera, 250.0)], reason: "A name contains \"cam\"/\"IPC\"/\"DVR\"/\"NVR\"" },
    Rule { id: "name.printer", group: "name", when: Cond::Name(&[Pat::W("printer"), Pat::W("epson"),
            Pat::W("canon"), Pat::W("brother"), Pat::W("laserjet"), Pat::W("officejet"), Pat::W("deskjet")]),
        supports: &[(C::Printer, 400.0)], reason: "A name contains \"printer\" or a printer brand" },
    Rule { id: "name.printer_default", group: "name", when: Cond::Name(&[Pat::W("brw"), Pat::W("brn"), Pat::W("npi")]),
        supports: &[(C::Printer, 150.0)], reason: "The name has a printer's default form (BRW…/BRN…/NPI…)" },
    Rule { id: "name.hp", group: "name", when: Cond::Name(&[Pat::W("hp")]),
        supports: &[(C::Printer, 20.0), (C::Computer, 2.0)], reason: "A name starts with \"HP\"" },
    Rule { id: "name.nas", group: "name", when: Cond::Name(&[Pat::E("nas")]), supports: &[(C::Nas, 300.0)],
        reason: "A name contains \"NAS\"" },
    Rule { id: "name.nas_brand", group: "name", when: Cond::Name(&[Pat::W("synology"), Pat::W("diskstation"),
            Pat::W("qnap"), Pat::W("truenas")]),
        supports: &[(C::Nas, 1500.0)], reason: "A name contains \"Synology\"/\"DiskStation\"/\"QNAP\"" },
    Rule { id: "name.console", group: "name", when: Cond::Name(&[Pat::W("xbox"), Pat::W("playstation"),
            Pat::E("ps4"), Pat::E("ps5"), Pat::W("nintendo")]),
        supports: &[(C::GameConsole, 500.0)], reason: "A name contains \"Xbox\"/\"PlayStation\"/\"PS5\"/\"Nintendo\"" },
    Rule { id: "name.switch", group: "name", when: Cond::Name(&[Pat::E("switch")]),
        supports: &[(C::GameConsole, 8.0)], reason: "A name contains \"Switch\" (Nintendo Switch, or a network switch)" },
    Rule { id: "name.iot", group: "name", when: Cond::Name(&[Pat::S("esp_"), Pat::S("esp-"), Pat::W("esp32"),
            Pat::W("esp8266"), Pat::W("tasmota"), Pat::W("shelly"), Pat::W("tuya"), Pat::W("sonoff"), Pat::W("wled"),
            Pat::W("esphome")]),
        supports: &[(C::IotDevice, 100.0)], reason: "A name contains an IoT firmware or brand (ESP, Tasmota, Shelly, …)" },
    Rule { id: "name.raspberrypi", group: "name", when: Cond::Name(&[Pat::C("raspberrypi")]),
        supports: &[(C::Server, 30.0), (C::IotDevice, 2.0), (C::Computer, 2.0)],
        reason: "A name contains \"raspberrypi\"" },
    Rule { id: "name.server", group: "name", when: Cond::Name(&[Pat::C("server"), Pat::E("srv"), Pat::W("proxmox"),
            Pat::E("pve")]),
        supports: &[(C::Server, 150.0)], reason: "A name contains \"server\"" },
    Rule { id: "name.linux", group: "name", when: Cond::Name(&[Pat::W("ubuntu"), Pat::W("debian"), Pat::W("fedora")]),
        supports: &[(C::Server, 20.0), (C::Computer, 8.0)], reason: "A name contains a Linux distribution" },
    Rule { id: "name.router", group: "name", when: Cond::Name(&[Pat::W("router"), Pat::W("gateway"),
            Pat::W("fritz"), Pat::W("openwrt")]),
        supports: &[(C::Router, 400.0)], reason: "A name contains \"router\"/\"gateway\"/\"FRITZ!Box\"" },
    Rule { id: "name.ap", group: "name", when: Cond::Name(&[Pat::W("unifi"), Pat::E("uap"), Pat::C("accesspoint"),
            Pat::W("eero"), Pat::W("deco")]),
        supports: &[(C::AccessPoint, 150.0)], reason: "A name contains \"UniFi\"/\"access point\"/a mesh brand" },
    // ---- mDNS service types ---------------------------------------------------------------------------------
    Rule { id: "mdns.printer", group: "mdns", when: Cond::Mdns(&["_ipp", "_ipps", "_printer", "_pdl-datastream"]),
        supports: &[(C::Printer, 300.0), (C::Computer, 2.0)], reason: "Announces a printing service (mDNS _ipp/_printer)" },
    Rule { id: "mdns.scanner", group: "mdns", when: Cond::Mdns(&["_scanner", "_uscan", "_uscans"]),
        supports: &[(C::Printer, 150.0)], reason: "Announces a scanning service (mDNS _uscan)" },
    Rule { id: "mdns.airplay", group: "mdns", when: Cond::Mdns(&["_airplay"]),
        supports: &[(C::MediaStreamer, 40.0), (C::Tv, 30.0), (C::SmartSpeaker, 15.0), (C::Computer, 3.0)],
        reason: "Announces AirPlay video (mDNS _airplay)" },
    Rule { id: "mdns.raop", group: "mdns", when: Cond::Mdns(&["_raop"]),
        supports: &[(C::SmartSpeaker, 40.0), (C::MediaStreamer, 20.0), (C::Tv, 15.0), (C::Computer, 3.0)],
        reason: "Announces AirPlay audio (mDNS _raop)" },
    Rule { id: "mdns.googlecast", group: "mdns", when: Cond::Mdns(&["_googlecast"]),
        supports: &[(C::MediaStreamer, 50.0), (C::Tv, 40.0), (C::SmartSpeaker, 30.0)],
        reason: "Announces Google Cast (mDNS _googlecast)" },
    Rule { id: "mdns.companion", group: "mdns", when: Cond::Mdns(&["_companion-link"]),
        supports: &[(C::Phone, 10.0), (C::Tablet, 10.0), (C::Computer, 5.0), (C::MediaStreamer, 5.0),
            (C::SmartSpeaker, 3.0)],
        reason: "Announces Apple companion link (mDNS _companion-link)" },
    Rule { id: "mdns.mobdev", group: "mdns", when: Cond::Mdns(&["_apple-mobdev2"]),
        supports: &[(C::Phone, 40.0), (C::Tablet, 40.0)], reason: "Announces Apple mobile-device sync (mDNS _apple-mobdev2)" },
    Rule { id: "mdns.smb", group: "mdns", when: Cond::Mdns(&["_smb"]),
        supports: &[(C::Nas, 20.0), (C::Computer, 8.0), (C::Server, 4.0)], reason: "Announces file sharing (mDNS _smb)" },
    Rule { id: "mdns.afp", group: "mdns", when: Cond::Mdns(&["_afpovertcp", "_adisk"]),
        supports: &[(C::Nas, 30.0), (C::Computer, 6.0)], reason: "Announces Apple file sharing / Time Machine (mDNS _afpovertcp/_adisk)" },
    Rule { id: "mdns.hap", group: "mdns", when: Cond::Mdns(&["_hap"]),
        supports: &[(C::IotDevice, 50.0)], reason: "Announces a HomeKit accessory (mDNS _hap)" },
    Rule { id: "mdns.iot", group: "mdns", when: Cond::Mdns(&["_esphomelib", "_miio", "_shelly", "_matter"]),
        supports: &[(C::IotDevice, 100.0)], reason: "Announces a smart-home protocol (mDNS _esphomelib/_miio/_shelly/_matter)" },
    Rule { id: "mdns.ssh", group: "mdns", when: Cond::Mdns(&["_ssh", "_sftp-ssh"]),
        supports: &[(C::Server, 6.0), (C::Computer, 3.0), (C::Nas, 2.0)], reason: "Announces SSH (mDNS _ssh)" },
    Rule { id: "mdns.rfb", group: "mdns", when: Cond::Mdns(&["_rfb"]),
        supports: &[(C::Computer, 6.0), (C::Server, 3.0)], reason: "Announces screen sharing (mDNS _rfb)" },
    Rule { id: "mdns.spotify", group: "mdns", when: Cond::Mdns(&["_spotify-connect"]),
        supports: &[(C::SmartSpeaker, 15.0), (C::Tv, 4.0), (C::MediaStreamer, 4.0)],
        reason: "Announces Spotify Connect (mDNS _spotify-connect)" },
    Rule { id: "mdns.sleep_proxy", group: "mdns", when: Cond::Mdns(&["_sleep-proxy"]),
        supports: &[(C::MediaStreamer, 15.0), (C::SmartSpeaker, 8.0)],
        reason: "Announces a Bonjour sleep proxy (Apple TV / HomePod)" },
    Rule { id: "mdns.amazon", group: "mdns", when: Cond::Mdns(&["_amzn-wplay"]),
        supports: &[(C::MediaStreamer, 20.0), (C::SmartSpeaker, 10.0), (C::Tv, 8.0)],
        reason: "Announces Amazon casting (mDNS _amzn-wplay)" },
    Rule { id: "mdns.androidtv", group: "mdns", when: Cond::Mdns(&["_androidtvremote", "_androidtvremote2"]),
        supports: &[(C::Tv, 50.0), (C::MediaStreamer, 50.0)], reason: "Announces Android TV remote (mDNS _androidtvremote)" },
    Rule { id: "mdns.sonos", group: "mdns", when: Cond::Mdns(&["_sonos"]),
        supports: &[(C::SmartSpeaker, 300.0)], reason: "Announces Sonos (mDNS _sonos)" },
    Rule { id: "mdns.workstation", group: "mdns", when: Cond::Mdns(&["_workstation"]),
        supports: &[(C::Computer, 4.0), (C::Server, 4.0), (C::Nas, 4.0)], reason: "Announces a workstation (mDNS _workstation)" },
    // ---- SSDP device / service URNs ---------------------------------------------------------------------------
    Rule { id: "ssdp.igd", group: "ssdp", when: Cond::Ssdp(&["internetgatewaydevice", "wandevice", "wanconnectiondevice",
            "wanipconnection"]),
        supports: &[(C::Router, 300.0)], reason: "Announces a UPnP Internet Gateway Device" },
    Rule { id: "ssdp.renderer", group: "ssdp", when: Cond::Ssdp(&["mediarenderer"]),
        supports: &[(C::Tv, 20.0), (C::MediaStreamer, 15.0), (C::SmartSpeaker, 8.0)],
        reason: "Announces a UPnP MediaRenderer" },
    Rule { id: "ssdp.dial", group: "ssdp", when: Cond::Ssdp(&["dial-multiscreen"]),
        supports: &[(C::Tv, 30.0), (C::MediaStreamer, 30.0)], reason: "Announces DIAL (second-screen casting)" },
    Rule { id: "ssdp.media_server", group: "ssdp", when: Cond::Ssdp(&["mediaserver"]),
        supports: &[(C::Nas, 15.0), (C::Server, 5.0), (C::Computer, 2.0)], reason: "Announces a UPnP MediaServer" },
    Rule { id: "ssdp.printer", group: "ssdp", when: Cond::Ssdp(&[":device:printer", ":printer:"]),
        supports: &[(C::Printer, 200.0)], reason: "Announces a UPnP printer" },
    Rule { id: "ssdp.sonos", group: "ssdp", when: Cond::Ssdp(&["zoneplayer"]),
        supports: &[(C::SmartSpeaker, 300.0)], reason: "Announces a Sonos ZonePlayer" },
    Rule { id: "ssdp.wfa", group: "ssdp", when: Cond::Ssdp(&["wfadevice"]),
        supports: &[(C::Router, 20.0), (C::AccessPoint, 15.0)], reason: "Announces a Wi-Fi Alliance (WPS) device" },
    Rule { id: "ssdp.roku", group: "ssdp", when: Cond::Ssdp(&["roku-com", "roku:ecp"]),
        supports: &[(C::MediaStreamer, 200.0), (C::Tv, 40.0)], reason: "Announces Roku external control" },
    Rule { id: "ssdp.belkin", group: "ssdp", when: Cond::Ssdp(&["belkin:device"]),
        supports: &[(C::IotDevice, 100.0)], reason: "Announces a Belkin WeMo device" },
    Rule { id: "ssdp.camera", group: "ssdp", when: Cond::Ssdp(&["networkvideotransmitter", "digitalsecuritycamera"]),
        supports: &[(C::Camera, 200.0)], reason: "Announces a network camera" },
    // ---- HTTP title / Server header ---------------------------------------------------------------------------
    Rule { id: "http.routeros", group: "http", when: Cond::Http(&[Pat::W("routeros"), Pat::W("mikrotik")]),
        supports: &[(C::Router, 300.0)], reason: "The web page is MikroTik RouterOS" },
    Rule { id: "http.openwrt", group: "http", when: Cond::Http(&[Pat::W("openwrt"), Pat::W("luci")]),
        supports: &[(C::Router, 150.0), (C::AccessPoint, 30.0)], reason: "The web page is OpenWrt/LuCI" },
    Rule { id: "http.router", group: "http", when: Cond::Http(&[Pat::W("router"), Pat::W("fritz"), Pat::W("gateway")]),
        supports: &[(C::Router, 100.0), (C::AccessPoint, 5.0)], reason: "The web page mentions a router" },
    Rule { id: "http.ap", group: "http", when: Cond::Http(&[Pat::W("unifi"), Pat::C("accesspoint")]),
        supports: &[(C::AccessPoint, 60.0), (C::Router, 15.0)], reason: "The web page is an access point / UniFi" },
    Rule { id: "http.printer", group: "http", when: Cond::Http(&[Pat::W("printer"), Pat::W("laserjet"),
            Pat::W("officejet"), Pat::W("deskjet"), Pat::E("ews"), Pat::W("jetdirect"), Pat::W("epson"),
            Pat::W("brother")]),
        supports: &[(C::Printer, 300.0)], reason: "The web page is a printer's embedded web server" },
    Rule { id: "http.nas", group: "http", when: Cond::Http(&[Pat::W("synology"), Pat::W("diskstation"),
            Pat::W("qnap"), Pat::E("qts"), Pat::W("truenas")]),
        supports: &[(C::Nas, 1000.0)], reason: "The web page is a NAS (Synology/QNAP/TrueNAS)" },
    Rule { id: "http.camera", group: "http", when: Cond::Http(&[Pat::C("ipcamera"), Pat::W("hikvision"),
            Pat::W("dahua"), Pat::W("webcam"), Pat::W("netsurveillance"), Pat::E("dvr"), Pat::E("nvr")]),
        supports: &[(C::Camera, 300.0)], reason: "The web page is an IP camera / recorder" },
    Rule { id: "http.embedded", group: "http", when: Cond::Http(&[Pat::E("boa"), Pat::W("goahead"),
            Pat::W("mini_httpd"), Pat::W("micro_httpd"), Pat::S("uc-httpd")]),
        supports: &[(C::Camera, 3.0), (C::Router, 2.0), (C::IotDevice, 2.0)],
        reason: "The web server is a small embedded server (Boa/GoAhead/mini_httpd)" },
    Rule { id: "http.lighttpd", group: "http", when: Cond::Http(&[Pat::W("lighttpd")]),
        supports: &[(C::IotDevice, 1.5), (C::Router, 1.5), (C::Camera, 1.5)],
        reason: "The web server is lighttpd (weak hint of an embedded device)" },
    Rule { id: "http.iis", group: "http", when: Cond::Http(&[Pat::C("microsoftiis")]),
        supports: &[(C::Server, 30.0), (C::Computer, 2.0)], reason: "The web server is Microsoft IIS" },
    Rule { id: "http.server_app", group: "http", when: Cond::Http(&[Pat::C("pihole"), Pat::C("homeassistant"),
            Pat::W("proxmox"), Pat::W("plex"), Pat::W("nextcloud")]),
        supports: &[(C::Server, 100.0), (C::Nas, 5.0)], reason: "The web page is a self-hosted server application" },
    Rule { id: "http.iot", group: "http", when: Cond::Http(&[Pat::W("esphome"), Pat::W("tasmota"), Pat::W("shelly"),
            Pat::W("wled")]),
        supports: &[(C::IotDevice, 100.0)], reason: "The web page is IoT firmware (ESPHome/Tasmota/Shelly/WLED)" },
    Rule { id: "http.cups", group: "http", when: Cond::Http(&[Pat::W("cups")]),
        supports: &[(C::Computer, 3.0), (C::Server, 3.0), (C::Printer, 2.0)], reason: "The web server is CUPS" },
    // ---- TLS certificate subject ------------------------------------------------------------------------------
    Rule { id: "tls.nas", group: "tls", when: Cond::Tls(&[Pat::W("synology"), Pat::W("quickconnect"), Pat::W("qnap"),
            Pat::W("myqnapcloud"), Pat::W("truenas")]),
        supports: &[(C::Nas, 500.0)], reason: "The TLS certificate names a NAS vendor" },
    Rule { id: "tls.ap", group: "tls", when: Cond::Tls(&[Pat::W("unifi"), Pat::W("ubnt")]),
        supports: &[(C::AccessPoint, 60.0), (C::Router, 15.0)], reason: "The TLS certificate is a UniFi certificate" },
    Rule { id: "tls.router", group: "tls", when: Cond::Tls(&[Pat::W("fritz"), Pat::W("myfritz"), Pat::W("mikrotik"),
            Pat::W("routeros"), Pat::W("openwrt"), Pat::W("luci"), Pat::W("router")]),
        supports: &[(C::Router, 200.0)], reason: "The TLS certificate names a router" },
    Rule { id: "tls.printer", group: "tls", when: Cond::Tls(&[Pat::W("printer"), Pat::W("brother"), Pat::W("epson"),
            Pat::W("canon"), Pat::W("npi"), Pat::W("brw")]),
        supports: &[(C::Printer, 150.0)], reason: "The TLS certificate names a printer" },
    Rule { id: "tls.hp", group: "tls", when: Cond::Tls(&[Pat::W("hp")]),
        supports: &[(C::Printer, 10.0)], reason: "The TLS certificate subject starts with \"HP\"" },
    Rule { id: "tls.camera", group: "tls", when: Cond::Tls(&[Pat::W("hikvision"), Pat::W("dahua"), Pat::W("ipc"),
            Pat::W("ipcam")]),
        supports: &[(C::Camera, 200.0)], reason: "The TLS certificate names a camera" },
    Rule { id: "tls.server", group: "tls", when: Cond::Tls(&[Pat::W("proxmox"), Pat::E("pve"), Pat::W("truenas")]),
        supports: &[(C::Server, 200.0)], reason: "The TLS certificate names a server platform" },
    Rule { id: "tls.sonos", group: "tls", when: Cond::Tls(&[Pat::W("sonos")]),
        supports: &[(C::SmartSpeaker, 200.0)], reason: "The TLS certificate names Sonos" },
    Rule { id: "tls.windows", group: "tls", when: Cond::Tls(&[Pat::S("desktop-"), Pat::S("laptop-")]),
        supports: &[(C::Computer, 50.0)], reason: "The TLS certificate (RDP) has a Windows default host name" },
    // ---- OUI vendor (weak to medium; globally administered MACs only) -----------------------------------------
    Rule { id: "oui.espressif", group: "oui", when: Cond::Oui(&["espressif"]), supports: &[(C::IotDevice, 20.0)],
        reason: "The MAC vendor is Espressif (ESP8266/ESP32 IoT modules)" },
    Rule { id: "oui.iot", group: "oui", when: Cond::Oui(&["tuya", "itead", "allterco", "shelly", "sonoff", "signify",
            "philips lighting", "lifx", "lifi labs", "belkin"]),
        supports: &[(C::IotDevice, 30.0)], reason: "The MAC vendor makes smart-home devices" },
    Rule { id: "oui.iot_chip", group: "oui", when: Cond::Oui(&["texas instruments", "silicon lab", "telink",
            "bouffalo", "beken", "realtek semiconductor"]),
        supports: &[(C::IotDevice, 4.0)], reason: "The MAC vendor is a radio-chip maker common in IoT devices" },
    Rule { id: "oui.ubiquiti", group: "oui", when: Cond::Oui(&["ubiquiti"]),
        supports: &[(C::AccessPoint, 15.0), (C::Router, 6.0)], reason: "The MAC vendor is Ubiquiti" },
    Rule { id: "oui.camera", group: "oui", when: Cond::Oui(&["hikvision", "dahua", "axis communications", "reolink",
            "amcrest", "wyze", "uniview", "vivotek", "hanwha"]),
        supports: &[(C::Camera, 40.0)], reason: "The MAC vendor makes IP cameras" },
    Rule { id: "oui.printer", group: "oui", when: Cond::Oui(&["brother", "epson", "canon", "xerox", "lexmark",
            "kyocera", "ricoh", "konica"]),
        supports: &[(C::Printer, 40.0)], reason: "The MAC vendor makes printers" },
    Rule { id: "oui.hp", group: "oui", when: Cond::Oui(&["hewlett", "hp inc"]),
        supports: &[(C::Printer, 8.0), (C::Computer, 3.0), (C::Server, 2.0)], reason: "The MAC vendor is HP" },
    Rule { id: "oui.apple", group: "oui", when: Cond::Oui(&["apple"]),
        supports: &[(C::Phone, 3.0), (C::Tablet, 3.0), (C::Computer, 3.0), (C::MediaStreamer, 2.0),
            (C::SmartSpeaker, 1.5)],
        reason: "The MAC vendor is Apple (iPhone, iPad, Mac, Apple TV, HomePod)" },
    Rule { id: "oui.raspberry", group: "oui", when: Cond::Oui(&["raspberry"]),
        supports: &[(C::Server, 8.0), (C::IotDevice, 3.0), (C::Computer, 1.5)], reason: "The MAC vendor is Raspberry Pi" },
    Rule { id: "oui.samsung", group: "oui", when: Cond::Oui(&["samsung"]),
        supports: &[(C::Phone, 2.5), (C::Tablet, 2.5), (C::Tv, 3.0)], reason: "The MAC vendor is Samsung" },
    Rule { id: "oui.tv", group: "oui", when: Cond::Oui(&["lg electronics", "vizio", "tcl", "hisense", "funai",
            "tpv display"]),
        supports: &[(C::Tv, 15.0)], reason: "The MAC vendor makes TVs" },
    Rule { id: "oui.sony_interactive", group: "oui", when: Cond::Oui(&["sony interactive"]),
        supports: &[(C::GameConsole, 150.0)], reason: "The MAC vendor is Sony Interactive Entertainment (PlayStation)" },
    Rule { id: "oui.sony", group: "oui", when: Cond::Oui(&["sony"]),
        supports: &[(C::Tv, 5.0), (C::Phone, 1.5)], reason: "The MAC vendor is Sony" },
    Rule { id: "oui.nintendo", group: "oui", when: Cond::Oui(&["nintendo"]),
        supports: &[(C::GameConsole, 400.0)], reason: "The MAC vendor is Nintendo" },
    Rule { id: "oui.microsoft", group: "oui", when: Cond::Oui(&["microsoft"]),
        supports: &[(C::GameConsole, 6.0), (C::Computer, 3.0)], reason: "The MAC vendor is Microsoft (Xbox, Surface)" },
    Rule { id: "oui.pc", group: "oui", when: Cond::Oui(&["intel", "liteon", "azurewave", "hon hai",
            "cloud network technology", "dell", "lenovo", "micro-star", "gigabyte"]),
        supports: &[(C::Computer, 8.0), (C::Server, 2.0)], reason: "The MAC vendor makes PCs or PC network cards" },
    Rule { id: "oui.asus", group: "oui", when: Cond::Oui(&["asustek"]),
        supports: &[(C::Router, 3.0), (C::Computer, 3.0)], reason: "The MAC vendor is ASUS (routers and PCs)" },
    Rule { id: "oui.network", group: "oui", when: Cond::Oui(&["netgear", "tp-link", "tp link", "d-link", "linksys",
            "zyxel", "arris", "technicolor", "sagemcom", "eero", "routerboard", "mikrotik", "huawei", "zte"]),
        supports: &[(C::Router, 6.0), (C::AccessPoint, 4.0)], reason: "The MAC vendor makes routers and access points" },
    Rule { id: "oui.avm", group: "oui", when: Cond::Oui(&["avm audiovisuelles", "avm gmbh"]),
        supports: &[(C::Router, 20.0), (C::AccessPoint, 4.0)], reason: "The MAC vendor is AVM (FRITZ!Box)" },
    Rule { id: "oui.enterprise_net", group: "oui", when: Cond::Oui(&["cisco", "aruba", "ruckus", "juniper", "meraki"]),
        supports: &[(C::AccessPoint, 8.0), (C::Router, 5.0)], reason: "The MAC vendor makes enterprise network gear" },
    Rule { id: "oui.nas", group: "oui", when: Cond::Oui(&["synology", "qnap"]),
        supports: &[(C::Nas, 150.0)], reason: "The MAC vendor is a NAS maker" },
    Rule { id: "oui.sonos", group: "oui", when: Cond::Oui(&["sonos"]),
        supports: &[(C::SmartSpeaker, 200.0)], reason: "The MAC vendor is Sonos" },
    Rule { id: "oui.roku", group: "oui", when: Cond::Oui(&["roku"]),
        supports: &[(C::MediaStreamer, 60.0), (C::Tv, 20.0)], reason: "The MAC vendor is Roku" },
    Rule { id: "oui.amazon", group: "oui", when: Cond::Oui(&["amazon"]),
        supports: &[(C::SmartSpeaker, 5.0), (C::MediaStreamer, 4.0), (C::Tablet, 3.0), (C::IotDevice, 2.0)],
        reason: "The MAC vendor is Amazon (Echo, Fire TV, Kindle, Ring)" },
    Rule { id: "oui.google", group: "oui", when: Cond::Oui(&["google"]),
        supports: &[(C::SmartSpeaker, 5.0), (C::MediaStreamer, 5.0), (C::Phone, 1.5)],
        reason: "The MAC vendor is Google (Nest, Chromecast)" },
    Rule { id: "oui.nest", group: "oui", when: Cond::Oui(&["nest labs"]),
        supports: &[(C::IotDevice, 10.0), (C::SmartSpeaker, 3.0)], reason: "The MAC vendor is Nest Labs" },
    Rule { id: "oui.xiaomi", group: "oui", when: Cond::Oui(&["xiaomi"]),
        supports: &[(C::IotDevice, 4.0), (C::Phone, 2.0)], reason: "The MAC vendor is Xiaomi" },
    Rule { id: "oui.phone", group: "oui", when: Cond::Oui(&["oneplus", "guangdong oppo", "vivo mobile",
            "motorola mobility", "fairphone"]),
        supports: &[(C::Phone, 20.0)], reason: "The MAC vendor makes phones" },
];

/// Lowercase text in three views for [`Pat`] matching.
struct Text {
    raw: Vec<String>,
    words: Vec<String>,
    compact: Vec<String>,
}

impl Text {
    fn new<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        let raw: Vec<String> = items.into_iter().map(str::to_lowercase).collect();
        let words =
            raw.iter().flat_map(|s| s.split(|c: char| !c.is_alphanumeric() && c != '_')).filter(|w| !w.is_empty()).map(str::to_string).collect();
        let compact = raw.iter().map(|s| s.chars().filter(|c| c.is_alphanumeric()).collect()).collect();
        Self { raw, words, compact }
    }

    fn matches(&self, pats: &[Pat]) -> bool {
        pats.iter().any(|p| match *p {
            Pat::W(w) => self.words.iter().any(|t| t.starts_with(w)),
            Pat::E(w) => self.words.iter().any(|t| t == w),
            Pat::S(s) => self.raw.iter().any(|t| t.contains(s)),
            Pat::C(s) => self.compact.iter().any(|t| t.contains(s)),
        })
    }
}

/// Pre-processed features.
struct Ctx {
    ports: BTreeSet<u16>,
    names: Text,
    services: Vec<String>,
    mdns_types: Vec<String>,
    http: Text,
    tls: Text,
    vendor: String,
    ttl: Option<u8>,
    gateway: bool,
    randomized: bool,
}

impl Ctx {
    fn new(f: &DeviceFeatures) -> Self {
        let services: Vec<String> = f.services.iter().map(|s| s.trim().to_lowercase()).collect();
        let mdns_types = services.iter().filter(|s| s.starts_with('_')).map(|s| s.split('.').next().unwrap_or("").to_string()).collect();
        let names =
            Text::new(f.names.iter().map(String::as_str).chain(f.attributes.iter().filter(|(k, _)| k.as_str() != "server").map(|(_, v)| v.as_str())));
        let http = Text::new(f.http_titles.iter().chain(&f.http_servers).map(String::as_str).chain(f.attributes.get("server").map(String::as_str)));
        Self {
            ports: f.open_ports.iter().copied().collect(),
            names,
            services,
            mdns_types,
            http,
            tls: Text::new(f.tls_subjects.iter().map(String::as_str)),
            vendor: f.oui_vendor.as_deref().unwrap_or("").to_lowercase(),
            ttl: f.reply_ttl,
            gateway: f.is_gateway,
            randomized: f.mac_randomized,
        }
    }
}

impl Cond {
    fn eval(&self, x: &Ctx) -> bool {
        match *self {
            Cond::Port(p) => x.ports.contains(&p),
            Cond::AnyPort(ps) => ps.iter().any(|p| x.ports.contains(p)),
            Cond::OnlyPorts(ps) => !x.ports.is_empty() && x.ports.iter().all(|p| ps.contains(p)),
            Cond::Name(pats) => x.names.matches(pats),
            Cond::Mdns(types) => x.mdns_types.iter().any(|t| types.contains(&t.as_str())),
            Cond::Ssdp(subs) => x.services.iter().any(|s| !s.starts_with('_') && subs.iter().any(|p| s.contains(p))),
            Cond::Http(pats) => x.http.matches(pats),
            Cond::Tls(pats) => x.tls.matches(pats),
            Cond::Oui(subs) => !x.vendor.is_empty() && subs.iter().any(|s| x.vendor.contains(s)),
            Cond::Gateway => x.gateway,
            Cond::Randomized => x.randomized,
            Cond::TtlWindows => matches!(x.ttl, Some(65..=128)),
            Cond::TtlEmbedded => matches!(x.ttl, Some(129..)),
            Cond::And(cs) => cs.iter().all(|c| c.eval(x)),
            Cond::Not(c) => !c.eval(x),
        }
    }
}

/// Stable snake-case class name, as serialised.
fn slug(c: DeviceClass) -> &'static str {
    match c {
        C::Router => "router",
        C::AccessPoint => "access_point",
        C::Computer => "computer",
        C::Phone => "phone",
        C::Tablet => "tablet",
        C::Printer => "printer",
        C::Tv => "tv",
        C::MediaStreamer => "media_streamer",
        C::SmartSpeaker => "smart_speaker",
        C::Camera => "camera",
        C::Nas => "nas",
        C::GameConsole => "game_console",
        C::IotDevice => "iot_device",
        C::Server => "server",
        C::Unknown => "unknown",
    }
}

/// Fired rules as evidence, and the strongest LR per (group, class).
fn evaluate(f: &DeviceFeatures) -> (Vec<RuleHit>, BTreeMap<(&'static str, DeviceClass), f64>) {
    let ctx = Ctx::new(f);
    let mut hits = Vec::new();
    let mut best: BTreeMap<(&'static str, DeviceClass), f64> = BTreeMap::new();
    for r in RULES.iter().filter(|r| r.when.eval(&ctx)) {
        for &(class, lr) in r.supports {
            hits.push(RuleHit { rule: format!("{}.{}", r.id, slug(class)), reason: r.reason.to_string(), supports: class, weight: lr });
            let e = best.entry((r.group, class)).or_insert(1.0);
            *e = e.max(lr);
        }
    }
    hits.sort_by(|a, b| b.weight.total_cmp(&a.weight).then_with(|| a.rule.cmp(&b.rule)));
    (hits, best)
}

/// Full posterior over all classes (descending), from the grouped LRs.
fn posterior(best: &BTreeMap<(&'static str, DeviceClass), f64>) -> Vec<ClassScore> {
    let total_prior: f64 = PRIOR.iter().map(|p| p.1).sum();
    let logs: Vec<(DeviceClass, f64)> = PRIOR
        .iter()
        .map(|&(class, prior)| {
            let evidence: f64 = best.iter().filter(|((_, c), _)| *c == class).map(|(_, lr)| lr.ln()).sum();
            (class, (prior / total_prior).ln() + TEMPERATURE * evidence)
        })
        .collect();
    let max = logs.iter().map(|l| l.1).fold(f64::NEG_INFINITY, f64::max);
    let z: f64 = logs.iter().map(|l| (l.1 - max).exp()).sum();
    let mut out: Vec<ClassScore> = logs.into_iter().map(|(class, l)| ClassScore { class, p: (l - max).exp() / z }).collect();
    out.sort_by(|a, b| b.p.total_cmp(&a.p).then_with(|| a.class.cmp(&b.class)));
    out
}

/// Classify one device. Pure: same features, same result.
pub fn classify(f: &DeviceFeatures) -> Fingerprint {
    let (evidence, best) = evaluate(f);
    let mut distribution = posterior(&best);
    distribution.truncate(TOP_N);
    let (top, confidence) = distribution.first().map_or((C::Unknown, 0.0), |s| (s.class, s.p));
    let class = if confidence >= DECISION_THRESHOLD { top } else { C::Unknown };
    Fingerprint {
        class,
        confidence,
        distribution,
        vendor: f.oui_vendor.clone(),
        os_family: os_family(f),
        evidence,
        algorithm: format!("{} {}", ALGORITHM.0, ALGORITHM.1),
    }
}

/// OS family from the reply TTL (initial TTL = next of 64/128/255; on-link, so hops ≈ 0), refined by name, service
/// and vendor hints. None without a TTL or a hint.
fn os_family(f: &DeviceFeatures) -> Option<String> {
    let names = Text::new(f.names.iter().map(String::as_str));
    let services: Vec<String> = f.services.iter().map(|s| s.to_lowercase()).collect();
    let vendor = f.oui_vendor.as_deref().unwrap_or("").to_lowercase();
    let apple = names.matches(&[
        Pat::W("iphone"),
        Pat::W("ipad"),
        Pat::W("macbook"),
        Pat::W("imac"),
        Pat::W("homepod"),
        Pat::C("appletv"),
        Pat::C("macmini"),
    ]) || services.iter().any(|s| s.starts_with("_companion-link") || s.starts_with("_apple-mobdev2"))
        || f.open_ports.contains(&62078)
        || vendor.contains("apple");
    let android =
        names.matches(&[Pat::W("android"), Pat::W("pixel"), Pat::W("galaxy")]) || services.iter().any(|s| s.starts_with("_androidtvremote"));
    let windows = names.matches(&[Pat::S("desktop-"), Pat::S("laptop-")]) || f.open_ports.contains(&135) || f.open_ports.contains(&3389);
    let from_ttl = f.reply_ttl.map(|t| match t {
        0..=64 => "linux/unix/apple/android",
        65..=128 => "windows",
        _ => "embedded/network",
    });
    let hint = match (apple, android) {
        (true, false) => Some("apple"),
        (false, true) => Some("android"),
        _ => None,
    };
    let family = match from_ttl {
        Some("linux/unix/apple/android") | None => hint.or(from_ttl).or(windows.then_some("windows")),
        other => other,
    };
    family.map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct B(DeviceFeatures);

    impl B {
        fn ports(mut self, p: &[u16]) -> Self {
            self.0.open_ports = p.to_vec();
            self
        }
        fn names(mut self, n: &[&str]) -> Self {
            self.0.names = n.iter().map(|s| s.to_string()).collect();
            self
        }
        fn svc(mut self, s: &[&str]) -> Self {
            self.0.services = s.iter().map(|s| s.to_string()).collect();
            self
        }
        fn vendor(mut self, v: &str) -> Self {
            self.0.oui_vendor = Some(v.to_string());
            self
        }
        fn ttl(mut self, t: u8) -> Self {
            self.0.reply_ttl = Some(t);
            self
        }
        fn title(mut self, t: &str) -> Self {
            self.0.http_titles.push(t.to_string());
            self
        }
        fn server(mut self, s: &str) -> Self {
            self.0.http_servers.push(s.to_string());
            self
        }
        fn tls(mut self, s: &str) -> Self {
            self.0.tls_subjects.push(s.to_string());
            self
        }
        fn attr(mut self, k: &str, v: &str) -> Self {
            self.0.attributes.insert(k.to_string(), v.to_string());
            self
        }
        fn gw(mut self) -> Self {
            self.0.is_gateway = true;
            self
        }
        fn rnd(mut self) -> Self {
            self.0.mac_randomized = true;
            self
        }
    }

    const IGD: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
    const RENDERER: &str = "urn:schemas-upnp-org:device:MediaRenderer:1";
    const DIAL: &str = "urn:dial-multiscreen-org:service:dial:1";

    /// Synthetic but realistic labelled corpus: (label, description, features).
    fn corpus() -> Vec<(DeviceClass, &'static str, DeviceFeatures)> {
        let v = vec![
            // Routers / APs
            (C::Router, "TP-Link gateway", B::default().gw().ports(&[53, 80, 443]).ttl(64).vendor("TP-LINK TECHNOLOGIES CO.,LTD.").svc(&[IGD])),
            (
                C::Router,
                "FRITZ!Box gateway",
                B::default()
                    .gw()
                    .ports(&[53, 80, 443, 49000])
                    .ttl(64)
                    .vendor("AVM Audiovisuelles Marketing und Computersysteme GmbH")
                    .names(&["fritz.box"]),
            ),
            (C::Router, "bare gateway", B::default().gw().ttl(64)),
            (C::Router, "ISP gateway, admin page only", B::default().gw().ports(&[80, 443]).ttl(255).title("Login").vendor("Sagemcom Broadband SAS")),
            (
                C::Router,
                "MikroTik behind the gateway",
                B::default().ports(&[22, 53, 80, 8291]).ttl(64).title("RouterOS router configuration page").vendor("Routerboard.com"),
            ),
            (C::AccessPoint, "UniFi AP", B::default().ports(&[22, 8080]).ttl(64).vendor("Ubiquiti Inc").tls("CN=UniFi, O=Ubiquiti Inc.")),
            (C::AccessPoint, "eero mesh node (hard)", B::default().ports(&[53, 80, 443]).ttl(64).vendor("eero inc.")),
            (C::AccessPoint, "OpenWrt dumb AP", B::default().ports(&[22, 80]).ttl(64).title("OpenWrt - LuCI").names(&["ap-upstairs"])),
            // Computers
            (C::Computer, "Windows desktop", B::default().ports(&[135, 139, 445]).ttl(128).names(&["DESKTOP-7F3K2LQ"]).vendor("Intel Corporate")),
            (C::Computer, "Windows laptop, random MAC", B::default().ports(&[135, 139, 445, 5040]).ttl(128).rnd().names(&["LAPTOP-RAJ"])),
            (C::Computer, "Windows PC, firewall closed", B::default().ttl(128).vendor("Dell Inc.")),
            (C::Computer, "Windows RDP workstation", B::default().ports(&[135, 445, 3389]).ttl(128).tls("CN=WS-ACCOUNTS-01")),
            (C::Computer, "MacBook", B::default().ttl(64).rnd().names(&["Rajs-MacBook-Pro"]).svc(&["_companion-link._tcp.local"])),
            (
                C::Computer,
                "Mac mini sharing",
                B::default().ports(&[445, 5900]).ttl(64).vendor("Apple, Inc.").names(&["Mac-mini"]).svc(&["_smb._tcp.local", "_rfb._tcp.local"]),
            ),
            (C::Computer, "Linux desktop", B::default().ports(&[22]).ttl(64).names(&["ubuntu-desktop"]).vendor("Lenovo")),
            // Servers
            (C::Server, "Raspberry Pi", B::default().ports(&[22]).ttl(64).vendor("Raspberry Pi Trading Ltd").names(&["raspberrypi"])),
            (C::Server, "home server with Plex", B::default().ports(&[22, 80, 443, 32400]).ttl(64).names(&["homeserver"]).title("Plex")),
            (
                C::Server,
                "Proxmox host",
                B::default().ports(&[22, 8006, 3128]).ttl(64).tls("CN=pve.local, O=PVE Cluster Node, OU=Proxmox Virtual Environment"),
            ),
            (C::Server, "Linux box, SSH only (hard)", B::default().ports(&[22]).ttl(64)),
            (C::Server, "Linux box, SSH and web (hard)", B::default().ports(&[22, 80]).ttl(64)),
            // Printers
            (
                C::Printer,
                "HP printer",
                B::default().ports(&[80, 443, 515, 631, 9100]).ttl(255).names(&["HP1A2B3C"]).vendor("HP Inc.").svc(&[
                    "_ipp._tcp.local",
                    "_pdl-datastream._tcp.local",
                    "_uscan._tcp.local",
                ]),
            ),
            (
                C::Printer,
                "Brother printer",
                B::default().ports(&[80, 515, 631, 9100]).ttl(64).names(&["BRW0080927AFBCE"]).vendor("Brother Industries, LTD."),
            ),
            (
                C::Printer,
                "Epson printer",
                B::default().ports(&[80, 443, 631]).names(&["EPSON1A2B3C"]).svc(&["_ipp._tcp.local"]).vendor("Seiko Epson Corporation"),
            ),
            (C::Printer, "printer, only 9100 (hard)", B::default().ports(&[9100])),
            (C::Printer, "printer, 631 + EWS title", B::default().ports(&[80, 631]).title("HP LaserJet MFP M28w")),
            // Phones / tablets
            (C::Phone, "iPhone, random MAC, only 62078 (hard)", B::default().ports(&[62078]).rnd().ttl(64)),
            (C::Phone, "iPhone, random MAC, nothing (hard)", B::default().rnd().ttl(64)),
            (C::Phone, "named iPhone", B::default().ports(&[62078]).rnd().names(&["Rajs-iPhone"]).svc(&["_companion-link._tcp.local"])),
            (C::Phone, "Android, random MAC", B::default().rnd().ttl(64).names(&["android-3f2e9c1d7a"])),
            (C::Phone, "Galaxy phone", B::default().rnd().ttl(64).names(&["Galaxy-S23"])),
            (C::Phone, "Pixel phone", B::default().rnd().names(&["Pixel-8-Pro"])),
            (C::Phone, "OnePlus, global MAC", B::default().ttl(64).vendor("OnePlus Technology (Shenzhen) Co., Ltd")),
            (C::Tablet, "iPad", B::default().ports(&[62078]).rnd().names(&["Kids-iPad"])),
            (C::Tablet, "Galaxy Tab", B::default().rnd().names(&["Galaxy-Tab-S8"])),
            (C::Tablet, "Kindle Fire", B::default().names(&["Kindle-Fire"]).vendor("Amazon Technologies Inc.")),
            // TVs and streamers
            (
                C::MediaStreamer,
                "Chromecast",
                B::default().ports(&[8008, 8009, 8443]).svc(&["_googlecast._tcp.local"]).names(&["Chromecast-Ultra-4f2a"]).vendor("Google, Inc."),
            ),
            (C::MediaStreamer, "Roku", B::default().ports(&[8060]).svc(&["roku:ecp"]).names(&["Roku-Ultra"]).vendor("Roku, Inc")),
            (
                C::MediaStreamer,
                "Apple TV",
                B::default().ports(&[7000]).names(&["Living Room Apple TV"]).svc(&[
                    "_airplay._tcp.local",
                    "_raop._tcp.local",
                    "_companion-link._tcp.local",
                    "_sleep-proxy._udp.local",
                ]),
            ),
            (
                C::MediaStreamer,
                "Fire TV",
                B::default().names(&["Fire-TV-Stick"]).vendor("Amazon Technologies Inc.").svc(&[DIAL, "_amzn-wplay._tcp.local"]),
            ),
            (C::Tv, "Samsung TV", B::default().svc(&[RENDERER, DIAL]).names(&["[TV] Samsung Q60 Series"]).vendor("Samsung Electronics Co.,Ltd")),
            (
                C::Tv,
                "LG TV",
                B::default().names(&["LGwebOSTV"]).svc(&[DIAL, RENDERER, "_airplay._tcp.local"]).vendor("LG Electronics (Mobile Communications)"),
            ),
            (
                C::Tv,
                "Sony BRAVIA",
                B::default().ports(&[8008, 8009]).names(&["BRAVIA-4K-GB"]).svc(&["_googlecast._tcp.local", "_androidtvremote2._tcp.local"]),
            ),
            (C::Tv, "TV, DLNA renderer only (hard)", B::default().svc(&[RENDERER]).ttl(64)),
            // Speakers
            (C::SmartSpeaker, "Echo Dot", B::default().names(&["Echo-Dot-Kitchen"]).vendor("Amazon Technologies Inc.")),
            (C::SmartSpeaker, "Echo without name (hard)", B::default().ttl(64).vendor("Amazon Technologies Inc.")),
            (
                C::SmartSpeaker,
                "HomePod",
                B::default().names(&["Kitchen-HomePod"]).vendor("Apple, Inc.").svc(&[
                    "_airplay._tcp.local",
                    "_raop._tcp.local",
                    "_companion-link._tcp.local",
                ]),
            ),
            (
                C::SmartSpeaker,
                "Nest Mini",
                B::default().ports(&[8008, 8009, 8443, 10001]).svc(&["_googlecast._tcp.local"]).attr("md", "Google Nest Mini"),
            ),
            (C::SmartSpeaker, "Sonos", B::default().ports(&[1400]).svc(&["urn:schemas-upnp-org:device:ZonePlayer:1"]).vendor("Sonos, Inc.")),
            // Cameras
            (
                C::Camera,
                "Hikvision camera",
                B::default().ports(&[80, 554, 8000]).ttl(64).vendor("Hangzhou Hikvision Digital Technology Co.,Ltd.").server("App-webs/"),
            ),
            (C::Camera, "camera, only RTSP", B::default().ports(&[554]).ttl(64)),
            (C::Camera, "Dahua NVR", B::default().ports(&[80, 554, 37777]).names(&["NVR-Garage"])),
            (C::Camera, "Wyze cam, ping only (hard)", B::default().ttl(64).vendor("Wyze Labs Inc")),
            // NAS
            (
                C::Nas,
                "Synology",
                B::default()
                    .ports(&[22, 80, 139, 443, 445, 5000, 5001])
                    .names(&["DiskStation"])
                    .svc(&["_smb._tcp.local", "_afpovertcp._tcp.local", "_adisk._tcp.local"])
                    .vendor("Synology Incorporated"),
            ),
            (C::Nas, "QNAP", B::default().ports(&[139, 445, 8080]).vendor("QNAP Systems, Inc.").title("QTS")),
            // Consoles
            (C::GameConsole, "Xbox", B::default().names(&["XboxOne"]).ttl(128).vendor("Microsoft Corporation")),
            (C::GameConsole, "PS5", B::default().names(&["PS5-123"]).vendor("Sony Interactive Entertainment Inc.")),
            (C::GameConsole, "Nintendo Switch, ping only", B::default().ttl(64).vendor("Nintendo Co.,Ltd")),
            // IoT
            (C::IotDevice, "Tasmota plug", B::default().ports(&[80]).ttl(255).vendor("Espressif Inc.").title("Tasmota")),
            (C::IotDevice, "Shelly relay", B::default().names(&["shelly1pm-a4cf12"]).vendor("Espressif Inc.").svc(&["_http._tcp.local"])),
            (C::IotDevice, "Tuya bulb", B::default().ports(&[6668]).vendor("Tuya Smart Inc.")),
            (C::IotDevice, "HomeKit sensor", B::default().svc(&["_hap._tcp.local"])),
            (C::IotDevice, "Hue bridge", B::default().ports(&[80, 443]).vendor("Signify Netherlands B.V.")),
            (C::IotDevice, "ESP module, ping only", B::default().ttl(255).vendor("Espressif Inc.")),
            (C::IotDevice, "unknown IoT, no features (hard)", B::default()),
        ];
        v.into_iter().map(|(c, d, b)| (c, d, b.0)).collect()
    }

    #[test]
    fn corpus_accuracy() {
        let corpus = corpus();
        assert!(corpus.len() >= 45, "corpus has {} samples", corpus.len());
        let (mut correct, mut predicted, mut correct_predicted) = (0usize, 0usize, 0usize);
        let mut confusion: BTreeMap<(DeviceClass, DeviceClass), usize> = BTreeMap::new();
        for (label, desc, f) in &corpus {
            let fp = classify(f);
            *confusion.entry((*label, fp.class)).or_default() += 1;
            if fp.confidence < DECISION_THRESHOLD {
                assert_eq!(fp.class, C::Unknown, "{desc}");
            }
            if fp.class == *label {
                correct += 1;
            }
            if fp.class != C::Unknown {
                predicted += 1;
                if fp.class == *label {
                    correct_predicted += 1;
                }
            }
            println!(
                "{desc:45} label={label:?} got={:?} p={:.2} top={:?}",
                fp.class,
                fp.confidence,
                fp.distribution.iter().take(2).map(|s| (s.class, (s.p * 100.0).round())).collect::<Vec<_>>()
            );
        }
        println!("confusion (label -> predicted: count):");
        for ((l, p), n) in &confusion {
            println!("  {l:?} -> {p:?}: {n}");
        }
        let n = corpus.len();
        let acc = correct as f64 / n as f64;
        let precision = correct_predicted as f64 / predicted as f64;
        println!("samples={n} top1={correct}/{n}={acc:.3} committed={predicted} precision={correct_predicted}/{predicted}={precision:.3}");
        // All labels are concrete classes; an Unknown answer counts as wrong here.
        assert!(acc >= 0.70, "top-1 accuracy {acc:.3}");
        // When the classifier commits, it must be right far more often than not.
        assert!(precision >= 0.90, "precision when committing {precision:.3}");
    }

    #[test]
    fn zero_features_is_unknown_with_prior() {
        let fp = classify(&DeviceFeatures::default());
        assert_eq!(fp.class, C::Unknown);
        assert!(fp.evidence.is_empty());
        assert_eq!(fp.os_family, None);
        assert_eq!(fp.vendor, None);
        assert_eq!(fp.algorithm, "fingerprint-tnb 0.1.0");
        let total: f64 = PRIOR.iter().map(|p| p.1).sum();
        let mut prior: Vec<_> = PRIOR.to_vec();
        prior.sort_by(|a, b| b.1.total_cmp(&a.1));
        assert_eq!(fp.distribution.len(), TOP_N);
        for (s, p) in fp.distribution.iter().zip(&prior) {
            assert_eq!(s.class, p.0);
            assert!((s.p - p.1 / total).abs() < 1e-12);
        }
        assert!((fp.confidence - 0.22).abs() < 1e-12);
        // Features that match no rule are the same as no features.
        let fp2 = classify(&B::default().ports(&[12345]).names(&["xq"]).ttl(64).0);
        assert_eq!(fp2.class, C::Unknown);
        assert!(fp2.evidence.is_empty());
        assert_eq!(fp2.distribution, fp.distribution);
    }

    #[test]
    fn prior_sums_to_one_and_rules_are_sane() {
        let total: f64 = PRIOR.iter().map(|p| p.1).sum();
        assert!((total - 1.0).abs() < 1e-9);
        let mut ids = BTreeSet::new();
        for r in RULES {
            assert!(ids.insert(r.id), "duplicate rule id {}", r.id);
            assert!(!r.supports.is_empty() && !r.reason.is_empty());
            for &(c, lr) in r.supports {
                assert!(lr > 1.0, "{}: LR must be > 1", r.id);
                assert_ne!(c, C::Unknown);
            }
        }
    }

    #[test]
    fn probabilities_sum_to_one() {
        for (_, _, f) in corpus() {
            let (_, best) = evaluate(&f);
            let all = posterior(&best);
            assert_eq!(all.len(), PRIOR.len());
            let s: f64 = all.iter().map(|c| c.p).sum();
            assert!((s - 1.0).abs() < 1e-9);
            let fp = classify(&f);
            let top: f64 = fp.distribution.iter().map(|c| c.p).sum();
            assert!(top <= 1.0 + 1e-9);
            assert!(fp.distribution.windows(2).all(|w| w[0].p >= w[1].p));
        }
    }

    #[test]
    fn same_group_does_not_double_count() {
        let one = classify(&B::default().ports(&[9100]).0);
        let two = classify(&B::default().ports(&[9100, 515]).0);
        assert_eq!(two.evidence.len(), 2); // both shown as evidence…
        assert_eq!(one.distribution, two.distribution); // …but only the strongest counts
        // Different groups do add up.
        let three = classify(&B::default().ports(&[9100]).svc(&["_ipp._tcp.local"]).0);
        assert!(three.confidence > one.confidence);
    }

    #[test]
    fn tempering_scales_log_odds() {
        // One rule (port 6668, IoT LR 50) moves IoT's odds against any untouched class by exactly LR^T.
        let (_, best) = evaluate(&B::default().ports(&[6668]).0);
        assert_eq!(best.len(), 1);
        let post = posterior(&best);
        let p = |c| post.iter().find(|s| s.class == c).unwrap().p;
        let prior = |c| PRIOR.iter().find(|s| s.0 == c).unwrap().1;
        let ratio = (p(C::IotDevice) / p(C::Phone)) / (prior(C::IotDevice) / prior(C::Phone));
        assert!((ratio - 50f64.powf(TEMPERATURE)).abs() < 1e-9);
        // Untouched classes keep their prior ratio.
        let r2 = (p(C::Computer) / p(C::Phone)) / (prior(C::Computer) / prior(C::Phone));
        assert!((r2 - 1.0).abs() < 1e-9);
    }

    #[test]
    fn os_family_from_ttl_and_hints() {
        let os = |b: B| classify(&b.0).os_family;
        assert_eq!(os(B::default().ttl(64)).as_deref(), Some("linux/unix/apple/android"));
        assert_eq!(os(B::default().ttl(57)).as_deref(), Some("linux/unix/apple/android"));
        assert_eq!(os(B::default().ttl(128)).as_deref(), Some("windows"));
        assert_eq!(os(B::default().ttl(120)).as_deref(), Some("windows"));
        assert_eq!(os(B::default().ttl(255)).as_deref(), Some("embedded/network"));
        assert_eq!(os(B::default().ttl(64).names(&["Rajs-iPhone"])).as_deref(), Some("apple"));
        assert_eq!(os(B::default().ports(&[62078])).as_deref(), Some("apple"));
        assert_eq!(os(B::default().ttl(64).names(&["android-1234"])).as_deref(), Some("android"));
        assert_eq!(os(B::default().names(&["DESKTOP-ABC"])).as_deref(), Some("windows"));
        assert_eq!(os(B::default().ttl(128).names(&["iphone"])).as_deref(), Some("windows"));
        assert_eq!(os(B::default()), None);
    }

    #[test]
    fn vendor_and_evidence() {
        let fp = classify(&B::default().ports(&[9100]).vendor("Brother Industries, LTD.").0);
        assert_eq!(fp.class, C::Printer);
        assert_eq!(fp.vendor.as_deref(), Some("Brother Industries, LTD."));
        assert_eq!(fp.evidence[0].rule, "port.9100.printer");
        assert!(fp.evidence.iter().all(|h| !h.reason.is_empty()));
        // Name matching is token-based: "camden" is not a camera, "tv" inside "Apple TV" is a streamer.
        assert_ne!(classify(&B::default().names(&["camden-laptop"]).0).class, C::Camera);
        let atv = classify(&B::default().names(&["Living Room Apple TV"]).0);
        assert!(atv.evidence.iter().all(|h| h.supports != C::Tv || h.weight < 100.0));
    }
}
