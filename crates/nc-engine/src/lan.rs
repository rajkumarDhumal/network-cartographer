//! Passive LAN insight: turns per-window service censuses (broadcast/multicast only) into per-device
//! insight, "who uses whom" links, ecosystems, a service catalogue, chatter health and activity patterns.
//!
//! Everything here is derived from announcements every device sends to the whole network (mDNS, SSDP,
//! WS-Discovery, LLMNR, NBNS, …) as heard by an ordinary Wi-Fi client. Census entries are Observed; roles,
//! ecosystems, links and activity patterns are Inferred.
//!
//! Heuristics are deliberately simple and documented next to the code. Output is deterministic (sorted, no
//! hash-order dependence) and bounded (see the `MAX_*` constants).
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, Timelike, Utc};
use nc_model::{
    ActivityProfile, AnnounceProtocol, CatalogueEntry, ChatterHealth, DeviceClass, DeviceInsight, DeviceServices, DeviceSummary, Ecosystem,
    Epistemic, Finding, FindingCategory, LanInsight, ServiceCensus, ServiceLabel, ServiceLink, ServiceUse, Severity, TXT_KEYS,
};

// ---------------------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------------------

/// Service categories used by [`label`].
pub mod categories {
    pub const CASTING: &str = "casting";
    pub const AUDIO: &str = "audio";
    pub const PRINTING: &str = "printing";
    pub const FILE_SHARING: &str = "file_sharing";
    pub const REMOTE_ACCESS: &str = "remote_access";
    pub const SMART_HOME: &str = "smart_home";
    pub const CAMERA: &str = "camera";
    pub const DISCOVERY: &str = "discovery";
    pub const MEDIA: &str = "media";
    pub const WEB_UI: &str = "web_ui";
    pub const OTHER: &str = "other";
}

/// Bounds on the output.
pub const MAX_DEVICES: usize = 1000;
pub const MAX_LINKS: usize = 2000;
pub const MAX_CATALOGUE: usize = 500;
pub const MAX_EVIDENCE: usize = 40;
pub const MAX_HOURLY_BINS: usize = 24 * 14;
pub const MAX_TOP_TALKERS: usize = 10;
pub const MAX_LIST: usize = 32;
pub const MAX_SERVICES_PER_DEVICE: usize = 64;
pub const MAX_NOTES: usize = 60;
const MAX_TYPE_LEN: usize = 160;

/// Rough chatter levels (mean broadcast + multicast packets per second). Rules of thumb, not standards.
pub const BUSY_PPS: f64 = 20.0;
pub const STORM_PPS: f64 = 100.0;

/// Evidence line prefix for devices using LLMNR/NBNS as clients; [`findings`] parses lines with this prefix.
pub const LEGACY_EVIDENCE_PREFIX: &str = "uses spoofable name resolution as a client: ";
/// Evidence line prefix for sensitive offered services.
pub const SENSITIVE_EVIDENCE_PREFIX: &str = "offers sensitive service: ";

/// Service lookup keys that are generic discovery and never count as "who uses whom" evidence.
pub const GENERIC_DISCOVERY_KEYS: &[&str] = &["_services._dns-sd", "ssdp:all", "upnp:rootdevice", "uuid", "_device-info", "wsd:device", "unknown"];

/// UPnP Internet Gateway Device family (port-mapping / routing control). Only the router should offer these.
pub const IGD_KEYS: &[&str] = &[
    "device:internetgatewaydevice",
    "device:wandevice",
    "device:wanconnectiondevice",
    "service:wanipconnection",
    "service:wanpppconnection",
    "service:wanipv6firewallcontrol",
    "service:layer3forwarding",
];

// ---------------------------------------------------------------------------------------------------------
// Service label table
// ---------------------------------------------------------------------------------------------------------

/// (lookup key, label, category, sensitive). Keys: mDNS service name without protocol ("_ipp"), UPnP
/// "{device|service}:{name}" without domain or version, WS-Discovery "wsd:{local name}", or an exact token.
const TABLE: &[(&str, &str, &str, bool)] = &[
    // --- casting ---
    ("_googlecast", "Chromecast / Google Cast receiver", "casting", false),
    ("_googlezone", "Google Cast speaker group", "casting", false),
    ("_airplay", "AirPlay receiver", "casting", false),
    ("_airserver", "AirServer (AirPlay mirroring receiver)", "casting", false),
    ("_amzn-wplay", "Amazon Fire TV / Echo casting (Whisperplay)", "casting", false),
    ("_androidtvremote", "Android TV remote control", "casting", false),
    ("_androidtvremote2", "Android / Google TV remote control", "casting", false),
    ("_viziocast", "Vizio SmartCast TV", "casting", false),
    ("_mediaremotetv", "Apple TV remote control", "casting", false),
    ("roku:ecp", "Roku External Control Protocol", "casting", false),
    ("service:dial", "DIAL casting (Netflix / YouTube second screen)", "casting", false),
    ("device:dial", "DIAL casting receiver", "casting", false),
    ("device:remotecontrolreceiver", "Samsung TV remote control", "casting", false),
    ("service:multiscreenservice", "Samsung TV multiscreen casting", "casting", false),
    ("service:scalarwebapi", "Sony TV control API", "casting", false),
    // --- audio ---
    ("_raop", "AirPlay audio receiver (RAOP)", "audio", false),
    ("_spotify-connect", "Spotify Connect speaker", "audio", false),
    ("_sonos", "Sonos speaker", "audio", false),
    ("_dacp", "iTunes / Music remote control (DACP)", "audio", false),
    ("_touch-able", "Apple Remote app pairing", "audio", false),
    ("_apple-midi", "Network MIDI (RTP-MIDI)", "audio", false),
    ("_snapcast", "Snapcast multi-room audio", "audio", false),
    ("_mpd", "Music Player Daemon", "audio", false),
    ("_pulse-server", "PulseAudio sound server", "audio", false),
    ("_pulse-sink", "PulseAudio output", "audio", false),
    ("device:zoneplayer", "Sonos ZonePlayer", "audio", false),
    ("service:zonegrouptopology", "Sonos zone group topology", "audio", false),
    // --- media ---
    ("_daap", "iTunes / Music library sharing (DAAP)", "media", false),
    ("_dpap", "iPhoto library sharing (DPAP)", "media", false),
    ("_home-sharing", "Apple Home Sharing", "media", false),
    ("_plexmediasvr", "Plex Media Server", "media", false),
    ("_plexclient", "Plex client", "media", false),
    ("_xbmc-jsonrpc", "Kodi media centre (JSON-RPC)", "media", false),
    ("_xbmc-jsonrpc-h", "Kodi media centre (HTTP)", "media", false),
    ("_xbmc-events", "Kodi event server", "media", false),
    ("_tivo-videos", "TiVo video sharing", "media", false),
    ("_nvstream", "NVIDIA GameStream / Moonlight host", "media", false),
    ("device:mediarenderer", "UPnP / DLNA media renderer", "media", false),
    ("device:mediaserver", "UPnP / DLNA media server", "media", false),
    ("service:avtransport", "UPnP AV transport (playback control)", "media", false),
    ("service:renderingcontrol", "UPnP rendering control (volume)", "media", false),
    ("service:connectionmanager", "UPnP connection manager", "media", false),
    ("service:contentdirectory", "UPnP content directory (media library)", "media", false),
    ("service:x_ms_mediareceiverregistrar", "Windows Media receiver registrar", "media", false),
    // --- printing / scanning ---
    ("_ipp", "IPP printer", "printing", false),
    ("_ipps", "IPP printer over TLS", "printing", false),
    ("_printer", "LPD printer", "printing", false),
    ("_pdl-datastream", "Raw / JetDirect printer (port 9100)", "printing", false),
    ("_fax-ipp", "IPP fax", "printing", false),
    ("_privet", "Google Cloud Print (Privet) printer", "printing", false),
    ("_riousbprint", "AirPort USB printer sharing", "printing", false),
    ("_uscan", "eSCL / AirScan scanner", "printing", false),
    ("_uscans", "eSCL / AirScan scanner over TLS", "printing", false),
    ("_scanner", "Network scanner", "printing", false),
    ("_ica-networking", "Apple Image Capture scanner", "printing", false),
    ("device:printer", "UPnP printer", "printing", false),
    ("service:printbasic", "UPnP print service", "printing", false),
    ("device:scanner", "UPnP scanner", "printing", false),
    ("wsd:printdevicetype", "WSD printer", "printing", false),
    ("wsd:printservicetype", "WSD print service", "printing", false),
    ("wsd:scandevicetype", "WSD scanner", "printing", false),
    ("wsd:scanservicetype", "WSD scan service", "printing", false),
    // --- file sharing (sensitive) ---
    ("_smb", "SMB file sharing", "file_sharing", true),
    ("_afpovertcp", "AFP file sharing (Apple)", "file_sharing", true),
    ("_nfs", "NFS file sharing", "file_sharing", true),
    ("_ftp", "FTP file transfer (unencrypted)", "file_sharing", true),
    ("_tftp", "TFTP file transfer (no authentication)", "file_sharing", true),
    ("_webdav", "WebDAV file sharing", "file_sharing", true),
    ("_webdavs", "WebDAV file sharing over TLS", "file_sharing", true),
    ("_sftp-ssh", "SFTP file transfer (SSH)", "file_sharing", true),
    ("_adisk", "Time Machine backup disk", "file_sharing", true),
    ("_odisk", "Apple Remote Disc (optical drive sharing)", "file_sharing", false),
    ("_airdrop", "AirDrop", "file_sharing", false),
    // --- remote access (sensitive) ---
    ("_ssh", "SSH remote login", "remote_access", true),
    ("_rfb", "VNC screen sharing (RFB)", "remote_access", true),
    ("_vnc", "VNC screen sharing", "remote_access", true),
    ("_rdp", "Remote Desktop (RDP)", "remote_access", true),
    ("_telnet", "Telnet remote login (unencrypted)", "remote_access", true),
    ("_net-assistant", "Apple Remote Desktop", "remote_access", true),
    ("_eppc", "Remote Apple Events", "remote_access", true),
    ("_teamviewer", "TeamViewer remote control", "remote_access", true),
    ("_servermgr", "macOS Server administration", "remote_access", true),
    // --- smart home ---
    ("_hap", "HomeKit accessory", "smart_home", false),
    ("_homekit", "HomeKit home hub", "smart_home", false),
    ("_matter", "Matter device (operational)", "smart_home", false),
    ("_matterc", "Matter device ready for pairing", "smart_home", false),
    ("_matterd", "Matter commissioner", "smart_home", false),
    ("_meshcop", "Thread border router", "smart_home", false),
    ("_trel", "Thread radio link over Wi-Fi (TREL)", "smart_home", false),
    ("_srpl-tls", "Thread SRP replication (border routers)", "smart_home", false),
    ("_hue", "Philips Hue bridge", "smart_home", false),
    ("_esphomelib", "ESPHome device", "smart_home", false),
    ("_home-assistant", "Home Assistant", "smart_home", false),
    ("_googlerpc", "Google Home device control", "smart_home", false),
    ("_amzn-alexa", "Amazon Alexa device", "smart_home", false),
    ("_miio", "Xiaomi Mi Home device", "smart_home", false),
    ("_shelly", "Shelly smart relay / plug", "smart_home", false),
    ("_nanoleafapi", "Nanoleaf lights", "smart_home", false),
    ("_nanoleafms", "Nanoleaf lights (music sync)", "smart_home", false),
    ("_elg", "Elgato light / accessory", "smart_home", false),
    ("_lutron", "Lutron Caseta bridge", "smart_home", false),
    ("_leap", "Lutron LEAP control", "smart_home", false),
    ("_wled", "WLED light controller", "smart_home", false),
    ("_ewelink", "eWeLink / Sonoff device", "smart_home", false),
    ("_mqtt", "MQTT broker", "smart_home", false),
    ("_secure-mqtt", "MQTT broker over TLS", "smart_home", false),
    ("_coap", "CoAP device", "smart_home", false),
    ("device:binarylight", "UPnP light switch", "smart_home", false),
    ("device:dimmablelight", "UPnP dimmable light", "smart_home", false),
    ("device:hvac_system", "UPnP thermostat / HVAC", "smart_home", false),
    ("device:controllee", "Belkin WeMo smart plug", "smart_home", false),
    ("device:lightswitch", "Belkin WeMo light switch", "smart_home", false),
    ("device:insight", "Belkin WeMo Insight plug", "smart_home", false),
    // --- camera ---
    ("_rtsp", "RTSP video stream (camera)", "camera", false),
    ("_axis-video", "Axis network camera", "camera", false),
    ("_psia", "PSIA IP camera", "camera", false),
    ("_ptp", "PTP/IP camera transfer", "camera", false),
    ("device:digitalsecuritycamera", "UPnP security camera", "camera", false),
    ("wsd:networkvideotransmitter", "ONVIF IP camera", "camera", false),
    ("wsd:networkvideodisplay", "ONVIF video display", "camera", false),
    // --- discovery / infrastructure ---
    ("_services._dns-sd", "DNS-SD service enumeration", "discovery", false),
    ("_device-info", "Device model info (mDNS)", "discovery", false),
    ("_sleep-proxy", "Bonjour Sleep Proxy", "discovery", false),
    ("_companion-link", "Apple device (Companion Link)", "discovery", false),
    ("_apple-mobdev", "Apple device sync (Wi-Fi)", "discovery", false),
    ("_apple-mobdev2", "Apple device sync / pairing (Wi-Fi)", "discovery", false),
    ("_remotepairing", "Apple device remote pairing", "discovery", false),
    ("_rdlink", "Apple remote display link", "discovery", false),
    ("_apple-pairable", "Apple pairable accessory", "discovery", false),
    ("_workstation", "Computer (workstation announcement)", "discovery", false),
    ("_dns-llq", "DNS long-lived queries", "discovery", false),
    ("_dns-update", "DNS dynamic update", "discovery", false),
    ("_readynas", "NETGEAR ReadyNAS discovery", "discovery", false),
    ("_qdiscover", "QNAP NAS discovery", "discovery", false),
    ("llmnr", "LLMNR name resolution", "discovery", false),
    ("nbns", "NetBIOS name service", "discovery", false),
    ("wpad", "Web proxy auto-discovery (WPAD) lookup", "discovery", false),
    ("uuid", "UPnP device (by UUID)", "discovery", false),
    ("ssdp:all", "SSDP search for all devices", "discovery", false),
    ("upnp:rootdevice", "UPnP root device", "discovery", false),
    ("device:basic", "UPnP basic device", "discovery", false),
    ("wsd:device", "WS-Discovery device", "discovery", false),
    ("wsd:computer", "Windows computer (WS-Discovery)", "discovery", false),
    // --- web UI ---
    ("_http", "Web interface (HTTP)", "web_ui", false),
    ("_https", "Web interface (HTTPS)", "web_ui", false),
    ("_http-alt", "Web interface (HTTP, alternate port)", "web_ui", false),
    // --- other / gateway ---
    ("_airport", "AirPort base station", "other", false),
    ("_presence", "Bonjour messaging presence", "other", false),
    ("_caldav", "CalDAV calendar", "other", false),
    ("_carddav", "CardDAV contacts", "other", false),
    ("_arduino", "Arduino OTA update", "other", false),
    ("device:internetgatewaydevice", "UPnP Internet gateway (port-mapping control)", "other", true),
    ("device:wandevice", "UPnP WAN device (gateway)", "other", true),
    ("device:wanconnectiondevice", "UPnP WAN connection (gateway)", "other", true),
    ("service:wanipconnection", "UPnP WAN IP connection (port-mapping control)", "other", true),
    ("service:wanpppconnection", "UPnP WAN PPP connection (port-mapping control)", "other", true),
    ("service:wanipv6firewallcontrol", "UPnP IPv6 firewall control", "other", true),
    ("service:layer3forwarding", "UPnP layer-3 forwarding control", "other", true),
    ("service:wancommoninterfaceconfig", "UPnP WAN interface statistics", "other", false),
    ("device:landevice", "UPnP LAN device (router)", "other", false),
    ("service:lanhostconfigmanagement", "UPnP LAN host configuration (router)", "other", true),
    ("device:wlanaccesspointdevice", "UPnP Wi-Fi access point", "other", false),
    ("service:wlanconfiguration", "UPnP Wi-Fi configuration", "other", false),
    ("device:wfadevice", "Wi-Fi Protected Setup (WPS) registrar", "other", false),
    ("service:wfawlanconfig", "Wi-Fi Protected Setup (WPS) configuration", "other", false),
];

fn table() -> &'static BTreeMap<&'static str, (&'static str, &'static str, bool)> {
    static T: OnceLock<BTreeMap<&'static str, (&'static str, &'static str, bool)>> = OnceLock::new();
    T.get_or_init(|| TABLE.iter().map(|&(k, l, c, s)| (k, (l, c, s))).collect())
}

/// Number of curated entries in the label table.
pub fn table_len() -> usize {
    TABLE.len()
}

fn is_version(v: &str) -> bool {
    !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Normalises a service type into (canonical type, lookup key).
///
/// - lower-case, trimmed, trailing "." and ".local" removed;
/// - mDNS: instance and subtype prefixes dropped ("Living Room._googlecast._tcp.local" → "_googlecast._tcp",
///   key "_googlecast"; the key ignores _tcp/_udp);
/// - UPnP URNs: version dropped ("urn:schemas-upnp-org:device:MediaRenderer:1" →
///   "urn:schemas-upnp-org:device:mediarenderer", key "device:mediarenderer");
/// - "uuid:…" (an identifier) collapses to "uuid";
/// - WS-Discovery QNames/URIs ("wsdp:Device wprt:PrintDeviceType") → most specific known "wsd:{name}".
pub fn normalize_service_type(raw: &str) -> (String, String) {
    let mut s = raw.trim().to_ascii_lowercase();
    while s.ends_with('.') {
        s.pop();
    }
    if let Some(x) = s.strip_suffix(".local") {
        s = x.trim_end_matches('.').to_string();
    }
    if s.is_empty() {
        return ("unknown".into(), "unknown".into());
    }
    if s.contains("_services._dns-sd") {
        return ("_services._dns-sd._udp".into(), "_services._dns-sd".into());
    }
    if s == "uuid" || s.starts_with("uuid:") {
        return ("uuid".into(), "uuid".into());
    }
    if table().contains_key(s.as_str()) {
        return (s.clone(), s);
    }
    if s.starts_with("urn:") {
        let mut parts: Vec<&str> = s.split(':').collect();
        if parts.len() >= 5 && parts.last().is_some_and(|v| is_version(v)) {
            parts.pop();
        }
        let canonical = parts.join(":");
        let key = if parts.len() >= 4 { format!("{}:{}", parts[2], parts[3..].join(":")) } else { canonical.clone() };
        return (truncate(&canonical), truncate(&key));
    }
    let labels: Vec<&str> = s.split('.').collect();
    if let Some(i) = labels.iter().position(|l| *l == "_tcp" || *l == "_udp")
        && i >= 1
        && labels[i - 1].starts_with('_')
    {
        let name = labels[i - 1];
        return (truncate(&format!("{name}.{}", labels[i])), truncate(name));
    }
    if s.starts_with('_') && !s.contains(' ') {
        let name = labels[0];
        return (truncate(name), truncate(name));
    }
    // WS-Discovery types: one or more QNames / URIs.
    if s.contains(':') || s.contains('/') {
        let mut best: Option<String> = None;
        for tok in s.split_whitespace() {
            let name = tok.rsplit([':', '/']).next().unwrap_or(tok);
            let key = format!("wsd:{name}");
            if table().contains_key(key.as_str()) && (best.is_none() || best.as_deref() == Some("wsd:device")) {
                best = Some(key);
            }
        }
        if let Some(k) = best {
            return (k.clone(), k);
        }
    }
    (truncate(&s), truncate(&s))
}

fn truncate(s: &str) -> String {
    s.chars().take(MAX_TYPE_LEN).collect()
}

fn generic_label(canonical: &str, key: &str) -> String {
    if let Some(name) = key.strip_prefix('_') {
        return format!("{name} service (mDNS)");
    }
    if canonical.starts_with("urn:")
        && let Some((kind, name)) = key.split_once(':')
    {
        return format!("UPnP {name} {kind}");
    }
    format!("{canonical} service")
}

/// Human label, category and sensitivity for a service type (mDNS, SSDP URN, …). Unknown types get a
/// cleaned-up generic label with category "other".
pub fn label(service_type: &str) -> ServiceLabel {
    let (canonical, key) = normalize_service_type(service_type);
    label_normalized(&canonical, &key)
}

fn label_normalized(canonical: &str, key: &str) -> ServiceLabel {
    match table().get(key) {
        Some(&(l, c, s)) => ServiceLabel { service_type: canonical.to_string(), label: l.into(), category: c.into(), sensitive: s },
        None => ServiceLabel {
            service_type: canonical.to_string(),
            label: generic_label(canonical, key),
            category: categories::OTHER.into(),
            sensitive: false,
        },
    }
}

/// The lookup key of a service type (see [`normalize_service_type`]).
pub fn service_key(service_type: &str) -> String {
    normalize_service_type(service_type).1
}

/// UPnP IGD family (port-mapping control).
pub fn is_igd(service_type: &str) -> bool {
    IGD_KEYS.contains(&service_key(service_type).as_str())
}

// ---------------------------------------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------------------------------------

fn norm_mac(m: &str) -> String {
    m.trim().to_ascii_lowercase().replace('-', ":")
}

fn proto_name(p: AnnounceProtocol) -> &'static str {
    match p {
        AnnounceProtocol::Mdns => "mDNS",
        AnnounceProtocol::Ssdp => "SSDP",
        AnnounceProtocol::Llmnr => "LLMNR",
        AnnounceProtocol::Nbns => "NBNS",
        AnnounceProtocol::WsDiscovery => "WS-Discovery",
    }
}

#[derive(Default)]
struct NormCache(HashMap<String, (String, String)>);

impl NormCache {
    fn get(&mut self, raw: &str) -> &(String, String) {
        if !self.0.contains_key(raw) {
            self.0.insert(raw.to_string(), normalize_service_type(raw));
        }
        &self.0[raw]
    }
}

fn set_bit(bits: &mut [u64], i: u32) {
    bits[(i / 64) as usize] |= 1u64 << (i % 64);
}

/// Window set widened by one window on each side ("same or adjacent window").
fn dilate(bits: &[u64]) -> Vec<u64> {
    let n = bits.len();
    (0..n)
        .map(|i| {
            let mut v = bits[i] | (bits[i] << 1) | (bits[i] >> 1);
            if i > 0 {
                v |= bits[i - 1] >> 63;
            }
            if i + 1 < n {
                v |= bits[i + 1] << 63;
            }
            v
        })
        .collect()
}

/// (popcount, highest set bit) of a & b.
fn and_stats(a: &[u64], b: &[u64]) -> (u32, Option<u32>) {
    let mut count = 0;
    let mut high = None;
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        let v = x & y;
        if v != 0 {
            count += v.count_ones();
            high = Some(i as u32 * 64 + 63 - v.leading_zeros());
        }
    }
    (count, high)
}

struct UseAcc {
    protocol: AnnounceProtocol,
    key: String,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    windows: u32,
    last_w: Option<u32>,
    bits: Vec<u64>,
    ports: BTreeSet<u16>,
    instances: BTreeSet<String>,
    servers: BTreeSet<String>,
    count: u64,
}

impl UseAcc {
    fn new(protocol: AnnounceProtocol, key: &str, s: DateTime<Utc>, e: DateTime<Utc>, words: usize) -> Self {
        Self {
            protocol,
            key: key.to_string(),
            first: s,
            last: e,
            windows: 0,
            last_w: None,
            bits: vec![0; words],
            ports: BTreeSet::new(),
            instances: BTreeSet::new(),
            servers: BTreeSet::new(),
            count: 0,
        }
    }

    fn touch(&mut self, w: u32, s: DateTime<Utc>, e: DateTime<Utc>) {
        self.first = self.first.min(s);
        self.last = self.last.max(e);
        if self.last_w != Some(w) {
            self.windows += 1;
            self.last_w = Some(w);
            set_bit(&mut self.bits, w);
        }
    }
}

struct DevAcc {
    ipv4: Option<(DateTime<Utc>, String)>,
    ipv6: BTreeSet<String>,
    names: BTreeSet<String>,
    groups: BTreeSet<String>,
    legacy: BTreeSet<String>,
    offers: BTreeMap<String, UseAcc>,
    seeks: BTreeMap<String, UseAcc>,
    /// TXT key → (time, value): latest wins, ties by larger value.
    txt: BTreeMap<String, (DateTime<Utc>, String)>,
    packets: u64,
    per_window: Vec<(u32, u64)>,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
}

fn insert_bounded(set: &mut BTreeSet<String>, v: &str, max: usize) {
    let v = v.trim();
    if v.is_empty() || set.contains(v) {
        return;
    }
    if set.len() < max {
        set.insert(v.to_string());
    }
}

impl DevAcc {
    fn new(s: DateTime<Utc>, e: DateTime<Utc>) -> Self {
        Self {
            ipv4: None,
            ipv6: BTreeSet::new(),
            names: BTreeSet::new(),
            groups: BTreeSet::new(),
            legacy: BTreeSet::new(),
            offers: BTreeMap::new(),
            seeks: BTreeMap::new(),
            txt: BTreeMap::new(),
            packets: 0,
            per_window: Vec::new(),
            first: s,
            last: e,
        }
    }

    fn absorb(&mut self, d: &DeviceServices, w: u32, s: DateTime<Utc>, e: DateTime<Utc>, words: usize, cache: &mut NormCache) {
        self.first = self.first.min(s);
        self.last = self.last.max(e);
        if let Some(ip) = d.ipv4.as_deref().map(str::trim).filter(|x| !x.is_empty()) {
            let better = match &self.ipv4 {
                None => true,
                Some((t, old)) => e > *t || (e == *t && ip > old.as_str()),
            };
            if better {
                self.ipv4 = Some((e, ip.to_string()));
            }
        }
        for v in &d.ipv6 {
            insert_bounded(&mut self.ipv6, &v.to_ascii_lowercase(), MAX_LIST);
        }
        for v in &d.names {
            insert_bounded(&mut self.names, v, MAX_LIST);
        }
        for v in &d.multicast_groups {
            insert_bounded(&mut self.groups, &v.to_ascii_lowercase(), MAX_LIST);
        }
        for v in &d.legacy_name_queries {
            insert_bounded(&mut self.legacy, &v.to_ascii_lowercase(), 8);
        }
        for o in &d.offers {
            let (canon, key) = cache.get(&o.service_type);
            if !self.offers.contains_key(canon) {
                if self.offers.len() >= MAX_SERVICES_PER_DEVICE * 2 {
                    continue;
                }
                self.offers.insert(canon.clone(), UseAcc::new(o.protocol, key, s, e, words));
            }
            let a = self.offers.get_mut(canon).expect("inserted");
            a.touch(w, s, e);
            if let Some(p) = o.port
                && a.ports.len() < 8
            {
                a.ports.insert(p);
            }
            if let Some(i) = &o.instance {
                insert_bounded(&mut a.instances, i, 8);
            }
            if let Some(sv) = &o.server {
                insert_bounded(&mut a.servers, sv, 4);
            }
            for (k, v) in &o.txt {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if v.is_empty() || !TXT_KEYS.contains(&k.as_str()) {
                    continue;
                }
                let newer = match self.txt.get(&k) {
                    None => true,
                    Some((t, old)) => e > *t || (e == *t && v > old.as_str()),
                };
                if newer {
                    self.txt.insert(k, (e, v.chars().take(120).collect()));
                }
            }
        }
        for q in &d.seeks {
            let (canon, key) = cache.get(&q.service_type);
            if !self.seeks.contains_key(canon) {
                if self.seeks.len() >= MAX_SERVICES_PER_DEVICE * 2 {
                    continue;
                }
                self.seeks.insert(canon.clone(), UseAcc::new(q.protocol, key, s, e, words));
            }
            let a = self.seeks.get_mut(canon).expect("inserted");
            a.touch(w, s, e);
            a.count += u64::from(q.count.max(1));
        }
        self.packets += d.packets;
        match self.per_window.last_mut() {
            Some((lw, p)) if *lw == w => *p += d.packets,
            _ => self.per_window.push((w, d.packets)),
        }
    }

    fn offers_key(&self, k: &str) -> bool {
        self.offers.values().any(|a| a.key == k)
    }
    fn seeks_key(&self, k: &str) -> bool {
        self.seeks.values().any(|a| a.key == k)
    }
    fn offers_any(&self, ks: &[&str]) -> bool {
        self.offers.values().any(|a| ks.contains(&a.key.as_str()))
    }
    fn seeks_any(&self, ks: &[&str]) -> bool {
        self.seeks.values().any(|a| ks.contains(&a.key.as_str()))
    }
    fn offers_category(&self, cat: &str) -> bool {
        self.offers.iter().any(|(c, a)| label_normalized(c, &a.key).category == cat)
    }
    fn txt(&self, k: &str) -> Option<&str> {
        self.txt.get(k).map(|(_, v)| v.as_str())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Device descriptors
// ---------------------------------------------------------------------------------------------------------

const CAST_RECEIVER_KEYS: &[&str] = &[
    "_googlecast",
    "_airplay",
    "_airserver",
    "_amzn-wplay",
    "service:dial",
    "device:dial",
    "roku:ecp",
    "device:mediarenderer",
    "_viziocast",
    "service:multiscreenservice",
];
const CAST_SEEK_KEYS: &[&str] = &[
    "_googlecast",
    "_airplay",
    "_raop",
    "_amzn-wplay",
    "service:dial",
    "device:dial",
    "roku:ecp",
    "_androidtvremote",
    "_androidtvremote2",
    "_spotify-connect",
    "device:mediarenderer",
    "_viziocast",
    "_googlezone",
];
const PRINTER_KEYS: &[&str] = &[
    "_ipp",
    "_ipps",
    "_printer",
    "_pdl-datastream",
    "_fax-ipp",
    "_privet",
    "_riousbprint",
    "wsd:printdevicetype",
    "wsd:printservicetype",
    "device:printer",
    "service:printbasic",
];
const SCANNER_KEYS: &[&str] = &["_uscan", "_uscans", "_scanner", "_ica-networking", "wsd:scandevicetype", "wsd:scanservicetype", "device:scanner"];
const FILE_KEYS: &[&str] = &["_smb", "_afpovertcp", "_nfs", "_ftp", "_tftp", "_webdav", "_webdavs", "_sftp-ssh", "_adisk"];
const HUB_KEYS: &[&str] = &["_homekit", "_meshcop", "_matterd", "_home-assistant", "_hue", "_lutron", "_leap"];
const SPEAKER_KEYS: &[&str] = &["_raop", "_spotify-connect", "_sonos", "device:zoneplayer", "_snapcast"];
const TV_KEYS: &[&str] = &[
    "_androidtvremote",
    "_androidtvremote2",
    "_amzn-wplay",
    "roku:ecp",
    "device:remotecontrolreceiver",
    "service:scalarwebapi",
    "_viziocast",
    "service:multiscreenservice",
    "_mediaremotetv",
];
const COMPUTER_KEYS: &[&str] = &["_workstation", "_smb", "_ssh", "_rfb", "_vnc", "_rdp", "_sftp-ssh", "wsd:computer", "_net-assistant", "_eppc"];
const MEDIA_SERVER_KEYS: &[&str] = &["device:mediaserver", "service:contentdirectory", "_plexmediasvr", "_daap", "_dpap", "_home-sharing"];
const APPLE_CLIENT_KEYS: &[&str] = &["_companion-link", "_apple-mobdev", "_apple-mobdev2", "_remotepairing"];

/// Brand fragments (lower case) → manufacturer. Fragments of 3 chars or fewer must match a whole token.
const BRANDS: &[(&str, &str)] = &[
    ("chromecast", "Google"),
    ("google", "Google"),
    ("nest", "Google"),
    ("appletv", "Apple"),
    ("apple tv", "Apple"),
    ("homepod", "Apple"),
    ("audioaccessory", "Apple"),
    ("macbook", "Apple"),
    ("imac", "Apple"),
    ("macmini", "Apple"),
    ("iphone", "Apple"),
    ("ipad", "Apple"),
    ("airport", "Apple"),
    ("darwin", "Apple"),
    ("sonos", "Sonos"),
    ("roku", "Roku"),
    ("samsung", "Samsung"),
    ("tizen", "Samsung"),
    ("webos", "LG"),
    ("lg", "LG"),
    ("bravia", "Sony"),
    ("sony", "Sony"),
    ("ipbridge", "Signify (Philips Hue)"),
    ("philips", "Philips"),
    ("synology", "Synology"),
    ("qnap", "QNAP"),
    ("officejet", "HP"),
    ("laserjet", "HP"),
    ("deskjet", "HP"),
    ("hp", "HP"),
    ("epson", "Epson"),
    ("canon", "Canon"),
    ("brother", "Brother"),
    ("xerox", "Xerox"),
    ("amazon", "Amazon"),
    ("fire tv", "Amazon"),
    ("nvidia", "NVIDIA"),
    ("shield", "NVIDIA"),
    ("xbox", "Microsoft"),
    ("netgear", "NETGEAR"),
    ("tp-link", "TP-Link"),
    ("asus", "ASUS"),
    ("fritz", "AVM"),
    ("ubiquiti", "Ubiquiti"),
    ("unifi", "Ubiquiti"),
    ("espressif", "Espressif"),
    ("shelly", "Shelly"),
    ("ecobee", "ecobee"),
    ("lutron", "Lutron"),
    ("nanoleaf", "Nanoleaf"),
    ("wemo", "Belkin"),
    ("belkin", "Belkin"),
    ("vizio", "Vizio"),
    ("tcl", "TCL"),
    ("hisense", "Hisense"),
    ("bose", "Bose"),
    ("denon", "Denon"),
    ("yamaha", "Yamaha"),
    ("raspberry", "Raspberry Pi"),
];

fn brand_of(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    let tokens: Vec<&str> = low.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).collect();
    BRANDS.iter().find(|(frag, _)| if frag.len() <= 3 { tokens.contains(frag) } else { low.contains(frag) }).map(|(_, b)| *b)
}

fn clean_value(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches('(').trim_end_matches(')').trim();
    if v.is_empty() || v.len() > 80 { None } else { Some(v.to_string()) }
}

fn is_hex_run(s: &str, min: usize) -> bool {
    let h: String = s.chars().filter(|c| *c != '-' && *c != ':').collect();
    h.len() >= min && h.chars().all(|c| c.is_ascii_hexdigit())
}

/// Strips hardware-id-like parts from an instance name ("AABBCCDDEEFF@Kitchen" → "Kitchen",
/// "Chromecast-Ultra-0123456789abcdef0123456789abcdef" → "Chromecast-Ultra").
fn clean_instance(i: &str) -> Option<String> {
    let mut s = i.trim();
    if let Some((pre, post)) = s.split_once('@')
        && is_hex_run(pre, 12)
    {
        s = post.trim();
    }
    let mut out = s.to_string();
    if let Some(pos) = out.rfind('-')
        && is_hex_run(&out[pos + 1..], 12)
    {
        out.truncate(pos);
    }
    let out = out.trim().to_string();
    if out.is_empty() || is_hex_run(&out, 12) || out.len() > 80 { None } else { Some(out) }
}

/// OS hints from an SSDP SERVER header ("Linux/4.9 UPnP/1.0 …").
fn server_os_hints(server: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in server.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()) {
        let (name, ver) = tok.split_once('/').unwrap_or((tok, ""));
        let low = name.to_ascii_lowercase();
        let ver = ver.trim_matches(|c: char| c == '(' || c == ')');
        let os = match low.as_str() {
            "linux" => Some("Linux"),
            "darwin" => Some("Darwin (macOS / iOS)"),
            "windows" | "microsoft-windows" | "windows_nt" | "microsoft-windows-nt" => Some("Windows"),
            "android" => Some("Android"),
            "freebsd" => Some("FreeBSD"),
            "tizen" => Some("Tizen"),
            "webos" => Some("webOS"),
            "ios" => Some("iOS"),
            "ecos" | "threadx" | "freertos" | "rtos" | "vxworks" | "lwip" => Some("embedded RTOS"),
            _ => None,
        };
        if let Some(os) = os {
            let hint = if ver.is_empty() || os == "embedded RTOS" { format!("{os} (SSDP server)") } else { format!("{os} {ver} (SSDP server)") };
            if !out.contains(&hint) {
                out.push(hint);
            }
        }
    }
    out
}

fn is_personal_class(c: DeviceClass) -> bool {
    matches!(c, DeviceClass::Phone | DeviceClass::Computer | DeviceClass::Tablet)
}

fn class_role(c: DeviceClass) -> Option<&'static str> {
    Some(match c {
        DeviceClass::Router => "router or gateway",
        DeviceClass::AccessPoint => "access point",
        DeviceClass::Computer => "computer",
        DeviceClass::Phone => "phone",
        DeviceClass::Tablet => "tablet",
        DeviceClass::Printer => "printer",
        DeviceClass::Tv => "TV / streaming box",
        DeviceClass::MediaStreamer => "media receiver",
        DeviceClass::SmartSpeaker => "speaker",
        DeviceClass::Camera => "camera",
        DeviceClass::Nas => "file server",
        DeviceClass::GameConsole => "game console",
        DeviceClass::IotDevice => "smart-home device",
        DeviceClass::Server => "server",
        DeviceClass::Unknown => return None,
    })
}

fn fmt_time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn fmt_dur(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 120 {
        format!("{secs} s")
    } else if secs < 2 * 3600 {
        format!("{} min", (secs + 30) / 60)
    } else if secs < 48 * 3600 {
        format!("{} h", (secs + 1800) / 3600)
    } else {
        format!("{} days", (secs + 43_200) / 86_400)
    }
}

struct Ctx<'a> {
    starts: &'a [DateTime<Utc>],
    n: usize,
    spacing_s: f64,
    now: DateTime<Utc>,
    listening_hours: &'a [i64],
}

fn hour_index(t: DateTime<Utc>) -> i64 {
    t.timestamp().div_euclid(3600)
}

/// Activity profile from the windows a device was heard in.
///
/// - **Heartbeat:** gaps between consecutive heard windows are bucketed in units of the typical window
///   spacing; a bucket holding ≥ 60 % of ≥ 4 gaps is the dominant period.
/// - **Always-on / intermittent:** share of capture windows it was heard in between first and last heard.
/// - **Silent since:** it had been regular, ≥ 3 later windows (and ≥ 3 periods) did not hear it, and it is
///   silent for ≥ max(3 periods, 30 min) at `now`. Windows the laptop did not capture are not evidence.
/// - **Nightly reboot:** bursts (≥ 3× the device's median packets per window, or reappearance after ≥ 3
///   missed windows and ≥ 30 min) at the same UTC hour on ≥ 3 different days, ≥ half of all bursts.
fn activity(acc: &DevAcc, ctx: &Ctx) -> Option<ActivityProfile> {
    let heard: Vec<usize> = acc.per_window.iter().map(|(w, _)| *w as usize).collect();
    let k = heard.len();
    if k == 0 {
        return None;
    }
    let mut patterns = Vec::new();
    let (first_i, last_i) = (heard[0], heard[k - 1]);
    let ratio = k as f64 / (last_i - first_i + 1) as f64;

    let mut period: Option<i64> = None;
    if k >= 5 {
        let mut buckets: BTreeMap<i64, u32> = BTreeMap::new();
        for p in heard.windows(2) {
            let g = (ctx.starts[p[1]] - ctx.starts[p[0]]).num_milliseconds() as f64 / 1000.0;
            let b = (g / ctx.spacing_s).round().max(1.0) as i64;
            *buckets.entry(b).or_default() += 1;
        }
        let total = (k - 1) as f64;
        if let Some((b, c)) = buckets.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            && f64::from(*c) >= 0.6 * total
        {
            period = Some(*b);
        }
    }
    let spacing = ctx.spacing_s.round() as i64;
    match period {
        Some(1) => patterns.push(format!("heartbeat: heard in consecutive capture windows (at least every {})", fmt_dur(spacing))),
        Some(b) => patterns.push(format!("chatters about every {} (heartbeat)", fmt_dur(b * spacing))),
        None => {}
    }
    let pct = (ratio * 100.0).round();
    if k >= 6 && ratio >= 0.9 {
        patterns.push(format!("always on: heard in {pct}% of capture windows while present"));
    } else if k >= 2 && ratio < 0.5 && !matches!(period, Some(b) if b > 1) {
        patterns.push(format!("intermittent: heard in {pct}% of capture windows between first and last heard"));
    }

    let windows_after = ctx.n - 1 - last_i;
    let regular = k >= 4 && (period.is_some() || ratio >= 0.5);
    let expected = period.unwrap_or(1).max(1);
    let silent_s = (ctx.now - acc.last).num_seconds();
    if regular && windows_after as i64 >= (3 * expected).max(3) && silent_s as f64 >= (3.0 * expected as f64 * ctx.spacing_s).max(1800.0) {
        patterns.push(format!(
            "silent since {} ({} ago) after being heard regularly; {windows_after} later capture windows did not hear it",
            fmt_time(acc.last),
            fmt_dur(silent_s)
        ));
    }
    if let Some(p) = nightly(acc, ctx) {
        patterns.push(p);
    }

    let mut by_hour: BTreeMap<i64, u64> = BTreeMap::new();
    for (w, p) in &acc.per_window {
        *by_hour.entry(hour_index(ctx.starts[*w as usize])).or_default() += p;
    }
    let hourly = ctx
        .listening_hours
        .iter()
        .map(|h| (DateTime::from_timestamp(h * 3600, 0).unwrap_or_default(), by_hour.get(h).copied().unwrap_or(0)))
        .collect();
    Some(ActivityProfile { hourly, patterns, last_heard: acc.last })
}

fn nightly(acc: &DevAcc, ctx: &Ctx) -> Option<String> {
    if acc.per_window.len() < 6 {
        return None;
    }
    let mut sorted: Vec<u64> = acc.per_window.iter().map(|(_, p)| *p).collect();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    let thresh = (median * 3).max(median + 20);
    let mut bursts: Vec<DateTime<Utc>> = Vec::new();
    let mut prev: Option<u32> = None;
    for &(w, p) in &acc.per_window {
        let t = ctx.starts[w as usize];
        let reappear = prev.is_some_and(|pw| w - pw >= 4 && (t - ctx.starts[pw as usize]).num_minutes() >= 30);
        if p >= thresh || reappear {
            bursts.push(t);
        }
        prev = Some(w);
    }
    if bursts.len() < 3 {
        return None;
    }
    let mut by_hour: BTreeMap<u32, BTreeSet<NaiveDate>> = BTreeMap::new();
    for t in &bursts {
        by_hour.entry(t.hour()).or_default().insert(t.date_naive());
    }
    let (h, days) = by_hour.iter().max_by(|a, b| a.1.len().cmp(&b.1.len()).then(b.0.cmp(a.0)))?;
    let in_hour = bursts.iter().filter(|t| t.hour() == *h).count();
    if days.len() < 3 || in_hour * 2 < bursts.len() {
        return None;
    }
    Some(format!("bursts of announcements around {h:02}:00 UTC on {} different days (nightly reboot or scheduled restart?)", days.len()))
}

// ---------------------------------------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------------------------------------

struct Work<'a> {
    mac: String,
    acc: DevAcc,
    inv: Option<&'a DeviceSummary>,
    insight: DeviceInsight,
    display: String,
}

fn to_use(canon: &str, a: &UseAcc) -> ServiceUse {
    let l = label_normalized(canon, &a.key);
    ServiceUse { service_type: canon.to_string(), label: l.label, category: l.category, first_seen: a.first, last_seen: a.last, windows: a.windows }
}

fn push_ev(ev: &mut Vec<String>, line: String) {
    if ev.len() < MAX_EVIDENCE && !ev.contains(&line) {
        ev.push(line);
    }
}

fn describe(mac: &str, acc: &DevAcc, inv: Option<(&DeviceSummary, &str)>) -> DeviceInsight {
    let mut ev: Vec<String> = Vec::new();
    let class = inv.and_then(|(d, _)| d.fingerprint.as_ref()).map(|f| f.class);
    if let Some((d, how)) = inv {
        push_ev(&mut ev, format!("matched inventory device \"{}\" by {how}", d.display_name));
    }

    // Model / friendly name / manufacturer from TXT and SSDP server.
    let model_key = ["md", "model", "usb_mdl", "ty", "product", "rpmd", "am"].into_iter().find(|k| acc.txt(k).and_then(clean_value).is_some());
    let model = model_key.and_then(|k| acc.txt(k)).and_then(clean_value);
    let mut friendly = acc.txt("fn").and_then(clean_value);
    if friendly.is_none() {
        let rank = |c: &str| match c {
            "casting" | "audio" => 0,
            "printing" | "smart_home" | "media" | "camera" => 1,
            _ => 2,
        };
        friendly = acc
            .offers
            .iter()
            .filter_map(|(c, a)| {
                let r = rank(&label_normalized(c, &a.key).category);
                a.instances.iter().find_map(|i| clean_instance(i)).map(|i| (r, i))
            })
            .min()
            .map(|(_, i)| i);
    }
    let servers: BTreeSet<&str> = acc.offers.values().flat_map(|a| a.servers.iter().map(String::as_str)).collect();
    let apple_txt = acc.txt("osxvers").is_some() || acc.txt("rpmd").is_some() || acc.txt("am").is_some();
    let manufacturer = ["usb_mfg", "manufacturer"]
        .into_iter()
        .find_map(|k| acc.txt(k).and_then(clean_value))
        .or_else(|| model.as_deref().and_then(brand_of).map(str::to_string))
        .or_else(|| servers.iter().find_map(|s| brand_of(s)).map(str::to_string))
        .or_else(|| (apple_txt || acc.offers_key("_companion-link")).then(|| "Apple".to_string()))
        .or_else(|| inv.and_then(|(d, _)| d.fingerprint.as_ref().and_then(|f| f.vendor.clone()).or(d.vendor.clone())));

    // OS hints.
    let mut os: Vec<String> = Vec::new();
    for s in &servers {
        for h in server_os_hints(s) {
            if !os.contains(&h) {
                os.push(h);
            }
        }
    }
    if !acc.legacy.is_empty() {
        let l: Vec<String> = acc.legacy.iter().map(|x| x.to_ascii_uppercase()).collect();
        os.push(format!("Windows ({} client)", l.join(" + ")));
    }
    if let Some(v) = acc.txt("osxvers") {
        os.push(format!("macOS (TXT osxvers={v})"));
    }
    if acc.offers_key("_companion-link") || acc.seeks_key("_companion-link") {
        os.push("Apple OS: iOS / iPadOS / macOS / tvOS (_companion-link)".into());
    }
    if acc.offers_key("wsd:computer") {
        os.push("Windows (WS-Discovery computer)".into());
    }
    if acc.offers_key("_workstation") {
        os.push("Linux / Unix likely (Avahi _workstation)".into());
    }
    if let Some(f) = inv.and_then(|(d, _)| d.fingerprint.as_ref()).and_then(|f| f.os_family.as_deref()) {
        os.push(format!("{f} (inventory fingerprint)"));
    }
    os.truncate(8);

    // Roles.
    let model_low = model.clone().unwrap_or_default().to_ascii_lowercase();
    let mut roles: BTreeSet<&str> = BTreeSet::new();
    let gateway = acc.offers_any(IGD_KEYS);
    let printer = acc.offers_any(PRINTER_KEYS);
    let camera = acc.offers_category(categories::CAMERA);
    let tv = acc.offers_any(TV_KEYS)
        || model_low.contains("appletv")
        || model_low.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == "tv")
        || model_low.contains("bravia")
        || model_low.contains("shield");
    let receiver = acc.offers_any(CAST_RECEIVER_KEYS);
    if receiver {
        roles.insert("media receiver");
    }
    if acc.seeks_any(CAST_SEEK_KEYS) && !receiver {
        roles.insert("casting controller");
    }
    if printer {
        roles.insert("printer");
    }
    if acc.offers_any(SCANNER_KEYS) {
        roles.insert("scanner");
    }
    if acc.offers_any(FILE_KEYS) {
        roles.insert("file server");
    }
    let hap_bridge = acc.offers_key("_hap")
        && acc.offers.values().flat_map(|a| a.instances.iter()).chain(acc.names.iter()).any(|i| {
            let l = i.to_ascii_lowercase();
            l.contains("bridge") || l.contains("hub") || l.contains("homebridge")
        });
    let hub = acc.offers_any(HUB_KEYS) || hap_bridge;
    if hub {
        roles.insert("smart-home hub");
    } else if acc.offers_category(categories::SMART_HOME) {
        roles.insert("smart-home device");
    }
    if acc.offers_key("_meshcop") {
        roles.insert("Thread border router");
    }
    if acc.offers_any(&["_matter", "_matterc"]) {
        roles.insert("Matter device");
    }
    if camera {
        roles.insert("camera");
    }
    if tv {
        roles.insert("TV / streaming box");
    }
    if gateway {
        roles.insert("router or gateway");
    }
    let computer_svc = acc.offers_any(COMPUTER_KEYS) || acc.txt("osxvers").is_some();
    let computer = computer_svc && !gateway && !printer && !camera && !tv;
    if computer {
        roles.insert("computer");
    }
    let speaker_model = ["homepod", "audioaccessory", "echo", "nest audio", "home mini", "nest mini", "sonos"].iter().any(|m| model_low.contains(m));
    if (acc.offers_any(SPEAKER_KEYS) && !tv && !computer) || speaker_model {
        roles.insert("speaker");
    }
    if acc.offers_any(MEDIA_SERVER_KEYS) {
        roles.insert("media server");
    }
    if acc.offers_key("_nvstream") {
        roles.insert("game streaming host");
    }

    // Personal device: inventory class first, strong hints only when unclassified.
    let receiver_like = receiver
        || printer
        || camera
        || gateway
        || hub
        || acc.offers_any(SPEAKER_KEYS)
        || acc.offers_any(SCANNER_KEYS)
        || acc.offers_any(&["_hap", "_homekit", "_sleep-proxy", "_matter", "_matterc"]);
    let personal_model = ["iphone", "ipad", "macbook", "imac", "macmini", "watch"].iter().any(|m| model_low.contains(m));
    let apple_client = acc.offers_any(APPLE_CLIENT_KEYS) || acc.seeks_any(&["_apple-mobdev2", "_remotepairing"]);
    let offers_only_discovery = acc.offers.iter().all(|(c, a)| {
        let cat = label_normalized(c, &a.key).category;
        cat == categories::DISCOVERY
    });
    let phone_like = acc.seeks_any(CAST_SEEK_KEYS) && offers_only_discovery;
    let computer_like =
        acc.offers_any(&["wsd:computer", "_rdp", "_net-assistant"]) || acc.txt("osxvers").is_some() || (!acc.legacy.is_empty() && !receiver_like);
    let (personal, why) = match class {
        Some(c) if c != DeviceClass::Unknown => (is_personal_class(c), format!("inventory class {c:?}")),
        _ => {
            if personal_model {
                (true, format!("model \"{}\" is a phone/tablet/computer/watch", model.clone().unwrap_or_default()))
            } else if apple_client && !receiver_like {
                (true, "Apple client services (_companion-link / _apple-mobdev2) and no receiver services".into())
            } else if phone_like {
                (true, "looks for casting/AirPlay receivers and offers nothing but discovery".into())
            } else if computer_like {
                (true, "computer services or Windows name resolution and no receiver services".into())
            } else {
                (false, String::new())
            }
        }
    };
    if personal {
        if computer_like && !computer && class.is_none_or(|c| c == DeviceClass::Unknown) {
            roles.insert("computer");
        } else if (apple_client || phone_like) && !computer && class.is_none_or(|c| c == DeviceClass::Unknown) {
            roles.insert("phone or tablet (likely)");
        }
    }
    if let Some(r) = class.and_then(class_role) {
        roles.insert(r);
    }

    // Evidence.
    for (c, a) in &acc.offers {
        let l = label_normalized(c, &a.key);
        if l.sensitive {
            push_ev(&mut ev, format!("{SENSITIVE_EVIDENCE_PREFIX}{} ({c})", l.label));
        }
    }
    if !acc.legacy.is_empty() {
        let l: Vec<String> = acc.legacy.iter().map(|x| x.to_ascii_uppercase()).collect();
        push_ev(&mut ev, format!("{LEGACY_EVIDENCE_PREFIX}{}", l.join(", ")));
    }
    if personal {
        push_ev(&mut ev, format!("personal device: {why}"));
    }
    for (k, (_, v)) in &acc.txt {
        push_ev(&mut ev, format!("TXT {k}={v} (mDNS)"));
    }
    for s in &servers {
        push_ev(&mut ev, format!("SSDP server: {s}"));
    }
    for (c, a) in &acc.offers {
        let port = a.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
        let port = if port.is_empty() { String::new() } else { format!(" port {port}") };
        push_ev(&mut ev, format!("offers {c}{port} ({}, {} window(s))", proto_name(a.protocol), a.windows));
    }
    for (c, a) in &acc.seeks {
        push_ev(&mut ev, format!("looks for {c} ({}, {} queries)", proto_name(a.protocol), a.count));
    }

    let mut offers: Vec<ServiceUse> = acc.offers.iter().map(|(c, a)| to_use(c, a)).collect();
    offers.truncate(MAX_SERVICES_PER_DEVICE);
    let mut seeks: Vec<ServiceUse> = acc.seeks.iter().map(|(c, a)| to_use(c, a)).collect();
    seeks.truncate(MAX_SERVICES_PER_DEVICE);
    let roles: Vec<String> = roles.into_iter().map(str::to_string).collect();
    let epistemic = if roles.is_empty() && !personal { Epistemic::Observed } else { Epistemic::Inferred };
    DeviceInsight {
        device_id: inv.map(|(d, _)| d.id.clone()),
        mac: mac.to_string(),
        ipv4: acc.ipv4.as_ref().map(|(_, ip)| ip.clone()),
        ipv6: acc.ipv6.iter().cloned().collect(),
        names: acc.names.iter().filter(|n| !is_opaque_name(n)).cloned().collect(),
        model,
        friendly_name: friendly,
        manufacturer,
        os_hints: os,
        offers,
        seeks,
        multicast_groups: acc.groups.iter().cloned().collect(),
        roles,
        ecosystems: Vec::new(),
        personal,
        activity: None,
        packets: acc.packets,
        first_heard: acc.first,
        last_heard: acc.last,
        epistemic,
        evidence: ev,
    }
}

/// Announced names that are opaque identifiers (UUIDs, long hex runs; e.g. the random GUID names Windows
/// announces over mDNS) rather than names a person chose. They are never shown.
pub fn is_opaque_name(name: &str) -> bool {
    let base = name.trim_end_matches('.').trim_end_matches(".local");
    let hex = base.chars().filter(char::is_ascii_hexdigit).count();
    let other = base.chars().filter(|c| !c.is_ascii_hexdigit() && *c != '-').count();
    (other == 0 && hex >= 12) || (hex >= 24 && other <= 2)
}

/// A short human name for a device: friendly name, first announced name, model, IPv4, else MAC.
pub fn device_display(d: &DeviceInsight) -> String {
    d.friendly_name
        .clone()
        .or_else(|| d.names.iter().find(|n| !is_opaque_name(n)).map(|n| n.trim_end_matches(".local").to_string()))
        .or_else(|| d.model.clone())
        .or_else(|| d.ipv4.clone())
        .unwrap_or_else(|| d.mac.clone())
}

struct EcoDef {
    name: &'static str,
    members: &'static [&'static str],
    hubs: &'static [&'static str],
    brands: &'static [&'static str],
}

/// Ecosystems: members offer or look for a member service (or are made by the brand); hubs offer a hub
/// service (cast targets, home hubs, border routers, bridges). Reported only when someone offers something.
const ECOSYSTEMS: &[EcoDef] = &[
    EcoDef { name: "Google Home / Cast", members: &["_googlecast", "_googlezone", "_googlerpc"], hubs: &["_googlecast", "_googlezone"], brands: &[] },
    EcoDef {
        name: "Apple Home / AirPlay",
        members: &[
            "_airplay",
            "_raop",
            "_hap",
            "_homekit",
            "_companion-link",
            "_mediaremotetv",
            "_touch-able",
            "_dacp",
            "_sleep-proxy",
            "_apple-mobdev2",
            "_remotepairing",
        ],
        hubs: &["_homekit", "_sleep-proxy"],
        brands: &[],
    },
    EcoDef { name: "Amazon Alexa", members: &["_amzn-wplay", "_amzn-alexa"], hubs: &["_amzn-alexa", "_amzn-wplay"], brands: &["Amazon"] },
    EcoDef {
        name: "Matter/Thread",
        members: &["_matter", "_matterc", "_matterd", "_meshcop", "_trel", "_srpl-tls"],
        hubs: &["_meshcop", "_matterd", "_srpl-tls"],
        brands: &[],
    },
    EcoDef { name: "Sonos", members: &["_sonos", "device:zoneplayer", "service:zonegrouptopology"], hubs: &[], brands: &["Sonos"] },
    EcoDef { name: "Spotify Connect", members: &["_spotify-connect"], hubs: &[], brands: &[] },
    EcoDef { name: "Philips Hue", members: &["_hue"], hubs: &["_hue"], brands: &["Signify (Philips Hue)"] },
    EcoDef { name: "Home Assistant", members: &["_home-assistant", "_esphomelib"], hubs: &["_home-assistant"], brands: &[] },
    EcoDef { name: "Roku", members: &["roku:ecp"], hubs: &[], brands: &["Roku"] },
];

fn ecosystems(work: &mut [Work]) -> Vec<Ecosystem> {
    let mut out = Vec::new();
    for def in ECOSYSTEMS {
        let mut hubs: BTreeSet<String> = BTreeSet::new();
        let mut members: BTreeSet<String> = BTreeSet::new();
        let mut any_offer = false;
        let mut offer_counts: BTreeMap<&str, u32> = BTreeMap::new();
        let mut seek_counts: BTreeMap<&str, u32> = BTreeMap::new();
        let mut brand_members = 0u32;
        for w in work.iter() {
            let mut member = false;
            for k in def.members {
                if w.acc.offers_key(k) {
                    *offer_counts.entry(k).or_default() += 1;
                    member = true;
                    any_offer = true;
                }
                if w.acc.seeks_key(k) {
                    *seek_counts.entry(k).or_default() += 1;
                    member = true;
                }
            }
            if !member && w.insight.manufacturer.as_deref().is_some_and(|m| def.brands.contains(&m)) {
                member = true;
                any_offer = true;
                brand_members += 1;
            }
            if member {
                members.insert(w.mac.clone());
            }
            if w.acc.offers_any(def.hubs) {
                hubs.insert(w.mac.clone());
            }
        }
        if !any_offer || members.is_empty() {
            continue;
        }
        let mut evidence: Vec<String> = Vec::new();
        for (k, n) in &offer_counts {
            evidence.push(format!("{n} device(s) offer {k}"));
        }
        for (k, n) in &seek_counts {
            evidence.push(format!("{n} device(s) look for {k}"));
        }
        if brand_members > 0 {
            evidence.push(format!("{brand_members} device(s) by {}", def.brands.join("/")));
        }
        for w in work.iter_mut() {
            if members.contains(&w.mac) {
                w.insight.ecosystems.push(def.name.to_string());
            }
        }
        let hub_list: Vec<String> = hubs.iter().filter(|h| members.contains(*h)).cloned().collect();
        let mut member_list = hub_list.clone();
        member_list.extend(members.iter().filter(|m| !hubs.contains(*m)).cloned());
        out.push(Ecosystem { name: def.name.to_string(), members: member_list, hubs: hub_list, evidence });
    }
    out
}

/// Link confidence: rises with co-occurrence count, falls with the number of devices offering the service.
/// `(1 − e^(−count/3)) × (0.3 + 0.7 / offerers)`, capped at 0.9, rounded to 3 decimals.
pub fn link_confidence(count: u32, offerers: usize) -> f64 {
    let base = 1.0 - (-f64::from(count) / 3.0).exp();
    let share = 0.3 + 0.7 / offerers.max(1) as f64;
    ((base * share).min(0.9) * 1000.0).round() / 1000.0
}

/// Per service type: offerers (device index, dilated window bits) and seekers (device index).
type TypeParties = (Vec<(usize, Vec<u64>)>, Vec<usize>);

fn links(work: &[Work], ends: &[DateTime<Utc>]) -> Vec<ServiceLink> {
    let mut by_type: BTreeMap<&str, TypeParties> = BTreeMap::new();
    for (i, w) in work.iter().enumerate() {
        for (c, a) in &w.acc.offers {
            if !GENERIC_DISCOVERY_KEYS.contains(&a.key.as_str()) {
                by_type.entry(c.as_str()).or_default().0.push((i, dilate(&a.bits)));
            }
        }
        for (c, a) in &w.acc.seeks {
            if !GENERIC_DISCOVERY_KEYS.contains(&a.key.as_str()) {
                by_type.entry(c.as_str()).or_default().1.push(i);
            }
        }
    }
    let mut out = Vec::new();
    for (canon, (offerers, seekers)) in &by_type {
        if offerers.is_empty() || seekers.is_empty() {
            continue;
        }
        let lbl = label(canon).label;
        for &s in seekers {
            let sb = &work[s].acc.seeks[*canon].bits;
            let n_off = offerers.iter().filter(|(o, _)| *o != s).count();
            for (o, ob) in offerers {
                if *o == s {
                    continue;
                }
                let (count, high) = and_stats(sb, ob);
                let Some(high) = high else { continue };
                out.push(ServiceLink {
                    from: work[s].mac.clone(),
                    to: work[*o].mac.clone(),
                    service_type: canon.to_string(),
                    label: lbl.clone(),
                    count,
                    last_seen: ends[high as usize],
                    confidence: link_confidence(count, n_off),
                    epistemic: Epistemic::Inferred,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.confidence.total_cmp(&a.confidence).then(a.from.cmp(&b.from)).then(a.to.cmp(&b.to)).then(a.service_type.cmp(&b.service_type))
    });
    out.truncate(MAX_LINKS);
    out
}

fn health(work: &[Work], total_packets: u64, total_bytes: u64, period_s: f64) -> ChatterHealth {
    let pps = if period_s > 0.0 { total_packets as f64 / period_s } else { 0.0 };
    let bps = if period_s > 0.0 { total_bytes as f64 / period_s } else { 0.0 };
    let level = if pps < BUSY_PPS {
        "ok"
    } else if pps < STORM_PPS {
        "busy"
    } else {
        "storm"
    };
    let mut talkers: Vec<(String, u64)> = work.iter().filter(|w| w.acc.packets > 0).map(|w| (w.mac.clone(), w.acc.packets)).collect();
    talkers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    talkers.truncate(MAX_TOP_TALKERS);
    let denom = total_packets.max(1) as f64;
    let top_talkers: Vec<(String, f64)> =
        talkers.iter().map(|(m, p)| (m.clone(), ((*p as f64 / denom).min(1.0) * 1000.0).round() / 1000.0)).collect();
    let mut notes = vec![
        "On Wi-Fi, broadcast and multicast frames go out at the lowest basic rate and are not acknowledged, so each \
         one costs far more airtime than unicast; heavy chatter slows every client and drains battery devices."
            .to_string(),
        format!("Levels are rough rules of thumb: ok below {BUSY_PPS} packets/s, busy below {STORM_PPS} packets/s, storm above."),
    ];
    if period_s <= 0.0 {
        notes.push("No capture time covered yet.".into());
    } else {
        notes.push(format!("Mean {pps:.1} packets/s and {bps:.0} bytes/s over {} of capture.", fmt_dur(period_s as i64)));
    }
    if let Some((mac, share)) = top_talkers.first()
        && *share >= 0.3
        && total_packets >= 100
        && let Some(w) = work.iter().find(|w| &w.mac == mac)
    {
        notes.push(format!("{} sends {:.0}% of the broadcast/multicast chatter.", w.display, share * 100.0));
    }
    match level {
        "busy" => notes.push("Chatter is noticeable; check the top talkers for misbehaving or very chatty devices.".into()),
        "storm" => notes.push(
            "Chatter is very high (possible broadcast storm or loop); check the top talkers and consider mDNS/SSDP \
             filtering or multicast-to-unicast on the access point."
                .into(),
        ),
        _ => {}
    }
    ChatterHealth { packets_per_s: (pps * 1000.0).round() / 1000.0, bytes_per_s: bps.round(), top_talkers, level: level.into(), notes }
}

fn ip_sort_key(ip: Option<&str>) -> (u8, u32) {
    match ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        Some(a) => (0, u32::from(a)),
        None => (1, 0),
    }
}

/// Builds the insight from stored censuses (any order) and the inventory (to attach device ids, classes and
/// labels). `personal_activity`: show activity for personal devices (owner opt-in). `now`: the analysis time.
pub fn build(network_id: &str, censuses: &[ServiceCensus], inventory: &[DeviceSummary], personal_activity: bool, now: DateTime<Utc>) -> LanInsight {
    let mut order: Vec<&ServiceCensus> = censuses.iter().collect();
    order.sort_by(|a, b| {
        (a.start, a.end, a.total_packets, a.total_bytes, a.devices.len()).cmp(&(b.start, b.end, b.total_packets, b.total_bytes, b.devices.len()))
    });
    let n = order.len();
    let starts: Vec<DateTime<Utc>> = order.iter().map(|c| c.start).collect();
    let ends: Vec<DateTime<Utc>> = order.iter().map(|c| c.end.max(c.start)).collect();
    let words = n.div_ceil(64).max(1);

    let mut cache = NormCache::default();
    let mut devs: BTreeMap<String, DevAcc> = BTreeMap::new();
    let (mut total_packets, mut total_bytes, mut period_s) = (0u64, 0u64, 0f64);
    for (wi, c) in order.iter().enumerate() {
        let (s, e) = (starts[wi], ends[wi]);
        period_s += (e - s).num_milliseconds().max(0) as f64 / 1000.0;
        let (mut dp, mut db) = (0u64, 0u64);
        for d in &c.devices {
            let mac = norm_mac(&d.mac);
            if mac.is_empty() {
                continue;
            }
            dp += d.packets;
            db += d.bytes;
            devs.entry(mac).or_insert_with(|| DevAcc::new(s, e)).absorb(d, wi as u32, s, e, words, &mut cache);
        }
        total_packets += c.total_packets.max(dp);
        total_bytes += c.total_bytes.max(db);
    }

    // Bound the device count: keep the most often heard.
    if devs.len() > MAX_DEVICES {
        let mut rank: Vec<(usize, u64, String)> = devs.iter().map(|(m, a)| (a.per_window.len(), a.packets, m.clone())).collect();
        rank.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        let keep: BTreeSet<String> = rank.into_iter().take(MAX_DEVICES).map(|r| r.2).collect();
        devs.retain(|m, _| keep.contains(m));
    }

    // Typical spacing between windows (median gap between starts).
    let mut gaps: Vec<f64> = starts.windows(2).map(|w| (w[1] - w[0]).num_milliseconds() as f64 / 1000.0).filter(|g| *g > 0.0).collect();
    gaps.sort_by(f64::total_cmp);
    let spacing_s = gaps.get(gaps.len() / 2).copied().unwrap_or_else(|| if n > 0 { (period_s / n as f64).max(60.0) } else { 300.0 }).max(1.0);
    let hours: BTreeSet<i64> = starts.iter().map(|t| hour_index(*t)).collect();
    let listening_hours: Vec<i64> = hours.iter().rev().take(MAX_HOURLY_BINS).rev().copied().collect();
    let ctx = Ctx { starts: &starts, n, spacing_s, now, listening_hours: &listening_hours };

    // Inventory indexes (sorted by id so ties are deterministic).
    let mut inv_sorted: Vec<&DeviceSummary> = inventory.iter().collect();
    inv_sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut inv_by_mac: BTreeMap<String, &DeviceSummary> = BTreeMap::new();
    let mut inv_by_ip: BTreeMap<String, &DeviceSummary> = BTreeMap::new();
    for d in &inv_sorted {
        if let Some(m) = d.mac.as_deref().map(norm_mac).filter(|m| !m.is_empty()) {
            inv_by_mac.entry(m).or_insert(d);
        }
        if let Some(ip) = d.current_ip.as_deref().map(str::trim).filter(|x| !x.is_empty()) {
            inv_by_ip.entry(ip.to_string()).or_insert(d);
        }
    }

    let mut work: Vec<Work> = Vec::with_capacity(devs.len());
    let mut hidden = 0usize;
    for (mac, acc) in devs {
        let inv = inv_by_mac.get(&mac).map(|d| (*d, "MAC")).or_else(|| acc.ipv4.as_ref().and_then(|(_, ip)| inv_by_ip.get(ip)).map(|d| (*d, "IP")));
        let mut insight = describe(&mac, &acc, inv);
        if insight.personal && !personal_activity {
            hidden += 1;
            insight.evidence.insert(0, "activity hidden: personal device and the owner's personal_activity setting is off".into());
            insight.evidence.truncate(MAX_EVIDENCE);
        } else {
            insight.activity = activity(&acc, &ctx);
        }
        let display = inv
            .and_then(|(d, _)| d.label.clone().filter(|l| !l.trim().is_empty()).or_else(|| Some(d.display_name.clone())))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| device_display(&insight));
        work.push(Work { mac, acc, inv: inv.map(|(d, _)| d), insight, display });
    }

    let ecos = ecosystems(&mut work);
    let links = links(&work, &ends);

    // Catalogue.
    let mut cat: BTreeMap<String, (String, u32, u32)> = BTreeMap::new();
    for w in &work {
        for (c, a) in &w.acc.offers {
            cat.entry(c.clone()).or_insert_with(|| (a.key.clone(), 0, 0)).1 += 1;
        }
        for (c, a) in &w.acc.seeks {
            cat.entry(c.clone()).or_insert_with(|| (a.key.clone(), 0, 0)).2 += 1;
        }
    }
    let mut catalogue: Vec<CatalogueEntry> = cat
        .into_iter()
        .map(|(c, (k, o, s))| {
            let l = label_normalized(&c, &k);
            CatalogueEntry { service_type: c, label: l.label, category: l.category, sensitive: l.sensitive, offered_by: o, sought_by: s }
        })
        .collect();
    catalogue.sort_by(|a, b| (b.offered_by + b.sought_by).cmp(&(a.offered_by + a.sought_by)).then(a.service_type.cmp(&b.service_type)));
    catalogue.truncate(MAX_CATALOGUE);

    let health = health(&work, total_packets, total_bytes, period_s);

    // Notes.
    let mut notes: Vec<String> = vec![format!(
        "Based on {n} capture window(s) of broadcast/multicast announcements heard by this computer; other devices' \
         unicast traffic is not visible. Roles, ecosystems, links and activity patterns are inferred."
    )];
    for w in &work {
        let sens: Vec<String> = w
            .acc
            .offers
            .iter()
            .filter_map(|(c, a)| {
                let l = label_normalized(c, &a.key);
                (l.sensitive && !IGD_KEYS.contains(&a.key.as_str())).then_some(l.label)
            })
            .collect();
        if !sens.is_empty() {
            notes.push(format!("{} offers {}.", w.display, sens.join(", ")));
        }
    }
    let legacy: Vec<&str> = work.iter().filter(|w| !w.acc.legacy.is_empty()).map(|w| w.display.as_str()).collect();
    if !legacy.is_empty() {
        notes.push(format!(
            "These device(s) use spoofable name resolution (LLMNR/NetBIOS): {}. On Windows, disable LLMNR (Group Policy \
             'Turn off multicast name resolution') and NetBIOS over TCP/IP.",
            legacy.join(", ")
        ));
    }
    let igd: Vec<&Work> = work.iter().filter(|w| w.acc.offers_any(IGD_KEYS)).collect();
    for w in &igd {
        let class = w.inv.and_then(|d| d.fingerprint.as_ref()).map(|f| f.class);
        if let Some(c) = class
            && !matches!(c, DeviceClass::Router | DeviceClass::AccessPoint | DeviceClass::Unknown)
        {
            notes.push(format!("{} (classified as {c:?}) offers UPnP Internet-gateway control; only the router should. Check it.", w.display));
        }
    }
    if igd.len() > 1 {
        let names: Vec<&str> = igd.iter().map(|w| w.display.as_str()).collect();
        notes.push(format!(
            "{} devices offer UPnP Internet-gateway control ({}); normally only the router does (a mesh node or a \
             second router can explain it).",
            igd.len(),
            names.join(", ")
        ));
    }
    if hidden > 0 {
        notes.push(format!("Activity of {hidden} personal device(s) is hidden by the owner setting personal_activity."));
    }
    notes.truncate(MAX_NOTES);

    let mut devices: Vec<DeviceInsight> = work.into_iter().map(|w| w.insight).collect();
    for d in &mut devices {
        d.ecosystems.sort();
    }
    devices.sort_by(|a, b| ip_sort_key(a.ipv4.as_deref()).cmp(&ip_sort_key(b.ipv4.as_deref())).then(a.mac.cmp(&b.mac)));

    LanInsight {
        network_id: network_id.to_string(),
        at: now,
        since: starts.first().copied().unwrap_or(now),
        windows: n as u32,
        devices,
        links,
        ecosystems: ecos,
        catalogue,
        health,
        personal_activity,
        notes,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------------------------------------

/// Security findings from a LAN insight (owner's own network only: every device in `insight` was heard on
/// that network). Keys are stable per device MAC and service so repeats update rather than duplicate:
///
/// - `lan-name-resolution:{mac}`: the device uses LLMNR / NBNS as a client (Low, Observed).
/// - `lan-sensitive-service:{mac}:{service_type}`: it announces SMB, AFP, NFS, SSH, VNC, RDP, telnet, …
///   (Low for unencrypted or screen-control services, else Info; Observed).
/// - `lan-upnp-igd:{mac}`: it offers UPnP IGD control but is not the gateway (Medium, Inferred). Needs
///   `gateway_ip`; without it no IGD finding is made.
pub fn findings(insight: &LanInsight, gateway_ip: Option<&str>, now: DateTime<Utc>) -> Vec<Finding> {
    let mut out = Vec::new();
    for d in &insight.devices {
        let name = device_display(d);
        let subject = d.ipv4.clone().unwrap_or_else(|| d.mac.clone());
        let heard = format!("Heard from {} (MAC {}) between {} and {}.", name, d.mac, fmt_time(d.first_heard), fmt_time(d.last_heard));

        if let Some(line) = d.evidence.iter().find(|e| e.starts_with(LEGACY_EVIDENCE_PREFIX)) {
            let protos = &line[LEGACY_EVIDENCE_PREFIX.len()..];
            let mut f = Finding::new(
                format!("lan-name-resolution:{}", d.mac),
                FindingCategory::ExposedService,
                Severity::Low,
                format!("{name} uses spoofable name resolution ({protos})"),
                subject.clone(),
                Epistemic::Observed,
                0.9,
                vec![
                    format!("Observed {protos} name queries broadcast by this device."),
                    heard.clone(),
                    "Any device on the network can answer LLMNR/NetBIOS queries and capture login hashes (e.g. Responder).".into(),
                ],
                "On Windows, disable LLMNR (Group Policy: Computer Configuration > Administrative Templates > Network > \
                 DNS Client > Turn off multicast name resolution) and disable NetBIOS over TCP/IP in the network \
                 adapter's IPv4 > Advanced > WINS settings (or via the router's DHCP option).",
                now,
            );
            f.device_id = d.device_id.clone();
            out.push(f);
        }

        let mut igd_seen: Vec<String> = Vec::new();
        for s in &d.offers {
            let key = service_key(&s.service_type);
            if IGD_KEYS.contains(&key.as_str()) {
                igd_seen.push(s.service_type.clone());
                continue;
            }
            let l = label(&s.service_type);
            if !l.sensitive {
                continue;
            }
            let severity =
                if matches!(key.as_str(), "_telnet" | "_rfb" | "_vnc" | "_rdp" | "_ftp" | "_tftp") { Severity::Low } else { Severity::Info };
            let mut evidence =
                vec![format!("Announced {} ({}) in {} capture window(s), last at {}.", l.label, s.service_type, s.windows, fmt_time(s.last_seen))];
            evidence.extend(d.evidence.iter().filter(|e| e.starts_with("offers ") && e.contains(&s.service_type)).cloned());
            evidence.push(heard.clone());
            let mut f = Finding::new(
                format!("lan-sensitive-service:{}:{}", d.mac, s.service_type),
                FindingCategory::ExposedService,
                severity,
                format!("{name} offers {}", l.label),
                subject.clone(),
                Epistemic::Observed,
                0.8,
                evidence,
                format!(
                    "If you use {} on this device, make sure it needs a strong password and is up to date; otherwise \
                     turn it off. Never forward it from the router to the Internet.",
                    l.label
                ),
                now,
            );
            f.device_id = d.device_id.clone();
            out.push(f);
        }

        if let (false, Some(gw)) = (igd_seen.is_empty(), gateway_ip)
            && d.ipv4.as_deref() != Some(gw)
        {
            let mut f = Finding::new(
                format!("lan-upnp-igd:{}", d.mac),
                FindingCategory::Upnp,
                Severity::Medium,
                format!("{name} offers UPnP Internet-gateway control but is not the router"),
                subject.clone(),
                Epistemic::Inferred,
                0.7,
                vec![
                    format!("Announced {} via SSDP.", igd_seen.join(", ")),
                    format!("The default gateway is {gw}; this device is at {subject}."),
                    heard.clone(),
                    "Alternative explanation: a mesh node, extender or second router (double NAT) that also routes.".into(),
                ],
                "If this device is not a router or mesh node you own, find out why it offers port-mapping control \
                 (malware and rogue routers do this). If it is a second router, consider bridge/AP mode to avoid double \
                 NAT, and disable UPnP on it if nothing needs it.",
                now,
            );
            f.device_id = d.device_id.clone();
            out.push(f);
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use nc_model::{Fingerprint, OfferedService, SoughtService};

    use super::*;

    fn base() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").unwrap().with_timezone(&Utc)
    }
    fn t(min: i64) -> DateTime<Utc> {
        base() + TimeDelta::minutes(min)
    }
    /// Window `i`: 5 minutes starting at minute 5·i.
    fn win(i: i64, devices: Vec<DeviceServices>) -> ServiceCensus {
        let p: u64 = devices.iter().map(|d| d.packets).sum();
        let b: u64 = devices.iter().map(|d| d.bytes).sum();
        ServiceCensus { start: t(i * 5), end: t(i * 5 + 5), devices, total_packets: p, total_bytes: b }
    }
    fn dev(mac: &str, ip: &str) -> DeviceServices {
        DeviceServices {
            mac: mac.into(),
            ipv4: if ip.is_empty() { None } else { Some(ip.into()) },
            ipv6: vec![],
            names: vec![],
            offers: vec![],
            seeks: vec![],
            multicast_groups: vec![],
            legacy_name_queries: vec![],
            packets: 10,
            bytes: 1000,
        }
    }
    fn offer(st: &str, port: Option<u16>, txt: &[(&str, &str)]) -> OfferedService {
        OfferedService {
            protocol: if st.starts_with("urn:") { AnnounceProtocol::Ssdp } else { AnnounceProtocol::Mdns },
            service_type: st.into(),
            instance: None,
            port,
            txt: txt.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            server: None,
        }
    }
    fn seek(st: &str) -> SoughtService {
        SoughtService { protocol: AnnounceProtocol::Mdns, service_type: st.into(), count: 1 }
    }
    fn with_offer(mut d: DeviceServices, o: OfferedService) -> DeviceServices {
        d.offers.push(o);
        d
    }
    fn with_seek(mut d: DeviceServices, st: &str) -> DeviceServices {
        d.seeks.push(seek(st));
        d
    }
    fn inv(id: &str, mac: Option<&str>, ip: Option<&str>, class: Option<DeviceClass>) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            network_id: "n".into(),
            label: None,
            display_name: format!("Device {id}"),
            current_ip: ip.map(str::to_owned),
            mac: mac.map(str::to_owned),
            mac_randomized: false,
            vendor: None,
            names: vec![],
            services: vec![],
            first_seen: base(),
            last_seen: base(),
            seen_by: vec![],
            status: "active".into(),
            fingerprint: class.map(|c| Fingerprint {
                class: c,
                confidence: 0.9,
                distribution: vec![],
                vendor: None,
                os_family: None,
                evidence: vec![],
                algorithm: "test".into(),
            }),
        }
    }
    fn find<'a>(i: &'a LanInsight, mac: &str) -> &'a DeviceInsight {
        i.devices.iter().find(|d| d.mac == mac).unwrap()
    }

    const CAST: &str = "aa:aa:aa:aa:aa:01";
    const PHONE: &str = "aa:aa:aa:aa:aa:02";

    #[test]
    fn label_table_and_normalisation() {
        assert!(table_len() >= 120, "table has {}", table_len());
        let a = label("_googlecast._tcp.local.");
        assert_eq!(a.service_type, "_googlecast._tcp");
        assert_eq!(a.category, "casting");
        assert!(!a.sensitive);
        assert_eq!(label("Living Room TV._googlecast._tcp.local").label, a.label);
        assert_eq!(label("_GoogleCast._UDP").label, a.label);
        assert_eq!(label("_universal._sub._ipp._tcp.local").service_type, "_ipp._tcp");
        assert_eq!(label("_ipp._tcp").category, "printing");
        let r1 = label("urn:schemas-upnp-org:device:MediaRenderer:1");
        let r2 = label("URN:schemas-upnp-org:device:MediaRenderer:2");
        assert_eq!(r1.service_type, r2.service_type);
        assert_eq!(r1.service_type, "urn:schemas-upnp-org:device:mediarenderer");
        assert_eq!(r1.category, "media");
        let igd = label("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
        assert!(igd.sensitive);
        assert!(is_igd("urn:schemas-upnp-org:service:WANIPConnection:2"));
        assert_eq!(label("urn:dial-multiscreen-org:service:dial:1").category, "casting");
        assert_eq!(label("roku:ecp").category, "casting");
        assert_eq!(label("urn:schemas-upnp-org:device:ZonePlayer:1").label, "Sonos ZonePlayer");
        assert_eq!(label("uuid:2f402f80-da50-11e1-9b23-001788255acc").service_type, "uuid");
        assert!(is_opaque_name("5c75573c-a996-4ecf-89b3-a49a431e093d.local"));
        assert!(is_opaque_name("a1b2c3d4e5f6"));
        assert!(!is_opaque_name("Living-Room-TV.local"));
        assert!(!is_opaque_name("DESKTOP-4F2A1B"));
        assert_eq!(label("wsdp:Device wprt:PrintDeviceType").service_type, "wsd:printdevicetype");
        assert_eq!(label("http://www.onvif.org/ver10/network/wsdl NetworkVideoTransmitter").category, "camera");
        for (st, sensitive) in [
            ("_ssh._tcp", true),
            ("_rfb._tcp", true),
            ("_rdp._tcp", true),
            ("_smb._tcp", true),
            ("_afpovertcp._tcp", true),
            ("_nfs._tcp", true),
            ("_telnet._tcp", true),
            ("_http._tcp", false),
            ("_hap._udp", false),
        ] {
            assert_eq!(label(st).sensitive, sensitive, "{st}");
        }
        assert_eq!(label("_ssh._tcp").category, "remote_access");
        assert_eq!(label("_smb._tcp").category, "file_sharing");
        assert_eq!(label("_http._tcp").category, "web_ui");
        let u = label("_Foo-Bar._tcp.local");
        assert_eq!(u.service_type, "_foo-bar._tcp");
        assert_eq!(u.category, "other");
        assert_eq!(u.label, "foo-bar service (mDNS)");
        assert_eq!(label("urn:acme-com:device:Widget:3").label, "UPnP widget device");
        assert_eq!(label("").service_type, "unknown");
        // Every table entry is reachable and well-formed.
        let cats = ["casting", "audio", "printing", "file_sharing", "remote_access", "smart_home", "camera", "discovery", "media", "web_ui", "other"];
        for (k, _, c, _) in TABLE {
            assert!(cats.contains(c), "{k}: {c}");
            assert_eq!(k.to_ascii_lowercase(), *k);
        }
    }

    #[test]
    fn merges_across_windows() {
        let mut a = dev("AA-AA-AA-AA-AA-01", "192.168.1.10");
        a.ipv6 = vec!["fe80::1".into()];
        a.names = vec!["Chromecast.local".into()];
        a = with_offer(a, offer("_googlecast._tcp.local", Some(8009), &[("md", "Chromecast Ultra"), ("fn", "Living Room TV"), ("id", "secret")]));
        let mut b = dev("aa:aa:aa:aa:aa:01", "192.168.1.11");
        b.ipv6 = vec!["fe80::1".into(), "2001:db8::5".into()];
        b = with_offer(b, offer("_googlecast._tcp", Some(8009), &[]));
        b = with_offer(b, offer("urn:dial-multiscreen-org:service:dial:1", None, &[]));
        let c = dev("aa:aa:aa:aa:aa:01", "");
        let i = build("n", &[win(2, vec![c]), win(0, vec![a]), win(1, vec![b])], &[], false, t(30));
        assert_eq!(i.windows, 3);
        assert_eq!(i.devices.len(), 1);
        let d = &i.devices[0];
        assert_eq!(d.mac, CAST);
        assert_eq!(d.ipv4.as_deref(), Some("192.168.1.11"));
        assert_eq!(d.ipv6, vec!["2001:db8::5".to_string(), "fe80::1".to_string()]);
        assert_eq!(d.packets, 30);
        assert_eq!(d.first_heard, t(0));
        assert_eq!(d.last_heard, t(15));
        let gc = d.offers.iter().find(|o| o.service_type == "_googlecast._tcp").unwrap();
        assert_eq!(gc.windows, 2);
        assert_eq!(gc.first_seen, t(0));
        assert_eq!(gc.last_seen, t(10));
        assert_eq!(d.model.as_deref(), Some("Chromecast Ultra"));
        assert_eq!(d.friendly_name.as_deref(), Some("Living Room TV"));
        assert_eq!(d.manufacturer.as_deref(), Some("Google"));
        assert!(d.roles.contains(&"media receiver".to_string()));
        assert!(d.evidence.iter().any(|e| e == "TXT md=Chromecast Ultra (mDNS)"));
        assert!(d.evidence.iter().any(|e| e.starts_with("offers _googlecast._tcp port 8009")));
        assert!(!d.evidence.iter().any(|e| e.contains("secret")), "non-whitelisted TXT keys are dropped");
        assert!(!d.personal);
        assert!(d.activity.is_some());
    }

    #[test]
    fn personal_activity_gating() {
        let windows: Vec<ServiceCensus> = (0..6)
            .map(|k| {
                win(
                    k,
                    vec![
                        with_offer(dev(CAST, "192.168.1.10"), offer("_googlecast._tcp", Some(8009), &[])),
                        with_seek(dev(PHONE, "192.168.1.20"), "_googlecast._tcp"),
                    ],
                )
            })
            .collect();
        let inventory = [inv("p", Some(PHONE), None, Some(DeviceClass::Phone))];
        let hidden = build("n", &windows, &inventory, false, t(40));
        let p = find(&hidden, PHONE);
        assert!(p.personal);
        assert!(p.activity.is_none());
        assert!(p.evidence[0].contains("activity hidden"));
        assert!(hidden.notes.iter().any(|n| n.contains("hidden by the owner setting")));
        assert!(find(&hidden, CAST).activity.is_some(), "non-personal devices always get activity");
        let shown = build("n", &windows, &inventory, true, t(40));
        assert!(find(&shown, PHONE).activity.is_some());
        assert!(!shown.notes.iter().any(|n| n.contains("hidden by the owner setting")));

        // Unclassified: strong hints (seeks casting, offers nothing; Apple client services).
        let w2: Vec<ServiceCensus> = (0..3)
            .map(|k| {
                let mut ph = with_seek(dev(PHONE, ""), "_googlecast._tcp");
                ph = with_offer(ph, offer("_companion-link._tcp", None, &[]));
                win(k, vec![ph, with_offer(dev(CAST, ""), offer("_airplay._tcp", None, &[]))])
            })
            .collect();
        let i = build("n", &w2, &[], false, t(20));
        assert!(find(&i, PHONE).personal);
        assert!(find(&i, PHONE).activity.is_none());
        assert!(!find(&i, CAST).personal);
        // A classified non-personal device is never personal.
        let i = build("n", &w2, &[inv("x", Some(PHONE), None, Some(DeviceClass::Tv))], false, t(20));
        assert!(!find(&i, PHONE).personal);
    }

    fn airplay_net(offerers: usize) -> LanInsight {
        let windows: Vec<ServiceCensus> = (0..6)
            .map(|k| {
                let mut ds = vec![with_seek(with_seek(dev(PHONE, ""), "_airplay._tcp"), "_services._dns-sd._udp")];
                for o in 0..offerers {
                    let mut d = with_offer(dev(&format!("bb:00:00:00:00:{o:02}"), ""), offer("_airplay._tcp", None, &[]));
                    d = with_offer(d, offer("_services._dns-sd._udp", None, &[]));
                    ds.push(d);
                }
                win(k, ds)
            })
            .collect();
        build("n", &windows, &[], false, t(40))
    }

    #[test]
    fn link_confidence_falls_with_offerers() {
        let one = airplay_net(1);
        let five = airplay_net(5);
        assert_eq!(one.links.len(), 1);
        assert_eq!(five.links.len(), 5);
        let l1 = &one.links[0];
        assert_eq!(l1.from, PHONE);
        assert_eq!(l1.count, 6);
        assert_eq!(l1.epistemic, Epistemic::Inferred);
        assert_eq!(l1.last_seen, t(30));
        assert!(five.links.iter().all(|l| l.confidence < l1.confidence && l.service_type == "_airplay._tcp"));
        assert!(link_confidence(10, 1) > link_confidence(2, 1));
        assert!(link_confidence(3, 5) < link_confidence(3, 2));
    }

    #[test]
    fn links_need_same_or_adjacent_window() {
        let mut ws = vec![
            win(0, vec![with_offer(dev(CAST, ""), offer("_googlecast._tcp", None, &[]))]),
            win(1, vec![with_seek(dev(PHONE, ""), "_googlecast._tcp")]),
            win(5, vec![with_seek(dev(PHONE, ""), "_googlecast._tcp")]),
        ];
        let i = build("n", &ws, &[], false, t(40));
        assert_eq!(i.links.len(), 1);
        assert_eq!(i.links[0].count, 1, "only the adjacent window counts");
        ws.remove(0);
        assert!(build("n", &ws, &[], false, t(40)).links.is_empty());
    }

    #[test]
    fn ecosystems_detected() {
        let ws: Vec<ServiceCensus> = (0..2)
            .map(|k| {
                win(
                    k,
                    vec![
                        with_offer(dev(CAST, ""), offer("_googlecast._tcp", None, &[])),
                        with_seek(dev(PHONE, ""), "_googlecast._tcp"),
                        with_offer(dev("cc:00:00:00:00:01", ""), offer("_meshcop._udp", None, &[])),
                        with_offer(dev("cc:00:00:00:00:02", ""), offer("_matter._tcp", None, &[])),
                        with_offer(dev("cc:00:00:00:00:03", ""), offer("_hue._tcp", None, &[])),
                        with_seek(dev("cc:00:00:00:00:04", ""), "_spotify-connect._tcp"),
                    ],
                )
            })
            .collect();
        let i = build("n", &ws, &[], false, t(20));
        let names: Vec<&str> = i.ecosystems.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Google Home / Cast", "Matter/Thread", "Philips Hue"], "seekers alone make no ecosystem");
        let g = &i.ecosystems[0];
        assert_eq!(g.hubs, vec![CAST.to_string()]);
        assert_eq!(g.members, vec![CAST.to_string(), PHONE.to_string()]);
        assert!(g.evidence.iter().any(|e| e.contains("1 device(s) offer _googlecast")));
        let m = &i.ecosystems[1];
        assert_eq!(m.hubs, vec!["cc:00:00:00:00:01".to_string()]);
        assert_eq!(m.members.len(), 2);
        assert!(find(&i, "cc:00:00:00:00:01").roles.contains(&"Thread border router".to_string()));
        assert!(find(&i, "cc:00:00:00:00:03").roles.contains(&"smart-home hub".to_string()));
        assert_eq!(find(&i, PHONE).ecosystems, vec!["Google Home / Cast".to_string()]);
        assert!(find(&i, PHONE).roles.contains(&"casting controller".to_string()));
    }

    #[test]
    fn health_levels() {
        for (pkts, level) in [(3_000u64, "ok"), (15_000, "busy"), (150_000, "storm")] {
            let mut d = dev(CAST, "");
            d.packets = pkts;
            let i = build("n", &[win(0, vec![d])], &[], false, t(10));
            assert_eq!(i.health.level, level, "{pkts} packets in 300 s");
            assert!((i.health.packets_per_s - pkts as f64 / 300.0).abs() < 0.01);
            assert_eq!(i.health.top_talkers, vec![(CAST.to_string(), 1.0)]);
            assert!(i.health.notes[0].contains("lowest basic rate"));
        }
        let empty = build("n", &[], &[], false, t(0));
        assert_eq!(empty.health.level, "ok");
        assert_eq!(empty.windows, 0);
        assert!(empty.devices.is_empty());
    }

    #[test]
    fn heartbeat_detected() {
        // 48 windows of 5 min; the sensor is heard every 3rd window → about every 15 min.
        let ws: Vec<ServiceCensus> = (0..48)
            .map(|k| {
                let mut ds = vec![dev(CAST, "")];
                if k % 3 == 0 {
                    ds.push(with_offer(dev("dd:00:00:00:00:01", ""), offer("_hap._tcp", None, &[])));
                }
                win(k, ds)
            })
            .collect();
        let i = build("n", &ws, &[], false, t(240));
        let a = find(&i, "dd:00:00:00:00:01").activity.as_ref().unwrap();
        assert!(a.patterns.iter().any(|p| p == "chatters about every 15 min (heartbeat)"), "{:?}", a.patterns);
        assert!(!a.patterns.iter().any(|p| p.starts_with("intermittent")));
        let c = find(&i, CAST).activity.as_ref().unwrap();
        assert!(c.patterns.iter().any(|p| p.starts_with("always on")), "{:?}", c.patterns);
        assert!(c.patterns.iter().any(|p| p.starts_with("heartbeat: heard in consecutive")));
        assert_eq!(c.hourly.len(), 4);
        assert_eq!(c.hourly[0], (t(0), 120));
    }

    #[test]
    fn silent_since() {
        // Heard in windows 0..20, then 20 more windows without it.
        let ws: Vec<ServiceCensus> = (0..40)
            .map(|k| {
                let mut ds = vec![dev(CAST, "")];
                if k < 20 {
                    ds.push(dev("dd:00:00:00:00:02", ""));
                }
                win(k, ds)
            })
            .collect();
        let i = build("n", &ws, &[], false, t(200));
        let a = find(&i, "dd:00:00:00:00:02").activity.as_ref().unwrap();
        assert!(a.patterns.iter().any(|p| p.starts_with("silent since 2026-12-01 01:40 UTC")), "{:?}", a.patterns);
        assert!(!find(&i, CAST).activity.as_ref().unwrap().patterns.iter().any(|p| p.starts_with("silent")));
        // Laptop was not capturing afterwards: no later windows → no claim, however late `now` is.
        let i = build("n", &ws[..20], &[], false, t(10_000));
        let a = find(&i, "dd:00:00:00:00:02").activity.as_ref().unwrap();
        assert!(!a.patterns.iter().any(|p| p.starts_with("silent")), "{:?}", a.patterns);
    }

    #[test]
    fn nightly_reboot_bursts() {
        // One window per hour for 5 days; at 03:00 each day the device bursts.
        let ws: Vec<ServiceCensus> = (0..(24 * 5))
            .map(|h| {
                let mut d = dev(CAST, "");
                d.packets = if h % 24 == 3 { 200 } else { 10 };
                let s = t(h * 60);
                ServiceCensus { start: s, end: s + TimeDelta::minutes(5), total_packets: d.packets, total_bytes: 0, devices: vec![d] }
            })
            .collect();
        let i = build("n", &ws, &[], false, t(24 * 5 * 60));
        let a = i.devices[0].activity.as_ref().unwrap();
        assert!(a.patterns.iter().any(|p| p.contains("around 03:00 UTC on 5 different days")), "{:?}", a.patterns);
    }

    #[test]
    fn inventory_match_by_mac_then_ip() {
        let ws = vec![win(0, vec![dev(CAST, "192.168.1.10"), dev(PHONE, "192.168.1.20"), dev("ee:00:00:00:00:01", "192.168.1.30")])];
        let inventory = [
            inv("by-mac", Some("AA-AA-AA-AA-AA-01"), Some("192.168.1.99"), None),
            inv("by-ip-decoy", None, Some("192.168.1.10"), None),
            inv("by-ip", None, Some("192.168.1.20"), None),
        ];
        let i = build("n", &ws, &inventory, false, t(10));
        assert_eq!(find(&i, CAST).device_id.as_deref(), Some("by-mac"));
        assert!(find(&i, CAST).evidence[0].ends_with("by MAC"));
        assert_eq!(find(&i, PHONE).device_id.as_deref(), Some("by-ip"));
        assert!(find(&i, PHONE).evidence[0].ends_with("by IP"));
        assert_eq!(find(&i, "ee:00:00:00:00:01").device_id, None);
        // Sorted by IP.
        let ips: Vec<_> = i.devices.iter().map(|d| d.ipv4.clone().unwrap()).collect();
        assert_eq!(ips, vec!["192.168.1.10", "192.168.1.20", "192.168.1.30"]);
    }

    fn rich_windows() -> Vec<ServiceCensus> {
        (0..30)
            .map(|k| {
                let mut nas = with_offer(dev("ff:00:00:00:00:01", "192.168.1.5"), offer("_smb._tcp", Some(445), &[]));
                nas = with_offer(nas, offer("_ssh._tcp", Some(22), &[]));
                nas.names = vec!["NAS-1.local".into()];
                let mut pc = with_seek(dev("ff:00:00:00:00:02", "192.168.1.6"), "_smb._tcp");
                pc.legacy_name_queries = vec!["llmnr".into(), "nbns".into()];
                let mut gw =
                    with_offer(dev("ff:00:00:00:00:03", "192.168.1.1"), offer("urn:schemas-upnp-org:device:InternetGatewayDevice:1", None, &[]));
                gw.offers[0].server = Some("Linux/4.9 UPnP/1.0 MiniUPnPd/2.1".into());
                let rogue = with_offer(dev("ff:00:00:00:00:04", "192.168.1.7"), offer("urn:schemas-upnp-org:service:WANIPConnection:1", None, &[]));
                let mut ds = vec![nas, pc, gw, rogue];
                if k % 2 == 0 {
                    ds.push(with_offer(dev(CAST, "192.168.1.50"), offer("_googlecast._tcp", None, &[("md", "Chromecast")])));
                    ds.push(with_seek(dev(PHONE, ""), "_googlecast._tcp"));
                }
                win(k, ds)
            })
            .collect()
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let ws = rich_windows();
        let a = build("n", &ws, &[], true, t(500));
        let mut rev = ws.clone();
        rev.reverse();
        let mut shuffled = ws.clone();
        shuffled.rotate_left(11);
        assert_eq!(a, build("n", &rev, &[], true, t(500)));
        assert_eq!(a, build("n", &shuffled, &[], true, t(500)));
        assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&build("n", &rev, &[], true, t(500))).unwrap());
    }

    #[test]
    fn security_notes_os_hints_and_catalogue() {
        let i = build("n", &rich_windows(), &[], false, t(200));
        assert!(i.notes.iter().any(|n| n == "NAS-1 offers SMB file sharing, SSH remote login."), "{:?}", i.notes);
        assert!(i.notes.iter().any(|n| n.contains("spoofable name resolution") && n.contains("disable LLMNR")));
        assert!(i.notes.iter().any(|n| n.starts_with("2 devices offer UPnP Internet-gateway control")));
        let pc = find(&i, "ff:00:00:00:00:02");
        assert!(pc.os_hints.iter().any(|h| h == "Windows (LLMNR + NBNS client)"));
        assert!(pc.evidence.iter().any(|e| e == &format!("{LEGACY_EVIDENCE_PREFIX}LLMNR, NBNS")));
        assert!(pc.personal, "Windows name resolution and no receiver services");
        let gw = find(&i, "ff:00:00:00:00:03");
        assert!(gw.os_hints.iter().any(|h| h == "Linux 4.9 (SSDP server)"));
        assert!(gw.roles.contains(&"router or gateway".to_string()));
        let nas = find(&i, "ff:00:00:00:00:01");
        assert!(nas.roles.contains(&"file server".to_string()));
        assert!(nas.evidence.iter().any(|e| e == "offers _smb._tcp port 445 (mDNS, 30 window(s))"));
        let smb = i.catalogue.iter().find(|c| c.service_type == "_smb._tcp").unwrap();
        assert_eq!((smb.offered_by, smb.sought_by, smb.sensitive), (1, 1, true));
        assert!(i.links.iter().any(|l| l.from == "ff:00:00:00:00:02" && l.to == "ff:00:00:00:00:01"));
    }

    #[test]
    fn findings_have_stable_keys_and_exclude_gateway_igd() {
        let i = build("n", &rich_windows(), &[], false, t(200));
        let f = findings(&i, Some("192.168.1.1"), t(200));
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "lan-name-resolution:ff:00:00:00:00:02",
                "lan-sensitive-service:ff:00:00:00:00:01:_smb._tcp",
                "lan-sensitive-service:ff:00:00:00:00:01:_ssh._tcp",
                "lan-upnp-igd:ff:00:00:00:00:04",
            ]
        );
        let igd = f.iter().find(|x| x.category == FindingCategory::Upnp).unwrap();
        assert_eq!(igd.severity, Severity::Medium);
        assert_eq!(igd.subject, "192.168.1.7");
        assert!(f.iter().filter(|x| x.key.starts_with("lan-sensitive")).all(|x| x.severity == Severity::Info));
        assert_eq!(f[0].severity, Severity::Low);
        assert!(f.iter().all(|x| x.id.is_empty() && !x.evidence.is_empty() && !x.remediation.is_empty()));
        // Same keys on a later run.
        let again = findings(&build("n", &rich_windows(), &[], false, t(900)), Some("192.168.1.1"), t(900));
        assert_eq!(keys, again.iter().map(|x| x.key.as_str()).collect::<Vec<_>>());
        // Without a known gateway no IGD finding is made.
        assert!(!findings(&i, None, t(200)).iter().any(|x| x.category == FindingCategory::Upnp));
        // Gateway at the rogue's address: then the real router is flagged instead.
        let f = findings(&i, Some("192.168.1.7"), t(200));
        assert!(f.iter().any(|x| x.key == "lan-upnp-igd:ff:00:00:00:00:03"));
        assert!(!f.iter().any(|x| x.key == "lan-upnp-igd:ff:00:00:00:00:04"));
    }

    #[test]
    fn instance_cleaning_and_brands() {
        assert_eq!(clean_instance("AABBCCDDEEFF@Kitchen").as_deref(), Some("Kitchen"));
        assert_eq!(clean_instance("Chromecast-Ultra-0123456789abcdef0123456789abcdef").as_deref(), Some("Chromecast-Ultra"));
        assert_eq!(clean_instance("0123456789abcdef"), None);
        assert_eq!(brand_of("HP OfficeJet Pro 8020"), Some("HP"));
        assert_eq!(brand_of("Shopping list"), None);
        assert_eq!(server_os_hints("Microsoft-Windows/10.0 UPnP/1.0"), vec!["Windows 10.0 (SSDP server)".to_string()]);
    }

    #[test]
    fn scale_200_devices_2000_windows() {
        let started = std::time::Instant::now();
        let ws: Vec<ServiceCensus> = (0..2000)
            .map(|k| {
                let ds = (0..200)
                    .filter(|d| (k + d) % 4 == 0)
                    .map(|d| {
                        let mac = format!("10:00:00:00:{:02x}:{:02x}", d / 256, d % 256);
                        let mut x = dev(&mac, &format!("10.0.{}.{}", d / 200, d % 200 + 1));
                        if d % 3 == 0 {
                            x = with_offer(x, offer("_airplay._tcp", Some(7000), &[("md", "Speaker")]));
                        } else {
                            x = with_seek(x, "_airplay._tcp");
                        }
                        x
                    })
                    .collect();
                win(k, ds)
            })
            .collect();
        let i = build("n", &ws, &[], true, t(2000 * 5));
        assert_eq!(i.devices.len(), 200);
        assert!(i.links.len() <= MAX_LINKS);
        assert!(i.devices.iter().all(|d| d.activity.as_ref().is_some_and(|a| a.hourly.len() <= MAX_HOURLY_BINS)));
        let ms = started.elapsed().as_millis();
        assert!(ms < 60_000, "took {ms} ms");
    }
}
