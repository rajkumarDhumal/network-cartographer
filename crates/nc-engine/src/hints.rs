//! Phase 11: naming hints. Parses rDNS names, AD site subnets and PAC files into site, role and router
//! hints. Text parsing only: a PAC file is never executed.
//!
//! # rDNS patterns ([`parse_rdns`])
//!
//! The name is lower-cased, a trailing dot is dropped, and it is split into labels. Then:
//!
//! 1. **Interface label.** The first label is an interface name when it is a known interface prefix
//!    (`ge`, `xe`, `et`, `te`, `gi`, `fa`, `eth`, `ae`, `po`, `be`, `lo`, `vlan`, `irb`, `bundle-ether`,
//!    `tengigabitethernet` …) followed by an optional `-`/`_` and a unit made of digits and `-`/`_` only:
//!    `ge-0-0-1`, `xe-1-0-0`, `vlan20`, `te1-1`, `gi0-1` (the DNS form of `gi0/1`), `ae1-100`. The rest
//!    of the name is the router itself: `router_key` = the name minus that label, and the device role
//!    defaults to `router` (an interface-qualified PTR almost always names network gear).
//! 2. **Device label.** The first non-interface label is split into tokens on `-`/`_` and on letter/digit
//!    boundaries (`dist-sw-03-01` → dist, sw, 03, 01; `fw01` → fw, 01). Tokens pick the device role:
//!    firewall (`fw`, `firewall`, `asa`, `srx`, `fortigate`, `palo`), switch (`sw`, `switch`, `asw`,
//!    `dsw`, `csw`, `access`, `leaf`, `spine`, `tor`, `stack`), router (`core`, `cr`, `rtr`, `router`, `gw`,
//!    `br`, `er`, `pe`, `edge`, `agg`, `bb`, `wan`, `mpls`, `dist`), wlc (`wlc`). Firewall wins over
//!    switch, switch over router (`dist-sw` is a distribution switch). A router/switch/firewall name
//!    without an interface label (a loopback PTR such as `core1.nyc.corp`) gets the whole name as
//!    `router_key`, so it matches the interface-qualified names of the same box.
//! 3. **AD-style host names** (`FIN-LT-0042`, `SRV-DB01`, `NYC-PRN-3`): a dashed first label with a type
//!    token — `lt`/`ws`/`pc`/`nb`/`dt`/`wks`/`laptop`/`desktop` → workstation, `prn`/`prt`/`printer`/`mfp`
//!    → printer, `srv`/`svr`/`server` → server, `ap`/`wap` → ap, `wlc` → wlc. The other tokens are
//!    usually a department or site; only strong site codes (below) are taken as a site from them.
//! 4. **Site tokens.** A label (or device-label token) that is `site<N>`, `s<NN>`, `bldg<N>`/`bld<N>`,
//!    `campus<N>`, `hq` or `dc<N>`; or, for labels after the device label only, a 3-letter alphabetic
//!    label such as `nyc` or `lon` that is not a known DNS/role/device word.
//! 5. **Role words** anywhere: `guest`, `iot`, `voice`/`voip`, `mgmt`/`oob`/`management`, `dmz`,
//!    `srv`/`servers`, `staff`.
//!
//! Names that embed the address (`host-10-1-2-3.isp.net`, `dhcp-…`) are treated as generic and only
//! role words are read from them. `None` is returned when nothing is recognised. Confidence grows with
//! specificity: interface label + device token 0.85, interface label alone 0.7, AD-style host 0.7,
//! device name 0.65, site/role only 0.4; +0.05 when a site is also found (capped at 0.9).
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use nc_model::{HintSource, Ipv4Cidr, NameHint};

/// Interface prefixes, longest first so `tengigabitethernet` is matched before `te`.
const IFACE_PREFIXES: &[&str] = &[
    "hundredgigabitethernet",
    "fortygigabitethernet",
    "tengigabitethernet",
    "gigabitethernet",
    "fastethernet",
    "port-channel",
    "bundle-ether",
    "hundredgige",
    "management",
    "ethernet",
    "loopback",
    "portchannel",
    "tunnel",
    "serial",
    "vlan",
    "bvi",
    "eth",
    "irb",
    "xle",
    "reth",
    "twe",
    "tun",
    "ge",
    "xe",
    "et",
    "te",
    "gi",
    "fa",
    "fe",
    "hu",
    "fo",
    "ae",
    "po",
    "be",
    "lo",
    "vl",
    "so",
    "se",
    "em",
    "ve",
];

const FIREWALL_TOKENS: &[&str] = &["fw", "firewall", "asa", "srx", "fortigate", "fgt", "palo", "pan"];
const SWITCH_TOKENS: &[&str] = &["sw", "switch", "asw", "dsw", "csw", "access", "leaf", "spine", "tor", "stack"];
const ROUTER_TOKENS: &[&str] = &["core", "cr", "rtr", "router", "gw", "br", "er", "pe", "edge", "agg", "bb", "wan", "mpls", "dist", "ar"];

/// Words that are never a 3-letter site code.
const NOT_SITE: &[&str] = &[
    "com", "net", "org", "edu", "gov", "mil", "int", "biz", "lan", "www", "dns", "ftp", "smtp", "mx", "ns", "ptr", "rev", "isp", "dyn", "vpn", "dmz",
    "iot", "srv", "svr", "prn", "prt", "mfp", "wlc", "wap", "asa", "srx", "fgt", "pan", "asw", "dsw", "csw", "tor", "rtr", "agg", "wan", "oob",
    "lab", "dev", "dhcp", "nat", "ipv", "arpa", "loc", "cust", "adsl", "dsl", "ppp", "res", "biz", "app", "api", "web", "sql", "ldap", "fin", "eng",
    "ops", "mkt", "hrs", "acc", "leg", "its", "cfg", "sys", "all", "the", "and", "pool",
];

/// Domain-ish labels skipped when looking for sites.
const GENERIC_LABELS: &[&str] = &[
    "corp",
    "example",
    "local",
    "internal",
    "intra",
    "intranet",
    "lan",
    "ad",
    "com",
    "net",
    "org",
    "home",
    "localdomain",
    "domain",
    "private",
    "priv",
    "in-addr",
    "arpa",
];

fn tokens(label: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in label.split(['-', '_']) {
        let mut cur = String::new();
        let mut cur_digit: Option<bool> = None;
        for c in part.chars() {
            let d = c.is_ascii_digit();
            if cur_digit.is_some_and(|prev| prev != d) {
                out.push(std::mem::take(&mut cur));
            }
            cur.push(c);
            cur_digit = Some(d);
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

/// Whether `label` is an interface name (see the module docs).
fn is_interface_label(label: &str) -> bool {
    for p in IFACE_PREFIXES {
        if let Some(rest) = label.strip_prefix(p) {
            let rest = rest.strip_prefix(['-', '_']).unwrap_or(rest);
            if !rest.is_empty() && rest.starts_with(|c: char| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '_')
            {
                return true;
            }
        }
    }
    false
}

/// Strong site codes: site3, s03, bldg2, bld4, campus1, hq, dc2.
fn strong_site(tok: &str) -> bool {
    if tok == "hq" {
        return true;
    }
    for p in ["site", "bldg", "bld", "campus", "dc", "s"] {
        if let Some(rest) = tok.strip_prefix(p) {
            let min = if p == "s" { 2 } else { 1 };
            if rest.len() >= min && rest.len() <= 4 && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn weak_site(label: &str) -> bool {
    label.len() == 3 && label.chars().all(|c| c.is_ascii_lowercase()) && !NOT_SITE.contains(&label)
}

fn role_word(tok: &str) -> Option<&'static str> {
    Some(match tok {
        "guest" | "guests" | "visitor" => "guest",
        "iot" => "iot",
        "voice" | "voip" => "voice",
        "mgmt" | "oob" | "management" => "mgmt",
        "dmz" => "dmz",
        "srv" | "servers" => "servers",
        "staff" => "staff",
        _ => return None,
    })
}

fn device_from_tokens(toks: &[String]) -> Option<&'static str> {
    let has = |set: &[&str]| toks.iter().any(|t| set.contains(&t.as_str()));
    if has(FIREWALL_TOKENS) {
        Some("firewall")
    } else if has(SWITCH_TOKENS) {
        Some("switch")
    } else if toks.iter().any(|t| t == "wlc") {
        Some("wlc")
    } else if has(ROUTER_TOKENS) {
        Some("router")
    } else {
        None
    }
}

fn host_type(tok: &str) -> Option<&'static str> {
    Some(match tok {
        "lt" | "ws" | "pc" | "nb" | "dt" | "wks" | "laptop" | "desktop" => "workstation",
        "prn" | "prt" | "printer" | "mfp" => "printer",
        "srv" | "svr" | "server" => "server",
        "ap" | "wap" => "ap",
        "wlc" => "wlc",
        _ => return None,
    })
}

/// The label embeds the address in dashed/dotted form, as ISP/DHCP generic PTRs do.
fn embeds_ip(label: &str, ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let fwd = format!("{}-{}-{}-{}", o[0], o[1], o[2], o[3]);
    let rev = format!("{}-{}-{}-{}", o[3], o[2], o[1], o[0]);
    label.contains(&fwd) || label.contains(&rev) || label.starts_with("dhcp") || label.starts_with("dyn")
}

/// Parse one PTR name. The patterns cover enterprise naming conventions:
/// - interface-qualified router names, such as "ge-0-0-1.core1.nyc.corp.example" or
///   "vlan20.dist-sw-03-01.corp";
/// - AD-style host names, such as "FIN-LT-0042.corp.example";
/// - role words: core, dist, access, fw, wlc, ap, srv, prn, voip, guest, iot, mgmt.
///
/// Returns `None` when nothing useful is recognised. See the module docs for the exact rules.
pub fn parse_rdns(ip: Ipv4Addr, name: &str) -> Option<NameHint> {
    let raw = name.trim();
    let lower = raw.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower.contains(char::is_whitespace) {
        return None;
    }
    let labels: Vec<&str> = lower.split('.').filter(|l| !l.is_empty()).collect();
    if labels.is_empty() {
        return None;
    }

    let generic = embeds_ip(labels[0], ip);
    let iface = !generic && labels.len() >= 2 && is_interface_label(labels[0]);
    let dev_idx = usize::from(iface);
    let dev_label = labels[dev_idx];
    let dev_toks = tokens(dev_label);

    let mut device_role: Option<&str> = None;
    let mut router_key: Option<String> = None;
    let mut ad_host = false;
    let mut dev_token_hit = false;
    if !generic {
        if let Some(d) = device_from_tokens(&dev_toks) {
            device_role = Some(d);
            dev_token_hit = true;
        }
        // AD-style: dashed label with a host-type token. Not when the name is interface-qualified.
        if !iface && dev_label.contains('-') {
            let dashed: Vec<&str> = dev_label.split('-').collect();
            if let Some(t) = dashed.iter().find_map(|t| host_type(t)) {
                // A printer/workstation token beats a stray router-ish token (e.g. "BR-LT-7" in branch "br").
                device_role = Some(t);
                ad_host = true;
                dev_token_hit = false;
            }
        }
        if iface && device_role.is_none() {
            device_role = Some("router");
        }
        if matches!(device_role, Some("router" | "switch" | "firewall")) {
            router_key = Some(labels[dev_idx..].join("."));
        }
    }

    // Site: labels after the device label first (strong or 3-letter), then strong tokens in the device label.
    let mut site: Option<String> = None;
    if !generic {
        for l in &labels[dev_idx + 1..] {
            if GENERIC_LABELS.contains(l) {
                continue;
            }
            if strong_site(l) || weak_site(l) {
                site = Some((*l).to_string());
                break;
            }
        }
        if site.is_none() {
            // Tokens of the device label split only on dashes, so "site3" stays whole.
            site = dev_label.split(['-', '_']).find(|t| strong_site(t)).map(str::to_string);
        }
    }

    let role = labels.iter().flat_map(|l| l.split(['-', '_'])).chain(dev_toks.iter().map(String::as_str)).find_map(role_word).map(str::to_string);

    if device_role.is_none() && site.is_none() && role.is_none() {
        return None;
    }
    let mut confidence = if iface && dev_token_hit {
        0.85
    } else if iface || ad_host {
        0.7
    } else if device_role.is_some() {
        0.65
    } else {
        0.4
    };
    if site.is_some() {
        confidence = f64::min(confidence + 0.05, 0.9);
    }
    Some(NameHint {
        source: HintSource::ReverseDns,
        ip: Some(ip.to_string()),
        cidr: None,
        raw: raw.to_string(),
        site,
        role,
        device_role: device_role.map(str::to_string),
        router_key,
        confidence,
    })
}

// ---------------------------------------------------------------------------------------------------------
// PAC files
// ---------------------------------------------------------------------------------------------------------

/// Removes `//` and `/* */` comments, keeping string literals intact (so a commented-out rule is ignored).
fn strip_js_comments(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == q || c == '\n' {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            out.push(c);
            i += 1;
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i < b.len() && !(b[i] == '*' && b.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
            out.push(' ');
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Parses the argument list starting just after `(`. Returns (args, index after the closing paren).
fn call_args(s: &[char], mut i: usize) -> Option<(Vec<String>, usize)> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    while i < s.len() {
        let c = s[i];
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' && i + 1 < s.len() {
                cur.push(s[i + 1]);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' if depth == 0 => {
                args.push(cur.trim().to_string());
                return Some((args, i + 1));
            }
            ')' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => args.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
        i += 1;
    }
    None
}

/// The value of a quoted string literal argument, or `None` for anything else (variables, calls).
fn literal(arg: &str) -> Option<String> {
    let a = arg.trim();
    let q = a.chars().next()?;
    if (q == '"' || q == '\'') && a.len() >= 2 && a.ends_with(q) { Some(a[1..a.len() - 1].trim().to_string()) } else { None }
}

/// Prefix length of a contiguous netmask ("255.255.240.0" → 20); `None` if not contiguous.
pub fn mask_prefix(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.leading_ones();
    (m.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

/// shExpMatch IP patterns such as "10.*" or "192.168.1.*" → a CIDR.
fn ip_glob_cidr(p: &str) -> Option<Ipv4Cidr> {
    let head = p.strip_suffix(".*")?;
    let parts: Vec<&str> = head.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (o, s) in octets.iter_mut().zip(&parts) {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *o = s.parse().ok()?;
    }
    Some(Ipv4Cidr::of(Ipv4Addr::from(octets), (parts.len() * 8) as u8))
}

/// A domain suffix from "*.corp.example", ".corp.example" or "corp.example"; `None` for other globs.
fn domain_suffix(p: &str) -> Option<String> {
    let d = p.trim().to_ascii_lowercase();
    let d = d.strip_prefix("*.").or_else(|| d.strip_prefix('.')).unwrap_or(&d);
    let labels_ok = d.split('.').all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    (labels_ok && d.chars().any(|c| c.is_ascii_alphabetic())).then(|| d.to_string())
}

/// The domain suffix of a PAC domain hint (`cidr == None`), read back from its rule text.
pub fn pac_domain(hint: &NameHint) -> Option<String> {
    if hint.source != HintSource::Pac || hint.cidr.is_some() {
        return None;
    }
    let s: Vec<char> = hint.raw.chars().collect();
    let open = hint.raw.find('(')?;
    let open_chars = hint.raw[..open].chars().count();
    let (args, _) = call_args(&s, open_chars + 1)?;
    domain_suffix(&literal(args.get(1)?)?)
}

/// Ranges and domains from a PAC file's text. It reads `isInNet(host, "10.0.0.0", "255.0.0.0")`,
/// `shExpMatch`, and `dnsDomainIs`, and keeps only network ranges (private or otherwise) and internal
/// domain suffixes.
///
/// - `isInNet(<any expr>, "a.b.c.d", "mask")` → range hint (`cidr` set). Non-contiguous masks, /0 and
///   loopback are skipped.
/// - `shExpMatch(<expr>, "*.corp.example")` and `dnsDomainIs(<expr>, ".corp.example")` → domain hint
///   (`cidr` None; `raw` is the rule text, see [`pac_domain`]). `shExpMatch(host, "10.20.*")` → range.
///   Globs with other wildcards, URLs or paths are ignored.
///
/// Comments are stripped first, quotes may be single or double, whitespace is free. Results are
/// deduplicated by range or domain, in order of first appearance.
pub fn parse_pac(text: &str) -> Vec<NameHint> {
    let clean = strip_js_comments(text);
    let s: Vec<char> = clean.chars().collect();
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == '"' || s[i] == '\'' {
            // Skip a string literal: rule text inside a string is data, not a rule.
            let q = s[i];
            i += 1;
            while i < s.len() && s[i] != q && s[i] != '\n' {
                i += if s[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            continue;
        }
        let rest: String = s[i..s.len().min(i + 12)].iter().collect();
        let func = ["isInNet", "shExpMatch", "dnsDomainIs"].into_iter().find(|f| rest.starts_with(f));
        let prev_ident = i > 0 && (s[i - 1].is_alphanumeric() || s[i - 1] == '_' || s[i - 1] == '.');
        let Some(func) = func.filter(|_| !prev_ident) else {
            i += 1;
            continue;
        };
        let mut j = i + func.len();
        while j < s.len() && s[j].is_whitespace() {
            j += 1;
        }
        if s.get(j) != Some(&'(') {
            i += func.len();
            continue;
        }
        let Some((args, end)) = call_args(&s, j + 1) else {
            break;
        };
        let call: String = s[i..end].iter().collect();
        i = end;
        let mut push = |key: String, cidr: Option<String>, confidence: f64| {
            if seen.insert(key) {
                out.push(NameHint {
                    source: HintSource::Pac,
                    ip: None,
                    cidr,
                    raw: call.clone(),
                    site: None,
                    role: None,
                    device_role: None,
                    router_key: None,
                    confidence,
                });
            }
        };
        match func {
            "isInNet" if args.len() == 3 => {
                let (Some(a), Some(m)) = (literal(&args[1]), literal(&args[2])) else { continue };
                let (Ok(a), Ok(m)) = (a.parse::<Ipv4Addr>(), m.parse::<Ipv4Addr>()) else { continue };
                let Some(p) = mask_prefix(m) else { continue };
                let c = Ipv4Cidr::of(a, p);
                if p == 0 || c.base.is_loopback() {
                    continue;
                }
                push(format!("cidr:{c}"), Some(c.to_string()), 0.6);
            }
            "shExpMatch" | "dnsDomainIs" if args.len() == 2 => {
                let Some(p) = literal(&args[1]) else { continue };
                if func == "shExpMatch"
                    && let Some(c) = ip_glob_cidr(&p)
                {
                    if !c.base.is_loopback() {
                        push(format!("cidr:{c}"), Some(c.to_string()), 0.5);
                    }
                    continue;
                }
                // shExpMatch: only "*.suffix" globs name a domain; dnsDomainIs takes ".suffix" or "suffix".
                if func == "shExpMatch" && !p.starts_with("*.") {
                    continue;
                }
                if let Some(d) = domain_suffix(&p) {
                    push(format!("dom:{d}"), None, 0.5);
                }
            }
            _ => {}
        }
    }
    out
}

/// AD Sites and Services subnet rows, as (cidr, site name), turned into range hints.
///
/// The CIDR must be "a.b.c.d/n" (host bits are cleared); invalid rows are skipped. Site names are
/// trimmed; an empty name gives `site: None`. Duplicate (cidr, site) rows are dropped. Confidence 0.9.
pub fn parse_ad_subnets(rows: &[(String, String)]) -> Vec<NameHint> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (cidr, site) in rows {
        if !cidr.contains('/') {
            continue;
        }
        let Some(c) = Ipv4Cidr::parse(cidr) else { continue };
        let site = site.trim();
        if !seen.insert((c, site.to_string())) {
            continue;
        }
        out.push(NameHint {
            source: HintSource::ActiveDirectory,
            ip: None,
            cidr: Some(c.to_string()),
            raw: format!("{} {}", cidr.trim(), site),
            site: (!site.is_empty()).then(|| site.to_string()),
            role: None,
            device_role: None,
            router_key: None,
            confidence: 0.9,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(10, 1, 2, 3)
    }

    fn rd(name: &str) -> NameHint {
        parse_rdns(ip(), name).unwrap_or_else(|| panic!("no hint for {name}"))
    }

    #[test]
    fn interface_qualified_router_names() {
        let h = rd("ge-0-0-1.core1.nyc.corp.example");
        assert_eq!(h.device_role.as_deref(), Some("router"));
        assert_eq!(h.router_key.as_deref(), Some("core1.nyc.corp.example"));
        assert_eq!(h.site.as_deref(), Some("nyc"));
        assert_eq!(h.source, HintSource::ReverseDns);
        assert_eq!(h.ip.as_deref(), Some("10.1.2.3"));
        assert!(h.confidence >= 0.85);

        let h2 = rd("xe-1-0-0.core1.nyc.corp.example.");
        assert_eq!(h2.router_key, h.router_key, "same router, other interface");

        let h = rd("xe-1-0-0.cr2.lon");
        assert_eq!(h.device_role.as_deref(), Some("router"));
        assert_eq!(h.router_key.as_deref(), Some("cr2.lon"));
        assert_eq!(h.site.as_deref(), Some("lon"));

        let h = rd("vlan20.dist-sw-03-01.corp");
        assert_eq!(h.device_role.as_deref(), Some("switch"));
        assert_eq!(h.router_key.as_deref(), Some("dist-sw-03-01.corp"));

        let h = rd("te1-1.fw01.site3");
        assert_eq!(h.device_role.as_deref(), Some("firewall"));
        assert_eq!(h.router_key.as_deref(), Some("fw01.site3"));
        assert_eq!(h.site.as_deref(), Some("site3"));

        let h = rd("Gi0-1.ACC-SW-2.bldg2.corp.example");
        assert_eq!(h.device_role.as_deref(), Some("switch"));
        assert_eq!(h.router_key.as_deref(), Some("acc-sw-2.bldg2.corp.example"));
        assert_eq!(h.site.as_deref(), Some("bldg2"));
        assert_eq!(h.raw, "Gi0-1.ACC-SW-2.bldg2.corp.example");

        for name in ["ae1-100.bb1.fra.net.example", "tengigabitethernet1-0-1.gw.s03", "irb-20.edge2.hq"] {
            let h = rd(name);
            assert_eq!(h.device_role.as_deref(), Some("router"), "{name}");
            assert!(h.router_key.is_some(), "{name}");
            assert!(h.site.is_some(), "{name}");
        }

        // Interface label with an unknown device word: still a router, lower confidence.
        let h = rd("ge-0-0-0.box17.corp");
        assert_eq!(h.device_role.as_deref(), Some("router"));
        assert_eq!(h.router_key.as_deref(), Some("box17.corp"));
        assert!(h.confidence < 0.85);
    }

    #[test]
    fn loopback_name_matches_interface_names() {
        let a = rd("core1.nyc.corp.example");
        let b = rd("ge-0-0-1.core1.nyc.corp.example");
        assert_eq!(a.router_key, b.router_key);
        assert!(a.confidence < b.confidence);
    }

    #[test]
    fn ad_style_hosts() {
        let h = rd("FIN-LT-0042.corp.example");
        assert_eq!(h.device_role.as_deref(), Some("workstation"));
        assert!(h.router_key.is_none());
        assert!(h.site.is_none(), "FIN is a department, not a site");
        let cases = [
            ("HR-WS-12.corp", "workstation"),
            ("ENG-PC-7", "workstation"),
            ("NYC-PRN-3.corp", "printer"),
            ("SRV-DB01.corp.example", "server"),
            ("site3-ap-14.corp", "ap"),
            ("hq-wlc-1.corp", "wlc"),
        ];
        for (name, role) in cases {
            assert_eq!(rd(name).device_role.as_deref(), Some(role), "{name}");
        }
        assert_eq!(rd("site3-ap-14.corp").site.as_deref(), Some("site3"));
        assert_eq!(rd("SRV-DB01.corp.example").role.as_deref(), Some("servers"));
    }

    #[test]
    fn role_and_site_words() {
        let h = rd("gw.guest.s03.corp");
        assert_eq!(h.role.as_deref(), Some("guest"));
        assert_eq!(h.site.as_deref(), Some("s03"));
        assert_eq!(rd("phone12.voip.corp").role.as_deref(), Some("voice"));
        assert_eq!(rd("cam-4.iot.bldg2.corp").role.as_deref(), Some("iot"));
        assert_eq!(rd("vlan99.core1.mgmt.corp").role.as_deref(), Some("mgmt"));
        assert_eq!(rd("www1.dmz.corp").role.as_deref(), Some("dmz"));
        let h = rd("something.hq.corp");
        assert_eq!(h.site.as_deref(), Some("hq"));
        assert!(h.device_role.is_none());
        assert!(h.confidence <= 0.5);
    }

    #[test]
    fn unrecognised_names() {
        for name in ["", "   ", "example.com", "laptop.", "host-10-1-2-3.isp.net", "a.b.c.d", "mail.example.com"] {
            assert!(parse_rdns(ip(), name).is_none(), "{name:?}");
        }
        // Generic DHCP names: no site from "pool", no router key.
        assert!(parse_rdns(ip(), "dhcp-3-2-1-10.pool.example.net").is_none());
    }

    #[test]
    fn interface_label_detection() {
        for l in ["ge-0-0-1", "xe-1-0-0", "vlan20", "te1-1", "gi0-1", "ae1-100", "po10", "lo0", "et-0-0-49"] {
            assert!(is_interface_label(l), "{l}");
        }
        for l in ["core1", "gw", "vlan", "geo", "ge-a", "edge2", "server1", "te"] {
            assert!(!is_interface_label(l), "{l}");
        }
    }

    #[test]
    fn mask_prefixes() {
        assert_eq!(mask_prefix("255.255.255.0".parse().unwrap()), Some(24));
        assert_eq!(mask_prefix("255.255.240.0".parse().unwrap()), Some(20));
        assert_eq!(mask_prefix("255.255.255.255".parse().unwrap()), Some(32));
        assert_eq!(mask_prefix("0.0.0.0".parse().unwrap()), Some(0));
        assert_eq!(mask_prefix("255.0.255.0".parse().unwrap()), None);
        assert_eq!(mask_prefix("0.255.255.255".parse().unwrap()), None);
    }

    const PAC: &str = r#"
        function FindProxyForURL(url, host) {
            // isInNet(host, "172.31.0.0", "255.255.0.0")  -- old rule, commented out
            /* shExpMatch(host, "*.old.example") */
            if (isPlainHostName(host) ||
                isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") ||
                isInNet( host ,'192.168.10.0','255.255.255.0' ) ||
                isInNet(host, "172.16.0.0", "255.240.0.0") ||
                isInNet(host, "10.0.0.0", "255.0.0.0") ||
                isInNet(host, "10.9.0.0", "255.0.255.0") ||
                isInNet(host, "127.0.0.0", "255.0.0.0") ||
                isInNet(host, "0.0.0.0", "0.0.0.0") ||
                isInNet(host, myVar, "255.0.0.0") ||
                dnsDomainIs(host, ".corp.example") ||
                shExpMatch(host, "*.corp.example") ||
                shExpMatch(host,"*.lab.corp.example") ||
                shExpMatch(host, "10.20.*") ||
                shExpMatch(url, "http://intranet/*") ||
                shExpMatch(host, "*foo*") ||
                localHostOrDomainIs(host, "www.corp.example"))
                return "DIRECT";
            var x = "isInNet(host, \"8.8.8.0\", \"255.255.255.0\")";
            return "PROXY proxy.corp.example:8080";
        }
    "#;

    #[test]
    fn pac_ranges_and_domains() {
        let hints = parse_pac(PAC);
        let cidrs: Vec<&str> = hints.iter().filter_map(|h| h.cidr.as_deref()).collect();
        assert_eq!(cidrs, ["10.0.0.0/8", "192.168.10.0/24", "172.16.0.0/12", "10.20.0.0/16"]);
        let domains: Vec<String> = hints.iter().filter_map(pac_domain).collect();
        assert_eq!(domains, ["corp.example", "lab.corp.example"]);
        assert!(hints.iter().all(|h| h.source == HintSource::Pac && h.ip.is_none()));
        let first = &hints[0];
        assert!(first.raw.starts_with("isInNet(dnsResolve(host)"), "{}", first.raw);
        let dom = hints.iter().find(|h| h.cidr.is_none()).unwrap();
        assert_eq!(dom.raw, r#"dnsDomainIs(host, ".corp.example")"#);
    }

    #[test]
    fn pac_garbage_is_ignored() {
        assert!(parse_pac("").is_empty());
        assert!(parse_pac("isInNet(host, \"10.0.0.0\"").is_empty(), "unterminated call");
        assert!(parse_pac("myisInNet(host, \"10.0.0.0\", \"255.0.0.0\")").is_empty());
        assert!(parse_pac("isInNet(host, \"10.0.0.300\", \"255.0.0.0\")").is_empty());
        assert_eq!(parse_pac("isInNet (host,\n  \"10.1.2.3\" ,\t\"255.255.0.0\")")[0].cidr.as_deref(), Some("10.1.0.0/16"));
    }

    #[test]
    fn ad_subnets() {
        let rows = vec![
            ("10.1.0.0/16".to_string(), "NYC-HQ".to_string()),
            ("10.2.3.4/24".to_string(), " LON ".to_string()),
            ("10.2.3.0/24".to_string(), "LON".to_string()),
            ("bogus".to_string(), "X".to_string()),
            ("10.0.0.0/33".to_string(), "X".to_string()),
            ("10.9.9.9".to_string(), "X".to_string()),
            ("192.168.0.0/24".to_string(), "".to_string()),
        ];
        let h = parse_ad_subnets(&rows);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].cidr.as_deref(), Some("10.1.0.0/16"));
        assert_eq!(h[0].site.as_deref(), Some("NYC-HQ"));
        assert_eq!(h[1].cidr.as_deref(), Some("10.2.3.0/24"));
        assert_eq!(h[1].site.as_deref(), Some("LON"));
        assert!(h[2].site.is_none());
        assert!(h.iter().all(|x| x.source == HintSource::ActiveDirectory && x.confidence == 0.9));
    }
}
