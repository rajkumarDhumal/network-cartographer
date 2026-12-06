//! OUI (MAC vendor) database: IEEE registry loader, lookup and opt-in download (Phase 6, agent B).
//!
//! Two input formats are accepted and detected per line, so either file can be loaded as-is (plain or gzip):
//! - the IEEE registry CSV (`Registry,Assignment,Organization Name,Organization Address`, quoted fields), with the
//!   MA-L (24-bit), MA-M (28-bit) and MA-S / IAB (36-bit) registries;
//! - the Wireshark `manuf` file (`00:00:0C<TAB>Cisco<TAB>Cisco Systems, Inc`, `00:1B:C5:00:00:00/36<TAB>…`).
//!
//! Lookups use the longest matching prefix. Locally administered (randomized) and multicast MACs never match: their
//! first three octets are not an IEEE assignment.
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::Duration;

use flate2::read::MultiGzDecoder;

/// Tried in order by [`download`]: the IEEE MA-L registry, then the Wireshark `manuf` file (which also carries
/// MA-M / MA-S blocks).
pub const DOWNLOAD_URLS: &[&str] = &["https://standards-oui.ieee.org/oui/oui.csv", "https://www.wireshark.org/download/automated/data/manuf.gz"];
/// Max bytes downloaded (oui.csv is ~4 MB, manuf.gz ~1 MB today).
pub const MAX_DOWNLOAD: u64 = 20 * 1024 * 1024;
/// Sent on every download (the IEEE server rejects anonymous clients).
pub const USER_AGENT: &str = "network-cartographer/0.1 (local network inventory)";
/// Max decompressed bytes read at load.
const MAX_DECOMPRESSED: u64 = 256 * 1024 * 1024;
const MAX_LINE: usize = 4096;
const MAX_FIELD: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct OuiDb {
    /// (prefix length in bits, prefix value → organization), sorted by prefix length descending.
    tables: Vec<(u8, HashMap<u64, String>)>,
    /// Data source + version, e.g. "IEEE OUI registry 2026-12-05".
    pub source: String,
}

impl OuiDb {
    /// Load a file in either format, plain or gzip (detected by the magic bytes). The source string names the
    /// detected format and carries the file's modification date as the dataset version.
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut f = File::open(path)?;
        let date = f.metadata().and_then(|m| m.modified()).ok().map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d").to_string());
        let mut magic = [0u8; 2];
        let n = f.read(&mut magic)?;
        let head = io::Cursor::new(magic[..n].to_vec());
        let chained = head.chain(f);
        let mut db =
            if n == 2 && magic == [0x1f, 0x8b] { Self::from_reader(MultiGzDecoder::new(chained), "")? } else { Self::from_reader(chained, "")? };
        let base = std::mem::take(&mut db.source);
        db.source = match date {
            Some(d) => format!("{base} {d}"),
            None => base,
        };
        Ok(db)
    }

    /// Parse either format from any reader. Malformed lines are skipped; an I/O or decompression error is returned.
    /// An empty `source` is replaced by the detected format name ("IEEE OUI registry" or "Wireshark manuf").
    pub fn from_reader<R: Read>(reader: R, source: impl Into<String>) -> io::Result<Self> {
        let mut r = BufReader::new(reader.take(MAX_DECOMPRESSED));
        let mut maps: HashMap<u8, HashMap<u64, String>> = HashMap::new();
        let (mut ieee, mut manuf) = (0usize, 0usize);
        let mut line = Vec::new();
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if line.len() > MAX_LINE {
                continue;
            }
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end_matches(['\r', '\n']);
            let parsed = if let Some(e) = parse_ieee_csv(text) {
                ieee += 1;
                Some(e)
            } else if let Some(e) = parse_manuf(text) {
                manuf += 1;
                Some(e)
            } else {
                None
            };
            if let Some((bits, value, org)) = parsed {
                maps.entry(bits).or_default().insert(value, org);
            }
        }
        let mut tables: Vec<_> = maps.into_iter().collect();
        tables.sort_by_key(|t| std::cmp::Reverse(t.0));
        let mut source = source.into();
        if source.is_empty() {
            source = if manuf > ieee { "Wireshark manuf" } else { "IEEE OUI registry" }.to_string();
        }
        Ok(Self { tables, source })
    }

    /// Number of assignments loaded (all prefix lengths).
    pub fn len(&self) -> usize {
        self.tables.iter().map(|t| t.1.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Organization for a MAC written "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff" or
    /// "aabbccddeeff". None for malformed input, locally administered (U/L bit 0x02) and multicast (0x01) MACs, and
    /// unassigned prefixes. The longest matching prefix wins.
    pub fn lookup(&self, mac: &str) -> Option<String> {
        let v = parse_mac(mac)?;
        if (v >> 40) & 0x03 != 0 {
            return None;
        }
        self.tables.iter().find_map(|(bits, map)| map.get(&(v >> (48 - u32::from(*bits)))).cloned())
    }
}

/// 48-bit MAC value; None unless exactly 12 hex digits remain after removing `:`, `-`, `.` separators.
fn parse_mac(s: &str) -> Option<u64> {
    let hex: String = s.trim().chars().filter(|c| !matches!(c, ':' | '-' | '.')).collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(&hex, 16).ok()
}

fn field(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(MAX_FIELD).collect()
}

/// Split one CSV line (RFC 4180 quoting, `""` escapes). None if a quote is left open.
fn split_csv(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) if cur.trim().is_empty() => {
                cur.clear();
                quoted = true;
            }
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    out.push(cur);
    Some(out)
}

/// One IEEE CSV row: `MA-L,00000C,"Cisco Systems, Inc",...` → (bits, prefix value, organization).
fn parse_ieee_csv(line: &str) -> Option<(u8, u64, String)> {
    let reg = line.split(',').next()?.trim().trim_matches('"');
    let expected = match reg {
        "MA-L" => 6,
        "MA-M" => 7,
        "MA-S" | "IAB" => 9,
        _ => return None,
    };
    let cols = split_csv(line)?;
    let assignment = cols.get(1)?.trim();
    if assignment.len() != expected || !assignment.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let value = u64::from_str_radix(assignment, 16).ok()?;
    let org = field(cols.get(2)?);
    if org.is_empty() {
        return None;
    }
    let bits = u8::try_from(expected * 4).ok()?;
    Some((bits, value, org))
}

/// One Wireshark `manuf` row: `00:00:0C<TAB>Cisco<TAB>Cisco Systems, Inc` or `00:1B:C5:00:00:00/36<TAB>…`
/// (older files use spaces and a `# long name` comment) → (bits, prefix value, organization, long name preferred).
fn parse_manuf(line: &str) -> Option<(u8, u64, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (addr, rest) = line.split_once(|c: char| c.is_whitespace())?;
    let (addr, mask) = match addr.split_once('/') {
        Some((a, m)) => (a, Some(m.parse::<u8>().ok()?)),
        None => (addr, None),
    };
    let octets: Vec<&str> = addr.split([':', '-', '.']).collect();
    if octets.is_empty() || octets.len() > 6 || octets.iter().any(|o| o.len() != 2) {
        return None;
    }
    let mut v: u64 = 0;
    for o in &octets {
        v = (v << 8) | u64::from(u8::from_str_radix(o, 16).ok()?);
    }
    let given_bits = u8::try_from(octets.len() * 8).ok()?;
    let bits = mask.unwrap_or(given_bits);
    if bits == 0 || bits > 48 || bits > given_bits.max(24) && mask.is_none() {
        return None;
    }
    // Left-align to 48 bits, then keep the prefix.
    let full = v << (48 - u32::from(given_bits));
    let value = full >> (48 - u32::from(bits));
    // Columns: short name, optional long name (tab-separated, or after '#').
    let rest = rest.trim();
    let (short, long) = match rest.split_once('#') {
        Some((s, l)) => (s, Some(l)),
        None => match rest.split_once('\t') {
            Some((s, l)) => (s, Some(l)),
            None => (rest, None),
        },
    };
    let long = long.map(field).filter(|s| !s.is_empty());
    let org = long.unwrap_or_else(|| field(short));
    if org.is_empty() {
        return None;
    }
    Some((bits, value, org))
}

/// Download the vendor database to `dest`, trying [`DOWNLOAD_URLS`] in order. Each attempt writes the body as-is
/// to a `.part` temp file (capped at [`MAX_DOWNLOAD`] bytes), must load as a non-empty database, and only then
/// replaces `dest`; the old file is kept if every source fails. Returns (entries loaded, URL used).
pub fn download(dest: &Path, timeout: Duration) -> io::Result<(u64, String)> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).build().into();
    let mut tmp_name = dest.as_os_str().to_owned();
    tmp_name.push(".part");
    let tmp = std::path::PathBuf::from(tmp_name);
    let mut last_err = io::Error::other("no download URL configured");
    for url in DOWNLOAD_URLS {
        let result = (|| {
            let mut resp = agent.get(*url).header("User-Agent", USER_AGENT).call().map_err(io::Error::other)?;
            let mut body = resp.body_mut().with_config().limit(MAX_DOWNLOAD).reader();
            let mut out = File::create(&tmp)?;
            io::copy(&mut body, &mut out)?;
            out.flush()?;
            out.sync_all()?;
            drop(out);
            let n = OuiDb::load(&tmp)?.len();
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "downloaded OUI database contains no entries"));
            }
            std::fs::rename(&tmp, dest)?;
            Ok((n as u64, (*url).to_string()))
        })();
        match result {
            Ok(r) => return Ok(r),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                tracing::warn!(url, error = %e, "OUI download failed");
                last_err = e;
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    const CSV: &str = "Registry,Assignment,Organization Name,Organization Address\r\n\
MA-L,00000C,\"Cisco Systems, Inc\",\"170 West Tasman Drive San Jose CA US 95134 \"\r\n\
MA-L,F0D5BF,Intel Corporate,Lot 8 Jalan Hi-Tech 2/3  Kulim Kedah MY 09000 \r\n\
MA-L,70B3D5,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554 \r\n\
MA-M,70B3D51,\"Acme \"\"Widgets\"\" Ltd\",Somewhere\r\n\
MA-S,70B3D5123,Tiny Sensors GmbH,Berlin DE\r\n\
MA-L,ZZZZZZ,Bad Hex,x\r\n\
MA-L,0000,Too Short,x\r\n\
MA-L,123456,\"unterminated,x\r\n\
garbage,,,\r\n\
\r\n\
MA-L,A4C138,Telink Semiconductor (Taipei) Co. Ltd.,Taipei TW\r\n";

    const MANUF: &str = "# Wireshark manuf\n\
#\n\
00:00:0C\tCisco\tCisco Systems, Inc\n\
00:00:0D\tFibronic\n\
00:1B:C5\tIEEERegi\tIEEE Registration Authority\n\
00:1B:C5:00:00:00/36\tConverging\tConverging Systems Inc.\n\
00:1B:C5:00:10:00/36\tOpenrbCo\tOpenRB.com, Direct SA\n\
70:B3:D5:10:00:00/28\tAcmeM\tAcme M Block\n\
00:50:C2          OldStyle               # Old Style Long Name\n\
zz:zz:zz\tBad\n\
00:00:0E/99\tBadMask\n\
not a line at all\n";

    #[test]
    fn ieee_csv_longest_prefix() {
        let db = OuiDb::from_reader(CSV.as_bytes(), "").unwrap();
        assert_eq!(db.source, "IEEE OUI registry");
        assert_eq!(db.len(), 6);
        assert_eq!(db.lookup("00:00:0c:12:34:56").as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(db.lookup("00-00-0C-12-34-56").as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(db.lookup("00000c123456").as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(db.lookup("0000.0c12.3456").as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(db.lookup("f0:d5:bf:00:00:01").as_deref(), Some("Intel Corporate"));
        // 36-bit beats 28-bit beats 24-bit.
        assert_eq!(db.lookup("70:b3:d5:12:3f:ff").as_deref(), Some("Tiny Sensors GmbH"));
        assert_eq!(db.lookup("70:b3:d5:1f:ff:ff").as_deref(), Some("Acme \"Widgets\" Ltd"));
        assert_eq!(db.lookup("70:b3:d5:20:00:00").as_deref(), Some("IEEE Registration Authority"));
        assert_eq!(db.lookup("a4:c1:38:00:00:00").as_deref(), Some("Telink Semiconductor (Taipei) Co. Ltd."));
        assert!(db.lookup("12:34:56:00:00:00").is_none()); // garbage row skipped (and U/L bit set anyway)
        assert!(db.lookup("00:00:0d:00:00:00").is_none());
    }

    #[test]
    fn manuf_format_detected() {
        let db = OuiDb::from_reader(MANUF.as_bytes(), "").unwrap();
        assert_eq!(db.source, "Wireshark manuf");
        assert_eq!(db.len(), 7);
        assert_eq!(db.lookup("00:00:0C:AA:BB:CC").as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(db.lookup("00:00:0d:aa:bb:cc").as_deref(), Some("Fibronic")); // no long name
        assert_eq!(db.lookup("00:1b:c5:00:00:42").as_deref(), Some("Converging Systems Inc."));
        assert_eq!(db.lookup("00:1b:c5:00:1f:ff").as_deref(), Some("OpenRB.com, Direct SA"));
        assert_eq!(db.lookup("00:1b:c5:00:20:00").as_deref(), Some("IEEE Registration Authority"));
        assert_eq!(db.lookup("70:b3:d5:1a:00:00").as_deref(), Some("Acme M Block"));
        assert_eq!(db.lookup("00:50:c2:01:02:03").as_deref(), Some("Old Style Long Name"));
        assert!(db.lookup("00:00:0e:00:00:00").is_none());
    }

    #[test]
    fn local_and_multicast_bits_never_match() {
        let db = OuiDb::from_reader("MA-L,00000C,Cisco,x\nMA-L,02000C,Local,x\nMA-L,01005E,Mcast,x\n".as_bytes(), "t").unwrap();
        assert_eq!(db.source, "t");
        assert_eq!(db.lookup("00:00:0c:00:00:01").as_deref(), Some("Cisco"));
        assert!(db.lookup("02:00:0c:00:00:01").is_none()); // U/L bit
        assert!(db.lookup("da:a1:19:00:00:01").is_none()); // typical randomized MAC
        assert!(db.lookup("01:00:5e:00:00:fb").is_none()); // multicast
        assert!(db.lookup("00:00:0c:00:00").is_none()); // too short
        assert!(db.lookup("00:00:0c:00:00:0g").is_none());
        assert!(db.lookup("").is_none());
    }

    #[test]
    fn loads_gzip_and_plain_files() {
        let dir = std::env::temp_dir().join(format!("nc-oui-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let gz = dir.join("manuf.gz");
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(MANUF.as_bytes()).unwrap();
        std::fs::write(&gz, enc.finish().unwrap()).unwrap();
        let plain = dir.join("oui.csv");
        std::fs::write(&plain, CSV).unwrap();
        let g = OuiDb::load(&gz).unwrap();
        assert_eq!(g.len(), 7);
        assert!(g.source.starts_with("Wireshark manuf"));
        let p = OuiDb::load(&plain).unwrap();
        assert_eq!(p.len(), 6);
        assert!(p.source.starts_with("IEEE OUI registry"));
        std::fs::write(&gz, [0x1f, 0x8b, 0, 1, 2, 3]).unwrap();
        assert!(OuiDb::load(&gz).is_err());
        assert!(OuiDb::load(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_no_panic() {
        for text in [CSV, MANUF] {
            let b = text.as_bytes();
            for i in 0..b.len() {
                let _ = OuiDb::from_reader(&b[..i], "t").map(|d| d.lookup("00:00:0c:00:00:01"));
            }
        }
        let empty = OuiDb::from_reader(&b""[..], "t").unwrap();
        assert!(empty.is_empty());
        assert!(empty.lookup("00:00:0c:00:00:01").is_none());
        let bin = OuiDb::from_reader(&[0xFFu8, 0xFE, b'\t', b'\n', 0, 0, b'/', b'\n'][..], "t").unwrap();
        assert!(bin.is_empty());
    }
}
