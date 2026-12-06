//! Offline IPv4 -> ASN lookup from the iptoasn.com `ip2asn-v4.tsv(.gz)` dataset (licence: PDDL).
//!
//! Format: one range per line, tab-separated: `range_start  range_end  AS_number  country_code  AS_description`.
//! ASN 0 marks unrouted space and is dropped at load time. Lookups are a binary search over sorted ranges.
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use nc_model::AsnInfo;

pub const DOWNLOAD_URL: &str = "https://iptoasn.com/data/ip2asn-v4.tsv.gz";
/// Max bytes downloaded (compressed file is ~7 MB today).
pub const MAX_DOWNLOAD: u64 = 50 * 1024 * 1024;
/// Max decompressed bytes read at load (the plain TSV is ~30 MB today).
const MAX_DECOMPRESSED: u64 = 512 * 1024 * 1024;
const MAX_LINE: usize = 4096;
const MAX_FIELD: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct AsnDb {
    /// (start, end, asn, country, description), sorted by start.
    ranges: Vec<(u32, u32, u32, String, String)>,
    /// Data source + version, copied into every [`AsnInfo`], e.g. "iptoasn.com ip2asn-v4 2026-12-05".
    pub source: String,
}

impl AsnDb {
    /// Load a `.tsv.gz` (detected by the gzip magic bytes) or plain `.tsv` file. The source string carries the
    /// file's modification date as the dataset version.
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut f = File::open(path)?;
        let date = f.metadata().and_then(|m| m.modified()).ok().map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d").to_string());
        let source = match date {
            Some(d) => format!("iptoasn.com ip2asn-v4 {d}"),
            None => "iptoasn.com ip2asn-v4".to_string(),
        };
        let mut magic = [0u8; 2];
        let n = f.read(&mut magic)?;
        let head = io::Cursor::new(magic[..n].to_vec());
        let chained = head.chain(f);
        if n == 2 && magic == [0x1f, 0x8b] { Self::from_reader(MultiGzDecoder::new(chained), source) } else { Self::from_reader(chained, source) }
    }

    /// Parse TSV from any reader. Malformed lines are skipped; an I/O or decompression error is returned.
    pub fn from_reader<R: Read>(reader: R, source: impl Into<String>) -> io::Result<Self> {
        let mut r = BufReader::new(reader.take(MAX_DECOMPRESSED));
        let mut ranges = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if line.len() > MAX_LINE {
                continue;
            }
            if let Some(row) = parse_line(&String::from_utf8_lossy(&line)) {
                ranges.push(row);
            }
        }
        ranges.sort_by_key(|r| r.0);
        Ok(Self { ranges, source: source.into() })
    }

    /// Number of routed ranges loaded.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// ASN for `ip`, None if unrouted / not covered. `prefix` is the dataset range as "start-end".
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<AsnInfo> {
        let v = u32::from(ip);
        let idx = self.ranges.partition_point(|r| r.0 <= v).checked_sub(1)?;
        let (start, end, asn, country, name) = &self.ranges[idx];
        if v > *end {
            return None;
        }
        Some(AsnInfo {
            asn: *asn,
            name: name.clone(),
            country: (!country.is_empty() && !country.eq_ignore_ascii_case("None")).then(|| country.clone()),
            prefix: Some(format!("{}-{}", Ipv4Addr::from(*start), Ipv4Addr::from(*end))),
            source: self.source.clone(),
        })
    }
}

fn field(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(MAX_FIELD).collect()
}

/// One TSV row; None for malformed rows, inverted ranges and ASN 0 (not routed).
fn parse_line(line: &str) -> Option<(u32, u32, u32, String, String)> {
    let mut cols = line.trim_end_matches(['\r', '\n']).split('\t');
    let start: Ipv4Addr = cols.next()?.trim().parse().ok()?;
    let end: Ipv4Addr = cols.next()?.trim().parse().ok()?;
    let asn: u32 = cols.next()?.trim().parse().ok()?;
    let country = field(cols.next().unwrap_or(""));
    let desc = field(cols.next().unwrap_or(""));
    let (start, end) = (u32::from(start), u32::from(end));
    if asn == 0 || start > end {
        return None;
    }
    Some((start, end, asn, country, desc))
}

/// Download the current dataset to `dest` (temp file + rename; the old file is kept on failure). The download is
/// capped at [`MAX_DOWNLOAD`] bytes and must parse as a non-empty dataset before it replaces `dest`.
/// Returns the number of bytes written.
pub fn download(dest: &Path, timeout: Duration) -> io::Result<u64> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).build().into();
    let mut resp = agent.get(DOWNLOAD_URL).call().map_err(io::Error::other)?;
    let mut body = resp.body_mut().with_config().limit(MAX_DOWNLOAD).reader();
    let mut tmp_name = dest.as_os_str().to_owned();
    tmp_name.push(".part");
    let tmp = std::path::PathBuf::from(tmp_name);
    let result = (|| {
        let mut out = File::create(&tmp)?;
        let n = io::copy(&mut body, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        drop(out);
        if AsnDb::load(&tmp)?.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "downloaded ASN dataset contains no ranges"));
        }
        std::fs::rename(&tmp, dest)?;
        Ok(n)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    const TSV: &str = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n\
1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n\
1.0.4.0\t1.0.7.255\t38803\tAU\tGTELECOM-AUSTRALIA Gtelecom Pty Ltd\r\n\
8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n\
garbage line\n\
9.9.9.9\t9.9.9.0\t1\tXX\tinverted\n\
\n\
255.255.255.0\t255.255.255.255\t64512\tNone\t\n\
0.0.0.0\t0.255.255.255\t0\tNone\tNot routed\n";

    fn db() -> AsnDb {
        AsnDb::from_reader(TSV.as_bytes(), "test").unwrap()
    }

    #[test]
    fn lookups_and_boundaries() {
        let db = db();
        assert_eq!(db.len(), 4);
        assert!(!db.is_empty());
        let a = db.lookup(Ipv4Addr::new(1, 0, 0, 0)).unwrap();
        assert_eq!((a.asn, a.name.as_str(), a.country.as_deref()), (13335, "CLOUDFLARENET", Some("US")));
        assert_eq!(a.prefix.as_deref(), Some("1.0.0.0-1.0.0.255"));
        assert_eq!(a.source, "test");
        assert_eq!(db.lookup(Ipv4Addr::new(1, 0, 0, 255)).unwrap().asn, 13335);
        assert!(db.lookup(Ipv4Addr::new(1, 0, 1, 0)).is_none()); // ASN 0
        assert!(db.lookup(Ipv4Addr::new(1, 0, 3, 255)).is_none());
        let g = db.lookup(Ipv4Addr::new(1, 0, 4, 0)).unwrap();
        assert_eq!(g.name, "GTELECOM-AUSTRALIA Gtelecom Pty Ltd");
        assert_eq!(db.lookup(Ipv4Addr::new(1, 0, 7, 255)).unwrap().asn, 38803);
        assert!(db.lookup(Ipv4Addr::new(1, 0, 8, 0)).is_none());
        assert_eq!(db.lookup(Ipv4Addr::new(8, 8, 8, 8)).unwrap().asn, 15169);
        assert!(db.lookup(Ipv4Addr::new(0, 0, 0, 0)).is_none());
        assert!(db.lookup(Ipv4Addr::new(9, 9, 9, 9)).is_none());
        let top = db.lookup(Ipv4Addr::BROADCAST).unwrap();
        assert_eq!((top.asn, top.country, top.name.as_str()), (64512, None, ""));
    }

    #[test]
    fn loads_gzip_and_plain_files() {
        let dir = std::env::temp_dir().join(format!("nc-asn-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let gz = dir.join("a.tsv.gz");
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(TSV.as_bytes()).unwrap();
        std::fs::write(&gz, enc.finish().unwrap()).unwrap();
        let plain = dir.join("a.tsv");
        std::fs::write(&plain, TSV).unwrap();
        for p in [&gz, &plain] {
            let db = AsnDb::load(p).unwrap();
            assert_eq!(db.len(), 4);
            assert!(db.source.starts_with("iptoasn.com ip2asn-v4"));
            assert_eq!(db.lookup(Ipv4Addr::new(8, 8, 4, 4)), None);
        }
        // Corrupt gzip is an error, not a panic.
        std::fs::write(&gz, [0x1f, 0x8b, 0, 1, 2, 3]).unwrap();
        assert!(AsnDb::load(&gz).is_err());
        assert!(AsnDb::load(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_no_panic() {
        let b = TSV.as_bytes();
        for i in 0..b.len() {
            let _ = AsnDb::from_reader(&b[..i], "t").map(|d| d.lookup(Ipv4Addr::new(1, 0, 0, 1)));
        }
        let empty = AsnDb::from_reader(&b""[..], "t").unwrap();
        assert!(empty.is_empty());
        assert!(empty.lookup(Ipv4Addr::new(1, 2, 3, 4)).is_none());
        let bin = AsnDb::from_reader(&[0xFFu8, 0xFE, b'\t', b'\n', 0, 0][..], "t").unwrap();
        assert!(bin.is_empty());
    }
}
