//! Dataset export: truth + simulated observations as plain files for notebooks and other tools.
//! Deterministic: the same network and simulation give byte-identical files (sorted rows, fixed formatting).
use std::fmt::Write as _;
use std::io;
use std::path::Path;

use crate::sim::SimOutput;
use crate::truth::LabNetwork;

/// RFC 4180 field quoting.
fn csv(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

fn to_io(e: serde_json::Error) -> io::Error {
    io::Error::other(e)
}

/// Write `truth.json`, `observations.jsonl`, `devices.csv` and `links.csv` into `dir` (created if missing).
pub fn export_dataset(dir: &Path, net: &LabNetwork, out: &SimOutput) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;

    let mut truth = serde_json::to_string_pretty(net).map_err(to_io)?;
    truth.push('\n');
    std::fs::write(dir.join("truth.json"), truth)?;

    let mut obs = String::new();
    for e in &out.envelopes {
        obs.push_str(&serde_json::to_string(e).map_err(to_io)?);
        obs.push('\n');
    }
    std::fs::write(dir.join("observations.jsonl"), obs)?;

    let mut devs: Vec<_> = net.devices.iter().collect();
    devs.sort_by(|a, b| a.id.cmp(&b.id));
    let mut d = String::from("id,class,vendor,ip,hw_mac,randomized,open_ports,services\n");
    for x in devs {
        let class = serde_json::to_value(x.class).map_err(to_io)?.as_str().unwrap_or_default().to_string();
        let randomized = x.macs.iter().any(|(_, m)| *m != x.hw_mac);
        let ports = x.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(";");
        let _ = writeln!(
            d,
            "{},{},{},{},{},{},{},{}",
            csv(&x.id),
            csv(&class),
            csv(x.vendor.as_deref().unwrap_or("")),
            csv(&x.ip),
            csv(&x.hw_mac),
            randomized,
            csv(&ports),
            csv(&x.services.join(";"))
        );
    }
    std::fs::write(dir.join("devices.csv"), d)?;

    let mut links: Vec<_> = net.links.iter().map(|l| (l.a.as_str(), l.b.as_str(), l.kind.as_str())).collect();
    links.sort_unstable();
    let mut l = String::from("a,b,kind\n");
    for (a, b, k) in links {
        let _ = writeln!(l, "{},{},{}", csv(a), csv(b), csv(k));
    }
    std::fs::write(dir.join("links.csv"), l)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};

    use super::*;
    use crate::generate::{self, HomeConfig};
    use crate::rng::Rng;
    use crate::sim::{self, ScanPlan};
    use crate::truth::Visibility;

    fn dataset(seed: u64, dir: &Path) {
        let t0 = DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z").unwrap().with_timezone(&Utc);
        let net = generate::home(seed, t0, &HomeConfig::default());
        let out = sim::simulate(&net, &Visibility::default(), &ScanPlan::default(), &mut Rng::new(seed));
        export_dataset(dir, &net, &out).unwrap();
    }

    #[test]
    fn export_is_byte_identical_for_the_same_seed() {
        let base = std::env::temp_dir().join(format!("nc-lab-export-test-{}", std::process::id()));
        let (a, b, c) = (base.join("a"), base.join("b"), base.join("c"));
        dataset(21, &a);
        dataset(21, &b);
        dataset(22, &c);
        for f in ["truth.json", "observations.jsonl", "devices.csv", "links.csv"] {
            let x = std::fs::read(a.join(f)).unwrap();
            assert!(!x.is_empty());
            assert_eq!(x, std::fs::read(b.join(f)).unwrap(), "{f} differs");
        }
        assert_ne!(std::fs::read(a.join("truth.json")).unwrap(), std::fs::read(c.join("truth.json")).unwrap());
        let devices = std::fs::read_to_string(a.join("devices.csv")).unwrap();
        assert!(devices.starts_with("id,class,vendor,ip,hw_mac,randomized,open_ports,services\n"));
        assert!(devices.lines().skip(1).all(|l| !l.is_empty()));
        let jsonl = std::fs::read_to_string(a.join("observations.jsonl")).unwrap();
        for line in jsonl.lines() {
            serde_json::from_str::<nc_model::ObservationEnvelope>(line).unwrap();
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn csv_quotes_when_needed() {
        assert_eq!(csv("plain"), "plain");
        assert_eq!(csv("Brother industries, LTD."), "\"Brother industries, LTD.\"");
        assert_eq!(csv("a\"b"), "\"a\"\"b\"");
    }
}
