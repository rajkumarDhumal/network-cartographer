//! Configuration: `config/nc.local.toml` (git-ignored, machine-specific) + defaults.
use std::path::{Path, PathBuf};

use anyhow::Context;
use nc_store::DbConfig;
use serde::Deserialize;

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub db: Option<DbConfig>,
    /// Months of observations to keep; older monthly partitions are dropped (`[retention] months`, default 12).
    pub retention_months: u32,
}

/// Hand-written so the database password can never reach a log line (`DbConfig`'s derived Debug prints it).
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let db = self.db.as_ref().map(|d| format!("{}@{}:{}/{} (password redacted)", d.user, d.host, d.port, d.database));
        f.debug_struct("Config").field("port", &self.port).field("db", &db).field("retention_months", &self.retention_months).finish()
    }
}

/// A TOML parse error without the source snippet: toml's Display quotes the offending line, which may be the
/// `superuser_password = ...` line. Only the line number is kept, plus the parser's message unless the offending
/// line mentions a password (serde's "invalid type" messages quote the value).
fn redacted_parse_error(path: &Path, text: &str, e: &toml::de::Error) -> anyhow::Error {
    let span = e.span().unwrap_or(0..0);
    let start = (0..=span.start.min(text.len())).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
    let line_no = text[..start].matches('\n').count() + 1;
    let line_text = text.lines().nth(line_no - 1).unwrap_or("");
    let sensitive = line_text.to_ascii_lowercase().contains("password") || e.span().is_none();
    let what = if sensitive { "invalid value".to_string() } else { e.message().trim().to_string() };
    anyhow::anyhow!("parsing {} at line {line_no}: {what} (offending text not shown; it may contain a secret)", path.display())
}

#[derive(Deserialize, Default)]
struct FileConfig {
    server: Option<ServerSection>,
    postgres: Option<PgSection>,
    retention: Option<RetentionSection>,
}

#[derive(Debug, Deserialize)]
struct RetentionSection {
    months: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct ServerSection {
    port: Option<u16>,
}

#[derive(Deserialize)]
struct PgSection {
    host: Option<String>,
    port: Option<u16>,
    superuser: Option<String>,
    superuser_password: Option<String>,
    database: Option<String>,
}

/// Project root: `NC_ROOT` env var, else walk up from the current dir to the workspace Cargo.toml.
pub fn project_root() -> PathBuf {
    if let Ok(r) = std::env::var("NC_ROOT") {
        return PathBuf::from(r);
    }
    let mut dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    loop {
        if dir.join("Cargo.toml").exists() && dir.join("crates").is_dir() {
            return dir;
        }
        if !dir.pop() {
            return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        }
    }
}

pub fn load(root: &Path) -> anyhow::Result<Config> {
    let path = root.join("config").join("nc.local.toml");
    let file: FileConfig = if path.exists() {
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        // Tolerate a UTF-8 BOM written by some Windows tools.
        let text = text.trim_start_matches('\u{feff}');
        toml::from_str(text).map_err(|e| redacted_parse_error(&path, text, &e))?
    } else {
        FileConfig::default()
    };
    let port = file.server.and_then(|s| s.port).unwrap_or(7878);
    let db = file.postgres.and_then(|p| {
        Some(DbConfig {
            host: p.host.unwrap_or_else(|| "127.0.0.1".into()),
            port: p.port.unwrap_or(5432),
            user: p.superuser.unwrap_or_else(|| "postgres".into()),
            password: p.superuser_password?,
            database: p.database.unwrap_or_else(|| "network_cartographer".into()),
        })
    });
    // At least 1 month; the current month's partition is never dropped.
    let retention_months = file.retention.and_then(|r| r.months).unwrap_or(12).max(1);
    Ok(Config { port, db, retention_months })
}

/// Stable id of this observer (this machine), persisted in `config/observer-id`.
pub fn load_or_create_observer_id(root: &Path) -> anyhow::Result<ulid::Ulid> {
    let path = root.join("config").join("observer-id");
    if let Ok(t) = std::fs::read_to_string(&path) {
        if let Ok(id) = t.trim().parse() {
            return Ok(id);
        }
    }
    let id = ulid::Ulid::generate();
    std::fs::create_dir_all(root.join("config"))?;
    std::fs::write(&path, id.to_string()).with_context(|| format!("writing {}", path.display()))?;
    Ok(id)
}

/// API token persisted in `config/dev-token` (git-ignored) so the Vite dev proxy can use it.
pub fn load_or_create_token(root: &Path) -> anyhow::Result<String> {
    let path = root.join("config").join("dev-token");
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::create_dir_all(root.join("config"))?;
    std::fs::write(&path, &token).with_context(|| format!("writing {}", path.display()))?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE: &str = "Sup3r-Secret-Value-For-Test";

    fn load_text(name: &str, text: &str) -> anyhow::Result<Config> {
        let root = std::env::temp_dir().join(format!("nc-config-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("config")).unwrap();
        std::fs::write(root.join("config").join("nc.local.toml"), text).unwrap();
        let r = load(&root);
        let _ = std::fs::remove_dir_all(&root);
        r
    }

    #[test]
    fn debug_redacts_password() {
        let cfg = load_text("debug", &format!("[postgres]\nsuperuser_password = \"{FAKE}\"\n")).unwrap();
        let s = format!("{cfg:?}");
        assert!(!s.contains(FAKE), "{s}");
        assert!(s.contains("redacted"));
        assert_eq!(cfg.db.unwrap().password, FAKE);
    }

    #[test]
    fn syntax_error_on_password_line_does_not_echo_it() {
        let err = load_text("syntax", &format!("[postgres]\nsuperuser_password = \"{FAKE}\n")).unwrap_err();
        let s = format!("{err:#} {err:?}");
        assert!(!s.contains(FAKE), "{s}");
        assert!(s.contains("line 2"), "{s}");
    }

    #[test]
    fn type_error_on_password_does_not_echo_it() {
        let err = load_text("type", "[postgres]\nsuperuser_password = 987654321987\n").unwrap_err();
        let s = format!("{err:#} {err:?}");
        assert!(!s.contains("987654321987"), "{s}");
    }

    #[test]
    fn error_elsewhere_still_names_the_problem() {
        let err = load_text("port", &format!("[server]\nport = \"abc\"\n[postgres]\nsuperuser_password = \"{FAKE}\"\n")).unwrap_err();
        let s = format!("{err:#}");
        assert!(!s.contains(FAKE), "{s}");
        assert!(s.contains("line 2"), "{s}");
    }
}
