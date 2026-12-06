//! Defensive security findings (plan M12, Phase 6). Detection only: no exploitation, no credential attempts.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    NewDevice,
    ExposedService,
    Certificate,
    WeakWifi,
    EvilTwin,
    Upnp,
    DnsInterception,
    /// Phase 7 passive detections.
    ArpSpoof,
    RogueDhcp,
    RogueRouterAdvert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Acknowledged,
    /// The condition was not seen in the latest check that could have seen it.
    Resolved,
}

/// One finding. Produced by pure rule functions; the store keeps status and first/last seen per `key`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    /// Database id (ULID). Empty when produced by a rule and not yet stored.
    pub id: String,
    /// Stable identity of the condition, e.g. "exposed-service:telnet:192.168.1.20:23",
    /// "weak-wifi:wep:aa:bb:cc:dd:ee:ff", "cert-expired:192.168.1.1:443". Used for dedup across runs.
    pub key: String,
    pub category: FindingCategory,
    pub severity: Severity,
    /// One-line headline in plain language.
    pub title: String,
    /// What it is about: an IP, "ip:port", a BSSID or an SSID.
    pub subject: String,
    /// Device id when the subject maps to a known device.
    pub device_id: Option<String>,
    pub epistemic: Epistemic,
    pub confidence: f64,
    /// Plain-language evidence lines; each states what was observed.
    pub evidence: Vec<String>,
    /// What the owner can do about it.
    pub remediation: String,
    pub status: FindingStatus,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

impl Finding {
    /// Convenience constructor for rule code: open, not stored, first/last seen = `at`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key: impl Into<String>,
        category: FindingCategory,
        severity: Severity,
        title: impl Into<String>,
        subject: impl Into<String>,
        epistemic: Epistemic,
        confidence: f64,
        evidence: Vec<String>,
        remediation: impl Into<String>,
        at: DateTime<Utc>,
    ) -> Self {
        Self {
            id: String::new(),
            key: key.into(),
            category,
            severity,
            title: title.into(),
            subject: subject.into(),
            device_id: None,
            epistemic,
            confidence,
            evidence,
            remediation: remediation.into(),
            status: FindingStatus::Open,
            first_seen: at,
            last_seen: at,
        }
    }
}

pub mod security_kinds {
    pub const SERVICE_CHECK: &str = "service_check";
    pub const SECURITY_RUN: &str = "security_run";
}

/// X.509 leaf certificate facts read during a TLS handshake (no validation performed). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TlsCertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub self_signed: bool,
    pub san: Vec<String>,
    /// e.g. "rsa-2048", "ec-p256"
    pub key: Option<String>,
    pub signature_algorithm: Option<String>,
}

/// Read-only metadata collected from one open TCP service. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceCheck {
    pub ip: String,
    pub port: u16,
    /// http | https | telnet | ftp | ssh | smb | rdp | vnc | rtsp | other
    pub service: String,
    pub at: DateTime<Utc>,
    /// First printable line(s) the service sent on connect (≤ 256 chars, control chars stripped).
    pub banner: Option<String>,
    pub http_status: Option<u16>,
    pub http_title: Option<String>,
    pub http_server: Option<String>,
    /// 401/403 or a login form seen on the landing page.
    pub http_auth_required: Option<bool>,
    pub tls: Option<TlsCertInfo>,
    /// SMB server accepted the SMBv1 "NT LM 0.12" dialect in negotiate.
    pub smb1_accepted: Option<bool>,
    pub error: Option<String>,
}
