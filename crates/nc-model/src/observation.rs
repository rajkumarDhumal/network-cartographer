use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

/// Current version of the envelope schema. Bump on breaking payload changes.
pub const ENVELOPE_SCHEMA_VERSION: u16 = 1;

/// How an observation was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// Read from an OS API (routing table, neighbour cache, WLAN API, ...).
    Api,
    /// Passively received traffic (broadcast/multicast/own traffic).
    PassiveCapture,
    /// Response to a probe we sent (ARP, ICMP, TCP, mDNS query, ...).
    ActiveProbe,
    /// External data source (ASN DB, STUN, resolver whoami).
    External,
    /// Produced by the synthetic observation simulator.
    Synthetic,
    /// Stated by the user (identity decisions, labels).
    UserAssertion,
}

impl Method {
    pub fn is_passive(self) -> bool {
        matches!(self, Method::Api | Method::PassiveCapture | Method::UserAssertion)
    }
}

/// Sensitivity class for retention/redaction policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyClass {
    /// Our own configuration, infrastructure facts.
    Normal,
    /// Identifiers of other people's devices (MACs, hostnames).
    ThirdPartyIdentifier,
    /// Behavioural data (DNS names, presence timelines).
    Behavioural,
}

/// Who produced the observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Source {
    pub collector: String,
    pub collector_version: String,
    pub platform: String,
}

/// Optional hints that help the normalizer link observations to identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SubjectHints {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The platform-independent unit of evidence. Immutable once stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObservationEnvelope {
    pub schema_version: u16,
    /// Globally unique, time-sortable id; makes ingest idempotent.
    #[schema(value_type = String)]
    pub observation_id: Ulid,
    #[schema(value_type = String)]
    pub observer_id: Ulid,
    #[schema(value_type = String)]
    pub session_id: Ulid,
    pub observed_at: DateTime<Utc>,
    pub source: Source,
    pub method: Method,
    /// Kind discriminator, e.g. "neighbor_entry", "interface_snapshot", "probe_result".
    pub kind: String,
    #[serde(default)]
    pub subject_hints: SubjectHints,
    /// Kind-specific payload (validated by the normalizer per kind + schema version).
    pub payload: serde_json::Value,
    pub privacy_class: PrivacyClass,
}

impl ObservationEnvelope {
    pub fn new(
        observer_id: Ulid,
        session_id: Ulid,
        source: Source,
        method: Method,
        kind: impl Into<String>,
        payload: serde_json::Value,
        privacy_class: PrivacyClass,
    ) -> Self {
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            observation_id: Ulid::generate(),
            observer_id,
            session_id,
            observed_at: Utc::now(),
            source,
            method,
            kind: kind.into(),
            subject_hints: SubjectHints::default(),
            payload,
            privacy_class,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrips_through_json() {
        let e = ObservationEnvelope::new(
            Ulid::generate(),
            Ulid::generate(),
            Source { collector: "test".into(), collector_version: "0".into(), platform: "test".into() },
            Method::ActiveProbe,
            "probe_result",
            serde_json::json!({"target": "192.0.2.1", "outcome": "reply"}),
            PrivacyClass::ThirdPartyIdentifier,
        );
        let s = serde_json::to_string(&e).unwrap();
        let back: ObservationEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(e, back);
        assert!(!back.method.is_passive());
    }
}
