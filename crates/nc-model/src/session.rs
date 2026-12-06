use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Observe,
    Discover,
    Probe,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Observe => "observe",
            Tier::Discover => "discover",
            Tier::Probe => "probe",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "observe" => Some(Tier::Observe),
            "discover" => Some(Tier::Discover),
            "probe" => Some(Tier::Probe),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Session {
    pub id: String,
    pub network_id: Option<String>,
    pub tier: Tier,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub end_reason: Option<String>,
    pub observation_count: i64,
}
