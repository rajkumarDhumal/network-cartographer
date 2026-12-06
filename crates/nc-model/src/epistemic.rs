use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// How a fact is known. Every fact shown to the user carries one of these (plan §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Epistemic {
    /// Directly measured, with provenance.
    Observed,
    /// Estimated about the present from evidence (has confidence + alternatives).
    Inferred,
    /// Estimated about the future or unexplored regions (has horizon, expiry, track record).
    Predicted,
    /// Output of a what-if model; never a claim about reality.
    Simulated,
    /// No basis; shown explicitly.
    Unknown,
}

/// A probability in [0, 1]. Construction clamps and rejects NaN.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct Confidence(f64);

impl Confidence {
    pub fn new(p: f64) -> Option<Self> {
        if p.is_nan() { None } else { Some(Self(p.clamp(0.0, 1.0))) }
    }
    pub fn value(self) -> f64 {
        self.0
    }
    /// Observed facts are certain at the moment of observation.
    pub const CERTAIN: Self = Self(1.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_clamps_and_rejects_nan() {
        assert_eq!(Confidence::new(1.7).unwrap().value(), 1.0);
        assert_eq!(Confidence::new(-0.2).unwrap().value(), 0.0);
        assert!(Confidence::new(f64::NAN).is_none());
    }

    #[test]
    fn epistemic_serializes_snake_case() {
        assert_eq!(serde_json::to_string(&Epistemic::Observed).unwrap(), "\"observed\"");
    }
}
