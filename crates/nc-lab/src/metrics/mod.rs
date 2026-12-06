//! Evaluation metrics for the synthetic lab (plan §8.3). Pure functions, each validated by a hand-computed
//! test whose arithmetic is written out in a comment.
//!
//! Conventions shared by all submodules:
//! - Inputs that must be paired (truth/pred, confidences/correct) must have equal lengths; a mismatch is a
//!   programming error and panics.
//! - A mean over zero items is undefined and returned as `f64::NAN` (serialized as JSON `null`), never as a
//!   flattering 0 or 1. The exceptions are the set and clustering scores, where "both empty" is a perfect match
//!   by definition (1.0), and other zero divisions score 0.0 (like scikit-learn's `zero_division=0`).
pub mod calibration;
pub mod classification;
pub mod clustering;
pub mod intervals;
pub mod sets;
pub mod trees;

/// Harmonic mean of precision and recall; 0 when both are 0.
pub(crate) fn f1(p: f64, r: f64) -> f64 {
    if p + r == 0.0 { 0.0 } else { 2.0 * p * r / (p + r) }
}

/// Approximate equality for the hand-computed tests.
#[cfg(test)]
pub(crate) fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-4
}
