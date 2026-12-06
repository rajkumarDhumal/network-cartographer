//! Set retrieval scores (e.g. discovered devices vs true devices, inferred edges vs true edges).
use std::collections::BTreeSet;

use super::f1;

/// Precision, recall, F1 of `pred` against `truth`. Both empty ⇒ (1, 1, 1) by definition (nothing to find, nothing
/// claimed). Otherwise a zero denominator scores 0 (empty pred ⇒ precision 0; empty truth ⇒ recall 0).
pub fn prf<T: Ord>(truth: &BTreeSet<T>, pred: &BTreeSet<T>) -> (f64, f64, f64) {
    if truth.is_empty() && pred.is_empty() {
        return (1.0, 1.0, 1.0);
    }
    let tp = truth.intersection(pred).count() as f64;
    let p = if pred.is_empty() { 0.0 } else { tp / pred.len() as f64 };
    let r = if truth.is_empty() { 0.0 } else { tp / truth.len() as f64 };
    (p, r, f1(p, r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    #[test]
    fn prf_hand_computed() {
        // truth {1,2,3}, pred {2,3,4,5}: tp 2 → P 2/4 = .5, R 2/3, F1 = 2·tp/(|T|+|P|) = 4/7 = .571429
        let t: BTreeSet<i32> = [1, 2, 3].into();
        let p: BTreeSet<i32> = [2, 3, 4, 5].into();
        let (pp, rr, ff) = prf(&t, &p);
        assert!(close(pp, 0.5) && close(rr, 2.0 / 3.0) && close(ff, 4.0 / 7.0));
    }

    #[test]
    fn prf_edges() {
        let e: BTreeSet<i32> = BTreeSet::new();
        let t: BTreeSet<i32> = [1, 2].into();
        assert_eq!(prf(&e, &e), (1.0, 1.0, 1.0));
        assert_eq!(prf(&t, &t), (1.0, 1.0, 1.0));
        assert_eq!(prf(&t, &e), (0.0, 0.0, 0.0));
        assert_eq!(prf(&e, &t), (0.0, 0.0, 0.0));
        let w: BTreeSet<i32> = [3, 4].into();
        assert_eq!(prf(&t, &w), (0.0, 0.0, 0.0));
    }
}
