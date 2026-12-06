//! Classification metrics: confusion matrix, accuracy, per-class P/R/F1, macro-F1, log loss, multi-class Brier.
use std::collections::{BTreeMap, BTreeSet};

use super::f1;

fn check_len(a: usize, b: usize) {
    assert_eq!(a, b, "truth and pred must have the same length");
}

/// Counts of (truth, pred) pairs.
pub fn confusion<L: Ord + Clone>(truth: &[L], pred: &[L]) -> BTreeMap<(L, L), u64> {
    check_len(truth.len(), pred.len());
    let mut m = BTreeMap::new();
    for (t, p) in truth.iter().zip(pred) {
        *m.entry((t.clone(), p.clone())).or_insert(0) += 1;
    }
    m
}

/// Fraction of items where pred == truth. NaN on empty input.
pub fn accuracy<L: PartialEq>(truth: &[L], pred: &[L]) -> f64 {
    check_len(truth.len(), pred.len());
    if truth.is_empty() {
        return f64::NAN;
    }
    truth.iter().zip(pred).filter(|(t, p)| t == p).count() as f64 / truth.len() as f64
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Prf {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    /// Number of truth items of this class.
    pub support: u64,
}

/// Precision, recall and F1 for every class that occurs in truth or pred. Zero divisions score 0
/// (a class never predicted has precision 0; a class never true has recall 0).
pub fn per_class_prf<L: Ord + Clone>(truth: &[L], pred: &[L]) -> BTreeMap<L, Prf> {
    check_len(truth.len(), pred.len());
    let classes: BTreeSet<&L> = truth.iter().chain(pred).collect();
    classes
        .into_iter()
        .map(|c| {
            let tp = truth.iter().zip(pred).filter(|(t, p)| *t == c && *p == c).count() as f64;
            let n_pred = pred.iter().filter(|p| *p == c).count() as f64;
            let n_truth = truth.iter().filter(|t| *t == c).count();
            let precision = if n_pred > 0.0 { tp / n_pred } else { 0.0 };
            let recall = if n_truth > 0 { tp / n_truth as f64 } else { 0.0 };
            (c.clone(), Prf { precision, recall, f1: f1(precision, recall), support: n_truth as u64 })
        })
        .collect()
}

/// Unweighted mean of per-class F1 over the classes present in truth ∪ pred (classes absent from both are
/// excluded by construction). NaN on empty input.
pub fn macro_f1<L: Ord + Clone>(truth: &[L], pred: &[L]) -> f64 {
    let m = per_class_prf(truth, pred);
    if m.is_empty() {
        return f64::NAN;
    }
    m.values().map(|x| x.f1).sum::<f64>() / m.len() as f64
}

/// Mean negative log-likelihood of the truth: mean of −ln(clamp(p, eps, 1−eps)). NaN on empty input.
pub fn log_loss(probs_of_truth: &[f64], eps: f64) -> f64 {
    if probs_of_truth.is_empty() {
        return f64::NAN;
    }
    probs_of_truth.iter().map(|p| -p.clamp(eps, 1.0 - eps).ln()).sum::<f64>() / probs_of_truth.len() as f64
}

/// Multi-class Brier score: mean over items of Σ_k (p_k − 1[k = truth])². Range [0, 2]. NaN on empty input.
pub fn brier(items: &[(Vec<f64>, usize)]) -> f64 {
    if items.is_empty() {
        return f64::NAN;
    }
    let total: f64 = items
        .iter()
        .map(|(probs, t)| {
            assert!(*t < probs.len(), "truth index out of range");
            probs.iter().enumerate().map(|(k, p)| (p - if k == *t { 1.0 } else { 0.0 }).powi(2)).sum::<f64>()
        })
        .sum();
    total / items.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    #[test]
    fn confusion_accuracy_prf_hand_computed() {
        // truth a a b c / pred a b b a
        let t = ["a", "a", "b", "c"];
        let p = ["a", "b", "b", "a"];
        let c = confusion(&t, &p);
        // pairs: (a,a) (a,b) (b,b) (c,a), one each
        assert_eq!(c.len(), 4);
        assert_eq!(c[&("a", "a")], 1);
        assert_eq!(c[&("c", "a")], 1);
        // accuracy: 2 matches (idx 0, 2) / 4 = 0.5
        assert!(close(accuracy(&t, &p), 0.5));
        let m = per_class_prf(&t, &p);
        // a: tp 1, predicted 2 (idx 0, 3), true 2 → P 0.5, R 0.5, F1 0.5
        assert!(close(m["a"].precision, 0.5) && close(m["a"].recall, 0.5) && close(m["a"].f1, 0.5));
        // b: tp 1, predicted 2, true 1 → P 0.5, R 1, F1 = 2·0.5·1/1.5 = 0.6667
        assert!(close(m["b"].f1, 2.0 / 3.0));
        // c: tp 0, never predicted → P 0, R 0, F1 0
        assert!(close(m["c"].f1, 0.0));
        assert_eq!(m["c"].support, 1);
        // macro: (0.5 + 0.6667 + 0) / 3 = 0.38889
        assert!(close(macro_f1(&t, &p), (0.5 + 2.0 / 3.0) / 3.0));
    }

    #[test]
    fn perfect_all_wrong_and_empty() {
        let t = ["x", "y", "y"];
        // Perfect: accuracy 1, macro-F1 over {x, y} only = (1 + 1)/2 = 1.
        assert!(close(accuracy(&t, &t), 1.0));
        assert!(close(macro_f1(&t, &t), 1.0));
        assert_eq!(per_class_prf(&t, &t).len(), 2, "classes absent from both are not counted");
        // All wrong: accuracy 0; every class F1 0.
        let w = ["y", "x", "x"];
        assert!(close(accuracy(&t, &w), 0.0));
        assert!(close(macro_f1(&t, &w), 0.0));
        let e: [&str; 0] = [];
        assert!(accuracy(&e, &e).is_nan());
        assert!(macro_f1(&e, &e).is_nan());
        assert!(confusion(&e, &e).is_empty());
    }

    #[test]
    #[should_panic(expected = "same length")]
    fn length_mismatch_panics() {
        let _ = accuracy(&[1], &[1, 2]);
    }

    #[test]
    fn log_loss_hand_computed() {
        // [0.5, 0.25]: (ln 2 + ln 4)/2 = (0.693147 + 1.386294)/2 = 1.039721
        assert!(close(log_loss(&[0.5, 0.25], 1e-15), 1.039_721));
        // perfect: −ln(1 − 1e-15) ≈ 1e-15 ≈ 0
        assert!(close(log_loss(&[1.0], 1e-15), 0.0));
        // all wrong (p = 0) is clamped to eps: −ln(1e-15) = 34.538776
        assert!(close(log_loss(&[0.0], 1e-15), 34.538_776));
        assert!(log_loss(&[], 1e-6).is_nan());
    }

    #[test]
    fn brier_hand_computed() {
        // item 1: (0.7−1)² + 0.2² + 0.1² = 0.09 + 0.04 + 0.01 = 0.14
        // item 2: 0.5² + (0.5−1)² + 0² = 0.25 + 0.25 = 0.5 → mean (0.14 + 0.5)/2 = 0.32
        assert!(close(brier(&[(vec![0.7, 0.2, 0.1], 0), (vec![0.5, 0.5, 0.0], 1)]), 0.32));
        // perfect 0; confidently wrong: (1−0)² + (0−1)² = 2
        assert!(close(brier(&[(vec![1.0, 0.0], 0)]), 0.0));
        assert!(close(brier(&[(vec![1.0, 0.0], 1)]), 2.0));
        assert!(brier(&[]).is_nan());
    }
}
