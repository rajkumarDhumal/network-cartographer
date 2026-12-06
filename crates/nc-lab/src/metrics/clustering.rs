//! Clustering scores for identity resolution: each item (e.g. an observed MAC) has a truth cluster label (the
//! physical device) and a predicted cluster label (the resolved device record).
use std::collections::BTreeMap;

use super::f1;

fn pairs(n: u64) -> u64 {
    n * n.saturating_sub(1) / 2
}

/// (contingency counts n_tp, truth cluster sizes, pred cluster sizes).
#[allow(clippy::type_complexity)]
fn contingency<'a, L: Ord>(truth: &'a [L], pred: &'a [L]) -> (BTreeMap<(&'a L, &'a L), u64>, BTreeMap<&'a L, u64>, BTreeMap<&'a L, u64>) {
    assert_eq!(truth.len(), pred.len(), "truth and pred must have the same length");
    let (mut joint, mut t, mut p) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (a, b) in truth.iter().zip(pred) {
        *joint.entry((a, b)).or_insert(0) += 1;
        *t.entry(a).or_insert(0) += 1;
        *p.entry(b).or_insert(0) += 1;
    }
    (joint, t, p)
}

/// Pairwise precision/recall/F1 over all unordered item pairs, a pair being "positive" when both items share a
/// cluster. TP = pairs together in both; precision = TP / pairs together in pred; recall = TP / pairs together in
/// truth. Same conventions as `sets::prf` (it is exactly `sets::prf` on the two sets of co-clustered pairs):
/// no positive pairs on either side ⇒ (1, 1, 1); otherwise a zero denominator scores 0.
pub fn pairwise_prf<L: Ord>(truth_labels: &[L], pred_labels: &[L]) -> (f64, f64, f64) {
    let (joint, t, p) = contingency(truth_labels, pred_labels);
    let tp: u64 = joint.values().map(|n| pairs(*n)).sum();
    let tpairs: u64 = t.values().map(|n| pairs(*n)).sum();
    let ppairs: u64 = p.values().map(|n| pairs(*n)).sum();
    if tpairs == 0 && ppairs == 0 {
        return (1.0, 1.0, 1.0);
    }
    let prec = if ppairs == 0 { 0.0 } else { tp as f64 / ppairs as f64 };
    let rec = if tpairs == 0 { 0.0 } else { tp as f64 / tpairs as f64 };
    (prec, rec, f1(prec, rec))
}

/// B-cubed (Bagga & Baldwin 1998): for each item i, P_i = |pred(i) ∩ truth(i)| / |pred(i)| and
/// R_i = |pred(i) ∩ truth(i)| / |truth(i)|; P and R are the item means and F1 their harmonic mean.
/// Empty input ⇒ (1, 1, 1) (consistent with `pairwise_prf`).
pub fn b_cubed<L: Ord>(truth_labels: &[L], pred_labels: &[L]) -> (f64, f64, f64) {
    let (joint, t, p) = contingency(truth_labels, pred_labels);
    let n = truth_labels.len();
    if n == 0 {
        return (1.0, 1.0, 1.0);
    }
    // Σ_i P_i = Σ_(t,p) n_tp · n_tp / |p|, likewise for recall.
    let (mut ps, mut rs) = (0.0, 0.0);
    for ((a, b), k) in &joint {
        let k = *k as f64;
        ps += k * k / p[b] as f64;
        rs += k * k / t[a] as f64;
    }
    let (prec, rec) = (ps / n as f64, rs / n as f64);
    (prec, rec, f1(prec, rec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    const T: [&str; 5] = ["a", "a", "a", "b", "b"];
    const P: [&str; 5] = ["x", "x", "y", "y", "y"];

    #[test]
    fn pairwise_hand_computed() {
        // contingency (a,x)=2 (a,y)=1 (b,y)=2 → TP = C(2,2)+C(1,2)+C(2,2) = 1+0+1 = 2
        // pred pairs: x C(2,2)=1, y C(3,2)=3 → 4; truth pairs: a C(3,2)=3, b C(2,2)=1 → 4
        // P = 2/4, R = 2/4, F1 = .5
        let (p, r, f) = pairwise_prf(&T, &P);
        assert!(close(p, 0.5) && close(r, 0.5) && close(f, 0.5));
    }

    #[test]
    fn b_cubed_hand_computed() {
        // item0,1 (a,x): |x∩a|=2 → P 2/2=1, R 2/3; item2 (a,y): |y∩a|=1 → P 1/3, R 1/3;
        // item3,4 (b,y): |y∩b|=2 → P 2/3, R 2/2=1.
        // P = (1+1+1/3+2/3+2/3)/5 = 3.6667/5 = .73333; R = (2/3+2/3+1/3+1+1)/5 = .73333; F1 = .73333
        let (p, r, f) = b_cubed(&T, &P);
        assert!(close(p, 11.0 / 15.0) && close(r, 11.0 / 15.0) && close(f, 11.0 / 15.0));
    }

    #[test]
    fn clustering_edges() {
        // Perfect (label names differ, partition identical).
        assert_eq!(pairwise_prf(&T, &["k", "k", "k", "m", "m"]), (1.0, 1.0, 1.0));
        assert_eq!(b_cubed(&T, &["k", "k", "k", "m", "m"]), (1.0, 1.0, 1.0));
        // All singletons on both sides: no positive pairs → (1,1,1); B-cubed each item P=R=1.
        assert_eq!(pairwise_prf(&["a", "b", "c"], &["x", "y", "z"]), (1.0, 1.0, 1.0));
        assert_eq!(b_cubed(&["a", "b", "c"], &["x", "y", "z"]), (1.0, 1.0, 1.0));
        // All wrong: truth singletons, pred one cluster of 3: TP 0, pred pairs 3, truth pairs 0 → (0, 0, 0).
        assert_eq!(pairwise_prf(&["a", "b", "c"], &["x", "x", "x"]), (0.0, 0.0, 0.0));
        // B-cubed: each P = 1/3, R = 1 → F1 = 2·(1/3)/(4/3) = .5
        let (p, r, f) = b_cubed(&["a", "b", "c"], &["x", "x", "x"]);
        assert!(close(p, 1.0 / 3.0) && close(r, 1.0) && close(f, 0.5));
        let e: [String; 0] = [];
        assert_eq!(pairwise_prf(&e, &e), (1.0, 1.0, 1.0));
        assert_eq!(b_cubed(&e, &e), (1.0, 1.0, 1.0));
    }
}
