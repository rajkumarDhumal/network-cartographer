//! Calibration: reliability diagram, expected calibration error, per-tier accuracy with Wilson intervals.
use nc_model::CalibrationBin;

use super::intervals::wilson;

fn check_len(a: usize, b: usize) {
    assert_eq!(a, b, "confidences and correct must have the same length");
}

/// Equal-width bins over [0, 1]; bin i = [i/bins, (i+1)/bins), the last bin also holds 1.0. Confidences are
/// clamped to [0, 1]. Empty bins are omitted. Panics if bins = 0.
pub fn reliability(confidences: &[f64], correct: &[bool], bins: usize) -> Vec<CalibrationBin> {
    check_len(confidences.len(), correct.len());
    assert!(bins > 0, "bins must be positive");
    // (count, sum of confidence, correct count)
    let mut acc = vec![(0u64, 0.0f64, 0u64); bins];
    for (c, ok) in confidences.iter().zip(correct) {
        let c = c.clamp(0.0, 1.0);
        let i = ((c * bins as f64).floor() as usize).min(bins - 1);
        acc[i].0 += 1;
        acc[i].1 += c;
        acc[i].2 += u64::from(*ok);
    }
    acc.into_iter()
        .enumerate()
        .filter(|(_, (n, _, _))| *n > 0)
        .map(|(i, (n, s, k))| CalibrationBin {
            lower: i as f64 / bins as f64,
            upper: (i + 1) as f64 / bins as f64,
            count: n,
            mean_confidence: s / n as f64,
            accuracy: k as f64 / n as f64,
        })
        .collect()
}

/// Expected calibration error: Σ_bins (count/N)·|accuracy − mean confidence| over `reliability` bins. NaN on empty.
pub fn ece(confidences: &[f64], correct: &[bool], bins: usize) -> f64 {
    let rb = reliability(confidences, correct, bins);
    let n: u64 = rb.iter().map(|b| b.count).sum();
    if n == 0 {
        return f64::NAN;
    }
    rb.iter().map(|b| b.count as f64 / n as f64 * (b.accuracy - b.mean_confidence).abs()).sum()
}

/// One row of the tier table: a distinct confidence value and how often it was right.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TierRow {
    pub confidence: f64,
    pub n: u64,
    pub correct: u64,
    pub accuracy: f64,
    /// Wilson 95 % interval of the accuracy.
    pub ci_low: f64,
    pub ci_high: f64,
}

/// Per distinct confidence value (exact f64 equality; meant for tiered rules): n, accuracy and Wilson 95 % CI.
/// Rows are sorted by confidence, highest first.
pub fn tier_table(confidences: &[f64], correct: &[bool]) -> Vec<TierRow> {
    check_len(confidences.len(), correct.len());
    let mut pairs: Vec<(f64, bool)> = confidences.iter().copied().zip(correct.iter().copied()).collect();
    pairs.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut rows: Vec<TierRow> = vec![];
    for (c, ok) in pairs {
        match rows.last_mut() {
            Some(r) if r.confidence.total_cmp(&c).is_eq() => {
                r.n += 1;
                r.correct += u64::from(ok);
            }
            _ => rows.push(TierRow { confidence: c, n: 1, correct: u64::from(ok), accuracy: 0.0, ci_low: 0.0, ci_high: 0.0 }),
        }
    }
    for r in &mut rows {
        r.accuracy = r.correct as f64 / r.n as f64;
        (r.ci_low, r.ci_high) = wilson(r.correct, r.n, 1.96);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    #[test]
    fn reliability_and_ece_hand_computed() {
        // 5 bins of width 0.2. 0.9 → bin 4 [0.8,1.0] ×2 (one right): conf .9, acc .5;
        // 0.2 → bin 1 [0.2,0.4): conf .2, acc 0; 0.4 → bin 2 [0.4,0.6): conf .4, acc 1. Bins 0 and 3 empty → omitted.
        let conf = [0.9, 0.9, 0.2, 0.4];
        let ok = [true, false, false, true];
        let r = reliability(&conf, &ok, 5);
        assert_eq!(r.len(), 3);
        assert!(close(r[0].lower, 0.2) && close(r[0].upper, 0.4) && r[0].count == 1 && close(r[0].accuracy, 0.0));
        assert!(close(r[1].lower, 0.4) && close(r[1].accuracy, 1.0));
        assert!(close(r[2].lower, 0.8) && r[2].count == 2 && close(r[2].mean_confidence, 0.9) && close(r[2].accuracy, 0.5));
        // ECE = 2/4·|.5−.9| + 1/4·|0−.2| + 1/4·|1−.4| = 0.2 + 0.05 + 0.15 = 0.4
        assert!(close(ece(&conf, &ok, 5), 0.4));
        // 1.0 lands in the last bin, not out of range.
        assert_eq!(reliability(&[1.0], &[true], 5)[0].upper, 1.0);
    }

    #[test]
    fn ece_edge_cases() {
        // Perfect calibration: conf 1.0 always right → |1 − 1| = 0.
        assert!(close(ece(&[1.0, 1.0], &[true, true], 10), 0.0));
        // All wrong at conf 1.0 → |0 − 1| = 1.
        assert!(close(ece(&[1.0, 1.0], &[false, false], 10), 1.0));
        assert!(ece(&[], &[], 10).is_nan());
        assert!(reliability(&[], &[], 10).is_empty());
    }

    #[test]
    fn tier_table_hand_computed() {
        // 0.6 ×4 with 3 right → acc .75, Wilson(3,4) = (.300636, .954414); 0.95 ×1 right → acc 1.
        let t = tier_table(&[0.6, 0.6, 0.95, 0.6, 0.6], &[true, true, true, false, true]);
        assert_eq!(t.len(), 2);
        assert!(close(t[0].confidence, 0.95) && t[0].n == 1 && close(t[0].accuracy, 1.0));
        assert!(close(t[1].confidence, 0.6) && t[1].n == 4 && t[1].correct == 3 && close(t[1].accuracy, 0.75));
        assert!(close(t[1].ci_low, 0.300_636) && close(t[1].ci_high, 0.954_414));
        assert!(tier_table(&[], &[]).is_empty());
    }
}
