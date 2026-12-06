//! Interval metrics: empirical coverage, Wilson score interval, percentile bootstrap.
use crate::rng::Rng;

/// Fraction of truths inside their (closed) interval [lo, hi]. NaN on empty input.
pub fn coverage(intervals: &[(f64, f64)], truths: &[f64]) -> f64 {
    assert_eq!(intervals.len(), truths.len(), "intervals and truths must have the same length");
    if truths.is_empty() {
        return f64::NAN;
    }
    intervals.iter().zip(truths).filter(|((lo, hi), t)| *lo <= **t && **t <= *hi).count() as f64 / truths.len() as f64
}

/// Wilson score interval for a binomial proportion (z = 1.96 for 95 %). n = 0 ⇒ (0, 1) (no information).
pub fn wilson(successes: u64, n: u64, z: f64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let nf = n as f64;
    let p = successes.min(n) as f64 / nf;
    let z2 = z * z;
    let denom = 1.0 + z2 / nf;
    let centre = (p + z2 / (2.0 * nf)) / denom;
    let half = z * (p * (1.0 - p) / nf + z2 / (4.0 * nf * nf)).sqrt() / denom;
    ((centre - half).max(0.0), (centre + half).min(1.0))
}

/// Linear-interpolation quantile (R type 7) of sorted data.
fn quantile_sorted(xs: &[f64], q: f64) -> f64 {
    let pos = q * (xs.len() - 1) as f64;
    let i = pos.floor() as usize;
    let frac = pos - i as f64;
    if i + 1 < xs.len() { xs[i] + frac * (xs[i + 1] - xs[i]) } else { xs[i] }
}

/// 95 % percentile bootstrap interval of `stat`: `reps` resamples with replacement (size n), then the 2.5 % and
/// 97.5 % quantiles (type 7) of the resampled statistics. Empty values ⇒ (NaN, NaN); reps = 0 ⇒ (stat, stat).
pub fn bootstrap_ci(values: &[f64], stat: fn(&[f64]) -> f64, reps: usize, rng: &mut Rng) -> (f64, f64) {
    if values.is_empty() {
        return (f64::NAN, f64::NAN);
    }
    if reps == 0 {
        let s = stat(values);
        return (s, s);
    }
    let n = values.len();
    let mut buf = vec![0.0; n];
    let mut stats: Vec<f64> = (0..reps)
        .map(|_| {
            for b in &mut buf {
                *b = values[rng.range(0, n as u64 - 1) as usize];
            }
            stat(&buf)
        })
        .collect();
    stats.sort_by(f64::total_cmp);
    (quantile_sorted(&stats, 0.025), quantile_sorted(&stats, 0.975))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    fn mean(x: &[f64]) -> f64 {
        x.iter().sum::<f64>() / x.len() as f64
    }

    #[test]
    fn coverage_hand_computed() {
        // 0.5 ∈ [0,1] yes; 3.0 ∈ [2,3] yes (closed); 7 ∈ [5,6] no → 2/3
        assert!(close(coverage(&[(0.0, 1.0), (2.0, 3.0), (5.0, 6.0)], &[0.5, 3.0, 7.0]), 2.0 / 3.0));
        assert!(close(coverage(&[(0.0, 1.0)], &[0.5]), 1.0));
        assert!(close(coverage(&[(0.0, 1.0)], &[2.0]), 0.0));
        assert!(coverage(&[], &[]).is_nan());
    }

    #[test]
    fn wilson_hand_computed() {
        // 3/4, z=1.96: p=.75, z²/n=.9604, denom=1.9604, centre=(.75+.4802)/1.9604=.627525,
        // half=1.96·√(.046875+.060025)/1.9604=1.96·.326956/1.9604=.326889 → (.300636, .954414)
        let (lo, hi) = wilson(3, 4, 1.96);
        assert!(close(lo, 0.300_636) && close(hi, 0.954_414), "{lo} {hi}");
        // 0/10: centre = (3.8416/20)/1.38416 = .138771; half = 1.96·√(3.8416/400)/1.38416 = .138771 → (0, .277542)
        let (lo, hi) = wilson(0, 10, 1.96);
        assert!(close(lo, 0.0) && close(hi, 0.277_542), "{lo} {hi}");
        // 10/10 mirrors 0/10: (1 − .277542, 1)
        let (lo, hi) = wilson(10, 10, 1.96);
        assert!(close(lo, 0.722_458) && close(hi, 1.0));
        assert_eq!(wilson(0, 0, 1.96), (0.0, 1.0));
    }

    #[test]
    fn bootstrap_hand_computed() {
        // Constant data: every resample mean is 2 → (2, 2).
        let (lo, hi) = bootstrap_ci(&[2.0, 2.0, 2.0], mean, 200, &mut Rng::new(1));
        assert!(close(lo, 2.0) && close(hi, 2.0));
        // [0, 1]: resample means are 0, 0.5, 1 with probabilities 1/4, 1/2, 1/4, so with 2000 reps ≈500 zeros
        // and ≈500 ones: the 2.5 % quantile (rank ≈50) is 0 and the 97.5 % quantile is 1.
        let (lo, hi) = bootstrap_ci(&[0.0, 1.0], mean, 2000, &mut Rng::new(7));
        assert!(close(lo, 0.0) && close(hi, 1.0), "{lo} {hi}");
        // Deterministic for the same seed.
        let v = [1.0, 4.0, 2.0, 8.0, 5.0];
        assert_eq!(bootstrap_ci(&v, mean, 300, &mut Rng::new(3)), bootstrap_ci(&v, mean, 300, &mut Rng::new(3)));
        let (lo, hi) = bootstrap_ci(&v, mean, 300, &mut Rng::new(3));
        assert!(lo <= mean(&v) && mean(&v) <= hi);
        assert!(bootstrap_ci(&[], mean, 10, &mut Rng::new(1)).0.is_nan());
        assert_eq!(bootstrap_ci(&[1.0, 3.0], mean, 0, &mut Rng::new(1)), (2.0, 2.0));
    }
}
