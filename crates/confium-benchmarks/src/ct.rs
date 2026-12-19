//! A dudect-style timing harness for the constant-time test suite.
//!
//! The harness runs an operation on inputs drawn from two classes (say,
//! a scalar whose least-significant bit is 0 and one whose LSB is 1),
//! interleaves the classes in random order, measures each call, and
//! computes Welch's t statistic between the classes. With tens of
//! thousands of samples a secret-dependent branch shows up as a large
//! |t|; a constant-time operation stays at |t| < ~4.5.
//!
//! This is a statistical screen, not a proof. Run it in a quiet release
//! build (the `ct_timing` example does), and keep it out of the gating
//! CI so timing noise never blocks a merge — the scheduled
//! `ct-timing.yml` workflow runs it weekly.

use std::hint::black_box;
use std::time::Instant;

/// |t| at or above this value is treated as "possible timing leak".
/// (dudect's conventional cutoff: t ~ 4.5 for a ~2^-5 false-positive
/// rate; a real branch typically scores in the tens.)
pub const T_THRESHOLD: f64 = 4.5;

/// Welch's t statistic between the two classes.
///
/// `classes[i]` is `0` or `1`; `samples[i]` is the measured time of the
/// `i`-th call. Returns `0.0` when either class has fewer than two
/// samples or zero variance.
pub fn welch_t(samples: &[f64], classes: &[u8]) -> f64 {
    assert_eq!(samples.len(), classes.len());
    let (mut n0, mut n1) = (0u64, 0u64);
    let (mut sum0, mut sum1) = (0.0f64, 0.0f64);
    for (&s, &c) in samples.iter().zip(classes) {
        if c == 0 {
            n0 += 1;
            sum0 += s;
        } else {
            n1 += 1;
            sum1 += s;
        }
    }
    if n0 < 2 || n1 < 2 {
        return 0.0;
    }
    let mean0 = sum0 / n0 as f64;
    let mean1 = sum1 / n1 as f64;

    let (mut var0, mut var1) = (0.0f64, 0.0f64);
    for (&s, &c) in samples.iter().zip(classes) {
        if c == 0 {
            var0 += (s - mean0).powi(2);
        } else {
            var1 += (s - mean1).powi(2);
        }
    }
    var0 /= (n0 - 1) as f64;
    var1 /= (n1 - 1) as f64;

    let denom = (var0 / n0 as f64 + var1 / n1 as f64).sqrt();
    if denom == 0.0 {
        return 0.0;
    }
    (mean0 - mean1) / denom
}

/// Run `op` on inputs drawn from two classes, interleaved in a
/// pseudo-random order, and return the Welch t statistic.
///
/// `op` takes one input from `class_a` or `class_b`; its result is
/// passed through `black_box` so the optimizer cannot elide the work.
pub fn timing_test<I, O, F>(mut op: F, class_a: &[I], class_b: &[I], measurements: usize) -> f64
where
    F: FnMut(&I) -> O,
{
    assert!(
        !class_a.is_empty() && !class_b.is_empty(),
        "each class needs at least one input"
    );

    let mut samples = Vec::with_capacity(measurements);
    let mut classes = Vec::with_capacity(measurements);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;

    for _ in 0..measurements {
        // xorshift64: interleave the classes in a data-independent order.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;

        let in_a = state & 1 == 0;
        let input = if in_a {
            &class_a[(state >> 1) as usize % class_a.len()]
        } else {
            &class_b[(state >> 1) as usize % class_b.len()]
        };

        let start = Instant::now();
        let out = op(input);
        let elapsed = start.elapsed().as_secs_f64();
        black_box(out);

        samples.push(elapsed);
        classes.push(u8::from(!in_a));
    }

    welch_t(&samples, &classes)
}

/// Convenience predicate: `|t| < T_THRESHOLD`.
pub fn passes(t: f64) -> bool {
    t.is_finite() && t.abs() < T_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welch_t_is_zero_for_identical_distributions() {
        let samples = [1.0, 1.0, 1.0, 1.0];
        let classes = [0u8, 1, 0, 1];
        assert_eq!(welch_t(&samples, &classes), 0.0);
    }

    #[test]
    fn welch_t_big_for_separated_classes() {
        let mut samples = Vec::new();
        let mut classes = Vec::new();
        for _ in 0..50 {
            samples.push(1.0);
            classes.push(0u8);
            samples.push(2.0);
            classes.push(1u8);
        }
        // Zero within-class variance with distinct means -> infinite
        // denominator is zero -> welch_t returns 0 by construction; add
        // tiny spread instead.
        for s in &mut samples {
            *s += 0.01;
        }
        let t = welch_t(&samples, &classes);
        assert!(t.abs() > 10.0, "t = {t}");
        assert!(!passes(t));
    }

    #[test]
    fn timing_test_runs_and_returns_a_finite_statistic() {
        let a = [1u8, 2, 3];
        let b = [4u8, 5, 6];
        let t = timing_test(|x: &u8| x.wrapping_mul(3), &a, &b, 200);
        assert!(t.is_finite());
    }
}
