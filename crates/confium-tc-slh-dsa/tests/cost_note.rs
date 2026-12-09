//! Cost note: threshold signing latency vs the single-holder baseline.
//!
//! The cost claim in `SECURITY.md` is that the threshold layer adds
//! **no signing advantage and no signing overhead beyond reconstruction
//! plus one self-verification**: FIPS 205 signing is inherently serial
//! (FORS + hypertree), so a T-of-N ceremony must cost what a
//! single-holder signature costs. This test measures both paths and
//! prints the numbers; run it explicitly:
//!
//! ```sh
//! cargo test -p confium-tc-slh-dsa --test cost_note -- --ignored --nocapture
//! ```
//!
//! It is `#[ignore]`d by default — it is a documented measurement, not
//! a CI gate, and no absolute-latency assertion is made (only the
//! loose structural bound that the threshold path stays within 3x of
//! the single-party path; timing noise on shared machines can exceed
//! that only in pathological cases).

use confium_tc_slh_dsa::inprocess;
use confium_tc_slh_dsa::params::ParameterSet;
use std::time::Instant;

/// Median of `iterations` runs, in milliseconds.
fn median_ms<F: FnMut()>(mut f: F, iterations: usize) -> f64 {
    let mut samples: Vec<f64> = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    samples[iterations / 2]
}

fn measure(params: ParameterSet, iterations: usize) {
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer ceremony");
    let message = b"cost note: threshold vs single-holder FIPS 205 signing";

    let single = median_ms(
        || {
            inprocess::sign(params, &keypair.seed, &keypair.verification_key, message)
                .expect("single-party sign");
        },
        iterations,
    );

    let blobs = output.shares[..2].to_vec();
    let threshold = median_ms(
        || {
            inprocess::threshold_sign(&blobs, 2, message).expect("threshold sign");
        },
        iterations,
    );

    let sharing = median_ms(
        || {
            inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
                .expect("dealer ceremony");
        },
        iterations,
    );

    println!(
        "{params:?}: single-holder sign {single:.1} ms | 2-of-3 threshold sign \
         {threshold:.1} ms | dealer share {sharing:.3} ms | \
         threshold/single = {:.2}",
        threshold / single
    );

    // Structural bound only: the threshold path is the same serial FIPS
    // 205 computation plus share reconstruction and one self-check, so
    // it must not be an order of magnitude above the baseline. This is
    // a smoke bound, not a benchmark; see the module docs.
    assert!(
        threshold < single * 3.0,
        "threshold signing {threshold:.1} ms must not exceed 3x the single-holder \
         {single:.1} ms — the construction claims identical signing cost"
    );
}

#[test]
#[ignore = "cost measurement — run with --ignored --nocapture"]
fn cost_note_shake128s() {
    measure(ParameterSet::Shake128s, 5);
}

#[test]
#[ignore = "cost measurement — run with --ignored --nocapture"]
fn cost_note_shake128f() {
    measure(ParameterSet::Shake128f, 5);
}
