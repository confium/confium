//! Threshold signing latency breakdown: where the ceremony overhead sits.
//!
//! `SECURITY.md` documents the headline cost (a 2-of-3 threshold
//! ceremony costs roughly 1.5–2x a single-holder sign) but not *where*
//! that overhead sits. This test decomposes the ceremony into the
//! phases the signing session actually performs (mirroring
//! `session.rs::round2`) and times each in isolation, plus the
//! end-to-end driver path:
//!
//! 1. `parse_shares`     — `dealer::parse_share` per blob (commitment check)
//! 2. `reconstruct_seed` — `shamir::reconstruct` (Lagrange at zero, GF(2^8))
//! 3. `key_rebuild`      — `slh_keygen_internal`: seed pair → `SigningKey`
//!    (the decapsulation-equivalent step; FIPS 205 recomputes `PK.root`
//!    here, so it is not a free step)
//! 4. `slh_dsa_sign`     — FORS + hypertree signing on the rebuilt key
//! 5. `self_verify`      — the combiner's standard verification
//! 6. `single_sign`      — key_rebuild + slh_dsa_sign, the single-holder
//!    baseline (`inprocess::sign`)
//! 7. `threshold_sign`   — end-to-end `inprocess::threshold_sign`. The
//!    framework driver runs one full session *per supplied share*
//!    (all-to-all model), so this measures T sessions of phases 1–5.
//!
//! Run explicitly:
//!
//! ```sh
//! cargo test -p confium-tc-slh-dsa --test latency_breakdown -- --ignored --nocapture
//! ```
//!
//! It is `#[ignore]`d by default — a documented measurement, not a CI
//! gate. No absolute-latency assertion is made; only the same loose
//! structural bound as `cost_note.rs` (end-to-end within 3x of the
//! single-holder path).

use confium_tc_slh_dsa::dealer::parse_share;
use confium_tc_slh_dsa::inprocess;
use confium_tc_slh_dsa::params::ParameterSet;
use confium_tc_slh_dsa::shamir;
use slh_dsa::signature::Signer as _;
use slh_dsa::{Shake128f, Shake128s, SigningKey};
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

/// Time the two seed-consuming phases that need the concrete
/// `slh-dsa` parameter type: `key_rebuild` (`slh_keygen_internal`) and
/// `slh_dsa_sign` (FORS + hypertree on an already-rebuilt key).
fn key_and_sign_phases<P: slh_dsa::ParameterSet + 'static>(
    seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
    n: usize,
    iterations: usize,
) -> (f64, f64) {
    let pk_seed = &verification_key[..n];
    let key_rebuild = median_ms(
        || {
            let _key = SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..], pk_seed);
        },
        iterations,
    );
    let key = SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..], pk_seed);
    let slh_sign = median_ms(
        || {
            let _signature = key.sign(message).to_vec();
        },
        iterations,
    );
    (key_rebuild, slh_sign)
}

fn measure(params: ParameterSet, iterations: usize) {
    // Fixture: a real keypair and a real 2-of-3 dealer ceremony.
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer ceremony");
    let message = b"latency breakdown: threshold SLH-DSA ceremony phases";
    let blobs = output.shares[..2].to_vec();

    // Parse once outside the timed loops so the reconstruct phase can
    // be timed alone; PartyShare zeroizes its bytes on drop, so the
    // parsed shares must outlive the measurement.
    let parsed: Vec<_> = blobs
        .iter()
        .map(|b| parse_share(b).expect("parse"))
        .collect();
    let pairs: Vec<(u8, &[u8])> = parsed
        .iter()
        .map(|share| {
            let index = u8::try_from(share.party_index()).expect("party index fits u8");
            (index, share.share_bytes())
        })
        .collect();
    let verification_key = output.verification_key.clone();

    // The seed a combiner would reconstruct, held as a plain buffer for
    // the key/sign phases; zeroized at the end of the run.
    let mut seed = shamir::reconstruct(&pairs, 2).expect("reconstruct");
    assert_eq!(
        seed, keypair.seed,
        "reconstructed seed must equal the original (deterministic sharing)"
    );

    // Phase 1: share parsing + commitment verification (both blobs).
    let parse = median_ms(
        || {
            for blob in &blobs {
                parse_share(blob).expect("parse");
            }
        },
        iterations,
    );
    // Phase 2: Lagrange interpolation at zero over GF(2^8).
    let reconstruct = median_ms(
        || {
            let _seed = shamir::reconstruct(&pairs, 2).expect("reconstruct");
        },
        iterations,
    );
    // Phases 3 + 4: signing-key rebuild and the serial FIPS 205 sign.
    let (key_rebuild, slh_sign) = match params {
        ParameterSet::Shake128s => key_and_sign_phases::<Shake128s>(
            &seed,
            &verification_key,
            message,
            params.n(),
            iterations,
        ),
        ParameterSet::Shake128f => key_and_sign_phases::<Shake128f>(
            &seed,
            &verification_key,
            message,
            params.n(),
            iterations,
        ),
        other => unreachable!("{other:?} is out of scope for this measurement"),
    };
    // Phase 5: the combiner's self-verification.
    let signature = inprocess::sign(params, &seed, &verification_key, message).expect("sign");
    let self_verify = median_ms(
        || {
            inprocess::verify(params, &verification_key, message, &signature).expect("verify");
        },
        iterations,
    );
    // Baseline: single-holder sign (key_rebuild + slh_dsa_sign).
    let single = median_ms(
        || {
            inprocess::sign(params, &seed, &verification_key, message).expect("single sign");
        },
        iterations,
    );
    // End-to-end: the framework driver, one session per supplied share.
    let end_to_end = median_ms(
        || {
            inprocess::threshold_sign(&blobs, 2, message).expect("threshold sign");
        },
        iterations,
    );

    let phase_sum = parse + reconstruct + key_rebuild + slh_sign + self_verify;
    println!(
        "{params:?} latency breakdown (median of {iterations}, release build):\n  \
         parse_shares       {parse:8.3} ms\n  \
         reconstruct_seed   {reconstruct:8.3} ms\n  \
         key_rebuild        {key_rebuild:8.1} ms   (slh_keygen_internal — \
         decapsulation-equivalent)\n  \
         slh_dsa_sign       {slh_sign:8.1} ms   (FORS + hypertree)\n  \
         self_verify        {self_verify:8.1} ms\n  \
         phase_sum          {phase_sum:8.1} ms   (one combiner session)\n  \
         single_sign        {single:8.1} ms   (= key_rebuild + slh_dsa_sign)\n  \
         threshold_sign     {end_to_end:8.1} ms   (end-to-end driver, \
         2 sessions: {:.1} ms/session)\n  \
         threshold/single   {:5.2}",
        end_to_end / 2.0,
        end_to_end / single
    );

    inprocess::zeroize_seed(&mut seed);

    // Structural bound only — same shape as `cost_note.rs`: the
    // end-to-end path must not be an order of magnitude above the
    // single-holder baseline.
    assert!(
        end_to_end < single * 3.0,
        "end-to-end threshold signing {end_to_end:.1} ms must stay within 3x of the \
         single-holder {single:.1} ms",
    );
}

#[test]
#[ignore = "latency measurement — run with --ignored --nocapture"]
fn latency_breakdown_shake128s() {
    measure(ParameterSet::Shake128s, 5);
}

#[test]
#[ignore = "latency measurement — run with --ignored --nocapture"]
fn latency_breakdown_shake128f() {
    measure(ParameterSet::Shake128f, 5);
}
