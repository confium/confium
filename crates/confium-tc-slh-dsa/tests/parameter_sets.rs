//! End-to-end threshold SLH-DSA round trips for the parameter sets
//! beyond the original SHAKE-128 coverage: one keyGen → dealer →
//! threshold_sign → verify round trip per set.
//!
//! The same invariants as `threshold_signing.rs` hold per set: the
//! threshold signature must be **byte-identical** to what the unmodified
//! RustCrypto `slh-dsa` crate produces with the original seed (FIPS 205
//! signing is deterministic) and must verify under the standard
//! verifier.
//!
//! # Which sets run in CI
//!
//! Only `SHA2-128s` and `SHAKE-192s` run in the default `cargo test`
//! path — they are the cheapest representatives of the two new families
//! and levels. The remaining eight round trips are `#[ignore]`d:
//! the 192/256 `s` variants are minutes-scale in a debug build, and the
//! CI budget for this crate is deliberately dominated by the original
//! SHAKE-128 suites. Run them explicitly:
//!
//! ```sh
//! cargo test -p confium-tc-slh-dsa --test parameter_sets -- --include-ignored
//! ```

use confium_tc_slh_dsa::inprocess;
use confium_tc_slh_dsa::params::ParameterSet;
use slh_dsa::signature::{Signer as _, Verifier as _};
use slh_dsa::{
    Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake192f, Shake192s,
    Shake256f, Shake256s, SigningKey, VerifyingKey,
};

/// Dispatch on [`ParameterSet`], binding the concrete `slh-dsa`
/// parameter type to `$set` in each arm (the integration-test mirror of
/// the crate-internal `sig::for_set!` macro).
macro_rules! by_set {
    ($params:expr => |$set:ident| $body:expr) => {
        match $params {
            ParameterSet::Shake128s | ParameterSet::Shake128f => {
                unreachable!("SHAKE-128 sets are covered by threshold_signing.rs")
            }
            ParameterSet::Shake192s => {
                type $set = Shake192s;
                $body
            }
            ParameterSet::Shake192f => {
                type $set = Shake192f;
                $body
            }
            ParameterSet::Shake256s => {
                type $set = Shake256s;
                $body
            }
            ParameterSet::Shake256f => {
                type $set = Shake256f;
                $body
            }
            ParameterSet::Sha2_128s => {
                type $set = Sha2_128s;
                $body
            }
            ParameterSet::Sha2_128f => {
                type $set = Sha2_128f;
                $body
            }
            ParameterSet::Sha2_192s => {
                type $set = Sha2_192s;
                $body
            }
            ParameterSet::Sha2_192f => {
                type $set = Sha2_192f;
                $body
            }
            ParameterSet::Sha2_256s => {
                type $set = Sha2_256s;
                $body
            }
            ParameterSet::Sha2_256f => {
                type $set = Sha2_256f;
                $body
            }
        }
    };
}

/// Sign with the RAW slh-dsa crate (no threshold layer) — the reference
/// implementation the threshold output is compared against.
fn reference_sign(
    params: ParameterSet,
    seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
) -> Vec<u8> {
    by_set!(params => |Set| {
        let (sk_seed, sk_prf) = seed.split_at(params.n());
        let pk_seed = &verification_key[..params.n()];
        SigningKey::<Set>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
            .sign(message)
            .to_vec()
    })
}

/// Verify with the RAW slh-dsa crate — the standard verifier the
/// threshold output must satisfy.
fn reference_verify(
    params: ParameterSet,
    verification_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    by_set!(params => |Set| {
        VerifyingKey::<Set>::try_from(verification_key)
            .expect("vk parse")
            .verify(
                message,
                &slh_dsa::Signature::<Set>::try_from(signature).expect("sig parse"),
            )
            .is_ok()
    })
}

/// One keyGen → dealer → threshold_sign → verify round trip for
/// `params`, asserting the standard-encoding, standard-verifier, and
/// byte-equality invariants.
fn round_trip(params: ParameterSet) {
    let threshold = 2;
    let parties = 3;

    let keypair = inprocess::keygen(params).expect("keygen");
    assert_eq!(
        keypair.verification_key.len(),
        params.verification_key_size()
    );
    assert_eq!(keypair.seed.len(), params.seed_size());

    let mut seed = keypair.seed.clone();
    let output = inprocess::dealer_keygen(
        &keypair.seed,
        &keypair.verification_key,
        params,
        threshold,
        parties,
    )
    .expect("dealer ceremony");
    inprocess::zeroize_seed(&mut seed);
    assert!(
        seed.iter().all(|&b| b == 0),
        "zeroize_seed clears the buffer"
    );

    assert_eq!(output.shares.len(), parties as usize);
    assert_eq!(output.verification_key, keypair.verification_key);

    let message = format!("threshold slh-dsa {} round trip", params.scheme_name());
    let message = message.as_bytes();

    let blobs: Vec<Vec<u8>> = output.shares[..threshold as usize].to_vec();
    let signature =
        inprocess::threshold_sign(&blobs, threshold, message).expect("threshold signing");
    assert_eq!(signature.len(), params.signature_size());

    // Standard verifier acceptance: both the crate's verify and the
    // unmodified slh-dsa verifier.
    inprocess::verify(params, &output.verification_key, message, &signature).expect("crate verify");
    assert!(
        reference_verify(params, &output.verification_key, message, &signature),
        "the unmodified slh-dsa verifier must accept"
    );

    // Byte-equality with the plain single-party key: FIPS 205 signing is
    // deterministic, so the threshold output must be exactly the
    // standard signature.
    let reference = reference_sign(params, &keypair.seed, &keypair.verification_key, message);
    assert_eq!(
        signature, reference,
        "threshold signature must be byte-identical to the single-party signature"
    );

    // A different message must not verify.
    assert!(inprocess::verify(params, &output.verification_key, b"other", &signature).is_err());
}

#[test]
fn sha2_128s_round_trip() {
    round_trip(ParameterSet::Sha2_128s);
}

#[test]
fn shake192s_round_trip() {
    round_trip(ParameterSet::Shake192s);
}

#[test]
#[ignore = "CI runs only the 192s and SHA2-128s round trips of the new sets — run with --include-ignored"]
fn sha2_128f_round_trip() {
    round_trip(ParameterSet::Sha2_128f);
}

#[test]
#[ignore = "CI runs only the 192s and SHA2-128s round trips of the new sets — run with --include-ignored"]
fn sha2_192s_round_trip() {
    round_trip(ParameterSet::Sha2_192s);
}

#[test]
#[ignore = "minutes-scale debug-build signing — run with --include-ignored"]
fn sha2_192f_round_trip() {
    round_trip(ParameterSet::Sha2_192f);
}

#[test]
#[ignore = "minutes-scale debug-build signing — run with --include-ignored"]
fn sha2_256s_round_trip() {
    round_trip(ParameterSet::Sha2_256s);
}

#[test]
#[ignore = "minutes-scale debug-build signing — run with --include-ignored"]
fn sha2_256f_round_trip() {
    round_trip(ParameterSet::Sha2_256f);
}

#[test]
#[ignore = "CI runs only the 192s and SHA2-128s round trips of the new sets — run with --include-ignored"]
fn shake192f_round_trip() {
    round_trip(ParameterSet::Shake192f);
}

#[test]
#[ignore = "minutes-scale debug-build signing — run with --include-ignored"]
fn shake256s_round_trip() {
    round_trip(ParameterSet::Shake256s);
}

#[test]
#[ignore = "minutes-scale debug-build signing — run with --include-ignored"]
fn shake256f_round_trip() {
    round_trip(ParameterSet::Shake256f);
}
