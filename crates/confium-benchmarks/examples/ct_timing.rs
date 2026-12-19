//! dudect-style constant-time timing checks for CT-claimed operations.
//!
//! Run in a quiet release build:
//!   cargo run --release -p confium-benchmarks --example ct_timing
//!
//! Exits non-zero if any check's |t| >= T_THRESHOLD (4.5).

use confium_benchmarks::ct::{T_THRESHOLD, passes, timing_test};
use ed25519_dalek::{Signer as _, SigningKey};
use p256::elliptic_curve::PrimeField;
use p256::{FieldBytes, ProjectivePoint, Scalar};

const MEASUREMENTS: usize = 20_000;

fn p256_scalars() -> (Vec<Scalar>, Vec<Scalar>) {
    let mut a = Vec::new();
    let mut b = Vec::new();
    for i in 1u8..=8 {
        let mut bytes_a = [0u8; 32];
        let mut bytes_b = [0u8; 32];
        bytes_a[0] = 1;
        bytes_b[0] = 1;
        bytes_a[30] = i * 7;
        bytes_b[30] = i * 7;
        bytes_a[31] = 2 * i; // even
        bytes_b[31] = 2 * i + 1; // odd
        a.push(
            Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(bytes_a)))
                .expect("valid scalar"),
        );
        b.push(
            Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(bytes_b)))
                .expect("valid scalar"),
        );
    }
    (a, b)
}

fn main() {
    let mut failed = 0u32;

    // 1. P-256 scalar multiplication (CT-claimed: p256 crate).
    let (a, b) = p256_scalars();
    let t = timing_test(
        |s: &Scalar| ProjectivePoint::GENERATOR * s,
        &a,
        &b,
        MEASUREMENTS,
    );
    report("p256 scalar mul (LSB class)", t, &mut failed);

    // 2. Ed25519 signing (CT-claimed: ed25519-dalek).
    let mut sa = Vec::new();
    let mut sb = Vec::new();
    for i in 0u8..8 {
        let mut seed_a = [0x42u8; 32];
        let mut seed_b = [0x42u8; 32];
        seed_a[31] = 2 * i;
        seed_b[31] = 2 * i + 1;
        sa.push(SigningKey::from_bytes(&seed_a));
        sb.push(SigningKey::from_bytes(&seed_b));
    }
    let msg = b"confium ct timing harness";
    let t = timing_test(|k: &SigningKey| k.sign(msg), &sa, &sb, MEASUREMENTS);
    report("ed25519 sign (secret LSB class)", t, &mut failed);

    if failed > 0 {
        eprintln!("{failed} timing check(s) exceeded |t| = {T_THRESHOLD}");
        std::process::exit(1);
    }
    println!("all timing checks within |t| < {T_THRESHOLD}");
}

fn report(name: &str, t: f64, failed: &mut u32) {
    let verdict = if passes(t) { "ok" } else { "FAIL" };
    println!("{name:<42} t = {t:+.2}  [{verdict}]");
    if !passes(t) {
        *failed += 1;
    }
}
