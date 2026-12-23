//! dudect-style constant-time timing checks for CT-claimed operations.
//!
//! Run in a quiet release build:
//!   cargo run --release -p confium-benchmarks --example ct_timing
//!
//! Exits non-zero if any check's |t| >= T_THRESHOLD (4.5).

use confium_benchmarks::ct::{T_THRESHOLD, passes, timing_test};
use confium_tc_mayo::gf16;
use confium_tc_ml_dsa::poly as mldsa_poly;
use confium_tc_ml_kem::mpc_fo::{KemPoly, poly_mul as mlkem_poly_mul};
use confium_tc_slh_dsa::gf as gf256;
use ed25519_dalek::{Signer as _, SigningKey};
use p256::elliptic_curve::PrimeField;
use p256::{FieldBytes, ProjectivePoint, Scalar};
use std::hint::black_box;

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

    // 3. ML-DSA threshold scalar arithmetic (CT-claimed: branch-free).
    //    Class A stays in the low half of the centered interval, class B in
    //    the high half — the branch a variable-time decompose would take.
    let two_gamma2 = 2 * ((mldsa_poly::Q - 1) / 32); // ML-DSA-65/87 gamma2
    let a: Vec<u32> = (1..=8).collect();
    let b: Vec<u32> = (1..=8).map(|i| two_gamma2 - 7 * i).collect();
    let t = timing_test(
        |r: &u32| {
            let mut acc = 0u32;
            for _ in 0..1024 {
                let (r1, r0) = mldsa_poly::decompose_m(black_box(*r), two_gamma2);
                let x = mldsa_poly::mod_pm_m(black_box(*r), two_gamma2);
                acc = acc.wrapping_add(r1 ^ r0 ^ x);
            }
            acc
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("ml-dsa decompose/mod_pm (half class)", t, &mut failed);

    // 4. GF(2^8) multiplication (CT-claimed: fixed 8-step loop). Class A has
    //    short bit-length operands, class B full-width ones — a
    //    `while b != 0` loop would run 1-4 vs 7-8 iterations.
    let a: Vec<u8> = vec![0x01, 0x02, 0x04, 0x08, 0x03];
    let b: Vec<u8> = vec![0xFF, 0xFE, 0xFC, 0x80, 0xB7];
    let t = timing_test(
        |x: &u8| {
            let mut acc = 0u8;
            for _ in 0..2048 {
                acc ^= gf256::mul(black_box(0x57), black_box(*x));
            }
            acc
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("gf(2^8) mul (operand class)", t, &mut failed);

    // 5. GF(2^8) inversion (CT-claimed: fixed squaring chain).
    let a: Vec<u8> = vec![0x01, 0x02, 0x04, 0x08];
    let b: Vec<u8> = vec![0xFF, 0xFE, 0xF7, 0x7F];
    let t = timing_test(
        |x: &u8| {
            let mut acc = 0u8;
            for _ in 0..256 {
                acc ^= gf256::inv(black_box(*x));
            }
            acc
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("gf(2^8) inv (operand class)", t, &mut failed);

    // 6. MAYO GF(16) matrix-vector accumulation (CT-claimed: unconditional
    //    sweep). Class A uses the zero scalar that a guard used to skip.
    let src: Vec<u64> = (0..64u64)
        .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .collect();
    let mut dst = vec![0u64; 64];
    let a: Vec<u8> = vec![0];
    let b: Vec<u8> = vec![1, 3, 7, 15];
    let t = timing_test(
        |s: &u8| {
            gf16::mvec_mul_add(&src, *s, &mut dst);
            dst[0]
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("mayo gf16 mvec_mul_add (zero class)", t, &mut failed);

    // 7. MAYO GF(16) inversion (CT-claimed: fixed squaring chain).
    let a: Vec<u8> = vec![1, 2, 4, 8];
    let b: Vec<u8> = vec![15, 7, 3, 11];
    let t = timing_test(
        |x: &u8| {
            let mut acc = 0u8;
            for _ in 0..1024 {
                acc ^= gf16::inv(black_box(*x));
            }
            acc
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("mayo gf16 inv (operand class)", t, &mut failed);

    // 8. MAYO GF(16) rank check + linear solve (CT-claimed: masked
    //    Gauss-Jordan). Class A is the identity, whose elimination a
    //    skip guard would almost entirely skip; class B is the dense
    //    off-diagonal-ones matrix (J + I, its own inverse in char 2),
    //    which visits every factor.
    let identity: Vec<u8> = (0..64).map(|i| u8::from(i / 8 == i % 8)).collect();
    let dense: Vec<u8> = (0..64).map(|i| u8::from(i / 8 != i % 8)).collect();
    let rhs: Vec<u8> = (0..8u8).map(|i| i + 1).collect();
    let a: Vec<(Vec<u8>, Vec<u8>)> = vec![(identity, rhs.clone())];
    let b: Vec<(Vec<u8>, Vec<u8>)> = vec![(dense, rhs)];
    let t = timing_test(
        |(matrix, y): &(Vec<u8>, Vec<u8>)| {
            let rank = gf16::is_full_rank(matrix, 8, 8);
            let solved = gf16::solve_linear_system(matrix, y, 8, 8).is_some();
            black_box(rank) & solved
        },
        &a,
        &b,
        MEASUREMENTS,
    );
    report("mayo gf16 rank/solve (density class)", t, &mut failed);

    // 9. ML-KEM MPC-over-FO ring multiplication (CT-claimed: unconditional
    //    coefficient sweep). Class A has one nonzero coefficient, which a
    //    zero-skip guard would skip almost entirely; class B is dense.
    let mut sparse = [0u16; 256];
    sparse[0] = 1;
    let mut dense = [0u16; 256];
    for (i, c) in dense.iter_mut().enumerate() {
        *c = (i as u16 * 13 + 7) % 3329;
    }
    let rhs = [5u16; 256];
    let a: Vec<KemPoly> = vec![sparse];
    let b: Vec<KemPoly> = vec![dense];
    let t = timing_test(|x: &KemPoly| mlkem_poly_mul(x, &rhs), &a, &b, 2_000);
    report("ml-kem mpc_fo poly_mul (sparsity class)", t, &mut failed);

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
