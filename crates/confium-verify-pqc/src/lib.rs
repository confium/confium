//! Verify-only support for NIST on-ramp Round 3 PQC signature
//! candidates.
//!
//! On 2026-05-14 NIST advanced nine candidates to Round 3 of the
//! on-ramp process for additional post-quantum signatures: FAEST,
//! HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, and UOV. Confium's
//! verifier promise is that it accepts *standard artifacts* from these
//! schemes even though it does not sign with them: on-ramp candidates
//! have no Confium signing path by design (see issue #419).
//!
//! This crate implements that promise for the candidates with
//! practical, maintained implementations at the time of writing:
//!
//! | Candidate | Sets covered | Backend |
//! |-----------|-------------|---------|
//! | SQIsign | `SQIsign_p324_3` (cat 1), `SQIsign_p500_27` (cat 3), `SQIsign_p664_17` (cat 5) | Vendored official reference C (`sqisign` feature) |
//! | MAYO | MAYO-1, MAYO-2 (cat 1), MAYO-3 (cat 3), MAYO-5 (cat 5) | Vendored official reference C (`mayo` feature) |
//! | SDitH | 12 parameter sets (`SDiTH-CAT{1,3,5}-{SHORT,FAST}` + `-CIPHERPOW`) | Vendored official reference C (`sdith` feature) |
//! | FAEST | FAEST-128s/f, FAEST-192s/f, FAEST-256s/f, FAEST-EM-128s/f, FAEST-EM-192s/f, FAEST-EM-256s/f | Pure-Rust [`faest` crate](https://crates.io/crates/faest) 0.3 by the FAEST team (`faest` feature) |
//! | FN-DSA (Falcon) | `FN-DSA-512` (cat 1), `FN-DSA-1024` (cat 5) | Pure-Rust [`fn-dsa` crate](https://crates.io/crates/fn-dsa) 0.4 (`fn-dsa` feature) — a separate FIPS 206-track standard, not an on-ramp candidate |
//! | HAWK | `HAWK-512` (cat 1) | Pure-Rust [`hawk512` crate](https://crates.io/crates/hawk512) 0.1 (`hawk` feature) |
//! | MQOM | 18 instances (`MQOM3-L1-gf16-fast-ct`, …) | Pure-Rust [`quadric-mqom` crate](https://crates.io/crates/quadric-mqom) 0.2 (`mqom` feature) |
//! | QR-UOV | 30 instances (`QRUOV1_Q127_L3_AES`, …) | Pure-Rust [`quadric-qruov` crate](https://crates.io/crates/quadric-qruov) 0.2 (`qruov` feature) |
//! | SNOVA | 18 instances (`SNOVA_I_K`, …, `SNOVA_V_S_AES`) | Pure-Rust [`snova` crate](https://crates.io/crates/snova) 0.1 (`snova` feature) |
//! | UOV | uov-Ip, uov-Is, uov-III, uov-V | Pure-Rust [`quadric-uov` crate](https://crates.io/crates/quadric-uov) 0.3 (`uov` feature) |
//!
//! All nine Round 3 on-ramp candidates are covered. The `sqisign`/`mayo`
//! crates found on crates.io are unmaintained (2022/2023, pre-on-ramp
//! versions) and were not used.
//!
//! # Platform support
//!
//! The vendored reference C targets POSIX toolchains (the upstream
//! submissions are Linux/GCC reference code and are not MSVC-clean),
//! so the `sqisign`, `mayo` and `sdith` features require a GCC/Clang
//! environment; `faest` is pure Rust and has no such restriction.
//! The underlying `-sys` crates therefore live outside the workspace
//! (excluded in the root manifest) and are compiled only when the
//! `onramp` umbrella feature is requested. CI runs the
//! `--features onramp` KAT suite on Linux and macOS runners.
//!
//! # Object identifiers (OIDs)
//!
//! NIST CSOR has **not** assigned algorithm OIDs to any on-ramp
//! Round 3 candidate as of 2026-12-10 (checked at
//! <https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration>).
//! Algorithm identifiers in this crate are therefore the upstream
//! `CRYPTO_ALGNAME` strings from the NIST submission reference code,
//! not ASN.1 object identifiers. When CSOR assigns OIDs, add them here
//! and keep the algorithm strings as the wire-identifier names.
//!
//! # Example
//!
//! ```
//! use confium_verify_pqc::verify_nist_round3;
//!
//! // `pk`, `msg`, and `sig` are raw byte artifacts in the scheme's
//! // standard encoding. `verify_nist_round3` returns `true` iff the
//! // signature is valid; unknown algorithms return `false`.
//! assert!(!verify_nist_round3("not-an-algorithm", &[], &[], &[]));
//! ```
//!
//! # Verification semantics
//!
//! [`verify_nist_round3`] collapses every failure mode — unknown
//! algorithm, malformed or wrong-length artifact, failed verification
//! — into `false`. Callers that need to distinguish these cases
//! should use the typed per-scheme APIs (`sqisign`, `mayo`, `sdith`,
//! `faest`), each returning [`Error`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "faest")]
pub mod faest;
#[cfg(feature = "fn-dsa")]
pub mod fndsa;
#[cfg(feature = "hawk")]
pub mod hawk;
#[cfg(feature = "mayo")]
pub mod mayo;
#[cfg(feature = "mqom")]
pub mod mqom;
#[cfg(feature = "qruov")]
pub mod qruov;
#[cfg(feature = "sdith")]
pub mod sdith;
#[cfg(feature = "snova")]
pub mod snova;
#[cfg(feature = "sqisign")]
pub mod sqisign;
#[cfg(feature = "uov")]
pub mod uov;

/// Typed verification failure across the on-ramp surface.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The algorithm identifier is not one of the supported
    /// [`supported_algorithms()`].
    #[error("unknown on-ramp algorithm: {0}")]
    UnknownAlgorithm(
        /// The unrecognized algorithm identifier.
        String,
    ),
    /// A key or signature byte string does not have the exact length
    /// the scheme's standard encoding requires.
    #[error("{algorithm}: input length mismatch, expected {expected}, got {got}")]
    LengthMismatch {
        /// The algorithm identifier the artifact was submitted under.
        algorithm: &'static str,
        /// Expected encoded length in bytes.
        expected: usize,
        /// Actual input length in bytes.
        got: usize,
    },
    /// The artifact does not parse or does not verify under the key.
    #[error("{algorithm}: signature verification failed")]
    VerificationFailed {
        /// The algorithm identifier the artifact was submitted under.
        algorithm: &'static str,
    },
}

/// The algorithm identifiers accepted by [`verify_nist_round3`],
/// enabled per crate feature. Identifiers are the upstream
/// `CRYPTO_ALGNAME` strings from the NIST submission reference code.
pub fn supported_algorithms() -> Vec<&'static str> {
    #[allow(unused_mut)] // stays empty when no backend feature is enabled
    let mut algorithms = Vec::new();
    #[cfg(feature = "sqisign")]
    algorithms.extend_from_slice(sqisign::ALGORITHMS);
    #[cfg(feature = "mayo")]
    algorithms.extend_from_slice(mayo::ALGORITHMS);
    #[cfg(feature = "sdith")]
    algorithms.extend_from_slice(sdith::ALGORITHMS);
    #[cfg(feature = "faest")]
    algorithms.extend_from_slice(faest::ALGORITHMS);
    #[cfg(feature = "hawk")]
    algorithms.extend_from_slice(hawk::ALGORITHMS);
    #[cfg(feature = "mqom")]
    algorithms.extend(mqom::algorithms());
    #[cfg(feature = "qruov")]
    algorithms.extend(qruov::algorithms());
    #[cfg(feature = "snova")]
    algorithms.extend_from_slice(snova::ALGORITHMS);
    #[cfg(feature = "uov")]
    algorithms.extend(uov::algorithms());
    algorithms
}

/// Verifies a standard artifact from a NIST on-ramp Round 3 candidate
/// signature scheme.
///
/// `algorithm` is one of [`supported_algorithms`]; `pk`, `msg`, and
/// `sig` are raw bytes in the scheme's standard (NIST submission)
/// encoding. Returns `true` iff the signature verifies; any failure
/// mode — unknown algorithm, wrong-length artifact, failed
/// verification — yields `false`. For typed errors use the per-scheme
/// modules.
#[must_use]
pub fn verify_nist_round3(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    #[cfg(not(any(
        feature = "sqisign",
        feature = "mayo",
        feature = "sdith",
        feature = "faest",
        feature = "hawk",
        feature = "mqom",
        feature = "qruov",
        feature = "snova",
        feature = "uov"
    )))]
    let _ = (algorithm, pk, msg, sig);
    #[cfg(feature = "sqisign")]
    if sqisign::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "mayo")]
    if mayo::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "sdith")]
    if sdith::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "faest")]
    if faest::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "hawk")]
    if hawk::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "mqom")]
    if mqom::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "qruov")]
    if qruov::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "snova")]
    if snova::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    #[cfg(feature = "uov")]
    if uov::verify(algorithm, pk, msg, sig).is_ok() {
        return true;
    }
    false
}

/// The FN-DSA algorithm identifiers enabled per crate feature
/// (`FN-DSA-512`, `FN-DSA-1024`).
pub fn supported_fndsa_algorithms() -> Vec<&'static str> {
    #[allow(unused_mut)] // stays empty when the backend feature is disabled
    let mut algorithms = Vec::new();
    #[cfg(feature = "fn-dsa")]
    algorithms.extend_from_slice(fndsa::ALGORITHMS);
    algorithms
}

/// Verifies a standard FN-DSA (Falcon) signature artifact.
///
/// `algorithm` is `FN-DSA-512` or `FN-DSA-1024`; `pk`, `msg` and `sig`
/// are raw bytes in the scheme's standard encoding. Returns `true` iff
/// the signature verifies; unknown algorithms, malformed artifacts and
/// failed verification all yield `false`. For typed errors use the
/// `fndsa` module directly.
#[must_use]
pub fn verify_fndsa(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    #[cfg(not(feature = "fn-dsa"))]
    {
        let _ = (algorithm, pk, msg, sig);
        false
    }
    #[cfg(feature = "fn-dsa")]
    {
        fndsa::verify(algorithm, pk, msg, sig).is_ok()
    }
}
