//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_slh_dsa` (feature `research`); this crate's API is not a
//! stable surface.
//!
//! Threshold SLH-DSA (FIPS 205) — dealer sharing and T-of-N
//! **controlled** signing for Confium. Research crate.
//!
//! A prototype implementation of dealer-based sharing of an SLH-DSA
//! signing seed and T-of-N controlled signing for **all twelve FIPS 205
//! parameter sets** (SHAKE and SHA2 families, 128/192/256 levels, `s`
//! and `f` variants), registered with the [`confium_tc`] link-time
//! scheme registry under two names per set:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-SLH-DSA-<FAMILY>-<level><variant>` | `Signature` | the standard FIPS 205 signature (e.g. 7856 B for 128s, 49856 B for 256f) |
//! | `Threshold-SLH-DSA-<FAMILY>-<level><variant>-DEALER` | `Dkg` | per-party share + verification key |
//!
//! with `<FAMILY>` ∈ {`SHAKE`, `SHA2`}, level ∈ {128, 192, 256}, and
//! variant ∈ {`s`, `f`} — e.g. `Threshold-SLH-DSA-SHAKE-128s`,
//! `Threshold-SLH-DSA-SHA2-256f`.
//!
//! # What this crate is — and is not
//!
//! The crate has two layers:
//!
//! - **Control layer (`dealer`, `session`, `inprocess`, `scheme`)**:
//!   the dealer Shamir-splits the signing seed so that no coalition
//!   below the threshold can sign. Any T verified shares reconstruct
//!   the seed in memory, the standard `slh-dsa` signing runs, the
//!   signature is self-verified, and the seed is zeroized. Custody of
//!   the key is distributed, availability is quorum-gated, and
//!   below-threshold signing is impossible. The combiner — and, in the
//!   all-to-all driver model, every participant of a signing ceremony —
//!   transiently holds the full reconstructed seed in memory; a corrupt
//!   combiner learns the long-term key from one ceremony. FIPS 205
//!   signing is inherently serial (FORS + hypertree over the message
//!   digest), so the ceremony cost is the single-holder cost plus one
//!   standard self-verification — measured at roughly 1.5–2x a plain
//!   sign, never cheaper.
//! - **Computation-grade threshold-PRF layer ([`mpc_prf`])**:
//!   PRAWNS/Aker-style Boolean-MPC `Keccak-f[1600]` / `SHAKE256` for
//!   all six `SLH-DSA-SHAKE-*` parameter sets and the shared Boolean-MPC
//!   `SHA-256` / `SHA-512` circuits
//!   (`confium_tc::boolean_mpc::sha2`) for all six `SLH-DSA-SHA2-*` sets
//!   evaluate `PRF_msg`, the FORS leaf generation, and WOTS+ chain
//!   evaluation over secret-shared `(SK.seed, SK.prf)` — no party
//!   reconstructs either seed and sibling secret leaves never open. It is
//!   a research prototype: semi-honest online Boolean MPC with a trusted
//!   streaming Beaver preprocessor (no SPDZ MACs), in-process (no network
//!   transport), and not constant-time.
//! - **SPDZ-authenticated signing layers ([`mpc_spdz_prf`], #664, #740)**:
//!   one XMSS tree, one FORS tree, `PRF_msg` and the complete FIPS 205
//!   signing computation evaluated on the shared SPDZ/TinyOT `GF(2^64)`
//!   authenticated lanes with a batch MAC check per Keccak permutation or
//!   SHA-2 compression (abort on tamper), for all twelve FIPS 205
//!   parameter sets; byte-identical to the semi-honest layer. Still
//!   in-process; preprocessing is the OS-RNG trusted preprocessor by
//!   default, with a two-party OT-preprocessed path (#739, #767) for
//!   exactly two parties across all twelve sets (no trusted preprocessor).
//! - **Networked top-XMSS-tree sessions ([`xmss_session`], #664, #767)**: the
//!   top hypertree layer of all twelve FIPS 205 parameter sets evaluated
//!   hash-by-hash as `n`-party SPDZ sessions over the framework round engine
//!   (`Session::round_step`), chaining session output state shares under one
//!   global MAC key `alpha`, opening public WOTS+ signature elements and
//!   chain endpoints only through the schemes' MAC-checked output paths
//!   (identifiable abort for `n >= 3`); byte-identical to the in-process
//!   SPDZ layer. The six `SLH-DSA-SHAKE-*` sets run one `SPDZ-KECCAK-MPC`
//!   session per `Keccak-f[1600]` permutation; the six `SLH-DSA-SHA2-*`
//!   sets run one `SPDZ-SHA2-MPC` session per SHA-256 compression
//!   (`Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))` with the
//!   public `PK.seed` block absorbed into a midstate). For a two-party
//!   roster, [`xmss_session::SessionSponge::new_two_party_ot_for_suite`]
//!   and `mpc_sign_{shake,sha2}_top_layer_session_spdz_ot_two_party` draw
//!   all preprocessing (MAC key shares, triples, owned-input authentication)
//!   from the two-party OT stack for all twelve sets; the SHA2 sets cost
//!   4,200 OT triples per SHA-256 compression (≈ 7× the SHAKE permutation's
//!   600), so the SHA2 OT path is offline-heavy.
//!
//! [`crate::SECURITY`] is the authoritative statement of both layers'
//! boundaries, trust assumptions, and measured costs.
//!
//! # Layout
//!
//! - [`params`] — the covered FIPS 205 parameter sets and their byte
//!   sizes (`n` is set-dependent: 16, 24, or 32 bytes).
//! - [`gf`], [`shamir`] — GF(2^8) arithmetic and byte-wise Shamir
//!   sharing (information-theoretic, like XOR-Lagrange schemes); the
//!   sharing is set-independent, operating on the seed as a byte string
//!   of whatever length the parameter set prescribes.
//! - [`sig`] — the standard FIPS 205 operations via the RustCrypto
//!   `slh-dsa` crate: standard byte encodings in, standard byte
//!   encodings out.
//! - [`dealer`] — Shamir sharing of an existing signing seed with
//!   domain-separated SHAKE256 per-party commitments and the `CMSLH`
//!   share-blob wire format.
//! - [`session`], [`dkg`] — the framework-registry signing and
//!   dealer-ceremony sessions.
//! - [`mpc_prf`] — the computation-grade threshold-PRF layer
//!   (PRAWNS/Aker-aligned Boolean-MPC `Keccak-f[1600]` / `SHAKE256` and
//!   `SHA-256` / `SHA-512` signing for all twelve FIPS 205 parameter
//!   sets).
//! - [`mpc_spdz_prf`] — the SPDZ/TinyOT `GF(2^64)` authenticated signing
//!   layers (XMSS tree, FORS tree, `PRF_msg`, full signing; active
//!   security with abort; SHAKE and SHA2; #664, #740), with two-party
//!   OT-preprocessing entry points for both families (#739, #767).
//! - [`xmss_session`] — the networked SPDZ session driver for the top XMSS
//!   tree: one `SPDZ-KECCAK-MPC` session per Keccak permutation for the SHAKE
//!   sets and one `SPDZ-SHA2-MPC` session per SHA-256 compression for the
//!   SHA2 sets, MAC-checked opening of WOTS+ signature elements / chain
//!   endpoints, identifiable MAC abort, and a two-party OT-preprocessed
//!   sponge for all twelve sets (#664, #739, #767).
//! - [`scheme`] — the twenty-four `TcScheme` registrations (one signing
//!   scheme and one dealer ceremony per set).
//! - [`inprocess`] — [`keygen`](inprocess::keygen),
//!   [`dealer_keygen`](inprocess::dealer_keygen),
//!   [`sign`](inprocess::sign), [`verify`](inprocess::verify), and
//!   [`threshold_sign`](inprocess::threshold_sign) convenience drivers.
//!
//! # Example
//!
//! ```
//! use confium_tc_slh_dsa::inprocess;
//! use confium_tc_slh_dsa::params::ParameterSet;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let params = ParameterSet::Shake128s;
//!
//! // Standard keygen: the keypair every SLH-DSA implementation knows.
//! let keypair = inprocess::keygen(params)?;
//!
//! // Dealer: 2-of-3 sharing of the existing signing key.
//! let mut seed = keypair.seed.clone();
//! let output = inprocess::dealer_keygen(
//!     &keypair.seed,
//!     &keypair.verification_key,
//!     params,
//!     2,
//!     3,
//! )?;
//! inprocess::zeroize_seed(&mut seed);
//!
//! // Any 2 of the 3 parties sign; the signature is the standard FIPS
//! // 205 encoding and verifies with the standard key.
//! let message = b"threshold-controlled, standard-output signing";
//! let signature = inprocess::threshold_sign(
//!     &output.shares[..2],
//!     2,
//!     message,
//! )?;
//! inprocess::verify(params, &output.verification_key, message, &signature)?;
//! assert_eq!(signature.len(), 7856);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dealer;
pub mod dkg;
pub mod dkg_dealerless;
pub mod error;
pub mod gf;
pub mod hash;
pub mod inprocess;
pub mod mpc_prf;
pub mod mpc_spdz_prf;
pub mod params;
pub mod refresh;
pub mod scheme;
pub mod session;
pub mod shamir;
pub mod sig;
pub mod xmss_session;

pub use crate::dealer::{DealerOutput, PartyShare, SHARE_MAGIC, SHARE_VERSION};
pub use crate::error::{Error, Result, SLH_DSA_ERROR_BASE};
pub use crate::params::{HashSuite, ParameterSet};
// The 128-level size constants are deprecated but stay re-exported so
// existing paths (`confium_tc_slh_dsa::SEED_SIZE`, ...) keep resolving
// with a deprecation warning pointing at the per-set methods.
#[allow(deprecated)]
pub use crate::params::{N_SIZE, SEED_SIZE, VERIFICATION_KEY_SIZE};
pub use crate::scheme::{
    ThresholdSlhDsaSha2_128f, ThresholdSlhDsaSha2_128fDealer, ThresholdSlhDsaSha2_128s,
    ThresholdSlhDsaSha2_128sDealer, ThresholdSlhDsaSha2_192f, ThresholdSlhDsaSha2_192fDealer,
    ThresholdSlhDsaSha2_192s, ThresholdSlhDsaSha2_192sDealer, ThresholdSlhDsaSha2_256f,
    ThresholdSlhDsaSha2_256fDealer, ThresholdSlhDsaSha2_256s, ThresholdSlhDsaSha2_256sDealer,
    ThresholdSlhDsaShake128f, ThresholdSlhDsaShake128fDealer, ThresholdSlhDsaShake128s,
    ThresholdSlhDsaShake128sDealer, ThresholdSlhDsaShake192f, ThresholdSlhDsaShake192fDealer,
    ThresholdSlhDsaShake192s, ThresholdSlhDsaShake192sDealer, ThresholdSlhDsaShake256f,
    ThresholdSlhDsaShake256fDealer, ThresholdSlhDsaShake256s, ThresholdSlhDsaShake256sDealer,
};

/// Research status, trust assumptions, the control-vs-computation
/// boundary, and the cost analysis for this crate. Mirrors `SECURITY.md`
/// in the repository.
#[doc = include_str!("../SECURITY.md")]
#[allow(non_snake_case)]
pub struct SECURITY;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess as drv;

    /// End-to-end: 2-of-3 with prefix and non-prefix subsets, against a
    /// key the slh-dsa crate itself verifies.
    #[test]
    fn end_to_end_two_of_three_all_subsets() {
        let params = ParameterSet::Shake128f;
        let keypair = drv::keygen(params).expect("keygen");
        let output = drv::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
            .expect("dealer ceremony");

        let msg = b"crate-level end-to-end";
        for subset in [[0usize, 1], [1, 2], [0, 2]] {
            let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
            let signature = drv::threshold_sign(&blobs, 2, msg).expect("threshold sign");
            drv::verify(params, &output.verification_key, msg, &signature)
                .expect("standard verify");
        }
    }
}
