//! Threshold variants of the CG hybrid KEMs.
//!
//! The PQ and traditional decapsulation keys are **dealer-shared
//! separately**: a dealer runs the draft's shared-seed key generation
//! (`PRG(seed)` → `seed_PQ` / `seed_T`), hands `seed_PQ` to the
//! `confium-tc-ml-kem` dealer ceremony and `dk_T` to the
//! `confium-tc-ecdh` dealer ceremony, and publishes the standard
//! hybrid encapsulation key. Decapsulation is then a two-component
//! threshold ceremony: any `T` of `N` holders run the threshold-ECDH
//! agreement against `ct_T` for `ss_T`, the threshold-ML-KEM
//! controlled decapsulation of `ct_PQ` for `ss_PQ`, and combine with
//! the same C2PRI combiner — producing the secret a single holder
//! would have derived, byte for byte.
//!
//! # Trust model
//!
//! Both ceremonies are **control-grade** (see each component crate's
//! documentation): the dealer sees the full seed and must be trusted;
//! below-threshold coalitions cannot decapsulate; a decapsulation
//! combiner transiently holds the reconstructed component keys (the
//! P-curve ECDH component is T-of-N *computation* — partial points
//! only — while the Montgomery and ML-KEM components are T-of-N
//! *control*). Encapsulation needs no ceremony for the PQ component
//! (public-key-only); the traditional component can optionally run
//! the threshold-ECDH shared-secret driver on the ephemeral scalar to
//! demonstrate T-of-N agreement (`threshold_encapsulate`).

use zeroize::Zeroize as _;

use crate::combiner::c2pri_combiner;
use crate::error::{Error, Result};
use crate::group::Group;
use crate::instance::{SEED_SIZE, split_ek, split_randomness};
use crate::pq::MlKemVariant;
use crate::prg::prg_shake256;

/// The share count a ceremony at `threshold` needs.
fn threshold_len(threshold: u32) -> usize {
    usize::try_from(threshold).unwrap_or(usize::MAX)
}

/// Output of the threshold (dealer) key generation for one hybrid
/// instance: the standard hybrid encapsulation key plus the two
/// per-component share-blob sets. Each set plugs directly into the
/// matching component's threshold ceremony.
pub struct ThresholdKeygenOutput {
    /// The standard hybrid encapsulation key
    /// `concat(ek_PQ, ek_T)` — identical to the single-holder
    /// `derive_key_pair` output for the same seed.
    pub encapsulation_key: Vec<u8>,
    /// Per-party threshold-ECDH share blobs for the traditional
    /// decapsulation key `dk_T` (party `i` at index `i`).
    pub ecdh_shares: Vec<Vec<u8>>,
    /// Per-party threshold-ML-KEM share blobs for the decapsulation
    /// seed `seed_PQ` (party `i` at index `i`).
    pub ml_kem_shares: Vec<Vec<u8>>,
}

impl std::fmt::Debug for ThresholdKeygenOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThresholdKeygenOutput")
            .field("encapsulation_key", &self.encapsulation_key)
            .field(
                "ecdh_shares",
                &self.ecdh_shares.iter().map(Vec::len).collect::<Vec<_>>(),
            )
            .field(
                "ml_kem_shares",
                &self.ml_kem_shares.iter().map(Vec::len).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Output of a threshold encapsulation: the standard hybrid shared
/// secret and ciphertext (identical to the single-holder output for
/// the same randomness) plus the ephemeral scalar's share blobs.
pub struct ThresholdEncapsulation {
    /// The hybrid shared secret `ss_H` — byte-identical to the
    /// single-holder encapsulation for the same randomness.
    pub shared_secret: Vec<u8>,
    /// The standard hybrid ciphertext `concat(ct_PQ, ct_T)`.
    pub ciphertext: Vec<u8>,
    /// Per-party threshold-ECDH share blobs for the ephemeral scalar
    /// `sk_E`, demonstrating T-of-N agreement against `ek_T`.
    pub ecdh_shares: Vec<Vec<u8>>,
}

impl std::fmt::Debug for ThresholdEncapsulation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThresholdEncapsulation")
            .field("shared_secret", &"<redacted>")
            .field("ciphertext", &self.ciphertext)
            .field(
                "ecdh_shares",
                &self.ecdh_shares.iter().map(Vec::len).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Dealer key generation: run the draft's shared-seed derivation and
/// dealer-share both component decapsulation keys.
///
/// The returned encapsulation key equals the single-holder
/// `derive_key_pair(seed)` output byte for byte.
///
/// # Errors
///
/// [`Error::ThresholdUnsupportedGroup`] when the instance's
/// traditional component has no threshold support (P-521),
/// [`Error::InvalidSeedLength`] for a wrong-size seed, and component
/// ceremony failures wrapped as [`Error::Traditional`] /
/// [`Error::PostQuantum`].
pub(crate) fn threshold_derive_key_pair<PQ: MlKemVariant, T: Group>(
    seed: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<ThresholdKeygenOutput> {
    let curve = T::ECDH_CURVE.ok_or(Error::ThresholdUnsupportedGroup)?;
    if seed.len() != SEED_SIZE {
        return Err(Error::InvalidSeedLength {
            expected: SEED_SIZE,
            found: seed.len(),
        });
    }

    // The draft's shared-seed derivation: PRG(seed) -> seed_PQ | seed_T.
    let mut seed_full = vec![0u8; crate::pq::ML_KEM_SEED_SIZE + T::NSEED];
    prg_shake256(seed, &mut seed_full);
    let (seed_pq, seed_t) = seed_full.split_at(crate::pq::ML_KEM_SEED_SIZE);

    // PQ component: dealer-share the ML-KEM decapsulation seed.
    let pq_output =
        confium_tc_ml_kem::inprocess::dealer_keygen(seed_pq, PQ::PARAMS, threshold, party_count)
            .map_err(Error::from)?;

    // Traditional component: derive and dealer-share dk_T.
    let dk_t = T::random_scalar(seed_t)?;
    let ek_t = T::base_mult(&dk_t)?;
    let ecdh_output =
        confium_tc_ecdh::inprocess::dealer_keygen(&dk_t, curve, threshold, party_count)
            .map_err(Error::from)?;
    let mut dk_t = dk_t;
    dk_t.zeroize();

    seed_full.zeroize();
    Ok(ThresholdKeygenOutput {
        encapsulation_key: [pq_output.encapsulation_key, ek_t].concat(),
        ecdh_shares: ecdh_output.shares,
        ml_kem_shares: pq_output.shares,
    })
}

/// Threshold encapsulation with caller-supplied randomness
/// (`NRANDOM_SIZE` bytes): the PQ component encapsulates as usual
/// (public-key-only, no ceremony), the traditional component
/// dealer-splits the ephemeral scalar `sk_E` and a `threshold`-of-
/// `party_count` quorum derives `ss_T` through the threshold-ECDH
/// agreement driver.
///
/// The shared secret and ciphertext are byte-identical to the
/// single-holder [`crate::instance::encapsulate_derand`] for the same
/// randomness.
///
/// # Errors
///
/// [`Error::ThresholdUnsupportedGroup`] for an unsupported group,
/// input-length errors, and component failures wrapped as
/// [`Error::Traditional`] / [`Error::PostQuantum`].
pub(crate) fn threshold_encapsulate_derand<PQ: MlKemVariant, T: Group>(
    label: &[u8],
    ek: &[u8],
    randomness: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<ThresholdEncapsulation> {
    let curve = T::ECDH_CURVE.ok_or(Error::ThresholdUnsupportedGroup)?;
    let (ek_pq, ek_t) = split_ek::<PQ, T>(ek)?;
    let (m, seed_e) = split_randomness::<T>(randomness)?;

    // Deterministic PQ encapsulation with the caller's message, so
    // the threshold output is byte-identical to `encapsulate_derand`.
    let (ss_pq, ct_pq) = crate::pq::encapsulate_derand::<PQ>(ek_pq, m)?;

    // Traditional component: the ephemeral scalar is dealt to a
    // quorum, which derives ss_T by threshold agreement; ct_T (the
    // ephemeral public element) is computed before the scalar is
    // erased.
    let sk_e = T::random_scalar(seed_e)?;
    let ct_t = T::base_mult(&sk_e)?;
    let ceremony = confium_tc_ecdh::inprocess::dealer_keygen(&sk_e, curve, threshold, party_count)
        .map_err(Error::from)?;
    let mut sk_e = sk_e;
    sk_e.zeroize();

    let participants: Vec<Vec<u8>> = ceremony.shares[..threshold_len(threshold)].to_vec();
    let ss_t = confium_tc_ecdh::inprocess::threshold_agreement(&participants, threshold, ek_t)
        .map_err(Error::from)?;

    let shared_secret = c2pri_combiner(&ss_pq, &ss_t, &ct_t, ek_t, label);
    Ok(ThresholdEncapsulation {
        shared_secret,
        ciphertext: [ct_pq, ct_t].concat(),
        ecdh_shares: ceremony.shares,
    })
}

/// Threshold decapsulation: run the component ceremonies and combine.
///
/// `ecdh_shares` / `ml_kem_shares` are the per-component share blobs
/// of exactly `threshold` participating parties (any subset of the
/// dealer's `N`); `ct` is the standard hybrid ciphertext. The
/// traditional encapsulation key entering the combiner is recovered
/// from the public key embedded in the ECDH share blobs (converted to
/// the draft's element encoding).
///
/// # Errors
///
/// [`Error::ThresholdUnsupportedGroup`] for an unsupported group,
/// [`Error::ShareCountMismatch`] when a component's share count does
/// not equal `threshold`, [`Error::ShareComponentMismatch`] when a
/// share blob belongs to a different curve or parameter set,
/// [`Error::InvalidCiphertextLength`], and component failures wrapped
/// as [`Error::Traditional`] / [`Error::PostQuantum`].
///
/// # Implicit rejection
///
/// A corrupted PQ ciphertext is not an error: the ML-KEM component
/// implicitly rejects and both paths derive the same pseudorandom
/// secret. A corrupted traditional element fails validation in both
/// the single-holder and threshold paths (explicit rejection on
/// public data).
pub(crate) fn threshold_decapsulate<PQ: MlKemVariant, T: Group>(
    label: &[u8],
    ecdh_shares: &[Vec<u8>],
    ml_kem_shares: &[Vec<u8>],
    threshold: u32,
    ct: &[u8],
) -> Result<Vec<u8>> {
    if T::ECDH_CURVE.is_none() {
        return Err(Error::ThresholdUnsupportedGroup);
    }
    let threshold_usize = threshold_len(threshold);
    if ecdh_shares.len() != threshold_usize || ml_kem_shares.len() != threshold_usize {
        return Err(Error::ShareCountMismatch {
            expected: threshold_usize,
            found: ecdh_shares.len(),
        });
    }

    // The share blobs must belong to this instance's components.
    let ecdh_parsed = confium_tc_ecdh::dealer::parse_share(ecdh_shares.first().ok_or(
        Error::ShareCountMismatch {
            expected: threshold_usize,
            found: 0,
        },
    )?)
    .map_err(Error::from)?;
    if Some(ecdh_parsed.curve()) != T::ECDH_CURVE {
        return Err(Error::ShareComponentMismatch);
    }
    let ml_parsed = confium_tc_ml_kem::dealer::parse_share(ml_kem_shares.first().ok_or(
        Error::ShareCountMismatch {
            expected: threshold_usize,
            found: 0,
        },
    )?)
    .map_err(Error::from)?;
    if ml_parsed.params() != PQ::PARAMS {
        return Err(Error::ShareComponentMismatch);
    }

    let (_, ct_t) = crate::instance::split_ct::<PQ, T>(ct)?;
    let ek_t = T::to_draft_encoding(ecdh_parsed.public_key())?;

    let ss_pq = confium_tc_ml_kem::inprocess::threshold_decapsulate(
        ml_kem_shares,
        threshold,
        &ct[..PQ::NCT],
    )
    .map_err(Error::from)?;
    let ss_t = confium_tc_ecdh::inprocess::threshold_agreement(ecdh_shares, threshold, ct_t)
        .map_err(Error::from)?;

    Ok(c2pri_combiner(&ss_pq, &ss_t, ct_t, &ek_t, label))
}
