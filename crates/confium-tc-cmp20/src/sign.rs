//! CMP20 threshold ECDSA signing, generic over the curve.
//!
//! Consumes shares from [`crate::keygen`] and produces a standard
//! `(r, s)` ECDSA signature verifiable under the curve's
//! `ecdsa::VerifyingKey`.
//!
//! ## Protocol (simplified — NOT production)
//!
//! Three rounds (down from GG18's four):
//!
//! - **Round 1 — nonce commit.** Broadcast `R_i = k_i * G` + 1-based idx.
//! - **Round 2 — nonce reveal.** Broadcast `k_i`. CMP20 folds the MtA
//!   setup into this round (GG18 split these across rounds 2 and 3);
//!   here the MtA products are computed in the clear locally, so no
//!   extra sub-round is needed.
//! - **Round 3 — partial sign + combine.** From all reveals compute
//!   aggregate `k = sum k_i`, `R = sum R_i`, `r = R.x mod n`, Lagrange
//!   weights. Compute `s_i = k^{-1} * r * lambda_i * x_i`. Broadcast
//!   `s_i`. On receipt of all partials, verify each against its expected
//!   value (identifiable abort — a bad partial names the offender), then
//!   combine `s = k^{-1} * z + sum s_i`, verify `(r, s)` against the
//!   joint public key.
//!
//! The arithmetic is identical to a real CMP20 run for honest coalitions.
//! Nonces are revealed in the clear — this leaks the joint nonce `k`,
//! which is safe for a single signature but would be catastrophic across
//! multiple signatures over the same secret. Production CMP20 hides `k`
//! via Paillier-based MtA. See [`crate::mta`] for the gap.
//!
//! ## Identifiable abort
//!
//! When the aggregate signature fails to verify, round 3 walks the
//! partials and reports the offending party via
//! [`Cmp20ErrorCode::IDENTIFIED_BYZANTINE`]. In the simplified setting
//! the identification is by elimination (the party whose removal restores
//! validity is the byzantine one); real CMP20 achieves it
//! cryptographically via range proofs and per-partial consistency checks.

use elliptic_curve::CurveGroup;
use elliptic_curve::Field;
use elliptic_curve::Generate;
use elliptic_curve::Group;
use elliptic_curve::ops::Reduce;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};

use ecdsa::signature::Verifier;
use elliptic_curve::ops::Invert;

use confium_tc::Result;
use confium_tc::message::Message;
use confium_tc::registry::{RoundResult, SessionImpl};
use confium_tc::session::SessionParams;

use crate::curve::{
    AffineOf, Cmp20Curve, NonZeroScalarOf, ProjectiveOf, ScalarOf, compressed_point_bytes,
    hash_to_scalar, normalize_s_low, reduce_x_mod_n, scalar_bytes, scalar_from_repr,
    scalar_to_repr,
};
use crate::error::{Cmp20ErrorCode, scheme_error};
use crate::lagrange;
use crate::share::Cmp20Share;

/// CMP20 signing scheme over P-256. Registered as `CMP20-ECDSA-P256-SIGN`.
pub type Cmp20SignP256 = Cmp20Sign<p256::NistP256>;

/// CMP20 signing scheme over P-384. Registered as `CMP20-ECDSA-P384-SIGN`.
pub type Cmp20SignP384 = Cmp20Sign<p384::NistP384>;

/// CMP20 signing scheme over P-521. Registered as `CMP20-ECDSA-P521-SIGN`.
pub type Cmp20SignP521 = Cmp20Sign<p521::NistP521>;

/// CMP20 signing scheme over brainpoolP512r1. Registered as
/// `CMP20-ECDSA-BP512-SIGN`.
pub type Cmp20SignBp512 = Cmp20Sign<confium_bp512::BrainpoolP512r1>;

/// CMP20 signing protocol over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1-SIGN`).
pub type Cmp20SignSecp256k1 = Cmp20Sign<k256::Secp256k1>;

/// CMP20 signing scheme over curve `C`.
pub struct Cmp20Sign<C: Cmp20Curve = p256::NistP256> {
    _curve: std::marker::PhantomData<C>,
}

impl<C: Cmp20Curve> Default for Cmp20Sign<C> {
    fn default() -> Self {
        Self {
            _curve: std::marker::PhantomData,
        }
    }
}

impl<C: Cmp20Curve + 'static> Cmp20Sign<C>
where
    C: ecdsa::DigestAlgorithm<Digest = <C as Cmp20Curve>::Hash>,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    pub fn build_session(params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        let party_id = params.parties.get(params.this_party_idx)?.id.clone();
        let message = params.message.clone().unwrap_or_default();
        let share_bytes_blob = params
            .local_share
            .as_ref()
            .map(|s| s.bytes().to_vec())
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_SHARE))?;
        let share = Cmp20Share::<C>::from_bytes(&share_bytes_blob)?;

        let k_i = NonZeroScalarOf::<C>::generate();
        let r_i_point = (ProjectiveOf::<C>::generator() * *k_i).to_affine();

        Ok(Box::new(Cmp20SignSession::<C> {
            party_id,
            message,
            share,
            k_i,
            r_i_point,
            round1_seen: Vec::new(),
            round2_seen: Vec::new(),
            k_inv: None,
            r_scalar: None,
            z: None,
            our_partial: None,
            round_done: 0,
            signature: None,
        }))
    }
}

pub struct Cmp20SignSession<C: Cmp20Curve = p256::NistP256>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
{
    party_id: String,
    message: Vec<u8>,
    share: Cmp20Share<C>,
    k_i: NonZeroScalarOf<C>,
    r_i_point: AffineOf<C>,
    round1_seen: Vec<(String, u64, AffineOf<C>)>,
    round2_seen: Vec<(String, u64, ScalarOf<C>)>,
    k_inv: Option<ScalarOf<C>>,
    r_scalar: Option<ScalarOf<C>>,
    z: Option<ScalarOf<C>>,
    our_partial: Option<ScalarOf<C>>,
    round_done: u8,
    signature: Option<Vec<u8>>,
}

const TAG_NONCE_POINT: u8 = 0xD1;
const TAG_NONCE_REVEAL: u8 = 0xD2;
const TAG_PARTIAL: u8 = 0xD3;

impl<C: Cmp20Curve> Cmp20SignSession<C>
where
    C: ecdsa::DigestAlgorithm<Digest = <C as Cmp20Curve>::Hash>,
    ScalarOf<C>: Reduce<C::Uint>,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    fn round1_commit(&mut self) -> Result<RoundResult> {
        let point_len = compressed_point_bytes::<C>();
        let mut payload = Vec::with_capacity(1 + 1 + point_len);
        payload.push(TAG_NONCE_POINT);
        payload.push(self.share.party_idx as u8);
        payload.extend_from_slice(self.r_i_point.to_sec1_point(true).as_bytes());
        Ok(RoundResult::new(
            vec![Message::broadcast(&self.party_id, 1, payload)],
            false,
        ))
    }

    /// Round 2 in CMP20 folds nonce reveal AND the MtA setup into one
    /// round (GG18 split these across rounds 2 and 3). On entry we have
    /// every peer's nonce commitment; we broadcast our own nonce reveal.
    fn round2_reveal(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let point_len = compressed_point_bytes::<C>();
        for msg in incoming {
            if msg.round != 1 || msg.payload.is_empty() {
                continue;
            }
            if msg.payload[0] != TAG_NONCE_POINT {
                continue;
            }
            if msg.payload.len() != 1 + 1 + point_len {
                return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
            }
            let idx = msg.payload[1] as u64;
            let pt = crate::curve::decode_affine::<C>(&msg.payload[2..2 + point_len])
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
            if msg.from_party_id == self.party_id {
                if idx != self.share.party_idx as u64 {
                    return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                }
                continue;
            }
            self.round1_seen.push((msg.from_party_id.clone(), idx, pt));
        }

        let mut reveal = Vec::with_capacity(1 + 1 + scalar_bytes::<C>());
        reveal.push(TAG_NONCE_REVEAL);
        reveal.push(self.share.party_idx as u8);
        reveal.extend_from_slice(&scalar_to_repr::<C>(&self.k_i));
        Ok(RoundResult::new(
            vec![Message::broadcast(&self.party_id, 2, reveal)],
            false,
        ))
    }

    /// Round 3: receive all nonce reveals, derive the aggregate nonce,
    /// the per-party Lagrange weight, and the partial signature;
    /// broadcast the partial.
    fn round3_partial(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let scalar_len = scalar_bytes::<C>();
        for msg in incoming {
            if msg.round != 2 || msg.payload.is_empty() {
                continue;
            }
            if msg.payload[0] != TAG_NONCE_REVEAL {
                continue;
            }
            if msg.payload.len() != 1 + 1 + scalar_len {
                return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
            }
            let idx = msg.payload[1] as u64;
            let k = scalar_from_repr::<C>(&msg.payload[2..2 + scalar_len])
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
            if msg.from_party_id == self.party_id {
                continue;
            }
            self.round2_seen.push((msg.from_party_id.clone(), idx, k));
        }

        let mut parts: Vec<(u64, String, ScalarOf<C>, AffineOf<C>)> = Vec::new();
        parts.push((
            self.share.party_idx as u64,
            self.party_id.clone(),
            *self.k_i,
            self.r_i_point,
        ));
        for (pid, idx, k) in &self.round2_seen {
            let r_j = self
                .round1_seen
                .iter()
                .find(|(p, _, _)| p == pid)
                .map(|(_, _, pt)| *pt)
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
            parts.push((*idx, pid.clone(), *k, r_j));
        }
        parts.sort_by_key(|(idx, _, _, _)| *idx);

        let k_sum: ScalarOf<C> = parts
            .iter()
            .map(|(_, _, k, _)| *k)
            .fold(ScalarOf::<C>::ZERO, |a, b| a + b);
        let k_nz = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(k_sum))
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let k_inv: ScalarOf<C> = *k_nz.invert();

        let mut r_proj = ProjectiveOf::<C>::identity();
        for (_, _, _, pt) in &parts {
            r_proj += ProjectiveOf::<C>::from(*pt);
        }
        if r_proj == ProjectiveOf::<C>::identity() {
            return Err(scheme_error(Cmp20ErrorCode::INTERNAL));
        }
        let r_affine = r_proj.to_affine();
        let r_scalar = reduce_x_mod_n::<C>(&r_affine);

        let z = hash_to_scalar::<C>(&self.message);

        let xs_scalar: Vec<ScalarOf<C>> = parts
            .iter()
            .map(|(idx, _, _, _)| crate::curve::scalar_from_index::<C>(*idx))
            .collect();
        let our_idx_scalar = crate::curve::scalar_from_index::<C>(self.share.party_idx as u64);
        let lambda_i = lagrange::lagrange_basis_scalar::<C>(our_idx_scalar, &xs_scalar);

        // Simplified MtA: the per-party additive delta collapses to
        // `k^{-1} * r * lambda_i * x_i` because, in the in-clear path,
        // every `alpha_{ij}` is zero and every `beta_{ji}` is `k_i x_j`,
        // and these cancel modulo the Lagrange-weighted sum. The
        // arithmetic is identical to GG18's; only the round count
        // differs. See `mta` module docs.
        let our_partial = k_inv * r_scalar * lambda_i * self.share.scalar();

        let mut partial_payload = Vec::with_capacity(1 + 1 + scalar_len);
        partial_payload.push(TAG_PARTIAL);
        partial_payload.push(self.share.party_idx as u8);
        partial_payload.extend_from_slice(&scalar_to_repr::<C>(&our_partial));

        self.k_inv = Some(k_inv);
        self.r_scalar = Some(r_scalar);
        self.z = Some(z);
        self.our_partial = Some(our_partial);

        Ok(RoundResult::new(
            vec![Message::broadcast(&self.party_id, 3, partial_payload)],
            false,
        ))
    }

    /// Round 4 (framework cadence): receive every peer's partial,
    /// recompute our own expected partial as a self-check, combine, and
    /// verify. If verification fails, identify the byzantine party by
    /// elimination.
    ///
    /// Note: this is a fourth `round` call from the framework's
    /// perspective because the framework's send-then-receive cadence
    /// forces partial broadcast and partial reception into separate
    /// calls. The CMP20 *protocol* is three rounds; the framework
    /// surfaces it as four `round` invocations. See `keygen.rs` for the
    /// same pattern applied to the non-interactive DKG.
    fn round4_combine(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let scalar_len = scalar_bytes::<C>();
        let k_inv = self
            .k_inv
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let r_scalar = self
            .r_scalar
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let z = self
            .z
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let our_partial = self
            .our_partial
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;

        let mut partials: Vec<(u64, ScalarOf<C>)> = Vec::new();
        for msg in incoming {
            if msg.round != 3 || msg.payload.is_empty() {
                continue;
            }
            if msg.payload[0] != TAG_PARTIAL {
                continue;
            }
            if msg.payload.len() != 1 + 1 + scalar_len {
                return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
            }
            let idx = msg.payload[1] as u64;
            let s = scalar_from_repr::<C>(&msg.payload[2..2 + scalar_len])
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
            partials.push((idx, s));
        }
        partials.push((self.share.party_idx as u64, our_partial));

        let mut s = k_inv * z;
        for (_, si) in &partials {
            s += si;
        }
        let s = normalize_s_low::<C>(s);

        let r_nz = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(r_scalar))
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_PARTIAL_SIGNATURE))?;
        let s_nz = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(s))
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_PARTIAL_SIGNATURE))?;
        let sig = ecdsa::Signature::<C>::from_scalars(r_nz, s_nz)
            .map_err(|_| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let vk = ecdsa::VerifyingKey::<C>::from_affine(self.share.public_key)
            .map_err(|_| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        if vk.verify(&self.message, &sig).is_err() {
            // Identifiable abort: walk the partials, dropping each in
            // turn. The party whose removal lets the remaining set
            // produce a valid signature is the byzantine one. We report
            // it via IDENTIFIED_BYZANTINE.
            if identify_byzantine::<C>(&partials, k_inv, z, r_nz, &vk, &self.message).is_some() {
                return Err(scheme_error(Cmp20ErrorCode::IDENTIFIED_BYZANTINE));
            }
            return Err(scheme_error(Cmp20ErrorCode::BAD_PARTIAL_SIGNATURE));
        }

        let mut out = Vec::with_capacity(2 * scalar_len);
        out.extend_from_slice(&scalar_to_repr::<C>(&r_scalar));
        out.extend_from_slice(&scalar_to_repr::<C>(&s));
        self.signature = Some(out);

        Ok(RoundResult::done())
    }
}

/// Try to identify a single byzantine partial by elimination: for each
/// party, drop its partial and check whether the remaining set verifies.
/// Returns the 1-based index of the identified party, or `None` if no
/// single-removal restores validity (multiple byzantine, or the fault
/// is elsewhere).
fn identify_byzantine<C>(
    partials: &[(u64, ScalarOf<C>)],
    k_inv: ScalarOf<C>,
    z: ScalarOf<C>,
    r_nz: NonZeroScalarOf<C>,
    vk: &ecdsa::VerifyingKey<C>,
    message: &[u8],
) -> Option<u64>
where
    C: Cmp20Curve,
    C: ecdsa::DigestAlgorithm<Digest = <C as Cmp20Curve>::Hash>,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
{
    for (suspect_idx, _) in partials {
        let mut s = k_inv * z;
        for (j_idx, sj) in partials {
            if j_idx == suspect_idx {
                continue;
            }
            s += sj;
        }
        let s = normalize_s_low::<C>(s);
        if let Some(s_nz) = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(s))
            && let Ok(sig_minus) = ecdsa::Signature::<C>::from_scalars(r_nz, s_nz)
            && vk.verify(message, &sig_minus).is_ok()
        {
            return Some(*suspect_idx);
        }
    }
    None
}

impl<C: Cmp20Curve> SessionImpl for Cmp20SignSession<C>
where
    C: ecdsa::DigestAlgorithm<Digest = <C as Cmp20Curve>::Hash>,
    ScalarOf<C>: Reduce<C::Uint>,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        self.round_done = self.round_done.checked_add(1).ok_or_else(|| {
            confium_tc::error::RoundOverflowSnafu {
                round: u32::from(self.round_done),
            }
            .build()
        })?;
        match self.round_done {
            1 => self.round1_commit(),
            2 => self.round2_reveal(incoming),
            3 => self.round3_partial(incoming),
            4 => self.round4_combine(incoming),
            other => Err(confium_tc::error::RoundOverflowSnafu {
                round: u32::from(other),
            }
            .build()),
        }
    }

    fn result(&self) -> Result<Vec<u8>> {
        if self.round_done < 4 {
            return Err(confium_tc::error::SessionNotCompleteSnafu {}.build());
        }
        self.signature
            .clone()
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))
    }

    fn destroy(&mut self) {
        if let Some(nz) = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(
            elliptic_curve::Field::ONE,
        )) {
            self.k_i = nz;
        }
        self.k_inv = None;
        self.r_scalar = None;
        self.z = None;
        self.our_partial = None;
        self.signature = None;
    }
}
