//! Full-MPC ML-DSA key derivation (`t = A·s1 + s2`) in the MPC layer (#663).
//!
//! In a dealer-less / full-MPC DKG the public key must be derived without
//! revealing the individual `t_i = A·s1_i + s2_i` images: the parties hold
//! additive shares of `s1` and `s2` and evaluate `t = A·s1 + s2` inside the
//! authenticated arithmetic layer ([`crate::mpc::arith`]), convert to
//! bit-sliced Boolean shares ([`a2b_polys_auth`]), run the FIPS 204
//! `Power2Round` circuit, open **only** `t1` (the public-key half), and keep
//! additive shares of `t0` via the authenticated B2A conversion. This module
//! implements that derivation and its power-of-two Decompose circuit.

use confium_tc::boolean_mpc::spdz::SpdzContext;
use confium_tc::boolean_mpc::zq_spdz::ZqContext;
use ml_dsa::MlDsaParams;

use crate::error::{Error, Result};
use crate::mpc::arith::{a2b_polys_auth, authenticate_key_polyvec, b2a_polys_auth};
use crate::mpc::backend::BooleanBackend;
use crate::mpc::circuit::{
    Q_BITS, SlicedBits, const_sliced, mpc_add, mpc_add_const, mpc_lt, mpc_mux, not, zero_sliced,
};
use crate::mpc::decompose::open_polys;
use crate::mpc::signer::MpcKeyShare;
use crate::params::Params;
use crate::poly::{Poly, Q};
use crate::sampling::expand_a;
use crate::talus::mul_matrix_vec;

/// Bit width of the `Power2Round` low part (`2^d`, FIPS 204 `d = 13`).
const POWER2ROUND_D: usize = 13;
/// Bit width of `t1` (`(q − 1) >> 13 = 1023 < 2^10`).
const POWER2ROUND_T1_BITS: usize = 10;

/// `(t1, r0)` bit-sliced output of the `Power2Round` circuit.
type Power2RoundBits<W> = (SlicedBits<W>, SlicedBits<W>);

/// Result of the full-MPC `t = A·s1 + s2` key derivation.
#[derive(Clone)]
pub struct FullMpcKeyDerivation {
    /// Public `t1 = Power2Round(t).1` (`k` polynomials, 10-bit coefficients).
    pub t1: Vec<Poly>,
    /// Per-party additive shares of `t0 = LowBits(t)` (the `val` shares of
    /// the authenticated `Z_q` sharing).
    pub t0_shares: Vec<Vec<Poly>>,
    /// Number of authenticated daBits consumed.
    pub dabits: usize,
}

/// Bit-sliced FIPS 204 `Power2Round` on 64 shared 23-bit lanes:
/// `t = 2^13·t1 + t0` with `t0` in `(−2^12, 2^12]` (field representation) and
/// `t1 ∈ [0, 1023]`.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on a wrong operand width or propagates
/// backend gate errors.
pub(crate) fn power2round_64_auth<B: BooleanBackend>(
    t: &SlicedBits<B::Word>,
    be: &mut B,
) -> Result<Power2RoundBits<B::Word>> {
    if t.len() != Q_BITS {
        return Err(Error::MalformedShare("power2round operand must be 23 bits"));
    }
    let n = be.party_count();
    // r0' = low 13 bits of t; t_hi = high 10 bits.
    let r0_low: SlicedBits<B::Word> = t[..POWER2ROUND_D].to_vec();
    let t_hi: SlicedBits<B::Word> = t[POWER2ROUND_D..POWER2ROUND_D + POWER2ROUND_T1_BITS].to_vec();
    // cond = r0' >= 2^12 + 1 (centered r0 becomes negative: r0' − 2^13).
    let bound = const_sliced::<B>(4097, POWER2ROUND_D, be);
    let lt = mpc_lt(&r0_low, &bound, be)?;
    let cond = not(&lt, be);
    // r0_pos = r0' widened to 23 bits.
    let mut r0_pos: SlicedBits<B::Word> = zero_sliced(Q_BITS, n);
    for (i, plane) in r0_low.iter().enumerate() {
        r0_pos[i] = plane.clone();
    }
    // r0_neg = r0' + (q − 2^13) (no 23-bit overflow: r0' <= 8191, sum < q).
    let r0_neg_full = mpc_add_const(&r0_pos, u64::from(Q) - (1u64 << POWER2ROUND_D), be)?;
    let r0_neg: SlicedBits<B::Word> = r0_neg_full[..Q_BITS].to_vec();
    let r0 = mpc_mux(&cond, &r0_neg, &r0_pos, be)?;
    // t1 = t_hi + cond (10 bits, no overflow: t_hi = 1023 implies cond = 0).
    let mut cond_bits: SlicedBits<B::Word> = zero_sliced(POWER2ROUND_T1_BITS, n);
    cond_bits[0] = cond;
    let t1_sum = mpc_add(&t_hi, &cond_bits, be)?;
    let t1: SlicedBits<B::Word> = t1_sum[..POWER2ROUND_T1_BITS].to_vec();
    Ok((t1, r0))
}

/// Evaluate `t = A·s1 + s2` from the participants' additive shares of `s1`
/// and `s2` inside the full-MPC pipeline: the linear map runs on authenticated
/// `Z_q` shares, `t1 = Power2Round(t).1` is the only value opened (Boolean
/// SPDZ opening with MAC check), and additive shares of `t0` are returned
/// (authenticated over `Z_q` via the daBit B2A conversion).
///
/// # Errors
///
/// Propagates share-validation, backend and MAC-check errors.
pub fn derive_t_from_s1_s2<P: MlDsaParams>(keys: &[MpcKeyShare]) -> Result<FullMpcKeyDerivation> {
    let params = Params::of::<P>();
    let first = keys
        .first()
        .ok_or(Error::RosterConfig("at least one participant is required"))?;
    for k in keys {
        if k.params() != params {
            return Err(Error::ShareParameterMismatch {
                found: k.params().tag,
                expected: params.tag,
            });
        }
        if k.public_key() != first.public_key() {
            return Err(Error::MalformedShare(
                "participants hold different public keys",
            ));
        }
    }
    for (i, a) in keys.iter().enumerate() {
        for b in keys.iter().skip(i + 1) {
            if a.party_index() == b.party_index() {
                return Err(Error::MalformedMessage("duplicate party index"));
            }
        }
    }

    let n = keys.len();
    let a_hat = expand_a(&first.public_key()[..32], params.k, params.l);
    let mut pool = SpdzContext::generate(n, 0)?;
    let mut zq = ZqContext::generate(n, Q)?;
    let mut dabits = 0usize;

    let s1_slices: Vec<&[Poly]> = keys.iter().map(|k| k.s1_additive()).collect();
    let s2_slices: Vec<&[Poly]> = keys.iter().map(|k| k.s2_additive()).collect();
    let s1_auth = authenticate_key_polyvec(&zq, &s1_slices)?;
    let s2_auth = authenticate_key_polyvec(&zq, &s2_slices)?;
    let t_auth = s1_auth
        .map_polyvec(|polys| mul_matrix_vec(&a_hat, polys))
        .add(&s2_auth);

    let t_chunks = a2b_polys_auth(&t_auth, &mut pool, &mut zq, &mut dabits)?;
    let mut t1_chunks = Vec::with_capacity(t_chunks.len());
    let mut r0_chunks = Vec::with_capacity(t_chunks.len());
    for chunk in &t_chunks {
        let (t1_chunk, r0_chunk) = power2round_64_auth(chunk, &mut pool)?;
        t1_chunks.push(t1_chunk);
        r0_chunks.push(r0_chunk);
    }
    let t1 = open_polys(&t1_chunks, POWER2ROUND_T1_BITS, params.k, &mut pool);
    pool.verify_opens()?;
    let t0_auth = b2a_polys_auth(&r0_chunks, params.k, &mut pool, &mut zq, &mut dabits)?;

    Ok(FullMpcKeyDerivation {
        t1,
        t0_shares: t0_auth.val,
        dabits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;
    use crate::poly::{N, add};
    use ml_dsa::MlDsa44;

    fn expanded(seed: u8) -> Vec<u8> {
        let ssk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
        #[allow(deprecated)]
        ssk.expanded_key().to_expanded().to_vec()
    }

    #[test]
    fn full_mpc_key_derivation_matches_dealer_t1_and_t0() {
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(9), 2, 3).expect("dealer");
        let blobs: Vec<&[u8]> = out.shares[..2].iter().map(Vec::as_slice).collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");
        let params = Params::of::<MlDsa44>();

        let derived = derive_t_from_s1_s2::<MlDsa44>(&keys).expect("derive");
        // The only opened value is t1, and it equals the public key's t1.
        let want_t1 = crate::encode::encode_t1(&params, &derived.t1);
        assert_eq!(want_t1.as_slice(), &out.public_key[32..]);

        // The derived t0 additive shares reconstruct to the dealer's t0.
        let mut got = vec![[0u32; N]; params.k];
        for party_shares in &derived.t0_shares {
            for (poly_idx, poly) in party_shares.iter().enumerate() {
                for (dst, &v) in got[poly_idx].iter_mut().zip(poly.iter()) {
                    *dst = add(*dst, v);
                }
            }
        }
        let mut want = vec![[0u32; N]; params.k];
        for k in &keys {
            for (poly_idx, poly) in k.t0_additive().iter().enumerate() {
                for (dst, &v) in want[poly_idx].iter_mut().zip(poly.iter()) {
                    *dst = add(*dst, v);
                }
            }
        }
        assert_eq!(
            got, want,
            "derived t0 shares must reconstruct to the dealer t0"
        );
    }
}
