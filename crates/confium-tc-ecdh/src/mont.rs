//! Montgomery family (X25519 / X448): RFC 7748 scalar arithmetic,
//! clamping, the hash-based coefficient commitments, and the
//! scalar-combining threshold agreement.
//!
//! # Combiner choice (X25519 / X448)
//!
//! The Montgomery u-coordinate world has no point addition — u(P ⊕ Q)
//! is not computable from u(P) and u(Q) alone — so a threshold
//! agreement cannot combine *partial u-values* the way the P-curves
//! can. Instead the combiner combines the **scalars** first
//! (`Σ λᵢ·xᵢ = x` in the scalar field — Lagrange interpolation is
//! linear) and then performs exactly **one** unclamped ladder
//! `u([x]·Y)`, which is byte-identical to the single-holder one-shot
//! `X25519(x, u)`:
//!
//! - a standard X25519/X448 private key `c` is clamped (c ≡ 0 mod 8,
//!   resp. mod 4), so `[c]·P` has no order-8 (resp. order-4) torsion
//!   component and depends only on `c mod ℓ`;
//! - the dealer therefore shares `c̄ = c mod ℓ`, any `T` shares
//!   reconstruct exactly `c̄`, and `u([c̄]·Y) = u([c]·Y)` for every
//!   prime-order peer point `Y` (which every standard peer public key
//!   is, being `[clamp(y)]·B`).
//!
//! The finishing ladder is the RFC 7748 algorithm *with* its final
//! conditional swap, implemented directly for X448 (and dalek's
//! arbitrary-scalar `Mul` for X25519), because the reconstructed `c̄`
//! is generally NOT clamped — the one-shot libraries omit the final
//! swap, which is only sound for the clamped scalars their API is
//! built around. This is T-of-N **control** — the combiner transiently
//! holds the reconstructed scalar, like the ML-KEM controlled
//! decapsulation — not T-of-N computation; that is impossible over
//! u-only arithmetic and is the price of byte-identical standard
//! outputs.

use zeroize::Zeroize;

use crate::error::{Error, Result};
#[cfg(any(feature = "x25519", feature = "x448"))]
use crate::field::lagrange_coefficient;
use crate::field::{FieldScalar, Poly};

/// Montgomery family surface implemented by X25519 and X448.
pub(crate) trait MontFamily: 'static + Copy {
    /// Share-blob curve tag.
    const TAG: u8;
    /// Scalar field type.
    type S: FieldScalar;
    /// RFC 7748 clamp, in place, on the canonical-length key.
    fn clamp(key: &mut [u8]);
    /// Standard one-shot DH of an already-clamped key with a peer
    /// u-coordinate.
    fn dh_one_shot(key: &[u8], peer: &[u8]) -> Result<Vec<u8>>;
    /// Threshold combination: Lagrange-reconstruct the scalar from the
    /// participating canonical share columns and finish with the
    /// family's (group-correct) ladder at the peer point. The family
    /// owns its combiner choice; see the module docs.
    fn combine(indices: &[u32], share_fields: &[Vec<u8>], peer: &[u8]) -> Result<Vec<u8>>;
    /// Validate a peer u-coordinate: correct length and not low-order.
    fn check_peer(peer: &[u8]) -> Result<()>;
    /// Hash-based commitment to one polynomial coefficient (64 bytes):
    /// SHA-512 for X25519, SHAKE256 for X448.
    fn coeff_commitment(parts: &[&[u8]]) -> [u8; 64];
    /// Family binding digest (32 bytes): truncated SHA-512 for X25519,
    /// SHAKE256 for X448.
    fn bind_digest(parts: &[&[u8]]) -> [u8; 32];
    /// Family digest for the commitment list (32 bytes).
    fn list_digest(parts: &[&[u8]]) -> [u8; 32];
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

/// X25519 family.
#[cfg(feature = "x25519")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct X25519Family;

#[cfg(feature = "x25519")]
impl MontFamily for X25519Family {
    const TAG: u8 = 1;
    type S = curve25519_dalek::scalar::Scalar;

    fn clamp(key: &mut [u8]) {
        // RFC 7748 §5 X25519 clamping.
        key[0] &= 248;
        key[31] &= 127;
        key[31] |= 64;
    }

    fn dh_one_shot(key: &[u8], peer: &[u8]) -> Result<Vec<u8>> {
        let key: [u8; 32] = key.try_into().map_err(|_| Error::InvalidKeyLength {
            expected: 32,
            found: key.len(),
        })?;
        let peer: [u8; 32] = peer.try_into().map_err(|_| {
            Error::InvalidPeerPoint("X25519 peer u-coordinate must be exactly 32 bytes")
        })?;
        Ok(x25519_dalek::x25519(key, peer).to_vec())
    }

    fn combine(indices: &[u32], share_fields: &[Vec<u8>], peer: &[u8]) -> Result<Vec<u8>> {
        // Scalar combining (T-of-N control): dalek's variable-base
        // ladder is correct for arbitrary scalars (it applies the RFC
        // 7748 final conditional swap), so reconstructing the canonical
        // scalar c̄ and laddering once reproduces the one-shot output.
        let peer: [u8; 32] = peer.try_into().map_err(|_| {
            Error::InvalidPeerPoint("X25519 peer u-coordinate must be exactly 32 bytes")
        })?;
        let mut acc = <Self::S as FieldScalar>::zero();
        for (&i, field) in indices.iter().zip(share_fields) {
            let scalar = <Self::S as FieldScalar>::from_canonical(field)
                .ok_or(Error::Internal("combiner share not canonical"))?;
            let lam = lagrange_coefficient::<Self::S>(i, indices)
                .ok_or(Error::Internal("Lagrange denominator zero"))?;
            acc = acc.add(lam.mul(scalar));
        }
        let scalar_bytes = acc.to_bytes();
        let scalar = Option::<curve25519_dalek::scalar::Scalar>::from(
            curve25519_dalek::scalar::Scalar::from_canonical_bytes(
                <[u8; 32]>::try_from(&scalar_bytes[..])
                    .map_err(|_| Error::Internal("reconstructed scalar has the wrong length"))?,
            ),
        )
        .ok_or(Error::Internal("reconstructed scalar is not canonical"))?;
        let out = curve25519_dalek::montgomery::MontgomeryPoint(peer) * scalar;
        Ok(out.to_bytes().to_vec())
    }

    fn check_peer(peer: &[u8]) -> Result<()> {
        use curve25519_dalek::traits::Identity as _;
        if peer.len() != 32 {
            return Err(Error::InvalidPeerPoint(
                "X25519 peer u-coordinate must be exactly 32 bytes",
            ));
        }
        let point = curve25519_dalek::montgomery::MontgomeryPoint(
            <[u8; 32]>::try_from(peer).expect("length checked"),
        );
        // Reject the degenerate u-coordinates the Edwards recovery
        // cannot lift (u = 0, ±1 — order ≤ 4) ...
        let edwards = point.to_edwards(0).ok_or(Error::InvalidPeerPoint(
            "X25519 peer point is degenerate (u = 0 or ±1)",
        ))?;
        // ... and the remaining low-order points (order 8): [8]·P must
        // not be the identity for a contributory peer.
        let eight = curve25519_dalek::scalar::Scalar::from(8u32);
        if edwards * eight == curve25519_dalek::edwards::EdwardsPoint::identity() {
            return Err(Error::InvalidPeerPoint("X25519 peer point is low-order"));
        }
        Ok(())
    }

    fn coeff_commitment(parts: &[&[u8]]) -> [u8; 64] {
        crate::hash::sha512_64(parts)
    }

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }
}

// ---------------------------------------------------------------------------
// X448
// ---------------------------------------------------------------------------

/// X448 family.
#[cfg(feature = "x448")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct X448Family;

#[cfg(feature = "x448")]
impl MontFamily for X448Family {
    const TAG: u8 = 2;
    type S = crate::field::L448Scalar;

    fn clamp(key: &mut [u8]) {
        // RFC 7748 §5 X448 clamping.
        key[0] &= 252;
        key[55] |= 128;
    }

    fn dh_one_shot(key: &[u8], peer: &[u8]) -> Result<Vec<u8>> {
        let key: [u8; 56] = key.try_into().map_err(|_| Error::InvalidKeyLength {
            expected: 56,
            found: key.len(),
        })?;
        let peer: [u8; 56] = peer.try_into().map_err(|_| {
            Error::InvalidPeerPoint("X448 peer u-coordinate must be exactly 56 bytes")
        })?;
        // The x448 crate's one-shot rejects low-order peers (None).
        x448::x448(key, peer)
            .ok_or(Error::InvalidPeerPoint("X448 peer point is low-order"))
            .map(|v| v.to_vec())
    }

    fn combine(indices: &[u32], share_fields: &[Vec<u8>], peer: &[u8]) -> Result<Vec<u8>> {
        // Scalar combining (T-of-N control): reconstruct the canonical
        // residue c̄ = c mod l and finish with the RFC 7748 ladder. The
        // crate's ladder applies the RFC final conditional swap, so it
        // is correct for the arbitrary (generally unclamped) scalar c̄
        // — which the ed448-goldilocks / x448-crate ladders are not
        // (they omit the final swap, sound only for the clamped scalars
        // the one-shot API is built around). For prime-order peer
        // points, u([c̄]·Y) = u([c]·Y) holds because the dealt key is
        // clamped.
        let peer: [u8; 56] = peer.try_into().map_err(|_| {
            Error::InvalidPeerPoint("X448 peer u-coordinate must be exactly 56 bytes")
        })?;
        let mut acc = <Self::S as FieldScalar>::zero();
        for (&i, field) in indices.iter().zip(share_fields) {
            let scalar = <Self::S as FieldScalar>::from_canonical(field)
                .ok_or(Error::Internal("combiner share not canonical"))?;
            let lam = lagrange_coefficient::<Self::S>(i, indices)
                .ok_or(Error::Internal("Lagrange denominator zero"))?;
            acc = acc.add(lam.mul(scalar));
        }
        let scalar_bytes = acc.to_bytes();
        let k = num_bigint::BigUint::from_bytes_le(&scalar_bytes);
        Ok(rfc7748_x448_ladder(&k, &peer).to_vec())
    }

    fn check_peer(peer: &[u8]) -> Result<()> {
        if peer.len() != 56 {
            return Err(Error::InvalidPeerPoint(
                "X448 peer u-coordinate must be exactly 56 bytes",
            ));
        }
        // A peer point is low-order iff [4]·P is the identity, whose
        // x-only encoding is all zeros. Drive the RFC ladder with k = 4.
        let peer_arr: [u8; 56] = peer.try_into().expect("length checked");
        let four = num_bigint::BigUint::from(4u8);
        if rfc7748_x448_ladder(&four, &peer_arr) == [0u8; 56] {
            return Err(Error::InvalidPeerPoint("X448 peer point is low-order"));
        }
        Ok(())
    }

    fn coeff_commitment(parts: &[&[u8]]) -> [u8; 64] {
        crate::hash::shake256_64(parts)
    }

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::shake256_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::shake256_32(parts)
    }
}

// ---------------------------------------------------------------------------
// Family-generic dealer + combiner
// ---------------------------------------------------------------------------

/// Domain-separation prefix for Montgomery coefficient commitments.
pub(crate) const MONT_DOMAIN_COEFF: &[u8] = b"confium-tc-ecdh/mont-coeff/v1";
/// Domain-separation prefix for Montgomery party binding digests.
pub(crate) const MONT_DOMAIN_BIND: &[u8] = b"confium-tc-ecdh/mont-bind/v1";
/// Domain-separation prefix for the commitment-list digest.
pub(crate) const MONT_DOMAIN_LIST: &[u8] = b"confium-tc-ecdh/mont-list/v1";

/// Deal an existing (already clamped by [`MontFamily::clamp`]) key.
pub(crate) fn mont_deal<M: MontFamily>(
    clamped_key: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<super::dealer::DealerOutput> {
    let secret_scalar = <M::S as FieldScalar>::from_bytes_mod(clamped_key);
    let public_key = M::dh_one_shot(clamped_key, &mont_base_point::<M>())?;

    let poly = Poly::<M::S>::new_random(secret_scalar, threshold)?;
    // Coefficient commitments bind every coefficient to the ceremony
    // context. (Hash-based: they cannot verify a share's polynomial
    // membership the way Feldman points can — that property is
    // documented for the Montgomery family.)
    let tag_bytes = [M::TAG];
    let t_bytes = threshold.to_be_bytes();
    let n_bytes = party_count.to_be_bytes();
    let public_ref = public_key.as_slice();
    let commitments: Vec<[u8; 64]> = (0..threshold as usize)
        .map(|j| {
            let mut coeff_bytes = poly
                .coefficient(j)
                .map(|c| c.clone().to_bytes())
                .ok_or(Error::Internal("coefficient index"))?;
            let j_bytes = (j as u64).to_be_bytes();
            let parts: [&[u8]; 7] = [
                MONT_DOMAIN_COEFF,
                &tag_bytes,
                &t_bytes,
                &n_bytes,
                &j_bytes,
                public_ref,
                &coeff_bytes,
            ];
            let commit = M::coeff_commitment(&parts);
            coeff_bytes.zeroize();
            Ok(commit)
        })
        .collect::<Result<Vec<[u8; 64]>>>()?;

    // One scalar share per party, x-coordinate = 1-based index. The
    // index is encoded as BE u16 in every digest, matching
    // `ParsedShare::party_index`.
    let mut blobs = Vec::with_capacity(party_count as usize);
    for i in 1..=party_count {
        let share = poly.evaluate(i);
        let share_bytes = share.to_bytes();
        let i_bytes = u16::try_from(i).expect("party count bounded").to_be_bytes();
        let bind = M::bind_digest(&[
            MONT_DOMAIN_BIND,
            &tag_bytes,
            &t_bytes,
            &n_bytes,
            &i_bytes,
            public_ref,
            &share_bytes,
        ]);
        let blob = super::dealer::mont_blob::<M>(
            threshold,
            party_count,
            i,
            &public_key,
            &commitments,
            bind,
            &share_bytes,
        );
        blobs.push(blob);
    }

    let list_digest = mont_list_digest::<M>(threshold, party_count, &public_key, &commitments);

    poly.zeroize();
    Ok(super::dealer::DealerOutput {
        public_key,
        shares: blobs,
        commitments: commitments.iter().map(|c| c.to_vec()).collect(),
        commitment_digest: list_digest,
    })
}

/// Commitment-list digest: ties every blob's commitment list together.
pub(crate) fn mont_list_digest<M: MontFamily>(
    threshold: u32,
    party_count: u32,
    public_key: &[u8],
    commitments: &[[u8; 64]],
) -> [u8; 32] {
    let tag_bytes = [M::TAG];
    let t_bytes = threshold.to_be_bytes();
    let n_bytes = party_count.to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![MONT_DOMAIN_LIST, &tag_bytes, &t_bytes, &n_bytes, public_key];
    for commit in commitments {
        parts.push(&commit[..]);
    }
    M::list_digest(&parts)
}

/// The RFC 7748 base point u-coordinate for the family.
pub(crate) fn mont_base_point<M: MontFamily>() -> Vec<u8> {
    match M::TAG {
        #[cfg(feature = "x25519")]
        1 => x25519_dalek::X25519_BASEPOINT_BYTES.to_vec(),
        #[cfg(feature = "x448")]
        2 => x448::X448_BASEPOINT_BYTES.to_vec(),
        _ => unreachable!("MontFamily implemented only for X25519/X448"),
    }
}

/// Validate a parsed Montgomery share's binding digest (the tamper
/// check) and its cross-blob context fields.
pub(crate) fn mont_verify_share<M: MontFamily>(share: &super::dealer::ParsedShare) -> Result<()> {
    let tag_bytes = [M::TAG];
    let t_bytes = share.threshold.to_be_bytes();
    let n_bytes = share.party_count.to_be_bytes();
    let i_bytes = share.party_index.to_be_bytes();
    let bind = M::bind_digest(&[
        MONT_DOMAIN_BIND,
        &tag_bytes,
        &t_bytes,
        &n_bytes,
        &i_bytes,
        &share.public_key,
        &share.share_bytes,
    ]);
    if bind != share.binding {
        return Err(Error::ShareBindingMismatch);
    }
    Ok(())
}

/// Montgomery threshold combination: delegates to the family's
/// combiner (scalar reconstruction + unclamped ladder for X25519;
/// full-key reassembly + standard one-shot for X448).
pub(crate) fn mont_combine<M: MontFamily>(
    indices: &[u32],
    share_fields: &[Vec<u8>],
    peer: &[u8],
) -> Result<Vec<u8>> {
    M::combine(indices, share_fields, peer)
}

/// The RFC 7748 X448 ladder over GF(p), p = 2^448 − 2^224 − 1, in the
/// branch form (equivalent to the RFC's conditional-swap form, without
/// its erratum-prone swap bookkeeping). Correct for arbitrary integers
/// `k`; returns the little-endian u-coordinate (all zeros when the
/// result is the identity). Used for the threshold combination and the
/// low-order peer check.
#[cfg(feature = "x448")]
fn rfc7748_x448_ladder(k: &num_bigint::BigUint, peer_u: &[u8; 56]) -> [u8; 56] {
    use num_bigint::BigUint;
    const A24: u64 = 39081; // (156326 - 2) / 4, per RFC 7748 §4
    let one = BigUint::from(1u8);
    let p = (one.clone() << 448u32) - (one.clone() << 224u32) - BigUint::from(1u8);
    let x1 = BigUint::from_bytes_le(peer_u) % &p;

    // (x2 : z2) starts at the identity, (x3 : z3) at the peer point.
    let mut x2 = one.clone();
    let mut z2 = BigUint::ZERO;
    let mut x3 = x1.clone();
    let mut z3 = one.clone();

    // Per-bit step: bit 0 doubles (x2, z2) and adds (x3, z3) = x2 + x3;
    // bit 1 mirrors the roles.
    let add = |x2: &BigUint, z2: &BigUint, x3: &BigUint, z3: &BigUint| -> (BigUint, BigUint) {
        let a = (x2 + z2) % &p;
        let b = (x2 + &p - z2) % &p;
        let c = (x3 + z3) % &p;
        let d = (x3 + &p - z3) % &p;
        let da = (&d * &a) % &p;
        let cb = (&c * &b) % &p;
        let x = (&da + &cb) * (&da + &cb) % &p;
        let dacb = (&da + &p - &cb) % &p;
        let z = (&x1 * &dacb % &p) * &dacb % &p;
        (x, z)
    };
    let double = |x2: &BigUint, z2: &BigUint| -> (BigUint, BigUint) {
        let a = (x2 + z2) % &p;
        let aa = (&a * &a) % &p;
        let b = (x2 + &p - z2) % &p;
        let bb = (&b * &b) % &p;
        let e = (&aa + &p - &bb) % &p;
        let x = (&aa * &bb) % &p;
        let z = (&e * (&aa + (BigUint::from(A24) * &e % &p)) % &p) % &p;
        (x, z)
    };

    for t in (0..448u32).rev() {
        let bit = (k >> t) & &one == one;
        if bit {
            let (nx2, nz2) = add(&x2, &z2, &x3, &z3);
            let (nx3, nz3) = double(&x3, &z3);
            x2 = nx2;
            z2 = nz2;
            x3 = nx3;
            z3 = nz3;
        } else {
            let (nx3, nz3) = add(&x2, &z2, &x3, &z3);
            let (nx2, nz2) = double(&x2, &z2);
            x2 = nx2;
            z2 = nz2;
            x3 = nx3;
            z3 = nz3;
        }
    }
    // u = x2 / z2; z2 = 0 encodes the identity (u = 0 in x-only form).
    let out = (&x2 * z2.modpow(&(&p - BigUint::from(2u8)), &p)) % &p;
    let mut out_bytes = out.to_bytes_le();
    out_bytes.resize(56, 0);
    out_bytes.try_into().expect("56-byte output")
}

#[cfg(all(test, feature = "x448"))]
mod x448_tests {
    use super::{MontFamily as _, X448Family, rfc7748_x448_ladder};

    /// RFC 7748 §5.2 X448 test vector 1.
    #[test]
    fn rfc7748_x448_vector_1() {
        let k = hex::decode(
            "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121\
             700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
        )
        .expect("hex");
        let u = hex::decode(
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9\
             814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
        )
        .expect("hex");
        let want = hex::decode(
            "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f\
             e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f",
        )
        .expect("hex");
        // The X448 function clamps its scalar (RFC 7748 §4/§5); the
        // test vectors are computed with the clamped scalar.
        let mut k_arr = [0u8; 56];
        k_arr.copy_from_slice(&k);
        X448Family::clamp(&mut k_arr);
        let mut u_arr = [0u8; 56];
        u_arr.copy_from_slice(&u);
        let got = rfc7748_x448_ladder(&num_bigint::BigUint::from_bytes_le(&k_arr), &u_arr);
        assert_eq!(got.to_vec(), want, "RFC 7748 §5.2 X448 vector 1");
    }

    /// RFC 7748 §5.2 X448 test vector 2.
    #[test]
    fn rfc7748_x448_vector_2() {
        let k = hex::decode(
            "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5\
             38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
        )
        .expect("hex");
        let u = hex::decode(
            "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b\
             165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
        )
        .expect("hex");
        let want = hex::decode(
            "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7\
             ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d",
        )
        .expect("hex");
        let mut k_arr = [0u8; 56];
        k_arr.copy_from_slice(&k);
        X448Family::clamp(&mut k_arr);
        let mut u_arr = [0u8; 56];
        u_arr.copy_from_slice(&u);
        let got = rfc7748_x448_ladder(&num_bigint::BigUint::from_bytes_le(&k_arr), &u_arr);
        assert_eq!(got.to_vec(), want, "RFC 7748 §5.2 X448 vector 2");
    }
}
