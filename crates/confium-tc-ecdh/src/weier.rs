//! NIST P-curve family (P-256 / P-384): SEC1 point handling, Feldman
//! point commitments, and the in-group threshold combination.
//!
//! # Combiner choice (P-256 / P-384)
//!
//! Prime-order Weierstrass groups have real point addition, so the
//! threshold agreement combines **partials in the group**: party `i`
//! publishes only `Xᵢ = [xᵢ]·Y` (its scalar share times the peer's
//! public point), and the combiner computes
//!
//! ```text
//!   Σᵢ [λᵢ]·Xᵢ  =  [Σᵢ λᵢ·xᵢ]·Y  =  [x]·Y
//! ```
//!
//! because scalar multiplication is linear. The scalar shares never
//! leave their parties and no party ever reconstructs the private key
//! — this is genuine T-of-N **computation**, strictly stronger than
//! the Montgomery scalar-combining model. The output is the
//! x-coordinate of `[x]·Y`, byte-identical to the single-holder
//! `p256`/`p384` ECDH shared secret.
//!
//! Share verification uses **Feldman commitments** `Cⱼ = [aⱼ]·G` (the
//! CMP20 VSS approach): party `i` checks `xᵢ·G == Σⱼ iʲ·Cⱼ` before
//! accepting its share, so a tampered share — or a dealer who dealt
//! points off the committed polynomial — is rejected at parse time.

use crate::error::{Error, Result};
use crate::field::{FieldScalar, Poly, lagrange_coefficient};
use elliptic_curve::array::typenum::Unsigned;
use elliptic_curve::point::AffineCoordinates;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{Curve, CurveArithmetic, CurveGroup as _, Group as _, PrimeField};

/// Curve type aliases mirroring `confium-tc-cmp20`'s curve module.
type ScalarOf<C> = <C as CurveArithmetic>::Scalar;
type AffineOf<C> = <C as CurveArithmetic>::AffinePoint;
type ProjectiveOf<C> = <C as CurveArithmetic>::ProjectivePoint;

/// P-curve family surface implemented by P-256 and P-384.
pub(crate) trait WeierFamily: 'static + Copy {
    /// Share-blob curve tag.
    const TAG: u8;
    /// The elliptic-curve type.
    type C: Curve + CurveArithmetic;
    /// Scalar field type.
    type S: FieldScalar;
    /// Family binding digest (32 bytes): SHA-256 for P-256, truncated
    /// SHA-384 for P-384.
    fn bind_digest(parts: &[&[u8]]) -> [u8; 32];
    /// Family digest for the commitment list.
    fn list_digest(parts: &[&[u8]]) -> [u8; 32];
}

// ---------------------------------------------------------------------------
// Generic SEC1 helpers (explicit nested bounds, per cmp20's curve module).
// ---------------------------------------------------------------------------

/// Decode a peer SEC1 point (compressed or uncompressed), rejecting
/// malformed encodings and the point at infinity.
pub(crate) fn peer_affine<C>(bytes: &[u8]) -> Result<AffineOf<C>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C>,
{
    let sec1 = elliptic_curve::sec1::Sec1Point::<C>::from_bytes(bytes)
        .map_err(|_| Error::InvalidPeerPoint("SEC1 encoding is malformed"))?;
    let pt: AffineOf<C> = Option::from(<AffineOf<C> as FromSec1Point<C>>::from_sec1_point(&sec1))
        .ok_or(Error::InvalidPeerPoint(
        "SEC1 encoding is the point at infinity",
    ))?;
    Ok(pt)
}

/// Compressed-SEC1 encode an affine point.
pub(crate) fn compress_affine<C>(point: &AffineOf<C>) -> Result<Vec<u8>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
{
    Ok(point.to_sec1_point(true).as_bytes().to_vec())
}

/// Decode a compressed-SEC1 commitment/partial point.
pub(crate) fn decode_compressed<C>(bytes: &[u8]) -> Result<ProjectiveOf<C>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C>,
{
    let expected = 1 + <C::FieldBytesSize as Unsigned>::USIZE;
    if bytes.len() != expected {
        return Err(Error::MalformedShare("point entry has the wrong length"));
    }
    let affine = peer_affine::<C>(bytes)?;
    Ok(ProjectiveOf::<C>::from(affine))
}

/// The x-coordinate of an affine point, big-endian.
pub(crate) fn x_coordinate<C>(point: &AffineOf<C>) -> Vec<u8>
where
    C: Curve + CurveArithmetic,
{
    point.x().to_vec()
}

/// The field element for a small 1-based party index.
pub(crate) fn scalar_from_index<C>(index: u32) -> ScalarOf<C>
where
    C: Curve + CurveArithmetic,
{
    let mut repr = <ScalarOf<C> as PrimeField>::Repr::default();
    let bytes = index.to_be_bytes();
    let start = repr.len() - bytes.len();
    repr[start..].copy_from_slice(&bytes);
    Option::<ScalarOf<C>>::from(<ScalarOf<C> as PrimeField>::from_repr(repr))
        .expect("party index is a field element")
}

// ---------------------------------------------------------------------------
// P-256
// ---------------------------------------------------------------------------

/// P-256 family.
#[cfg(feature = "p256")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct P256Family;

#[cfg(feature = "p256")]
impl WeierFamily for P256Family {
    const TAG: u8 = 3;
    type C = p256::NistP256;
    type S = p256::Scalar;

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha256_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha256_32(parts)
    }
}

// ---------------------------------------------------------------------------
// P-384
// ---------------------------------------------------------------------------

/// P-384 family.
#[cfg(feature = "p384")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct P384Family;

#[cfg(feature = "p384")]
impl WeierFamily for P384Family {
    const TAG: u8 = 4;
    type C = p384::NistP384;
    type S = p384::Scalar;

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha384_truncated_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha384_truncated_32(parts)
    }
}

/// brainpoolP512r1 (RFC 5639) family: SHA-512 truncated to 32 bytes
/// for both binding and commitment-list digests.
#[cfg(feature = "bp512")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bp512Family;

#[cfg(feature = "bp512")]
impl WeierFamily for Bp512Family {
    const TAG: u8 = 5;
    type C = confium_bp512::BrainpoolP512r1;
    type S = confium_bp512::Scalar;

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }
}

// ---------------------------------------------------------------------------
// P-521
// ---------------------------------------------------------------------------

/// P-521 family: SHA-512 truncated to 32 bytes for both binding and
/// commitment-list digests.
#[cfg(feature = "p521")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct P521Family;

#[cfg(feature = "p521")]
impl WeierFamily for P521Family {
    const TAG: u8 = 6;
    type C = p521::NistP521;
    type S = p521::Scalar;

    fn bind_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }

    fn list_digest(parts: &[&[u8]]) -> [u8; 32] {
        crate::hash::sha512_truncated_32(parts)
    }
}

// ---------------------------------------------------------------------------
// Family-generic Feldman verification, partials, and combination
// ---------------------------------------------------------------------------

/// Domain-separation prefix for P-curve party binding digests.
pub(crate) const WEIER_DOMAIN_BIND: &[u8] = b"confium-tc-ecdh/weier-bind/v1";
/// Domain-separation prefix for the commitment-list digest.
pub(crate) const WEIER_DOMAIN_LIST: &[u8] = b"confium-tc-ecdh/weier-list/v1";

/// Feldman check for a parsed P-curve share:
/// `sᵢ·G == Σⱼ iʲ·Cⱼ` over the compressed commitment list carried in
/// the blob, plus the party binding digest.
pub(crate) fn weier_verify_share_for<C>(
    tag: u8,
    bind_digest: fn(&[&[u8]]) -> [u8; 32],
    share: &crate::dealer::ParsedShare,
) -> Result<()>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C>,
    ScalarOf<C>: FieldScalar,
{
    if share.commitments.len() != share.threshold as usize {
        return Err(Error::MalformedShare(
            "commitment count does not match the threshold",
        ));
    }
    // Re-verify the binding digest (transport tamper check).
    let tag_bytes = [tag];
    let t_bytes = share.threshold.to_be_bytes();
    let n_bytes = share.party_count.to_be_bytes();
    let i_bytes = share.party_index.to_be_bytes();
    let bind = bind_digest(&[
        WEIER_DOMAIN_BIND,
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

    // Feldman: xᵢ·G must equal Σⱼ iʲ·Cⱼ (Horner over the commitments).
    let scalar = <ScalarOf<C> as FieldScalar>::from_canonical(&share.share_bytes)
        .ok_or(Error::ShareFeldmanMismatch)?;
    let lhs = ProjectiveOf::<C>::generator() * scalar;

    let i_scalar = scalar_from_index::<C>(u32::from(share.party_index));
    let mut acc = ProjectiveOf::<C>::identity();
    let mut i_pow = <ScalarOf<C> as FieldScalar>::one();
    for commit in &share.commitments {
        let point = decode_compressed::<C>(commit)?;
        acc += point * i_pow;
        i_pow = i_pow.mul(i_scalar);
    }
    if acc != lhs {
        return Err(Error::ShareFeldmanMismatch);
    }
    Ok(())
}

/// Party partial: the compressed point `Xᵢ = [xᵢ]·Y`.
pub(crate) fn weier_partial_for<C>(share_bytes: &[u8], peer: &[u8]) -> Result<Vec<u8>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C> + ToSec1Point<C>,
    ScalarOf<C>: FieldScalar,
{
    let scalar = <ScalarOf<C> as FieldScalar>::from_canonical(share_bytes)
        .ok_or(Error::Internal("partial share not canonical"))?;
    let peer_affine_point = peer_affine::<C>(peer)?;
    let peer_point = ProjectiveOf::<C>::from(peer_affine_point);
    let partial = peer_point * scalar;
    let affine = partial.to_affine();
    compress_affine::<C>(&affine)
}

/// P-curve threshold combination: Lagrange-combine the partials in the
/// group and return the x-coordinate of `[x]·Y`.
pub(crate) fn weier_combine_for<C>(indices: &[u32], partials: &[Vec<u8>]) -> Result<Vec<u8>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C>,
    ScalarOf<C>: FieldScalar,
{
    let mut acc = ProjectiveOf::<C>::identity();
    for (&i, partial) in indices.iter().zip(partials) {
        let point = decode_compressed::<C>(partial)?;
        let lam = lagrange_coefficient::<ScalarOf<C>>(i, indices)
            .ok_or(Error::Internal("Lagrange denominator zero"))?;
        acc += point * lam;
    }
    if acc == ProjectiveOf::<C>::identity() {
        return Err(Error::InvalidPeerPoint(
            "combined point is the identity (peer key did not contribute)",
        ));
    }
    Ok(x_coordinate::<C>(&acc.to_affine()))
}

/// The compressed public key `[s]·G` for a P-curve scalar.
pub(crate) fn weier_public_key_for<C>(secret: &ScalarOf<C>) -> Result<Vec<u8>>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
    ScalarOf<C>: FieldScalar,
{
    // The clone is required generically (ScalarOf<C> has no Copy
    // bound here even though the concrete curve scalars are Copy).
    #[allow(clippy::clone_on_copy)]
    let pubkey = ProjectiveOf::<C>::generator() * secret.clone();
    compress_affine::<C>(&pubkey.to_affine())
}

/// P-curve dealer: Feldman commitments to every coefficient, one
/// self-verifying blob per party.
pub(crate) fn weier_deal_for<C>(
    secret: ScalarOf<C>,
    tag: u8,
    list_digest: fn(&[&[u8]]) -> [u8; 32],
    bind_digest: fn(&[&[u8]]) -> [u8; 32],
    public_key: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<crate::dealer::DealerOutput>
where
    C: Curve + CurveArithmetic,
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C> + ToSec1Point<C>,
    ScalarOf<C>: FieldScalar,
{
    let tag_bytes = [tag];
    let t_bytes = threshold.to_be_bytes();
    let n_bytes = party_count.to_be_bytes();

    // Feldman commitments: C_j = [a_j]·G, compressed SEC1.
    let poly = Poly::<ScalarOf<C>>::new_random(secret, threshold)?;
    let mut commitments: Vec<Vec<u8>> = Vec::with_capacity(threshold as usize);
    for j in 0..threshold as usize {
        #[allow(clippy::clone_on_copy)] // generic context; see above
        let coeff = poly
            .coefficient(j)
            .ok_or(Error::Internal("coefficient index"))?
            .clone();
        let point = ProjectiveOf::<C>::generator() * coeff;
        commitments.push(compress_affine::<C>(&point.to_affine())?);
    }

    // Commitment-list digest ties every blob's list together.
    let mut parts: Vec<&[u8]> = vec![
        WEIER_DOMAIN_LIST,
        &tag_bytes,
        &t_bytes,
        &n_bytes,
        public_key,
    ];
    for commit in &commitments {
        parts.push(commit);
    }
    let commitment_digest = list_digest(&parts);

    // One indexed share blob per party, x-coordinate = 1-based index.
    let curve = crate::curve::Curve::from_tag(tag).expect("registered curve tag");
    let mut blobs = Vec::with_capacity(party_count as usize);
    for i in 1..=party_count {
        let share = poly.evaluate(i);
        let share_bytes = share.to_bytes();
        let i_bytes = u16::try_from(i).expect("party count bounded").to_be_bytes();
        let bind = bind_digest(&[
            WEIER_DOMAIN_BIND,
            &tag_bytes,
            &t_bytes,
            &n_bytes,
            &i_bytes,
            public_key,
            &share_bytes,
        ]);
        let blob = crate::dealer::encode_blob(
            curve,
            threshold,
            party_count,
            i,
            public_key,
            &commitments,
            bind,
            commitment_digest,
            &share_bytes,
        );
        blobs.push(blob);
    }

    poly.zeroize();
    Ok(crate::dealer::DealerOutput {
        public_key: public_key.to_vec(),
        shares: blobs,
        commitments,
        commitment_digest,
    })
}
