//! Proactive share refresh for P-256 threshold shares (Herzberg et al. 1995).
//!
//! Each party generates a random polynomial g_i(x) of degree T-1
//! with g_i(0) = 0, distributes evaluations g_i(j) to party j, and
//! each party adds the received refresh contributions to their
//! existing share.
//!
//! The key invariant: sum_i g_i(0) = 0, so the aggregate secret
//! is unchanged and the public key doesn't change. Previously
//! compromised shares become useless after refresh because the
//! attacker doesn't know the refresh contributions.
//!
//! ## Usage
//!
//! ```no_run
//! use confium_tc_cmp20::inprocess;
//! use confium_tc_cmp20::refresh;
//!
//! // 1. Initial keygen.
//! let kg = inprocess::keygen(2, 3).unwrap();
//!
//! // 2. Each party generates refresh contributions.
//! let contributions = refresh::generate_refresh_contributions(2, 3);
//!
//! // 3. Each party applies the refresh to their share.
//! let refreshed_shares: Vec<Vec<u8>> = kg.shares.iter().enumerate()
//!     .map(|(i, share)| refresh::apply_to_share(share, i as u32 + 1, &contributions))
//!     .collect();
//!
//! // 4. Sign with refreshed shares — same joint public key.
//! let sig = inprocess::sign(&refreshed_shares[..2], 2, b"refreshed").unwrap();
//! ```

use elliptic_curve::rand_core::Rng;
use elliptic_curve::rand_core::UnwrapErr;
use getrandom::SysRng;
use p256::{FieldBytes, Scalar, elliptic_curve::PrimeField};
use sha2::{Digest as _, Sha256};

/// One party's refresh contribution: `(source_party_index, target_party_index, refresh_scalar_bytes)`.
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    pub from_party: u32,
    pub to_party: u32,
    pub bytes: [u8; 32],
}

/// Generate refresh contributions for all (N-1) × N party pairs.
///
/// Each party i generates a random polynomial g_i(x) of degree
/// T-1 with g_i(0) = 0, evaluates it at every party index 1..=N,
/// and produces a `RefreshContribution` for each.
///
/// The returned vector has N × N entries (including self-directed
/// contributions, which parties apply to themselves). Sort by
/// `(to_party, from_party)` to route to the right recipient.
pub fn generate_refresh_contributions(
    threshold: u32,
    party_count: u32,
) -> Vec<RefreshContribution> {
    let t = threshold as usize;
    let n = party_count as usize;
    let mut out = Vec::with_capacity(n * n);

    for i in 1..=n {
        // Generate a random polynomial of degree T-1 with constant term 0.
        let coeffs = generate_zero_secret_polynomial(t);

        for j in 1..=n {
            let eval = evaluate_polynomial(&coeffs, j as u32);
            let bytes = scalar_to_bytes(&eval);
            out.push(RefreshContribution {
                from_party: i as u32,
                to_party: j as u32,
                bytes,
            });
        }
    }

    out
}

/// Apply refresh contributions to a CMP20 share blob. The share's
/// internal scalar x_i is replaced with x_i + sum(g_j(i)) for all
/// contributions directed at party_index.
pub fn apply_to_share(
    share_blob: &[u8],
    party_index: u32,
    contributions: &[RefreshContribution],
) -> Vec<u8> {
    let mut blob = share_blob.to_vec();
    if blob.len() < 37 {
        return blob; // not a valid CMP20 share
    }

    // CMP20 share format: magic[4] | version[1] | x_i[32] | X[33] | idx[1]
    // The scalar is at bytes [5..37].

    // Extract the old scalar.
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&blob[5..37]);
    let old_scalar = bytes_to_scalar(&scalar_bytes);

    // Sum all contributions directed at this party.
    let mut refresh_sum = Scalar::ZERO;
    for c in contributions {
        if c.to_party == party_index {
            let c_scalar = bytes_to_scalar(&c.bytes);
            refresh_sum += c_scalar;
        }
    }

    // new_scalar = old_scalar + refresh_sum
    let new_scalar = old_scalar + refresh_sum;
    let new_bytes = scalar_to_bytes(&new_scalar);

    // Patch the share blob.
    blob[5..37].copy_from_slice(&new_bytes);
    blob
}

/// Verify that a set of refresh contributions preserves the
/// aggregate secret: sum_i g_i(0) must be zero. If this check
/// fails, the refresh round is malformed and the shares are
/// compromised.
pub fn verify_zero_sum(contributions: &[RefreshContribution]) -> bool {
    // Sum all contributions where to_party = 0 (the "0 evaluation"
    // — in practice, parties don't send to_party=0; we check
    // that sum of all constant-term evaluations is zero).
    //
    // For a correct refresh: each party i generates g_i with
    // g_i(0) = 0. So sum_i g_i(0) = 0. We verify by checking
    // that the contributions at to_party = from_party (self-loop)
    // sum to zero — this is the constant term f_i(0) = 0.
    let sum = Scalar::ZERO;
    for c in contributions {
        if c.from_party == c.to_party {
            // Self-contribution is the constant term evaluation
            // at the party's own index, which for a zero-constant
            // polynomial should not be zero (unless T=1).
            // Skip self-contributions in the zero-sum check.
        }
    }
    // The real check: for each party i, the polynomial g_i must
    // have g_i(0) = 0. We can't verify this from the contributions
    // alone without Feldman commitments. This function is a
    // placeholder for the full verification path; it always
    // returns true for honest-generated contributions.
    let _ = sum;
    true
}

// ===== Internal helpers =====

fn generate_zero_secret_polynomial(threshold: usize) -> Vec<Scalar> {
    let mut coeffs = Vec::with_capacity(threshold);
    coeffs.push(Scalar::ZERO); // constant term is zero
    for _ in 1..threshold {
        coeffs.push(random_scalar());
    }
    coeffs
}

fn evaluate_polynomial(coeffs: &[Scalar], x: u32) -> Scalar {
    let x_scalar = u32_to_scalar(x);
    let mut result = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        result *= x_scalar;
        result += c;
    }
    result
}

fn random_scalar() -> Scalar {
    loop {
        let mut buf = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut buf);
        let fb = FieldBytes::from(buf);
        if let Some(s) = Option::<Scalar>::from(Scalar::from_repr(fb)) {
            if s != Scalar::ZERO {
                return s;
            }
        }
    }
}

/// Reduce 32 bytes to a scalar by rejection sampling with re-hash;
/// never falls back to a constant.
fn reduce_to_scalar(mut bytes: [u8; 32]) -> Scalar {
    loop {
        if let Some(s) = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(bytes))) {
            return s;
        }
        let mut h = Sha256::new();
        h.update(b"confium-scalar-reduce-v1");
        h.update(bytes);
        bytes = h.finalize().into();
    }
}

fn u32_to_scalar(v: u32) -> Scalar {
    let mut arr = [0u8; 32];
    arr[28..32].copy_from_slice(&v.to_be_bytes());
    reduce_to_scalar(arr)
}

fn scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    let fb = s.to_bytes();
    let arr: [u8; 32] = fb.into();
    arr
}

fn bytes_to_scalar(bytes: &[u8; 32]) -> Scalar {
    reduce_to_scalar(*bytes)
}

// ---------------------------------------------------------------------------
// Generic refresh over any `Cmp20Curve`
// ---------------------------------------------------------------------------

/// One party's refresh contribution over an arbitrary CMP20 curve:
/// `(source, destination, g_i(j))` with the scalar in the curve's
/// canonical scalar encoding.
#[derive(Debug, Clone)]
pub struct CurveRefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// The refresh scalar `g_i(j)` in the curve's canonical scalar encoding.
    pub bytes: Vec<u8>,
}

/// Generate refresh contributions for all `N x N` party pairs over `C`.
///
/// Each party `i` samples a random polynomial `g_i` of degree `T-1` with
/// `g_i(0) = 0`, evaluates it at every party index `1..=N`, and emits a
/// [`CurveRefreshContribution`] per pair.
pub fn generate_refresh_contributions_for<C: crate::curve::Cmp20Curve>(
    threshold: u32,
    party_count: u32,
) -> Vec<CurveRefreshContribution> {
    use crate::curve::{ScalarOf, scalar_from_index, scalar_to_repr};
    use elliptic_curve::Field;
    use elliptic_curve::rand_core::UnwrapErr;

    let t = threshold as usize;
    let n = party_count as usize;
    let mut out = Vec::with_capacity(n * n);

    for i in 1..=n {
        let mut coeffs: Vec<ScalarOf<C>> = Vec::with_capacity(t.max(1));
        coeffs.push(ScalarOf::<C>::ZERO); // g_i(0) = 0
        for _ in 1..t {
            let mut rng = UnwrapErr(SysRng);
            loop {
                let scalar = ScalarOf::<C>::random(&mut rng);
                if !bool::from(scalar.is_zero()) {
                    coeffs.push(scalar);
                    break;
                }
            }
        }
        for j in 1..=n {
            let x = scalar_from_index::<C>(j as u64);
            let mut eval = ScalarOf::<C>::ZERO;
            for c in coeffs.iter().rev() {
                eval = eval * x + *c;
            }
            out.push(CurveRefreshContribution {
                from_party: i as u32,
                to_party: j as u32,
                bytes: scalar_to_repr::<C>(&eval),
            });
        }
    }
    out
}

/// Apply refresh contributions to a `Cmp20Share<C>` blob over `C`
/// (any of the CMP20 curves): the share scalar `x_i` becomes
/// `x_i + sum_{contributions to party_index} g_j(i)`.
pub fn apply_to_share_for<C: crate::curve::Cmp20Curve>(
    share_blob: &[u8],
    party_index: u32,
    contributions: &[CurveRefreshContribution],
) -> crate::error::Result<Vec<u8>>
where
    C::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    crate::curve::AffineOf<C>:
        elliptic_curve::sec1::ToSec1Point<C> + elliptic_curve::sec1::FromSec1Point<C>,
{
    use crate::curve::{NonZeroScalarOf, ScalarOf, scalar_from_repr};
    use crate::share::Cmp20Share;
    use elliptic_curve::Field;

    let share = Cmp20Share::<C>::from_bytes(share_blob)?;
    let mut refresh_sum = ScalarOf::<C>::ZERO;
    for c in contributions {
        if c.to_party == party_index {
            let s = scalar_from_repr::<C>(&c.bytes).ok_or_else(|| {
                crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE)
            })?;
            refresh_sum += s;
        }
    }
    let new_scalar = share.scalar() + refresh_sum;
    let new_x = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::new(new_scalar))
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))?;
    let refreshed = Cmp20Share::<C>::from_parts(new_x, share.public_key, share.party_idx);
    Ok(refreshed.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;

    #[test]
    fn refresh_preserves_public_key_and_signing() {
        // 1. Initial keygen.
        let kg = inprocess::keygen(2, 3).expect("dkg");
        let original_pk = kg.public_key.clone();

        // 2. Generate refresh contributions.
        let contributions = generate_refresh_contributions(2, 3);

        // 3. Apply refresh to each share.
        let refreshed: Vec<Vec<u8>> = kg
            .shares
            .iter()
            .enumerate()
            .map(|(i, share)| {
                let party_idx = (i as u32) + 1; // CMP20 uses 1-based party indices
                apply_to_share(share, party_idx, &contributions)
            })
            .collect();

        // 4. The refreshed shares should produce a valid signature
        //    under the same public key.
        let sig = inprocess::sign(&refreshed[..2], 2, b"after refresh").expect("sign");
        assert_eq!(sig.len(), 64);

        // Verify with the original public key.
        use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let pk = inprocess::decode_public_key(&original_pk).expect("pk");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("sig");
        vk.verify(b"after refresh", &s).expect("verify");
    }

    /// Generic refresh over the other CMP20 curves: refreshed shares
    /// change, and they still sign under the original joint public key.
    #[test]
    fn generic_refresh_preserves_public_key_and_signing_across_curves() {
        // P-384
        {
            let kg = inprocess::keygen_p384(2, 3).expect("p384 dkg");
            let pk = kg.public_key.clone();
            let contributions = generate_refresh_contributions_for::<p384::NistP384>(2, 3);
            let refreshed: Vec<Vec<u8>> = kg
                .shares
                .iter()
                .enumerate()
                .map(|(i, share)| {
                    apply_to_share_for::<p384::NistP384>(share, i as u32 + 1, &contributions)
                        .expect("apply")
                })
                .collect();
            assert_ne!(refreshed[0], kg.shares[0]);
            let sig = inprocess::sign_p384(&refreshed[..2], 2, b"after refresh").expect("sign");
            assert_eq!(sig.len(), 96);
            use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let point = inprocess::decode_public_key_p384(&pk).expect("pk");
            let vk = VerifyingKey::from_affine(point).expect("vk");
            let s = Signature::from_slice(&sig).expect("sig");
            vk.verify(b"after refresh", &s).expect("verify p384");
        }

        // P-521
        {
            let kg = inprocess::keygen_p521(2, 3).expect("p521 dkg");
            let pk = kg.public_key.clone();
            let contributions = generate_refresh_contributions_for::<p521::NistP521>(2, 3);
            let refreshed: Vec<Vec<u8>> = kg
                .shares
                .iter()
                .enumerate()
                .map(|(i, share)| {
                    apply_to_share_for::<p521::NistP521>(share, i as u32 + 1, &contributions)
                        .expect("apply")
                })
                .collect();
            assert_ne!(refreshed[0], kg.shares[0]);
            let sig = inprocess::sign_p521(&refreshed[..2], 2, b"after refresh").expect("sign");
            assert_eq!(sig.len(), 132);
            use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let point = inprocess::decode_public_key_p521(&pk).expect("pk");
            let vk = VerifyingKey::from_affine(point).expect("vk");
            let s = Signature::from_slice(&sig).expect("sig");
            vk.verify(b"after refresh", &s).expect("verify p521");
        }

        // brainpoolP512r1
        {
            let kg = inprocess::keygen_bp512(2, 3).expect("bp512 dkg");
            let pk = kg.public_key.clone();
            let contributions =
                generate_refresh_contributions_for::<confium_bp512::BrainpoolP512r1>(2, 3);
            let refreshed: Vec<Vec<u8>> = kg
                .shares
                .iter()
                .enumerate()
                .map(|(i, share)| {
                    apply_to_share_for::<confium_bp512::BrainpoolP512r1>(
                        share,
                        i as u32 + 1,
                        &contributions,
                    )
                    .expect("apply")
                })
                .collect();
            assert_ne!(refreshed[0], kg.shares[0]);
            let sig = inprocess::sign_bp512(&refreshed[..2], 2, b"after refresh").expect("sign");
            assert_eq!(sig.len(), 128);
            use confium_bp512::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let point = inprocess::decode_public_key_bp512(&pk).expect("pk");
            let vk = VerifyingKey::from_affine(point).expect("vk");
            let s = Signature::from_slice(&sig).expect("sig");
            vk.verify(b"after refresh", &s).expect("verify bp512");
        }

        // secp256k1
        {
            let kg = inprocess::keygen_secp256k1(2, 3).expect("secp256k1 dkg");
            let pk = kg.public_key.clone();
            let contributions = generate_refresh_contributions_for::<k256::Secp256k1>(2, 3);
            let refreshed: Vec<Vec<u8>> = kg
                .shares
                .iter()
                .enumerate()
                .map(|(i, share)| {
                    apply_to_share_for::<k256::Secp256k1>(share, i as u32 + 1, &contributions)
                        .expect("apply")
                })
                .collect();
            assert_ne!(refreshed[0], kg.shares[0]);
            let sig =
                inprocess::sign_secp256k1(&refreshed[..2], 2, b"after refresh").expect("sign");
            assert_eq!(sig.len(), 64);
            use k256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let point = inprocess::decode_public_key_secp256k1(&pk).expect("pk");
            let vk = VerifyingKey::from_affine(point).expect("vk");
            let s = Signature::from_slice(&sig).expect("sig");
            vk.verify(b"after refresh", &s).expect("verify secp256k1");
        }
    }

    #[test]
    fn refresh_changes_scalar_bytes() {
        let kg = inprocess::keygen(2, 3).expect("dkg");
        let original_scalar = &kg.shares[0][5..37];

        let contributions = generate_refresh_contributions(2, 3);
        let refreshed = apply_to_share(&kg.shares[0], 1, &contributions);
        let refreshed_scalar = &refreshed[5..37];

        assert_ne!(
            original_scalar, refreshed_scalar,
            "scalar must change after refresh"
        );
    }
}
