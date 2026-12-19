//! In-process helpers: standard keygen, dealer keygen, the one-shot
//! reference DH, and threshold agreement for every enabled curve.
//!
//! [`threshold_agreement`] drives the registered agreement scheme
//! through the framework's in-process driver: every participating
//! party receives all round-1 contributions, verifies them against
//! their commitments, and combines. Honest coalitions converge on the
//! same shared secret — byte-identical to the single-holder output.

use zeroize::Zeroize;

use crate::curve::Curve;
use crate::dealer::{self, DealerOutput};
use crate::error::{Error, Result};
#[cfg(any(feature = "x25519", feature = "x448"))]
use crate::mont::MontFamily as _;

/// A standard keypair: the curve's private-key encoding and its
/// public key. Dropping the value zeroizes the private key.
pub struct Keypair {
    /// Private key (clamped RFC 7748 scalar for X25519/X448, canonical
    /// scalar for P-256/P-384).
    pub secret: ZeroizingSecret,
    /// Public key (u-coordinate / compressed SEC1).
    pub public: Vec<u8>,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("secret", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

/// A private-key buffer that zeroizes on drop and on explicit
/// [`ZeroizingSecret::zeroize`].
pub struct ZeroizingSecret(Vec<u8>);

impl ZeroizingSecret {
    /// View the private-key bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Erase the key immediately (also happens on drop).
    pub fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Fill a buffer from the OS randomness source.
fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Randomness(e.to_string()))
}

/// Standard keygen for `curve`: a fresh private key in the curve's
/// standard storage format and its public key.
///
/// Montgomery keys are clamped (RFC 7748); P-curve keys are canonical
/// nonzero scalars.
///
/// # Errors
///
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn keygen(curve: Curve) -> Result<Keypair> {
    let mut secret = vec![0u8; curve.scalar_len()];
    random_bytes(&mut secret)?;
    let public = match curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => {
            crate::mont::X25519Family::clamp(&mut secret);
            crate::mont::X25519Family::dh_one_shot(
                &secret,
                &crate::mont::mont_base_point::<crate::mont::X25519Family>(),
            )?
        }
        #[cfg(feature = "x448")]
        Curve::X448 => {
            crate::mont::X448Family::clamp(&mut secret);
            crate::mont::X448Family::dh_one_shot(
                &secret,
                &crate::mont::mont_base_point::<crate::mont::X448Family>(),
            )?
        }
        #[cfg(feature = "p256")]
        Curve::P256 => {
            let scalar: p256::Scalar = crate::field::FieldScalar::from_canonical(&secret)
                .filter(|s| *s != crate::field::FieldScalar::zero())
                .ok_or(Error::InvalidSecretKey)?;
            crate::weier::weier_public_key_for::<p256::NistP256>(&scalar)?
        }
        #[cfg(feature = "p384")]
        Curve::P384 => {
            let scalar: p384::Scalar = crate::field::FieldScalar::from_canonical(&secret)
                .filter(|s| *s != crate::field::FieldScalar::zero())
                .ok_or(Error::InvalidSecretKey)?;
            crate::weier::weier_public_key_for::<p384::NistP384>(&scalar)?
        }
        #[cfg(feature = "p521")]
        Curve::P521 => {
            // P-521's 66-byte big-endian sample is 528 bits against a
            // ~521-bit order, so a uniform sample is < q only about 1/128
            // of the time. SEC1 rejection sampling: redraw until the
            // sample is a valid non-zero scalar (expected ~128 draws).
            let scalar = loop {
                if let Some(s) = crate::field::FieldScalar::from_canonical(&secret)
                    .filter(|s| *s != crate::field::FieldScalar::zero())
                {
                    break s;
                }
                random_bytes(&mut secret)?;
            };
            crate::weier::weier_public_key_for::<p521::NistP521>(&scalar)?
        }
        #[cfg(feature = "bp512")]
        Curve::Bp512 => {
            // brainpoolP512r1's order q starts 0xAADD…, so a uniform
            // 64-byte sample is ≥ q about a third of the time. SEC1
            // rejection sampling: redraw until the sample is a valid
            // non-zero scalar (expected 1.5 iterations).
            let scalar = loop {
                if let Some(s) = crate::field::FieldScalar::from_canonical(&secret)
                    .filter(|s| *s != crate::field::FieldScalar::zero())
                {
                    break s;
                }
                random_bytes(&mut secret)?;
            };
            crate::weier::weier_public_key_for::<confium_bp512::BrainpoolP512r1>(&scalar)?
        }
    };
    Ok(Keypair {
        secret: ZeroizingSecret(secret),
        public,
    })
}

/// The standard single-holder one-shot DH: the reference output every
/// threshold agreement must reproduce byte-identically.
///
/// `secret_key` is the curve's standard private-key encoding (clamped
/// scalars for X25519/X448 — clamped again defensively, a no-op for
/// standard keys — canonical scalars for the P-curves); `peer` is the
/// peer's public key in the curve's standard encoding.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] / [`Error::InvalidSecretKey`] for bad
/// keys, [`Error::InvalidPeerPoint`] for invalid or low-order peer
/// points.
pub fn dh(curve: Curve, secret_key: &[u8], peer: &[u8]) -> Result<Vec<u8>> {
    if secret_key.len() != curve.scalar_len() {
        return Err(Error::InvalidKeyLength {
            expected: curve.scalar_len(),
            found: secret_key.len(),
        });
    }
    let mut key = secret_key.to_vec();
    let out = match curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => {
            crate::mont::X25519Family::clamp(&mut key);
            <crate::mont::X25519Family as crate::mont::MontFamily>::dh_one_shot(&key, peer)
        }
        #[cfg(feature = "x448")]
        Curve::X448 => {
            crate::mont::X448Family::clamp(&mut key);
            <crate::mont::X448Family as crate::mont::MontFamily>::dh_one_shot(&key, peer)
        }
        #[cfg(feature = "p256")]
        Curve::P256 => dh_weier::<p256::NistP256>(&key, peer),
        #[cfg(feature = "p384")]
        Curve::P384 => dh_weier::<p384::NistP384>(&key, peer),
        #[cfg(feature = "p521")]
        Curve::P521 => dh_weier::<p521::NistP521>(&key, peer),
        #[cfg(feature = "bp512")]
        Curve::Bp512 => dh_weier::<confium_bp512::BrainpoolP512r1>(&key, peer),
    };
    key.zeroize();
    out
}

/// P-curve one-shot via the standard `ecdh` module: the shared secret
/// is the x-coordinate of `[s]·Y`.
#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "bp512",
    feature = "p521"
))]
fn dh_weier<C>(key: &[u8], peer: &[u8]) -> Result<Vec<u8>>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
    <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    <C as elliptic_curve::CurveArithmetic>::AffinePoint: elliptic_curve::sec1::FromSec1Point<C>,
    <C as elliptic_curve::CurveArithmetic>::Scalar: crate::field::FieldScalar,
{
    use crate::field::FieldScalar;

    let scalar = <C as elliptic_curve::CurveArithmetic>::Scalar::from_canonical(key)
        .ok_or(Error::InvalidSecretKey)?;
    if scalar == <C as elliptic_curve::CurveArithmetic>::Scalar::zero() {
        return Err(Error::InvalidSecretKey);
    }
    let peer_point = crate::weier::peer_affine::<C>(peer)?;
    // The standard ECDH module computes the x-coordinate of [s]·Y.
    let nonzero = Option::<elliptic_curve::NonZeroScalar<C>>::from(
        elliptic_curve::NonZeroScalar::<C>::new(scalar),
    )
    .ok_or(Error::InvalidSecretKey)?;
    let shared = elliptic_curve::ecdh::diffie_hellman(nonzero, peer_point);
    Ok(shared.raw_secret_bytes().to_vec())
}

/// Dealer-split an existing static private key for `party_count`
/// parties at threshold `threshold`.
///
/// Returns the shared public key, the per-party share blobs, and the
/// commitment list. The returned blobs plug directly into
/// [`threshold_agreement`]. The caller should zeroize its own key copy
/// once the ceremony has consumed it ([`zeroize_key`]).
///
/// # Errors
///
/// See [`crate::dealer::dealer_share`].
pub fn dealer_keygen(
    secret_key: &[u8],
    curve: Curve,
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    dealer::dealer_share(secret_key, curve, threshold, party_count)
}

/// Zeroize a caller-owned private-key buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for
/// the post-ceremony cleanup of key material they already hold.
pub fn zeroize_key(key: &mut [u8]) {
    key.zeroize();
}

/// Threshold-agree a shared secret with `share_blobs` (T of N shares)
/// against the peer's public key, producing the curve's standard
/// shared-secret encoding.
///
/// Every share blob is verified against its dealer commitments before
/// it contributes; a tampered blob aborts the ceremony. The peer key
/// must be valid for the curve (wrong-length, low-order, and off-curve
/// points are rejected before any round runs).
///
/// # Errors
///
/// [`Error::BelowThreshold`] when fewer than `threshold` shares are
/// supplied, and share/peer errors for malformed inputs.
pub fn threshold_agreement(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    peer: &[u8],
) -> Result<Vec<u8>> {
    if share_blobs.is_empty() {
        return Err(Error::MalformedShare("no shares supplied"));
    }
    if u32::try_from(share_blobs.len()).unwrap_or(u32::MAX) < threshold {
        return Err(Error::BelowThreshold {
            have: share_blobs.len(),
            need: threshold,
        });
    }
    // The first share names the curve and hence the scheme (the tag
    // only resolves for curves compiled into this build).
    let curve = dealer::parse_share(&share_blobs[0])?.curve();
    let scheme = curve.scheme_name();
    let shared = match confium_tc::inprocess::run_sign(scheme, share_blobs, threshold, peer) {
        Ok(shared) => shared,
        // Scheme failures carry this crate's sub-code in the framework
        // envelope; unwrap it so callers can identify the cause by
        // number instead of a flattened framework code.
        Err(confium_tc::Error::SchemeInternalError { code, .. })
            if code & crate::error::ECDH_ERROR_BASE == crate::error::ECDH_ERROR_BASE =>
        {
            return Err(Error::Framework { code });
        }
        Err(other) => return Err(Error::from(other)),
    };
    debug_assert_eq!(shared.len(), curve.shared_secret_len());
    Ok(shared)
}
