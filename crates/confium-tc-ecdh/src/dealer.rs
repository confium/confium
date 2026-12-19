//! Dealer-based sharing of an **existing** static private scalar, and
//! the share-blob wire format shared by all four curves.
//!
//! The dealer holds the standard private-key encoding (the RFC 7748
//! clamped scalar for X25519/X448, the canonical big-endian scalar for
//! P-256/P-384) and:
//!
//! - normalizes the key and derives its public key;
//! - builds a degree-`T-1` polynomial `f(X) = s + a₁·X + … + a_{T-1}·X^{T-1}`
//!   whose constant term is the key's scalar (`field::Poly`);
//! - commits every coefficient — hash-based binding digests (SHA-512 /
//!   SHAKE256) for the Montgomery curves, Feldman points `[aⱼ]·G` for
//!   the P-curves;
//! - hands party `i` (1-indexed) its share `f(i)` in a self-verifying
//!   blob.
//!
//! Every blob embeds the shared public key, the full commitment list,
//! both digests, and a party binding digest, so a blob tampered with
//! after distribution is rejected at parse time ([`parse_share`]).
//!
//! ```text
//! offset  size  field
//! 0       5     magic "CECDH"
//! 5       1     format version (1)
//! 6       1     curve tag (1=X25519, 2=X448, 3=P-256, 4=P-384)
//! 7       2     threshold (BE u16)
//! 9       2     party count (BE u16)
//! 11      2     party index, 1-based (BE u16)
//! 13      2     public-key length (BE u16)
//! 15      PK    shared public key (u-coordinate / compressed SEC1)
//! 15+PK   2     commitment count (BE u16, = threshold)
//! 17+PK   k·C   commitments (64-byte digests for X25519/X448,
//!               compressed SEC1 points for P-256/P-384)
//! +       32    this party's binding digest
//! +       32    commitment-list digest
//! +       S     scalar share (32/56/32/48, curve's canonical encoding)
//! ```

use zeroize::Zeroize;

use crate::curve::Curve;
use crate::error::{Error, Result};
#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "bp512",
    feature = "p521"
))]
use crate::field::FieldScalar;
#[cfg(any(feature = "x25519", feature = "x448"))]
use crate::mont::MontFamily as _;
#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "bp512",
    feature = "p521"
))]
use crate::weier::WeierFamily as _;

/// Magic marker at the start of every share blob: `"CECDH"`.
pub const SHARE_MAGIC: [u8; 5] = *b"CECDH";

/// Share blob format version.
pub const SHARE_VERSION: u8 = 1;

/// Commitment entry width per curve.
pub(crate) fn commitment_len(curve: Curve) -> usize {
    match curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => 64,
        #[cfg(feature = "x448")]
        Curve::X448 => 64,
        #[cfg(feature = "p256")]
        Curve::P256 => 33,
        #[cfg(feature = "p384")]
        Curve::P384 => 49,
        #[cfg(feature = "p521")]
        Curve::P521 => 67,
        #[cfg(feature = "bp512")]
        Curve::Bp512 => 65,
    }
}

/// Output of a dealer ceremony.
#[derive(Debug, Clone)]
pub struct DealerOutput {
    /// The shared public key derived from the dealt scalar, in the
    /// curve's canonical encoding. Identical to the original key's
    /// public key.
    pub public_key: Vec<u8>,
    /// One share blob per party, index `i` carrying x-coordinate `i+1`.
    /// Feeds [`crate::inprocess::threshold_agreement`] directly.
    pub shares: Vec<Vec<u8>>,
    /// Commitment entries in coefficient order, as published by the
    /// dealer (digests or compressed SEC1 points depending on curve).
    pub commitments: Vec<Vec<u8>>,
    /// Digest over the commitment list; equal in every share blob.
    pub commitment_digest: [u8; 32],
}

/// A parsed, validated share blob: one party's scalar share plus the
/// shared public material.
///
/// Dropping this value zeroizes the party's share bytes.
pub struct ParsedShare {
    pub(crate) curve: Curve,
    pub(crate) threshold: u32,
    pub(crate) party_count: u32,
    pub(crate) party_index: u16,
    pub(crate) public_key: Vec<u8>,
    pub(crate) commitments: Vec<Vec<u8>>,
    pub(crate) binding: [u8; 32],
    pub(crate) commitment_digest: [u8; 32],
    pub(crate) share_bytes: Vec<u8>,
}

impl ParsedShare {
    /// The 1-based party (share) index — the Shamir x-coordinate.
    #[must_use]
    pub fn party_index(&self) -> u16 {
        self.party_index
    }

    /// Threshold this share was produced under.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Party count this share was produced for.
    #[must_use]
    pub fn party_count(&self) -> u32 {
        self.party_count
    }

    /// The curve this share was produced for.
    #[must_use]
    pub fn curve(&self) -> Curve {
        self.curve
    }

    /// The shared public key embedded in the blob.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The commitment entries embedded in the blob.
    #[must_use]
    pub fn commitments(&self) -> &[Vec<u8>] {
        &self.commitments
    }

    /// This party's binding digest as published by the dealer.
    #[must_use]
    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }

    /// The dealer's digest over the commitment list.
    #[must_use]
    pub fn commitment_digest(&self) -> &[u8; 32] {
        &self.commitment_digest
    }

    /// This party's scalar share bytes (curve's canonical encoding).
    #[must_use]
    pub fn share_bytes(&self) -> &[u8] {
        &self.share_bytes
    }
}

impl Drop for ParsedShare {
    fn drop(&mut self) {
        self.share_bytes.zeroize();
    }
}

impl std::fmt::Debug for ParsedShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedShare")
            .field("curve", &self.curve)
            .field("party_index", &self.party_index)
            .field("share_bytes", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Encode a share blob (single writer for every curve family).
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_blob(
    curve: Curve,
    threshold: u32,
    party_count: u32,
    party_index: u32,
    public_key: &[u8],
    commitments: &[Vec<u8>],
    binding: [u8; 32],
    commitment_digest: [u8; 32],
    share_bytes: &[u8],
) -> Vec<u8> {
    let mut blob = Vec::with_capacity(
        15 + public_key.len()
            + 2
            + commitments.len() * commitment_len(curve)
            + 64
            + share_bytes.len(),
    );
    blob.extend_from_slice(&SHARE_MAGIC);
    blob.push(SHARE_VERSION);
    blob.push(curve.tag());
    blob.extend_from_slice(
        &u16::try_from(threshold)
            .expect("threshold fits")
            .to_be_bytes(),
    );
    blob.extend_from_slice(
        &u16::try_from(party_count)
            .expect("party count fits")
            .to_be_bytes(),
    );
    blob.extend_from_slice(
        &u16::try_from(party_index)
            .expect("party index fits")
            .to_be_bytes(),
    );
    blob.extend_from_slice(
        &u16::try_from(public_key.len())
            .expect("public key length fits")
            .to_be_bytes(),
    );
    blob.extend_from_slice(public_key);
    blob.extend_from_slice(
        &u16::try_from(commitments.len())
            .expect("commitment count fits")
            .to_be_bytes(),
    );
    for commit in commitments {
        blob.extend_from_slice(commit);
    }
    blob.extend_from_slice(&binding);
    blob.extend_from_slice(&commitment_digest);
    blob.extend_from_slice(share_bytes);
    blob
}

/// Montgomery-family blob assembly convenience used by [`crate::mont`].
pub(crate) fn mont_blob<M: crate::mont::MontFamily>(
    threshold: u32,
    party_count: u32,
    party_index: u32,
    public_key: &[u8],
    commitments: &[[u8; 64]],
    binding: [u8; 32],
    share_bytes: &[u8],
) -> Vec<u8> {
    let curve = Curve::from_tag(M::TAG).expect("registered curve tag");
    let commitment_digest =
        crate::mont::mont_list_digest::<M>(threshold, party_count, public_key, commitments);
    let commits: Vec<Vec<u8>> = commitments.iter().map(|c| c.to_vec()).collect();
    encode_blob(
        curve,
        threshold,
        party_count,
        party_index,
        public_key,
        &commits,
        binding,
        commitment_digest,
        share_bytes,
    )
}

/// Parse and validate a share blob: magic, version, tag, bounds,
/// lengths, and the family's commitment check (binding digest for the
/// Montgomery curves; binding digest + Feldman for the P-curves).
///
/// # Errors
///
/// [`Error::MalformedShare`] for structural problems, and
/// [`Error::ShareBindingMismatch`] / [`Error::ShareFeldmanMismatch`]
/// when the blob fails its commitment checks (tampered or corrupted).
pub fn parse_share(bytes: &[u8]) -> Result<ParsedShare> {
    let header = 15;
    if bytes.len() < header + 2 {
        return Err(Error::MalformedShare("blob shorter than the header"));
    }
    if bytes[..5] != SHARE_MAGIC {
        return Err(Error::MalformedShare("bad magic"));
    }
    if bytes[5] != SHARE_VERSION {
        return Err(Error::MalformedShare("unsupported blob version"));
    }
    let tag = bytes[6];
    let curve = Curve::from_tag(tag).ok_or(Error::MalformedShare("unknown curve tag"))?;
    let threshold = u32::from(u16::from_be_bytes([bytes[7], bytes[8]]));
    let party_count = u32::from(u16::from_be_bytes([bytes[9], bytes[10]]));
    let party_index = u16::from_be_bytes([bytes[11], bytes[12]]);
    let pk_len = usize::from(u16::from_be_bytes([bytes[13], bytes[14]]));

    let public_len = curve.public_len();
    if pk_len != public_len {
        return Err(Error::MalformedShare(
            "embedded public key has the wrong length for the curve",
        ));
    }

    if threshold == 0 || threshold > party_count {
        return Err(Error::MalformedShare("threshold out of range"));
    }
    if party_count == 0 || party_count > 255 {
        return Err(Error::MalformedShare("party count out of range"));
    }
    if party_index == 0 || u32::from(party_index) > party_count {
        return Err(Error::MalformedShare("party index out of range"));
    }

    let commit_len = commitment_len(curve);
    let mut offset = header + pk_len;
    if bytes.len() < offset + 2 {
        return Err(Error::MalformedShare("blob truncated before commitments"));
    }
    let commit_count = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
    offset += 2;
    if commit_count != threshold as usize {
        return Err(Error::MalformedShare(
            "commitment count does not match the threshold",
        ));
    }
    if bytes.len() < offset + commit_count * commit_len + 64 + curve.scalar_len() {
        return Err(Error::MalformedShare("blob truncated in commitments"));
    }
    let mut commitments = Vec::with_capacity(commit_count);
    for _ in 0..commit_count {
        commitments.push(bytes[offset..offset + commit_len].to_vec());
        offset += commit_len;
    }
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&bytes[offset..offset + 32]);
    offset += 32;
    let mut commitment_digest = [0u8; 32];
    commitment_digest.copy_from_slice(&bytes[offset..offset + 32]);
    offset += 32;

    let expected = offset + curve.scalar_len();
    if bytes.len() != expected {
        return Err(Error::MalformedShare(
            "blob length does not match the curve",
        ));
    }
    let share_bytes = bytes[offset..expected].to_vec();
    let public_key = bytes[header..header + pk_len].to_vec();

    let share = ParsedShare {
        curve,
        threshold,
        party_count,
        party_index,
        public_key,
        commitments,
        binding,
        commitment_digest,
        share_bytes,
    };
    verify_commitments(&share)?;
    Ok(share)
}

/// Run the family commitment check for a parsed share.
fn verify_commitments(share: &ParsedShare) -> Result<()> {
    match share.curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => crate::mont::mont_verify_share::<crate::mont::X25519Family>(share),
        #[cfg(feature = "x448")]
        Curve::X448 => crate::mont::mont_verify_share::<crate::mont::X448Family>(share),
        #[cfg(feature = "p256")]
        Curve::P256 => crate::weier::weier_verify_share_for::<p256::NistP256>(
            crate::weier::P256Family::TAG,
            crate::weier::P256Family::bind_digest,
            share,
        ),
        #[cfg(feature = "p384")]
        Curve::P384 => crate::weier::weier_verify_share_for::<p384::NistP384>(
            crate::weier::P384Family::TAG,
            crate::weier::P384Family::bind_digest,
            share,
        ),
        #[cfg(feature = "p521")]
        Curve::P521 => crate::weier::weier_verify_share_for::<p521::NistP521>(
            crate::weier::P521Family::TAG,
            crate::weier::P521Family::bind_digest,
            share,
        ),
        #[cfg(feature = "bp512")]
        Curve::Bp512 => crate::weier::weier_verify_share_for::<confium_bp512::BrainpoolP512r1>(
            crate::weier::Bp512Family::TAG,
            crate::weier::Bp512Family::bind_digest,
            share,
        ),
    }
}

/// Produce Shamir shares of an existing static private key.
///
/// `secret_key` is the curve's standard private-key encoding: the
/// RFC 7748 (clamped) scalar, little-endian, for X25519/X448 — the
/// dealer re-clamps defensively, which is a no-op for standard keys —
/// and the canonical big-endian scalar for P-256/P-384.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-length key,
/// [`Error::InvalidSecretKey`] for an out-of-range or zero scalar,
/// [`Error::RosterConfig`] for an invalid threshold/roster, and
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn dealer_share(
    secret_key: &[u8],
    curve: Curve,
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    if threshold == 0 {
        return Err(Error::RosterConfig("threshold must be >= 1"));
    }
    if party_count == 0 {
        return Err(Error::RosterConfig("party count must be >= 1"));
    }
    if threshold > party_count {
        return Err(Error::RosterConfig("threshold exceeds party count"));
    }
    let scalar_len = curve.scalar_len();
    if secret_key.len() != scalar_len {
        return Err(Error::InvalidKeyLength {
            expected: scalar_len,
            found: secret_key.len(),
        });
    }
    let mut normalized = secret_key.to_vec();
    let out = match curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => {
            crate::mont::X25519Family::clamp(&mut normalized);
            let key = normalized.clone();
            crate::mont::mont_deal::<crate::mont::X25519Family>(&key, threshold, party_count)
        }
        #[cfg(feature = "x448")]
        Curve::X448 => {
            crate::mont::X448Family::clamp(&mut normalized);
            let key = normalized.clone();
            crate::mont::mont_deal::<crate::mont::X448Family>(&key, threshold, party_count)
        }
        #[cfg(feature = "p256")]
        Curve::P256 => {
            let secret: p256::Scalar = <p256::Scalar as FieldScalar>::from_canonical(&normalized)
                .filter(|s| *s != <p256::Scalar as FieldScalar>::zero())
                .ok_or(Error::InvalidSecretKey)?;
            let public_key = crate::weier::weier_public_key_for::<p256::NistP256>(&secret)?;
            crate::weier::weier_deal_for::<p256::NistP256>(
                secret,
                crate::weier::P256Family::TAG,
                crate::weier::P256Family::list_digest,
                crate::weier::P256Family::bind_digest,
                &public_key,
                threshold,
                party_count,
            )
        }
        #[cfg(feature = "p384")]
        Curve::P384 => {
            let secret: p384::Scalar = <p384::Scalar as FieldScalar>::from_canonical(&normalized)
                .filter(|s| *s != <p384::Scalar as FieldScalar>::zero())
                .ok_or(Error::InvalidSecretKey)?;
            let public_key = crate::weier::weier_public_key_for::<p384::NistP384>(&secret)?;
            crate::weier::weier_deal_for::<p384::NistP384>(
                secret,
                crate::weier::P384Family::TAG,
                crate::weier::P384Family::list_digest,
                crate::weier::P384Family::bind_digest,
                &public_key,
                threshold,
                party_count,
            )
        }
        #[cfg(feature = "p521")]
        Curve::P521 => {
            let secret: p521::Scalar = <p521::Scalar as FieldScalar>::from_canonical(&normalized)
                .filter(|s| *s != <p521::Scalar as FieldScalar>::zero())
                .ok_or(Error::InvalidSecretKey)?;
            let public_key = crate::weier::weier_public_key_for::<p521::NistP521>(&secret)?;
            crate::weier::weier_deal_for::<p521::NistP521>(
                secret,
                crate::weier::P521Family::TAG,
                crate::weier::P521Family::list_digest,
                crate::weier::P521Family::bind_digest,
                &public_key,
                threshold,
                party_count,
            )
        }
        #[cfg(feature = "bp512")]
        Curve::Bp512 => {
            let secret: confium_bp512::Scalar =
                <confium_bp512::Scalar as FieldScalar>::from_canonical(&normalized)
                    .filter(|s| *s != <confium_bp512::Scalar as FieldScalar>::zero())
                    .ok_or(Error::InvalidSecretKey)?;
            let public_key =
                crate::weier::weier_public_key_for::<confium_bp512::BrainpoolP512r1>(&secret)?;
            crate::weier::weier_deal_for::<confium_bp512::BrainpoolP512r1>(
                secret,
                crate::weier::Bp512Family::TAG,
                crate::weier::Bp512Family::list_digest,
                crate::weier::Bp512Family::bind_digest,
                &public_key,
                threshold,
                party_count,
            )
        }
    };
    // The dealer's working copy of the key is erased once the shares
    // exist (air-gapped-dealer model; see crate docs).
    normalized.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structural_rejections() {
        let Some(curve) = Curve::from_tag(1) else {
            return; // x25519 feature disabled in this build
        };
        let commitments = vec![vec![0u8; 64]; 2];
        let blob = encode_blob(
            curve,
            2,
            3,
            1,
            &[7u8; 32],
            &commitments,
            [0xAA; 32],
            [0xBB; 32],
            &[0u8; 32],
        );

        // A structurally valid blob whose fabricated binding digest does
        // not match its share fails the family commitment check.
        assert!(matches!(
            parse_share(&blob),
            Err(Error::ShareBindingMismatch) | Err(Error::ShareFeldmanMismatch)
        ));

        // Bad magic / version.
        let mut bad = blob.clone();
        bad[0] = b'X';
        assert!(matches!(parse_share(&bad), Err(Error::MalformedShare(_))));
        let mut bad = blob.clone();
        bad[5] = 9;
        assert!(matches!(parse_share(&bad), Err(Error::MalformedShare(_))));

        // Unknown tag.
        let mut bad = blob.clone();
        bad[6] = 99;
        assert!(matches!(parse_share(&bad), Err(Error::MalformedShare(_))));

        // Wrong threshold / party index bounds.
        let mut bad = blob.clone();
        bad[7..9].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(parse_share(&bad), Err(Error::MalformedShare(_))));
        let mut bad = blob.clone();
        bad[11..13].copy_from_slice(&4u16.to_be_bytes()); // > party count
        assert!(matches!(parse_share(&bad), Err(Error::MalformedShare(_))));

        // Truncated.
        let bad = &blob[..blob.len() - 1];
        assert!(matches!(parse_share(bad), Err(Error::MalformedShare(_))));
    }
}
