//! Dealer-based Shamir sharing of an existing SLH-DSA signing seed.
//!
//! The dealer holds the `2n`-byte signing seed `(SK.seed, SK.prf)`
//! (FIPS 205, `n` set-dependent) and distributes byte-wise Shamir shares
//! over GF(2^8) across N parties against a threshold T (see
//! [`crate::shamir`]):
//!
//! - every secret byte is shared with an independent degree-(T−1)
//!   polynomial, evaluated at the 1-based party indices `x = 1..=N`;
//! - the standard verification key `PK.seed ‖ PK.root` derived from the
//!   seed is embedded in every share blob, so verification is unchanged
//!   and any standards-conformant verifier can check signatures from the
//!   threshold key without depending on the dealer;
//! - each share blob carries a self-commitment (SHAKE256 over the
//!   party's full material, domain-separated) and the dealer publishes
//!   the per-party commitment list plus its digest, so tampering with a
//!   blob after distribution is detected when the party parses it;
//! - the dealer zeroizes the polynomial coefficients once the shares
//!   are produced (see [`crate::SECURITY`] for the air-gapped dealer
//!   assumption).
//!
//! The wire format mirrors the sibling scheme crates: a `CMSLH` magic,
//! a format version, the parameter tag, and fixed-width big-endian
//! fields.
//!
//! ```text
//! offset  size  field
//! 0       5     magic "CMSLH"
//! 5       1     format version (1)
//! 6       2     parameter set tag (BE u16: 1281 = 128s / 1282 = 128f,
//!               1921..2562 = SHAKE 192/256, 1283..2564 = SHA2 sets)
//! 8       2     threshold (BE u16)
//! 10      2     party count (BE u16)
//! 12      2     party index, 1-based (BE u16)
//! 14      32    per-party SHAKE256 commitment
//! 46      32    SHAKE256 digest over the full commitment list
//! 78      2n    standard FIPS 205 verification key (PK.seed ‖ PK.root)
//! 78+2n   2n    this party's share bytes (one GF(2^8) element per
//!               seed byte)
//! ```

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::hash::shake256_32;
use crate::params::ParameterSet;
use crate::shamir;

/// Magic marker at the start of every share blob: `"CMSLH"`.
pub const SHARE_MAGIC: [u8; 5] = *b"CMSLH";

/// Share blob format version.
pub const SHARE_VERSION: u8 = 1;

/// Domain-separation prefix for per-party share commitments.
const DOMAIN_COMMIT: &[u8] = b"confium-tc-slh-dsa/share-commit/v1";

/// Domain-separation prefix for the commitment-list digest.
const DOMAIN_DIGEST: &[u8] = b"confium-tc-slh-dsa/commitment-digest/v1";

/// Byte offset of the fixed share-blob header (everything before the
/// verification key): 5 magic + 1 version + 2 tag + 2 threshold +
/// 2 party count + 2 party index + 32 commitment + 32 digest.
const HEADER_LEN: usize = 78;

/// A parsed, validated share blob: one party's Shamir share of the
/// signing seed plus the shared public material.
///
/// Dropping this value zeroizes the party's share bytes.
pub struct PartyShare {
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
    party_index: u16,
    verification_key: Vec<u8>,
    commitment: [u8; 32],
    commitment_digest: [u8; 32],
    share_bytes: Vec<u8>,
}

impl PartyShare {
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

    /// The parameter set this share was produced for.
    #[must_use]
    pub fn params(&self) -> ParameterSet {
        self.params
    }

    /// The standard FIPS 205 verification key embedded in the blob.
    #[must_use]
    pub fn verification_key(&self) -> &[u8] {
        &self.verification_key
    }

    /// This party's commitment value as published by the dealer.
    #[must_use]
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// The dealer's digest over the full commitment list.
    #[must_use]
    pub fn commitment_digest(&self) -> &[u8; 32] {
        &self.commitment_digest
    }

    /// This party's raw share bytes (one field element per seed byte).
    #[must_use]
    pub fn share_bytes(&self) -> &[u8] {
        &self.share_bytes
    }
}

impl Drop for PartyShare {
    fn drop(&mut self) {
        self.share_bytes.zeroize();
    }
}

impl std::fmt::Debug for PartyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartyShare")
            .field("params", &self.params)
            .field("party_index", &self.party_index)
            .field("share_bytes", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Output of a dealer ceremony.
#[derive(Debug, Clone)]
pub struct DealerOutput {
    /// Standard FIPS 205 verification key of the shared signing key.
    /// Identical to the original key's verification key.
    pub verification_key: Vec<u8>,
    /// One share blob per party, index `i` carrying x-coordinate `i+1`.
    pub shares: Vec<Vec<u8>>,
    /// Per-party commitments (32 bytes each), in party order.
    pub commitments: Vec<[u8; 32]>,
    /// Digest over the commitment list; equal in every share blob.
    pub commitment_digest: [u8; 32],
}

/// Domain-separated per-party commitment over the share's full material.
fn commitment_for(
    tag: u16,
    threshold: u32,
    party_count: u32,
    x: u16,
    verification_key: &[u8],
    share_bytes: &[u8],
) -> [u8; 32] {
    shake256_32(&[
        DOMAIN_COMMIT,
        &tag.to_be_bytes(),
        &threshold.to_be_bytes(),
        &party_count.to_be_bytes(),
        &x.to_be_bytes(),
        verification_key,
        share_bytes,
    ])
}

/// Produce Shamir shares of an existing SLH-DSA signing seed.
///
/// `signing_seed` is the `2n`-byte `(SK.seed ‖ SK.prf)` buffer
/// ([`crate::sig::keygen`] emits) and `verification_key` its standard
/// `2n`-byte verification key. The caller is responsible for zeroizing
/// its own seed copy (use [`crate::sig::zeroize_seed`]); the dealer
/// zeroizes the polynomial coefficients once the shares are produced.
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] for a wrong-size seed,
/// [`Error::InvalidVerificationKeyLength`] for a wrong-size key,
/// [`Error::RosterConfig`] for an invalid threshold/roster, and
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn dealer_share(
    signing_seed: &[u8],
    verification_key: &[u8],
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    if signing_seed.len() != params.seed_size() {
        return Err(Error::InvalidSeedLength {
            expected: params.seed_size(),
            found: signing_seed.len(),
        });
    }
    if verification_key.len() != params.verification_key_size() {
        return Err(Error::InvalidVerificationKeyLength {
            expected: params.verification_key_size(),
            found: verification_key.len(),
        });
    }
    let mut shares = shamir::share(signing_seed, threshold, party_count)?;
    let out = pack_share_blobs(params, threshold, party_count, verification_key, &shares);
    for share_row in &mut shares {
        share_row.zeroize();
    }
    Ok(out)
}

/// Pack already-computed per-party share vectors (`len == party_count`, each
/// `len == params.seed_size()`) into standard `CMSLH` wire blobs with
/// domain-separated commitments and list digest.
pub(crate) fn pack_share_blobs(
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
    verification_key: &[u8],
    shares: &[Vec<u8>],
) -> DealerOutput {
    let parties = usize::try_from(party_count).expect("roster validated");
    let tag = params.tag();
    let blob_len = HEADER_LEN + params.verification_key_size() + params.seed_size();

    let mut commitments = Vec::with_capacity(parties);
    let mut blobs = Vec::with_capacity(parties);
    for (party, share_row) in shares.iter().enumerate() {
        let x = u16::try_from(party + 1).expect("party count bounded at 255");
        let commitment =
            commitment_for(tag, threshold, party_count, x, verification_key, share_row);
        commitments.push(commitment);

        let mut blob = Vec::with_capacity(blob_len);
        blob.extend_from_slice(&SHARE_MAGIC);
        blob.push(SHARE_VERSION);
        blob.extend_from_slice(&tag.to_be_bytes());
        blob.extend_from_slice(
            &u16::try_from(threshold)
                .expect("threshold fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(
            &u16::try_from(party_count)
                .expect("count fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(&x.to_be_bytes());
        blob.extend_from_slice(&commitment);
        blob.extend_from_slice(&[0u8; 32]); // digest patched after the loop
        blob.extend_from_slice(verification_key);
        blob.extend_from_slice(share_row);
        blobs.push(blob);
    }

    let mut parts: Vec<&[u8]> = Vec::with_capacity(commitments.len() + 1);
    parts.push(DOMAIN_DIGEST);
    for commitment in &commitments {
        parts.push(&commitment[..]);
    }
    let digest = shake256_32(&parts);

    let digest_offset = HEADER_LEN - 32;
    for blob in &mut blobs {
        blob[digest_offset..digest_offset + 32].copy_from_slice(&digest);
    }

    DealerOutput {
        verification_key: verification_key.to_vec(),
        shares: blobs,
        commitments,
        commitment_digest: digest,
    }
}

/// Parse and validate a share blob: magic, version, parameter tag,
/// bounds, lengths, and the self-commitment.
///
/// # Errors
///
/// See [`Error`]: malformed structure, wrong parameter set, or a
/// commitment mismatch (tampered blob).
pub fn parse_share(bytes: &[u8]) -> Result<PartyShare> {
    if bytes.len() < HEADER_LEN {
        return Err(Error::MalformedShare("blob shorter than the header"));
    }
    if bytes[..5] != SHARE_MAGIC {
        return Err(Error::MalformedShare("bad magic"));
    }
    if bytes[5] != SHARE_VERSION {
        return Err(Error::MalformedShare("unsupported blob version"));
    }
    let tag = u16::from_be_bytes([bytes[6], bytes[7]]);
    let params = ParameterSet::from_tag(tag).ok_or(Error::UnsupportedParameterSet(tag))?;
    let threshold = u32::from(u16::from_be_bytes([bytes[8], bytes[9]]));
    let party_count = u32::from(u16::from_be_bytes([bytes[10], bytes[11]]));
    let party_index = u16::from_be_bytes([bytes[12], bytes[13]]);
    if threshold == 0 || threshold > party_count {
        return Err(Error::MalformedShare("threshold out of range"));
    }
    if party_count == 0 || party_count > shamir::MAX_PARTY_COUNT {
        return Err(Error::MalformedShare("party count out of range"));
    }
    if party_index == 0 || u32::from(party_index) > party_count {
        return Err(Error::MalformedShare("party index out of range"));
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&bytes[14..46]);
    let mut commitment_digest = [0u8; 32];
    commitment_digest.copy_from_slice(&bytes[46..78]);

    // The tag fixes the parameter set and hence the trailing lengths
    // (2n verification key + 2n share bytes).
    let expected = HEADER_LEN + params.verification_key_size() + params.seed_size();
    if bytes.len() != expected {
        return Err(Error::MalformedShare(
            "blob length does not match parameter set",
        ));
    }

    let verification_key = bytes[HEADER_LEN..HEADER_LEN + params.verification_key_size()].to_vec();
    let share_bytes = bytes[HEADER_LEN + params.verification_key_size()..expected].to_vec();

    let recomputed = commitment_for(
        tag,
        threshold,
        party_count,
        party_index,
        &verification_key,
        &share_bytes,
    );
    if !bool::from(recomputed.ct_eq(&commitment)) {
        return Err(Error::ShareCommitmentMismatch);
    }

    Ok(PartyShare {
        params,
        threshold,
        party_count,
        party_index,
        verification_key,
        commitment,
        commitment_digest,
        share_bytes,
    })
}

/// Verify a parsed share against the dealer's published commitment list:
/// the party's own commitment must appear in the list, and the list
/// digest must match the digest embedded in the blob.
///
/// # Errors
///
/// [`Error::ShareCommitmentMismatch`] when the party's commitment is not
/// in the list, [`Error::ShareListMismatch`] when the digest disagrees.
pub fn verify_against_commitment_list(share: &PartyShare, commitments: &[[u8; 32]]) -> Result<()> {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(commitments.len() + 1);
    parts.push(DOMAIN_DIGEST);
    for commitment in commitments {
        parts.push(&commitment[..]);
    }
    let digest = shake256_32(&parts);
    if !bool::from(digest.ct_eq(share.commitment_digest())) {
        return Err(Error::ShareListMismatch("commitment list digest mismatch"));
    }
    if !commitments
        .iter()
        .any(|c| bool::from(c.ct_eq(share.commitment())))
    {
        return Err(Error::ShareCommitmentMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig;

    /// The sets the default-test crypto loops exercise with **real
    /// keypairs**: the original SHAKE-128 coverage, whose debug-build
    /// keygen cost fits the CI budget. Dealer sharing itself is pure
    /// GF(2^8) + SHAKE256 (no FIPS 205 computation), so every set is
    /// additionally covered cost-free by `blob_format_all_sets` below.
    const LOOP_SETS: [ParameterSet; 2] = [ParameterSet::Shake128s, ParameterSet::Shake128f];

    fn keypair_for(params: ParameterSet) -> sig::KeypairOutput {
        sig::keygen(params).expect("keygen")
    }

    #[test]
    fn dealer_round_trip_all_sets() {
        for params in LOOP_SETS {
            let kp = keypair_for(params);
            let out =
                dealer_share(&kp.seed, &kp.verification_key, params, 3, 5).expect("dealer share");
            assert_eq!(out.shares.len(), 5);
            assert_eq!(out.commitments.len(), 5);
            assert_eq!(out.verification_key, kp.verification_key);
            for (i, blob) in out.shares.iter().enumerate() {
                let parsed = parse_share(blob).expect("parse share");
                assert_eq!(parsed.party_index(), (i + 1) as u16);
                assert_eq!(parsed.threshold(), 3);
                assert_eq!(parsed.party_count(), 5);
                assert_eq!(parsed.params(), params);
                assert_eq!(parsed.verification_key(), kp.verification_key);
                assert_eq!(parsed.commitment(), &out.commitments[i]);
                assert_eq!(parsed.commitment_digest(), &out.commitment_digest);
                assert_eq!(parsed.share_bytes().len(), params.seed_size());
            }
        }
    }

    /// Dealer sharing involves no FIPS 205 computation, so the blob
    /// format, lengths, tags, and parsing are testable for **all**
    /// twelve parameter sets with synthetic (zero-filled) seeds and
    /// keys.
    #[test]
    fn blob_format_all_sets() {
        for params in ParameterSet::ALL {
            let seed = vec![0xA5u8; params.seed_size()];
            let verification_key = vec![0x5Au8; params.verification_key_size()];
            let out = dealer_share(&seed, &verification_key, params, 2, 3).expect("dealer share");
            assert_eq!(out.verification_key, verification_key);
            let blob_len = 78 + params.verification_key_size() + params.seed_size();
            for (i, blob) in out.shares.iter().enumerate() {
                assert_eq!(blob.len(), blob_len, "{params:?} blob length");
                let parsed = parse_share(blob).expect("parse share");
                assert_eq!(parsed.params(), params, "{params:?}");
                assert_eq!(parsed.party_index(), (i + 1) as u16);
                assert_eq!(parsed.threshold(), 2);
                assert_eq!(parsed.party_count(), 3);
                assert_eq!(parsed.verification_key(), &verification_key[..]);
                assert_eq!(parsed.share_bytes().len(), params.seed_size());
                assert_eq!(parsed.commitment(), &out.commitments[i]);
                assert_eq!(parsed.commitment_digest(), &out.commitment_digest);
            }
        }
    }

    #[test]
    fn tampered_share_is_rejected() {
        let kp = keypair_for(ParameterSet::Shake128s);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128s,
            2,
            3,
        )
        .expect("dealer");
        let mut blob = out.shares[1].clone();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        match parse_share(&blob) {
            Err(Error::ShareCommitmentMismatch) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("tampered share parsed successfully"),
        }
    }

    #[test]
    fn truncated_share_is_rejected() {
        let kp = keypair_for(ParameterSet::Shake128f);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128f,
            2,
            3,
        )
        .expect("dealer");
        let short = &out.shares[0][..out.shares[0].len() - 1];
        assert!(matches!(parse_share(short), Err(Error::MalformedShare(_))));
    }

    #[test]
    fn bad_magic_and_version_rejected() {
        let kp = keypair_for(ParameterSet::Shake128s);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128s,
            2,
            3,
        )
        .expect("dealer");
        let mut blob = out.shares[0].clone();
        blob[0] = b'X';
        assert!(matches!(
            parse_share(&blob),
            Err(Error::MalformedShare("bad magic"))
        ));
        let mut blob = out.shares[0].clone();
        blob[5] = 9;
        assert!(matches!(
            parse_share(&blob),
            Err(Error::MalformedShare("unsupported blob version"))
        ));
    }

    #[test]
    fn blobs_are_self_describing() {
        // parse_share takes the parameter set from the blob's tag —
        // there is no caller-side expectation to violate. Cross-set
        // misuse is caught at the session layer (scheme name vs. share
        // tag), not at parse time.
        let kp = keypair_for(ParameterSet::Shake128f);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128f,
            2,
            3,
        )
        .expect("dealer");
        let parsed = parse_share(&out.shares[0]).expect("self-describing parse");
        assert_eq!(parsed.params(), ParameterSet::Shake128f);
        assert_eq!(parsed.params().tag(), 1282);
    }

    #[test]
    fn wrong_length_seed_and_key_rejected() {
        let kp = keypair_for(ParameterSet::Shake128s);
        let err = dealer_share(
            &[0u8; 10],
            &kp.verification_key,
            ParameterSet::Shake128s,
            1,
            2,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidSeedLength {
                expected: 32,
                found: 10
            }
        ));
        let err = dealer_share(&kp.seed, &[0u8; 31], ParameterSet::Shake128s, 1, 2).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidVerificationKeyLength {
                expected: 32,
                found: 31
            }
        ));
        // The same validation against a 192-level set (2n = 48), where
        // the expected sizes differ from the original 128-level ones.
        let err = dealer_share(
            &[0u8; 32],
            &vec![0u8; ParameterSet::Shake192s.verification_key_size()],
            ParameterSet::Shake192s,
            1,
            2,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidSeedLength {
                expected: 48,
                found: 32
            }
        ));
    }

    #[test]
    fn invalid_threshold_rejected() {
        let kp = keypair_for(ParameterSet::Shake128s);
        assert!(matches!(
            dealer_share(
                &kp.seed,
                &kp.verification_key,
                ParameterSet::Shake128s,
                0,
                3
            ),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            dealer_share(
                &kp.seed,
                &kp.verification_key,
                ParameterSet::Shake128s,
                4,
                3
            ),
            Err(Error::RosterConfig(_))
        ));
    }

    #[test]
    fn commitment_list_verification() {
        let kp = keypair_for(ParameterSet::Shake128s);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128s,
            3,
            5,
        )
        .expect("dealer");
        let parsed = parse_share(&out.shares[2]).expect("parse");
        verify_against_commitment_list(&parsed, &out.commitments).expect("list verifies");

        // A truncated list fails the digest check first: the digest is
        // computed over exactly the list supplied.
        let short_list = &out.commitments[..4];
        assert!(matches!(
            verify_against_commitment_list(&parsed, short_list),
            Err(Error::ShareListMismatch(_))
        ));

        // A list with one commitment swapped fails the digest check.
        let mut tampered_list = out.commitments.clone();
        tampered_list[0][0] ^= 0x01;
        assert!(matches!(
            verify_against_commitment_list(&parsed, &tampered_list),
            Err(Error::ShareListMismatch(_))
        ));
    }

    #[test]
    fn embedded_key_is_the_key_of_the_shared_seed() {
        // The embedded verification key must be the key OF the shared
        // seed: signing with the original seed must produce a signature
        // the embedded key verifies.
        let kp = keypair_for(ParameterSet::Shake128s);
        let out = dealer_share(
            &kp.seed,
            &kp.verification_key,
            ParameterSet::Shake128s,
            2,
            3,
        )
        .expect("dealer");
        let signature = crate::sig::sign(
            ParameterSet::Shake128s,
            &kp.seed,
            &out.verification_key,
            b"embedded key check",
        )
        .expect("sign");
        crate::sig::verify(
            ParameterSet::Shake128s,
            &out.verification_key,
            b"embedded key check",
            &signature,
        )
        .expect("the embedded key verifies the original key's signature");
    }
}
