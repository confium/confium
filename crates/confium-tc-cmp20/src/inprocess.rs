//! In-process synchronous driver for CMP20 DKG, dealer sharing and
//! signing, for P-256, P-384 and P-521.
//!
//! Thin wrapper over [`confium_tc::inprocess`] that names the CMP20
//! schemes and pulls the joint public key out of the first share. All
//! multi-round routing logic lives in the framework driver; the dealer
//! flow (which carries a secret in the dealer's session params) has its
//! own small driver here.
//!
//! ## Output wire format
//!
//! [`keygen`] / [`keygen_p384`] / [`keygen_p521`] return
//! `(shares, public_key)` where:
//!
//! - `shares[i]` is the opaque `Cmp20Share::to_bytes()` encoding for
//!   party `i`.
//! - `public_key` is the SEC1 compressed encoding of the joint point
//!   (33 bytes P-256, 49 bytes P-384, 67 bytes P-521).
//!
//! [`sign`] / [`sign_p384`] / [`sign_p521`] return a raw `r || s`
//! ECDSA signature (64 bytes P-256, 96 bytes P-384, 132 bytes P-521).
//! Verify with the curve's `ecdsa::VerifyingKey`.
//!
//! ## Security note
//!
//! The in-process MtA sub-round is the simplified path (products
//! computed in the clear). This driver inherits that property. See
//! [`crate::mta`] and [`crate::paillier_mta`] for the proved path.

use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};

use confium_tc::Result;
use confium_tc::inprocess as driver;
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::registry::{RoundResult, SessionImpl};
use confium_tc::session::SessionParams;

use crate::curve::{AffineOf, Cmp20Curve};
use crate::dealer::DealerDkg;
use crate::share::Cmp20Share;

/// Outcome of a single CMP20 DKG run: N share blobs plus the joint
/// public key.
#[derive(Debug, Clone)]
pub struct KeygenOutput {
    /// One share blob per party, in roster order (0-based index matches
    /// `party_idx` of the share after subtracting 1).
    pub shares: Vec<Vec<u8>>,
    /// SEC1 compressed encoding of the joint public key.
    pub public_key: Vec<u8>,
}

/// Drive the CMP20 non-interactive DKG in-process for `party_count`
/// parties at threshold `threshold`, over P-256.
///
/// `threshold` must be in `1..=party_count`. All parties are in-process
/// (`Party::inproc`), identified as `p0`, `p1`, … `p{n-1}`.
pub fn keygen(threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    keygen_for::<p256::NistP256>(crate::DKG_SCHEME_NAME, threshold, party_count)
}

/// Drive the CMP20 non-interactive DKG in-process over P-384.
pub fn keygen_p384(threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    keygen_for::<p384::NistP384>(crate::P384_DKG_SCHEME_NAME, threshold, party_count)
}

/// Drive the CMP20 non-interactive DKG in-process over P-521.
pub fn keygen_p521(threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    keygen_for::<p521::NistP521>(crate::P521_DKG_SCHEME_NAME, threshold, party_count)
}

/// Non-interactive CMP20 DKG over brainpoolP512r1.
///
/// # Errors
///
/// See [`keygen_p256`].
pub fn keygen_bp512(threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    keygen_for::<confium_bp512::BrainpoolP512r1>(
        crate::BP512_DKG_SCHEME_NAME,
        threshold,
        party_count,
    )
}

/// Non-interactive CMP20 DKG over secp256k1.
///
/// # Errors
///
/// See [`keygen_p256`].
pub fn keygen_secp256k1(threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    keygen_for::<k256::Secp256k1>(crate::SECP256K1_DKG_SCHEME_NAME, threshold, party_count)
}

fn keygen_for<C: Cmp20Curve>(
    scheme: &str,
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    let shares = driver::run_dkg(scheme, threshold, party_count)?;
    let first = Cmp20Share::<C>::from_bytes(&shares[0])?;
    let public_key: Vec<u8> = first.public_key.to_sec1_point(true).as_bytes().to_vec();
    Ok(KeygenOutput { shares, public_key })
}

/// Share an existing P-256 scalar with a dealer-based Feldman VSS.
///
/// `secret` is the big-endian scalar (32 bytes). The resulting joint
/// public key equals `secret * G` — the original public key — and the
/// returned shares sign through [`sign`] like DKG shares. The caller
/// must destroy `secret` after this returns (issue #368 ceremony
/// tooling).
pub fn dealer_share(secret: &[u8], threshold: u32, party_count: usize) -> Result<KeygenOutput> {
    dealer_share_for::<p256::NistP256>(crate::DEALER_SCHEME_NAME, secret, threshold, party_count)
}

/// Share an existing P-384 scalar (48-byte big-endian scalar).
pub fn dealer_share_p384(
    secret: &[u8],
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput> {
    dealer_share_for::<p384::NistP384>(
        crate::P384_DEALER_SCHEME_NAME,
        secret,
        threshold,
        party_count,
    )
}

/// Share an existing P-521 scalar (66-byte big-endian scalar).
pub fn dealer_share_p521(
    secret: &[u8],
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput> {
    dealer_share_for::<p521::NistP521>(
        crate::P521_DEALER_SCHEME_NAME,
        secret,
        threshold,
        party_count,
    )
}

/// Share an existing brainpoolP512r1 scalar (64-byte big-endian scalar).
pub fn dealer_share_bp512(
    secret: &[u8],
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput> {
    dealer_share_for::<confium_bp512::BrainpoolP512r1>(
        crate::BP512_DEALER_SCHEME_NAME,
        secret,
        threshold,
        party_count,
    )
}

/// Share an existing secp256k1 scalar (32-byte big-endian scalar).
pub fn dealer_share_secp256k1(
    secret: &[u8],
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput> {
    dealer_share_for::<k256::Secp256k1>(
        crate::SECP256K1_DEALER_SCHEME_NAME,
        secret,
        threshold,
        party_count,
    )
}

fn dealer_share_for<C: Cmp20Curve>(
    scheme: &str,
    secret: &[u8],
    threshold: u32,
    party_count: usize,
) -> Result<KeygenOutput>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    let party_ids: Vec<String> = (0..party_count).map(|i| format!("p{}", i)).collect();
    let mut sessions: Vec<Box<dyn SessionImpl>> = (0..party_count)
        .map(|i| {
            let roster: Vec<Party> = (0..party_count)
                .map(|j| Party::inproc(format!("p{}", j)))
                .collect();
            let params = SessionParams {
                scheme: scheme.to_string(),
                parties: PartyList::from_parties(roster),
                threshold,
                this_party_idx: i,
                local_share: None,
                message: if i == 0 { Some(secret.to_vec()) } else { None },
            };
            DealerDkg::<C>::build_session(&params)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut outgoing_r1: Vec<Vec<Message>> = Vec::new();
    for sess in sessions.iter_mut() {
        let r: RoundResult = sess.round(&[])?;
        outgoing_r1.push(r.outgoing);
    }

    let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); party_count];
    for (sender_pos, outs) in outgoing_r1.iter().enumerate() {
        for m in outs {
            for (recv_pos, pid) in party_ids.iter().enumerate() {
                if recv_pos == sender_pos {
                    continue;
                }
                if m.is_for(pid) {
                    incoming[recv_pos].push(m.clone());
                }
            }
        }
    }

    let mut shares = Vec::with_capacity(party_count);
    for (i, sess) in sessions.iter_mut().enumerate() {
        let r = sess.round(&incoming[i])?;
        if !r.complete {
            return Err(confium_tc::error::SessionNotCompleteSnafu {}.build());
        }
        shares.push(sess.result()?);
    }

    let first = Cmp20Share::<C>::from_bytes(&shares[0])?;
    let public_key = first.public_key.to_sec1_point(true).as_bytes().to_vec();
    Ok(KeygenOutput { shares, public_key })
}

/// Drive a CMP20 signing session in-process using `share_blobs` (each
/// a `Cmp20Share::to_bytes()` blob from a previous [`keygen`]) at
/// threshold `threshold`, over P-256. Returns the raw `(r, s)` ECDSA
/// signature.
///
/// `share_blobs.len()` must be `>= threshold`. The supplied shares must
/// all share the same joint public key — the protocol will otherwise
/// silently produce an invalid signature.
pub fn sign(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(crate::SIGN_SCHEME_NAME, share_blobs, threshold, message)
}

/// P-384 signing counterpart of [`sign`].
pub fn sign_p384(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(
        crate::P384_SIGN_SCHEME_NAME,
        share_blobs,
        threshold,
        message,
    )
}

/// P-521 signing counterpart of [`sign`].
pub fn sign_p521(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(
        crate::P521_SIGN_SCHEME_NAME,
        share_blobs,
        threshold,
        message,
    )
}

/// brainpoolP512r1 signing counterpart of [`sign`].
pub fn sign_bp512(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(
        crate::BP512_SIGN_SCHEME_NAME,
        share_blobs,
        threshold,
        message,
    )
}

/// secp256k1 signing counterpart of [`sign`].
pub fn sign_secp256k1(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(
        crate::SECP256K1_SIGN_SCHEME_NAME,
        share_blobs,
        threshold,
        message,
    )
}

/// Sign `messages.len()` messages against the same joint key without
/// re-running DKG. Reuses the same `share_blobs` for every message.
///
/// Returns one signature per input message in input order.
pub fn sign_batch(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    messages: &[&[u8]],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        out.push(sign(share_blobs, threshold, msg)?);
    }
    Ok(out)
}

/// P-384 batch-signing counterpart of [`sign_batch`].
pub fn sign_batch_p384(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    messages: &[&[u8]],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        out.push(sign_p384(share_blobs, threshold, msg)?);
    }
    Ok(out)
}

/// P-521 batch-signing counterpart of [`sign_batch`].
pub fn sign_batch_p521(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    messages: &[&[u8]],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        out.push(sign_p521(share_blobs, threshold, msg)?);
    }
    Ok(out)
}

/// Decode a SEC1 compressed P-256 public key.
pub fn decode_public_key(bytes: &[u8]) -> Result<AffineOf<p256::NistP256>> {
    crate::curve::decode_affine::<p256::NistP256>(bytes)
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))
}

/// Decode a SEC1 compressed P-384 public key.
pub fn decode_public_key_p384(bytes: &[u8]) -> Result<AffineOf<p384::NistP384>> {
    crate::curve::decode_affine::<p384::NistP384>(bytes)
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))
}

/// Decode a SEC1 compressed P-521 public key.
pub fn decode_public_key_p521(bytes: &[u8]) -> Result<AffineOf<p521::NistP521>> {
    crate::curve::decode_affine::<p521::NistP521>(bytes)
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))
}

/// Decode a SEC1 compressed brainpoolP512r1 public key.
pub fn decode_public_key_bp512(bytes: &[u8]) -> Result<AffineOf<confium_bp512::BrainpoolP512r1>> {
    crate::curve::decode_affine::<confium_bp512::BrainpoolP512r1>(bytes)
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))
}

/// Decode a SEC1 compressed secp256k1 public key.
pub fn decode_public_key_secp256k1(bytes: &[u8]) -> Result<AffineOf<k256::Secp256k1>> {
    crate::curve::decode_affine::<k256::Secp256k1>(bytes)
        .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

    #[test]
    fn keygen_and_sign_round_trip() {
        let kg = keygen(2, 3).expect("dkg");
        assert_eq!(kg.shares.len(), 3);
        assert_eq!(kg.public_key.len(), 33);

        let sig = sign(&kg.shares[..2], 2, b"hello cmp20").expect("sign");
        assert_eq!(sig.len(), 64);

        let pk = decode_public_key(&kg.public_key).expect("pk decode");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"hello cmp20", &s).expect("verify ok");
    }

    #[test]
    fn keygen_below_threshold_sign_errors() {
        let kg = keygen(3, 5).expect("dkg");
        let err = sign(&kg.shares[..2], 3, b"msg");
        assert!(err.is_err());
    }

    #[test]
    fn keygen_full_committee_signs_and_verifies() {
        let kg = keygen(3, 3).expect("dkg");
        let sig = sign(&kg.shares, 3, b"all-three").expect("sign");
        let pk = decode_public_key(&kg.public_key).expect("pk decode");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"all-three", &s).expect("verify ok");
    }

    /// Single-holder (threshold = 1, one party) is threshold = 1 through
    /// the same API (#386). The DKG's peerless roster must assemble from
    /// the self-evaluation + self-commitment alone — the framework never
    /// delivers incoming messages when there are no peers to send them.
    #[test]
    fn single_holder_1_of_1_signs_and_verifies() {
        let kg = keygen(1, 1).expect("1-of-1 dkg");
        assert_eq!(kg.shares.len(), 1);
        assert_eq!(kg.public_key.len(), 33);

        let sig = sign(&kg.shares, 1, b"single holder").expect("1-of-1 sign");
        assert_eq!(sig.len(), 64);

        let pk = decode_public_key(&kg.public_key).expect("pk decode");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"single holder", &s).expect("verify ok");
        assert!(
            vk.verify(b"tampered", &s).is_err(),
            "tampered message must reject"
        );
    }

    #[test]
    fn keygen_rejects_corrupt_share_magic() {
        let kg = keygen(2, 3).expect("dkg");
        let mut corrupt = kg.shares[0].clone();
        corrupt[0] = b'X';
        let err = sign(&[corrupt], 1, b"msg");
        assert!(err.is_err());
    }

    #[test]
    fn sign_batch_produces_one_sig_per_message() {
        let kg = keygen(2, 3).expect("dkg");
        let messages: Vec<&[u8]> = vec![b"msg-a", b"msg-b", b"msg-c", b"msg-d"];
        let sigs = sign_batch(&kg.shares[..2], 2, &messages).expect("batch sign");
        assert_eq!(sigs.len(), 4);
        for s in &sigs {
            assert_eq!(s.len(), 64);
        }
    }

    #[test]
    fn p384_keygen_and_sign_round_trip() {
        use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let kg = keygen_p384(2, 3).expect("p384 dkg");
        assert_eq!(kg.shares.len(), 3);
        assert_eq!(kg.public_key.len(), 49);

        let sig = sign_p384(&kg.shares[..2], 2, b"hello cmp20 p384").expect("p384 sign");
        assert_eq!(sig.len(), 96);

        let pk = decode_public_key_p384(&kg.public_key).expect("pk decode");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"hello cmp20 p384", &s).expect("verify ok");
    }

    #[test]
    fn p384_below_threshold_sign_errors() {
        let kg = keygen_p384(3, 5).expect("p384 dkg");
        assert!(sign_p384(&kg.shares[..2], 3, b"msg").is_err());
    }

    #[test]
    fn p384_three_of_five_any_subset_verifies() {
        use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let kg = keygen_p384(3, 5).expect("p384 dkg");
        let vk = VerifyingKey::from_affine(decode_public_key_p384(&kg.public_key).expect("pk"))
            .expect("vk");
        for subset in [&kg.shares[0..3], &kg.shares[1..4], &kg.shares[2..5]] {
            let sig = sign_p384(subset, 3, b"subset message").expect("sign");
            let s = Signature::from_slice(&sig).expect("parse sig");
            vk.verify(b"subset message", &s).expect("verify");
        }
    }

    #[test]
    fn dealer_share_signs_and_preserves_public_key() {
        use elliptic_curve::Group;
        use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        // Existing P-384 scalar, e.g. imported from a release key.
        let d = crate::curve::hash_to_scalar::<p384::NistP384>(b"existing p384 release key");
        let g = crate::curve::ProjectiveOf::<p384::NistP384>::generator();
        let original_pk = (g * d).to_affine().to_sec1_point(true).as_bytes().to_vec();
        let secret = crate::curve::scalar_to_repr::<p384::NistP384>(&d);

        let kg = dealer_share_p384(&secret, 2, 3).expect("dealer share");
        assert_eq!(kg.public_key, original_pk, "public key must not change");

        let sig = sign_p384(&kg.shares[..2], 2, b"dealer-signed").expect("sign");
        let vk = VerifyingKey::from_affine(decode_public_key_p384(&kg.public_key).expect("pk"))
            .expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"dealer-signed", &s).expect("verify");
    }

    #[test]
    fn p521_keygen_and_sign_round_trip() {
        use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let kg = keygen_p521(2, 3).expect("p521 dkg");
        assert_eq!(kg.shares.len(), 3);
        assert_eq!(kg.public_key.len(), 67);

        let sig = sign_p521(&kg.shares[..2], 2, b"hello cmp20 p521").expect("p521 sign");
        assert_eq!(sig.len(), 132);

        let pk = decode_public_key_p521(&kg.public_key).expect("pk decode");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("parse sig");
        vk.verify(b"hello cmp20 p521", &s).expect("verify ok");
    }

    #[test]
    fn p521_below_threshold_sign_errors() {
        let kg = keygen_p521(3, 5).expect("p521 dkg");
        assert!(sign_p521(&kg.shares[..2], 3, b"msg").is_err());
    }

    #[test]
    fn p521_three_of_five_any_subset_verifies() {
        use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let kg = keygen_p521(3, 5).expect("p521 dkg");
        let vk = VerifyingKey::from_affine(decode_public_key_p521(&kg.public_key).expect("pk"))
            .expect("vk");
        // Prefix, non-prefix, and scattered subsets — all must produce
        // a signature verifying under the same joint key.
        let scattered = [
            kg.shares[0].clone(),
            kg.shares[2].clone(),
            kg.shares[4].clone(),
        ];
        for subset in [
            &kg.shares[0..3],
            &kg.shares[1..4],
            &kg.shares[2..5],
            scattered.as_slice(),
        ] {
            let sig = sign_p521(subset, 3, b"subset message").expect("sign");
            let s = Signature::from_slice(&sig).expect("parse sig");
            vk.verify(b"subset message", &s).expect("verify");
        }
    }

    #[test]
    fn p521_dealer_ceremony_three_of_five_signs_with_non_prefix_subsets() {
        use elliptic_curve::Group;
        use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        // Existing P-521 scalar, e.g. imported from a release key. The
        // dealer splits it on an air-gapped machine and destroys it
        // afterwards (issue #368 ceremony tooling); the public key the
        // verifiers already trust must survive byte-for-byte.
        let d = crate::curve::hash_to_scalar::<p521::NistP521>(b"existing p521 ceremony key");
        let g = crate::curve::ProjectiveOf::<p521::NistP521>::generator();
        let original_pk = (g * d).to_affine().to_sec1_point(true).as_bytes().to_vec();
        let secret = crate::curve::scalar_to_repr::<p521::NistP521>(&d);

        let kg = dealer_share_p521(&secret, 3, 5).expect("dealer share");
        assert_eq!(kg.shares.len(), 5);
        assert_eq!(kg.public_key, original_pk, "public key must not change");

        let vk = VerifyingKey::from_affine(decode_public_key_p521(&kg.public_key).expect("pk"))
            .expect("vk");

        // Prefix [1,2,3], non-prefix [2,3,4] and scattered [1,3,5]
        // coalitions all sign under the unchanged public key.
        let prefix = kg.shares[0..3].to_vec();
        let non_prefix = kg.shares[2..5].to_vec();
        let scattered = [
            kg.shares[0].clone(),
            kg.shares[2].clone(),
            kg.shares[4].clone(),
        ];
        for subset in [&prefix[..], &non_prefix[..], &scattered[..]] {
            let sig = sign_p521(subset, 3, b"dealer ceremony").expect("sign");
            assert_eq!(sig.len(), 132);
            let s = Signature::from_slice(&sig).expect("parse sig");
            vk.verify(b"dealer ceremony", &s).expect("verify");
        }

        // Negative: 2 shares cannot meet the 3-of-5 threshold.
        assert!(sign_p521(&kg.shares[..2], 3, b"dealer ceremony").is_err());
    }

    #[test]
    fn p521_corrupt_share_magic_rejected() {
        let kg = keygen_p521(2, 3).expect("p521 dkg");
        let mut corrupt = kg.shares[0].clone();
        corrupt[0] = b'X';
        let err = sign_p521(&[corrupt], 1, b"msg");
        assert!(err.is_err());
    }

    #[test]
    fn p521_sign_batch_produces_one_sig_per_message() {
        let kg = keygen_p521(2, 3).expect("p521 dkg");
        let messages: Vec<&[u8]> = vec![b"p521-a", b"p521-b", b"p521-c"];
        let sigs = sign_batch_p521(&kg.shares[..2], 2, &messages).expect("batch sign");
        assert_eq!(sigs.len(), 3);
        for s in &sigs {
            assert_eq!(s.len(), 132);
        }
    }
}
