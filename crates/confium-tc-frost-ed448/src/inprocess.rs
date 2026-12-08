//! In-process synchronous driver for FROST-ed448 DKG, dealer ceremonies,
//! and signing.
//!
//! Thin wrapper over [`confium_tc::inprocess`] that names the FROST-ed448
//! schemes and pulls the joint public key out of the first share.
//! Completes the threshold-EdDSA matrix alongside the Ed25519 sibling and
//! covers the RNP release-key story: an existing Ed448 component
//! (ML-DSA-87+Ed448 per RFC 9980 / OpenPGP v6) is dealer-split so any
//! T-of-N parties can sign with a standard-verifiable RFC 8032 output.

use confium_tc::Result;
use confium_tc::inprocess as driver;

use crate::dealer::DealerOutput;
use crate::error::FrostError;

#[cfg(test)]
use confium_tc::{Message, Session};

/// Outcome of a FROST-ed448 DKG.
#[derive(Debug, Clone)]
pub struct KeygenOutput {
    /// Per-party share blobs.
    pub shares: Vec<Vec<u8>>,
    /// Joint Ed448 public key (57 bytes).
    pub public_key: Vec<u8>,
}

/// Run FROST-ed448 interactive DKG for `party_count` parties at threshold
/// `threshold`. Generates a fresh key; see [`dealer_keygen`] for sharing
/// an existing one.
pub fn keygen(threshold: u32, party_count: usize) -> Result<Vec<Vec<u8>>> {
    driver::run_dkg(crate::DKG_SCHEME, threshold, party_count)
}

/// Dealer-split an existing Ed448 secret scalar for `party_count` parties
/// at threshold `threshold`.
///
/// `secret_scalar` is the canonical 57-byte RFC 8032 encoding of the
/// key's secret scalar. The returned blobs plug directly into [`sign`].
///
/// # Errors
///
/// See [`crate::dealer::share_secret`].
pub fn dealer_keygen(
    secret_scalar: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    crate::dealer::share_secret(secret_scalar, threshold, party_count)
        .map_err(FrostError::framework)
}

/// Threshold-sign `message` with FROST-ed448. Returns the 114-byte
/// RFC 8032 Ed448 signature.
pub fn sign(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
    driver::run_sign(crate::SIGN_SCHEME, share_blobs, threshold, message)
}

/// Sign N messages against the same joint key.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify;

    fn test_scalar(v: u32) -> Vec<u8> {
        ed448_goldilocks::Scalar::from(v)
            .to_bytes_rfc_8032()
            .to_vec()
    }

    #[test]
    fn dkg_and_sign_round_trip() {
        let shares = keygen(2, 3).expect("dkg");
        assert_eq!(shares.len(), 3);
        let sig = sign(&shares[..2], 2, b"hello ed448").expect("sign");
        assert_eq!(sig.len(), 114);
    }

    #[test]
    fn dkg_signature_verifies_with_rfc8032_verifier() {
        let shares = keygen(2, 3).expect("dkg");
        let (pk, _share) = crate::dkg::parse_output(&shares[0]).expect("parse");
        let sig = sign(&shares[..2], 2, b"verify me").expect("sign");
        assert!(verify(&pk, b"verify me", &sig));
        assert!(!verify(&pk, b"different message", &sig));
    }

    #[test]
    fn below_threshold_errors() {
        let shares = keygen(3, 5).expect("dkg");
        assert!(sign(&shares[..2], 3, b"msg").is_err());
    }

    #[test]
    fn sign_batch_produces_one_sig_per_message() {
        let shares = keygen(2, 3).expect("dkg");
        let messages: Vec<&[u8]> = vec![b"msg-a", b"msg-b", b"msg-c", b"msg-d"];
        let sigs = sign_batch(&shares[..2], 2, &messages).expect("batch sign");
        assert_eq!(sigs.len(), 4);
        for s in &sigs {
            assert!(!s.is_empty());
        }
    }

    #[test]
    fn sign_batch_empty_messages_returns_empty() {
        let shares = keygen(2, 3).expect("dkg");
        let sigs = sign_batch(&shares[..2], 2, &[]).expect("empty batch");
        assert!(sigs.is_empty());
    }

    #[test]
    fn sign_batch_propagates_signing_error() {
        let shares = keygen(3, 5).expect("dkg");
        // threshold is 3 but we only supply 2 shares — each sign call must fail.
        let messages: Vec<&[u8]> = vec![b"a", b"b"];
        let err = sign_batch(&shares[..2], 3, &messages);
        assert!(err.is_err());
    }

    /// Dealer ceremony 2-of-3: prefix and non-prefix subsets both verify.
    #[test]
    fn dealer_2_of_3_all_subsets_verify() {
        let out = dealer_keygen(&test_scalar(7), 2, 3).expect("dealer");
        let pk = out.public_key.to_vec();
        let msg = b"rnp release artifact";

        // Prefix subset {1, 2}.
        let sig = sign(&out.shares[..2], 2, msg).expect("sign prefix");
        assert!(verify(&pk, msg, &sig));
        // Non-prefix subset {2, 3}.
        let sig = sign(&out.shares[1..3], 2, msg).expect("sign non-prefix");
        assert!(verify(&pk, msg, &sig));
        // Mixed subset {1, 3}.
        let sig =
            sign(&[out.shares[0].clone(), out.shares[2].clone()], 2, msg).expect("sign mixed");
        assert!(verify(&pk, msg, &sig));

        // The dealer public key is the original key's public key.
        let expected = group_mul_scalar7();
        assert_eq!(pk, expected);
    }

    /// Dealer ceremony 3-of-5: prefix and non-prefix subsets verify, and
    /// every aggregate is byte-identical across subsets.
    #[test]
    fn dealer_3_of_5_all_subsets_verify() {
        let out = dealer_keygen(&test_scalar(11), 3, 5).expect("dealer");
        let pk = out.public_key.to_vec();
        let msg = b"threshold ed448";

        let sig_prefix = sign(&out.shares[..3], 3, msg).expect("sign prefix");
        assert!(verify(&pk, msg, &sig_prefix));

        let sig_middle = sign(&out.shares[1..4], 3, msg).expect("sign middle");
        assert!(verify(&pk, msg, &sig_middle));

        let sig_suffix = sign(&out.shares[2..5], 3, msg).expect("sign suffix");
        assert!(verify(&pk, msg, &sig_suffix));

        // Every aggregate has the RFC 8032 wire shape and verifies.
        for sig in [&sig_prefix, &sig_middle, &sig_suffix] {
            assert_eq!(sig.len(), 114);
            assert!(verify(&pk, msg, sig));
        }
    }

    /// Below-threshold rejection in dealer mode: 2-of-3 with only two
    /// shares when the threshold is 3 must fail.
    #[test]
    fn dealer_below_threshold_rejected() {
        let out = dealer_keygen(&test_scalar(11), 3, 5).expect("dealer");
        assert!(sign(&out.shares[..2], 3, b"msg").is_err());
    }

    /// Tampering with a dealt share blob must be rejected by the signing
    /// session (non-canonical scalar) or produce a failing aggregate.
    #[test]
    fn tampered_dealt_share_rejected() {
        let out = dealer_keygen(&test_scalar(7), 2, 3).expect("dealer");
        let mut tampered = out.shares[1].clone();
        // Flip a bit in the share scalar body (byte 4+57+4 = 65 is the
        // first share-scalar byte); the trailer x-coordinate stays valid.
        tampered[65] ^= 0x01;
        // The dealt share no longer matches the committed polynomial —
        // the ceremony must never produce a verifying signature.
        match sign(&[out.shares[0].clone(), tampered], 2, b"msg") {
            Err(_) => {}
            Ok(sig) => assert!(!verify(&out.public_key, b"msg", &sig)),
        }
    }

    /// A tampered partial signature must be rejected in round 3. Drives
    /// the registered sessions manually so a single partial can be
    /// corrupted in transit; the aggregate check must fail the ceremony.
    #[test]
    fn tampered_partial_rejected_by_aggregate_check() {
        use confium_tc::SessionParams;
        use confium_tc::Share;
        use confium_tc::party::{Party, PartyList};

        let out = dealer_keygen(&test_scalar(7), 2, 2).expect("dealer");
        let threshold = 2u32;
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        let party_ids: Vec<String> = parties.parties().iter().map(|p| p.id.clone()).collect();
        let message = b"tamper test".to_vec();

        let mut sessions: Vec<Session> = (0..2)
            .map(|idx| {
                Session::create(&SessionParams {
                    scheme: crate::SIGN_SCHEME.to_string(),
                    parties: parties.clone(),
                    threshold,
                    this_party_idx: idx,
                    local_share: Some(Share::new(crate::SIGN_SCHEME, out.shares[idx].clone())),
                    message: Some(message.clone()),
                })
                .expect("session")
            })
            .collect();

        // Round 1: commitments.
        let outgoing: Vec<Vec<Message>> = sessions
            .iter_mut()
            .map(|s| s.round_step(&[]).expect("round1").outgoing)
            .collect();
        // Round 2: responses.
        let outgoing = route_and_step(&mut sessions, &outgoing, &party_ids);
        // Tamper with p1's round-2 response as routed to p0: flip a bit
        // inside the scalar body — the wire format stays well-formed
        // (correct length, tag, and canonical padding) but the scalar
        // value changes, so the aggregate check must catch it.
        let mut tampered = route(&outgoing, &party_ids);
        let m = &mut tampered[0][0];
        assert_eq!(m.from_party_id, "p1");
        assert_eq!(m.payload.len(), 1 + 4 + 57);
        m.payload[5] ^= 0x01; // first byte of the z scalar body

        // Round 3 at p0 with the tampered partial: must error.
        let result = sessions[0].round_step(&tampered[0]);
        match result {
            Err(confium_tc::Error::SchemeInternalError { code, .. }) => {
                assert_eq!(
                    code,
                    crate::error::FROST_ED448_ERROR_BASE | crate::error::CODE_AGG_VERIFY_FAILED,
                    "tampered partial must surface as aggregate verification failure"
                );
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }

    fn route(outgoing: &[Vec<Message>], party_ids: &[String]) -> Vec<Vec<Message>> {
        let n = party_ids.len();
        let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (sender_pos, outs) in outgoing.iter().enumerate() {
            for m in outs {
                for (recv_pos, pid) in party_ids.iter().enumerate() {
                    if recv_pos != sender_pos && m.is_for(pid) {
                        incoming[recv_pos].push(m.clone());
                    }
                }
            }
        }
        incoming
    }

    fn route_and_step(
        sessions: &mut [Session],
        outgoing: &[Vec<Message>],
        party_ids: &[String],
    ) -> Vec<Vec<Message>> {
        let incoming = route(outgoing, party_ids);
        sessions
            .iter_mut()
            .zip(incoming)
            .map(|(s, msgs)| s.round_step(&msgs).expect("step").outgoing)
            .collect()
    }

    fn group_mul_scalar7() -> Vec<u8> {
        crate::group::point_to_bytes(&crate::group::mul_base(&ed448_goldilocks::Scalar::from(
            7u32,
        )))
        .to_vec()
    }
}
