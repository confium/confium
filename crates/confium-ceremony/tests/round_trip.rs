//! Full ceremony round trips per dealer family, plus tamper,
//! below-threshold, and trust-model rejection tests (issue #368).

use confium_ceremony::{AttestationKind, Ceremony, CeremonyError, DealerScheme, DealerSigner};
use confium_tc::registry;
use sha2::{Digest, Sha256, Sha384};

/// Fixed 32-byte P-256 dealer material: a SHA-256 digest with the top
/// nibble masked so the scalar is canonical (< curve order) and
/// nonzero.
fn cmp20_p256_key(label: &[u8]) -> Vec<u8> {
    let mut key = Sha256::digest(label).to_vec();
    key[0] &= 0x0F;
    key
}

/// Fixed 48-byte P-384 dealer material (same masking; the P-384 order
/// begins `0xFF..`, so a masked-top-byte digest is always canonical).
fn cmp20_p384_key(label: &[u8]) -> Vec<u8> {
    let mut key = Sha384::digest(label).to_vec();
    key[0] &= 0x0F;
    key
}

/// Fixed ML-DSA-87 expanded signing key from a test seed, mirroring
/// the `confium-tc-ml-dsa` test pattern.
fn mldsa87_expanded_key() -> Vec<u8> {
    #[allow(deprecated)]
    {
        let ssk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&[0x2Au8; 32].into());
        ssk.expanded_key().to_expanded().to_vec()
    }
}

/// Dealer session encoding of the fixture RSA-2048 key:
/// `n_len[2] | n | e_len[2] | e | d_len[4] | d` — the same bytes
/// `confium_tc_rsa::RsaKeyMaterial::to_bytes` produces, matching the
/// `confium-tc-rsa` fixture pattern.
fn rsa2048_material() -> Vec<u8> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let key =
        rsa::PrivateKey::from_pkcs1_pem(include_str!("fixtures/rsa2048.pem")).expect("fixture");
    let n = key.n().to_be_bytes();
    let e = key.e().to_be_bytes();
    let d = key.d().to_be_bytes();
    let mut out = Vec::with_capacity(8 + n.len() + e.len() + d.len());
    out.extend_from_slice(&u16::try_from(n.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&n);
    out.extend_from_slice(&u16::try_from(e.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&e);
    out.extend_from_slice(&u32::try_from(d.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&d);
    out
}

/// Split, verify, attest (both trust models), and rotate one family.
fn assert_full_round_trip(scheme: DealerScheme, key_material: &[u8], threshold: u32) {
    let party_count = 3u32.max(threshold);
    let transcript = Ceremony::split(scheme, key_material, threshold, party_count).expect("split");
    Ceremony::verify(&transcript).expect("verify");

    assert_eq!(transcript.scheme, scheme.name());
    assert_eq!(transcript.parties.len(), party_count as usize);
    assert_eq!(transcript.share_deliveries.len(), party_count as usize);
    assert!(!transcript.ceremony_id.is_empty());

    // Unkeyed attestation: hash-bound trust model.
    let attestation = Ceremony::attest_destruction(&transcript, None).expect("attest");
    assert_eq!(attestation.kind, AttestationKind::Digest);
    Ceremony::verify_attestation(&transcript, &attestation, None)
        .expect("unkeyed attestation verifies");

    // Keyed attestation: HMAC-SHA256 trust model.
    let signer = DealerSigner::KeyedHash(b"dealer-hmac-key".to_vec());
    let keyed = Ceremony::attest_destruction(&transcript, Some(&signer)).expect("keyed attest");
    assert_eq!(keyed.kind, AttestationKind::KeyedHash);
    Ceremony::verify_attestation(&transcript, &keyed, Some(b"dealer-hmac-key"))
        .expect("keyed attestation verifies");

    // Wrong key must not verify a keyed attestation.
    assert!(Ceremony::verify_attestation(&transcript, &keyed, Some(b"wrong-key")).is_err());

    // Kind/key mismatch rejected in both directions.
    assert!(Ceremony::verify_attestation(&transcript, &keyed, None).is_err());
    assert!(Ceremony::verify_attestation(&transcript, &attestation, Some(b"any")).is_err());

    // Rotation onto a new threshold, chained to the old digest, with
    // the source buffer zeroized afterwards.
    let new_threshold = if threshold < party_count {
        party_count
    } else {
        1
    };
    let mut source = key_material.to_vec();
    let rotated =
        Ceremony::rotate(&transcript, &mut source, scheme, new_threshold).expect("rotate");
    assert_eq!(
        rotated.rotated_from.as_deref(),
        Some(transcript.digest.as_str()),
        "rotation must chain to the old digest"
    );
    Ceremony::verify(&rotated).expect("rotated transcript verifies");
    assert_eq!(rotated.threshold, new_threshold);
    assert!(source.iter().all(|&b| b == 0), "source zeroized");
}

#[test]
fn all_dealer_schemes_are_registered() {
    for scheme in DealerScheme::ALL {
        assert!(
            registry::find(scheme.name()).is_some(),
            "{} must be registered in the linked binary",
            scheme.name()
        );
    }
    assert!(DealerScheme::from_name("CMP20-ECDSA-P256-Dealer").is_some());
    assert!(DealerScheme::from_name("no-such-scheme").is_none());
}

#[test]
fn cmp20_p256_full_round_trip() {
    assert_full_round_trip(
        DealerScheme::Cmp20EcdsaP256,
        &cmp20_p256_key(b"p256 release"),
        2,
    );
}

#[test]
fn cmp20_p384_full_round_trip() {
    assert_full_round_trip(
        DealerScheme::Cmp20EcdsaP384,
        &cmp20_p384_key(b"p384 release"),
        2,
    );
}

#[test]
fn shoup_rsa2048_full_round_trip() {
    let transcript =
        Ceremony::split(DealerScheme::ShoupRsa2048, &rsa2048_material(), 2, 3).expect("split");
    // RSA exposes its Feldman commitment list at transcript level.
    assert!(
        transcript.commitments.is_some(),
        "Feldman commitments recorded"
    );
    assert_full_round_trip(DealerScheme::ShoupRsa2048, &rsa2048_material(), 2);
}

#[test]
fn mldsa87_full_round_trip() {
    let expanded = mldsa87_expanded_key();
    let transcript = Ceremony::split(DealerScheme::MlDsa87, &expanded, 3, 5).expect("split");
    // ML-DSA exposes the commitment-list digest plus per-party
    // commitments.
    assert!(
        transcript.commitments.is_some(),
        "commitment digest recorded"
    );
    for delivery in &transcript.share_deliveries {
        assert!(
            delivery.commitment.is_some(),
            "per-party commitment recorded"
        );
    }
    Ceremony::verify(&transcript).expect("verify");
    assert_full_round_trip(DealerScheme::MlDsa87, &mldsa87_expanded_key(), 3);
}

#[test]
fn tampered_transcript_rejected() {
    let key = cmp20_p256_key(b"tamper probe");
    let transcript = Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split");

    // Tampered public key -> digest mismatch.
    let mut t = transcript.clone();
    let flipped = if t.public_key.starts_with('0') {
        '1'
    } else {
        '0'
    };
    t.public_key.replace_range(0..1, &flipped.to_string());
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::DigestMismatch { .. })
    ));

    // Tampered threshold -> digest mismatch.
    let mut t = transcript.clone();
    t.threshold = 3;
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::DigestMismatch { .. })
    ));

    // Tampered share digest -> digest mismatch.
    let mut t = transcript.clone();
    let flipped = if t.share_deliveries[1].share_digest.starts_with('0') {
        '1'
    } else {
        '0'
    };
    t.share_deliveries[1]
        .share_digest
        .replace_range(0..1, &flipped.to_string());
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::DigestMismatch { .. })
    ));

    // Dropped delivery -> structural rejection.
    let mut t = transcript.clone();
    t.share_deliveries.pop();
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::InvalidTranscript { .. })
    ));

    // Tampered recorded digest -> mismatch against the computed one.
    let mut t = transcript.clone();
    let flipped = if t.digest.starts_with('0') { '1' } else { '0' };
    t.digest.replace_range(0..1, &flipped.to_string());
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::DigestMismatch { .. })
    ));

    // Tampered ceremony id -> digest mismatch.
    let mut t = transcript.clone();
    t.ceremony_id = "0".repeat(32);
    assert!(matches!(
        Ceremony::verify(&t),
        Err(CeremonyError::DigestMismatch { .. })
    ));

    // Rotation refuses to chain from a tampered transcript.
    let mut t = transcript.clone();
    let flipped = if t.public_key.starts_with('0') {
        '1'
    } else {
        '0'
    };
    t.public_key.replace_range(0..1, &flipped.to_string());
    let mut source = key.clone();
    assert!(
        Ceremony::rotate(&t, &mut source, DealerScheme::Cmp20EcdsaP256, 3).is_err(),
        "rotation must refuse a broken source transcript"
    );
}

#[test]
fn below_and_above_threshold_rejected() {
    let key = cmp20_p256_key(b"threshold probe");
    assert!(matches!(
        Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 0, 3),
        Err(CeremonyError::ThresholdOutOfRange {
            threshold: 0,
            party_count: 3
        })
    ));
    assert!(matches!(
        Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 4, 3),
        Err(CeremonyError::ThresholdOutOfRange {
            threshold: 4,
            party_count: 3
        })
    ));
    assert!(matches!(
        Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 1, 0),
        Err(CeremonyError::PartyCountOutOfRange { party_count: 0 })
    ));
    // Below-threshold sign rejection is covered by the drivers; the
    // ceremony surface must not accept a threshold above the roster
    // either during rotation.
    let transcript = Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 1, 3).expect("split");
    let mut source = key.clone();
    assert!(matches!(
        Ceremony::rotate(&transcript, &mut source, DealerScheme::Cmp20EcdsaP256, 4),
        Err(CeremonyError::ThresholdOutOfRange { .. })
    ));
    assert!(source.iter().all(|&b| b == 0), "failed rotation zeroizes");
}

#[test]
fn wrong_key_material_rejected() {
    // P-256 dealer requires exactly 32 bytes.
    assert!(matches!(
        Ceremony::split(DealerScheme::Cmp20EcdsaP256, &[0x11u8; 31], 2, 3),
        Err(CeremonyError::InvalidKeyMaterial { .. })
    ));
    // P-384 dealer requires exactly 48 bytes.
    assert!(matches!(
        Ceremony::split(DealerScheme::Cmp20EcdsaP384, &[0x11u8; 32], 2, 3),
        Err(CeremonyError::InvalidKeyMaterial { .. })
    ));
    // ML-DSA-87 dealer requires the 87-set expanded key length; P-256
    // material is the wrong size.
    assert!(matches!(
        Ceremony::split(DealerScheme::MlDsa87, &[0x11u8; 32], 2, 3),
        Err(CeremonyError::InvalidKeyMaterial { .. })
    ));
    // RSA dealer requires the session encoding.
    assert!(matches!(
        Ceremony::split(DealerScheme::ShoupRsa2048, &[0u8; 4], 2, 3),
        Err(CeremonyError::InvalidKeyMaterial { .. })
    ));
}

#[test]
fn ceremony_ids_are_unique() {
    let key = cmp20_p256_key(b"id probe");
    let a = Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split a");
    let b = Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split b");
    assert_ne!(a.ceremony_id, b.ceremony_id);
    assert_ne!(a.digest, b.digest, "fresh ids imply fresh chains");
}

/// SHA-256 hex of a delivered blob must equal the transcript's
/// recorded digest at the same roster position.
fn assert_blobs_match_deliveries(
    transcript: &confium_ceremony::Transcript,
    shares: &confium_ceremony::ShareBlobs,
) {
    assert_eq!(
        shares.len(),
        transcript.share_deliveries.len(),
        "one blob per recorded delivery"
    );
    for (pos, blob) in shares.iter().enumerate() {
        let delivery = &transcript.share_deliveries[pos];
        assert_eq!(delivery.party_index, pos as u32 + 1);
        assert_eq!(delivery.party, transcript.parties[pos]);
        assert_eq!(
            hex::encode(Sha256::digest(blob.as_slice())),
            delivery.share_digest,
            "blob {} must hash to the digest recorded for {}",
            pos,
            delivery.party
        );
    }
}

#[test]
fn split_with_shares_delivers_transcript_digest_blobs() {
    // CMP20 family.
    let key = cmp20_p256_key(b"split-with-shares probe");
    let (transcript, shares) =
        Ceremony::split_with_shares(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split");
    Ceremony::verify(&transcript).expect("verify");
    assert_blobs_match_deliveries(&transcript, &shares);

    // RSA family (session-encoding material, transcript-level Feldman
    // commitments) through the same surface.
    let rsa = rsa2048_material();
    let (rsa_transcript, rsa_shares) =
        Ceremony::split_with_shares(DealerScheme::ShoupRsa2048, &rsa, 2, 3).expect("rsa split");
    Ceremony::verify(&rsa_transcript).expect("verify rsa transcript");
    assert!(rsa_shares.iter().all(|blob| !blob.is_empty()));
    assert_blobs_match_deliveries(&rsa_transcript, &rsa_shares);
}

#[test]
fn rotate_with_shares_chains_and_delivers() {
    let key = cmp20_p256_key(b"rotate-with-shares probe");
    let (transcript, _) =
        Ceremony::split_with_shares(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split");
    let mut source = key.clone();
    let (rotated, shares) =
        Ceremony::rotate_with_shares(&transcript, &mut source, DealerScheme::Cmp20EcdsaP256, 3)
            .expect("rotate");
    assert_eq!(
        rotated.rotated_from.as_deref(),
        Some(transcript.digest.as_str()),
        "rotation must chain to the old digest"
    );
    Ceremony::verify(&rotated).expect("rotated transcript verifies");
    assert_eq!(rotated.threshold, 3);
    assert_blobs_match_deliveries(&rotated, &shares);
    assert!(source.iter().all(|&b| b == 0), "source zeroized");
}

#[test]
fn split_and_rotate_wrappers_drop_the_blobs() {
    // The transcript-only wrappers must keep working unchanged.
    let key = cmp20_p256_key(b"wrapper probe");
    let transcript = Ceremony::split(DealerScheme::Cmp20EcdsaP256, &key, 2, 3).expect("split");
    Ceremony::verify(&transcript).expect("verify");
    let mut source = key.clone();
    let rotated = Ceremony::rotate(&transcript, &mut source, DealerScheme::Cmp20EcdsaP256, 3)
        .expect("rotate");
    Ceremony::verify(&rotated).expect("rotated verifies");
    assert!(source.iter().all(|&b| b == 0), "source zeroized");
}
