//! The ceremony driver: split, verify, attest destruction, rotate.
//!
//! [`Ceremony::split`] dispatches to the family-specific in-process
//! dealer driver (`confium-tc-cmp20::inprocess`,
//! `confium-tc-rsa::dealer_share`,
//! `confium-tc-ml-dsa::inprocess::dealer_keygen`), records the
//! artifacts that each scheme exposes publicly, and seals the record
//! with the transcript hash chain.

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use confium_tc::registry;

use crate::attestation::{
    ATTESTATION_VERSION, AttestationKind, DealerSigner, DestructionAttestation, compute_binding,
};
use crate::error::CeremonyError;
use crate::scheme::DealerScheme;
use crate::transcript::{
    ShareDelivery, TRANSCRIPT_VERSION, Transcript, is_canonical_digest, transcript_digest,
};

/// Largest roster the byte-width of the scheme share encodings allows.
const MAX_PARTIES: u32 = 255;

/// One opaque share blob per party, in roster order: blob `i` belongs
/// to `parties[i]` (1-based `party_index` `i + 1`) and its SHA-256
/// digest is exactly `share_deliveries[i].share_digest`. Each blob is
/// [`zeroize::Zeroizing`], wiping its memory when dropped.
pub type ShareBlobs = Vec<Zeroizing<Vec<u8>>>;

/// Entry point for auditable dealer ceremonies.
///
/// All operations are associated functions; the type carries no state.
#[derive(Debug, Clone, Copy)]
pub struct Ceremony;

/// Public artifacts of one dealer ceremony run, normalized across
/// scheme families.
struct DealerArtifacts {
    /// Hex-encoded joint public key (scheme-defined encoding).
    public_key: String,
    /// Hex-encoded transcript-level commitment material, if the
    /// scheme publishes one.
    commitments: Option<String>,
    /// Hex-encoded per-party public commitments, if the scheme
    /// publishes them (ML-DSA only).
    per_party_commitments: Option<Vec<String>>,
    /// One opaque share blob per party, in roster order.
    shares: Vec<Vec<u8>>,
}

impl Ceremony {
    /// Split existing key material with a dealer ceremony and record
    /// the transcript.
    ///
    /// `key_material` is scheme-defined:
    ///
    /// - CMP20 P-256: 32-byte big-endian scalar; P-384: 48 bytes
    /// - Shoup RSA: the dealer session encoding
    ///   `n_len[2] | n | e_len[2] | e | d_len[4] | d` (see
    ///   `confium_tc_rsa::RsaKeyMaterial`)
    /// - ML-DSA: the expanded FIPS 204 signing key
    ///   (`rho | K | tr | s1 | s2 | t0`)
    ///
    /// The transcript records digests of the share blobs, never the
    /// blobs themselves ([`Ceremony::split_with_shares`] returns the
    /// blobs for delivery); the scheme drivers zeroize their internal
    /// copies, and the caller must destroy its own key material
    /// afterwards (use [`Ceremony::rotate`] to have the source buffer
    /// zeroized for you).
    ///
    /// # Errors
    ///
    /// [`CeremonyError::PartyCountOutOfRange`] outside `1..=255`,
    /// [`CeremonyError::ThresholdOutOfRange`] outside `1..=party_count`,
    /// [`CeremonyError::UnknownScheme`] if the dealer ceremony is not
    /// registered, [`CeremonyError::InvalidKeyMaterial`] for unusable
    /// key material, [`CeremonyError::CeremonyFailed`] on protocol
    /// failure, [`CeremonyError::EntropyUnavailable`] without OS
    /// randomness.
    pub fn split(
        scheme: DealerScheme,
        key_material: &[u8],
        threshold: u32,
        party_count: u32,
    ) -> Result<Transcript, CeremonyError> {
        Self::split_with_shares(scheme, key_material, threshold, party_count)
            .map(|(transcript, _)| transcript)
    }

    /// [`Ceremony::split`] plus the share blobs for delivery.
    ///
    /// Returns the transcript and one opaque share blob per party, in
    /// roster order: blob `i` belongs to `parties[i]` (1-based
    /// `party_index` `i + 1`) and its SHA-256 digest is exactly
    /// `share_deliveries[i].share_digest`, so any delivered file can be
    /// confirmed against the transcript before handoff.
    ///
    /// Each blob is [`zeroize::Zeroizing`]: the memory is wiped when
    /// the value is dropped, on top of the scheme drivers zeroizing
    /// their own internal copies. Do not clone blobs into plain
    /// buffers; delivery files must be written with restrictive
    /// permissions (the CLI's `--shares-dir` writes `0600` on Unix) and
    /// destroyed after the ceremony per the operator's key-ceremony
    /// policy. The caller must still destroy its own `key_material`.
    ///
    /// # Errors
    ///
    /// The [`Ceremony::split`] errors.
    pub fn split_with_shares(
        scheme: DealerScheme,
        key_material: &[u8],
        threshold: u32,
        party_count: u32,
    ) -> Result<(Transcript, ShareBlobs), CeremonyError> {
        Self::split_with_origin(scheme, key_material, threshold, party_count, None)
    }

    /// Re-split the source key material of an existing ceremony onto a
    /// new scheme and/or threshold, chaining the new transcript to the
    /// old digest.
    ///
    /// The new transcript's `rotated_from` field (part of its hashed
    /// content) records the old transcript's digest, so a rotation is
    /// verifiable as a chain rather than as an unrelated record. The
    /// old transcript itself is not modified; destroying the old
    /// committee is the operator's follow-up action.
    ///
    /// `key_material` must be valid for `new_scheme` (cross-family
    /// rotation means the operator supplies the new scheme's source
    /// key, e.g. migrating a P-256 committee onto a freshly created
    /// ML-DSA key). The buffer is **zeroized after the ceremony
    /// completes or fails**, whether or not the rotation succeeds.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::InvalidTranscript`] if the source transcript
    /// fails verification; otherwise the [`Ceremony::split`] errors of
    /// the new scheme.
    pub fn rotate(
        transcript: &Transcript,
        key_material: &mut [u8],
        new_scheme: DealerScheme,
        new_threshold: u32,
    ) -> Result<Transcript, CeremonyError> {
        Self::rotate_with_shares(transcript, key_material, new_scheme, new_threshold)
            .map(|(transcript, _)| transcript)
    }

    /// [`Ceremony::rotate`] plus the new share blobs for delivery.
    ///
    /// Returns the new transcript (chained to the old digest via
    /// `rotated_from`) and one opaque share blob per party, in roster
    /// order, with the same digest-consistency and
    /// [`zeroize::Zeroizing`] guarantees as
    /// [`Ceremony::split_with_shares`].
    ///
    /// `key_material` must be valid for `new_scheme` (cross-family
    /// rotation means the operator supplies the new scheme's source
    /// key, e.g. migrating a P-256 committee onto a freshly created
    /// ML-DSA key). The buffer is **zeroized after the ceremony
    /// completes or fails**, whether or not the rotation succeeds.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::InvalidTranscript`] if the source transcript
    /// fails verification; otherwise the [`Ceremony::split`] errors of
    /// the new scheme.
    pub fn rotate_with_shares(
        transcript: &Transcript,
        key_material: &mut [u8],
        new_scheme: DealerScheme,
        new_threshold: u32,
    ) -> Result<(Transcript, ShareBlobs), CeremonyError> {
        Self::verify(transcript)?;
        let party_count = u32::try_from(transcript.parties.len()).map_err(|_| {
            CeremonyError::InvalidTranscript {
                reason: "roster size overflow".to_owned(),
            }
        })?;
        let result = Self::split_with_origin(
            new_scheme,
            key_material,
            new_threshold,
            party_count,
            Some(transcript.digest.clone()),
        );
        key_material.zeroize();
        result
    }

    /// Verify a transcript: structure, roster/threshold consistency,
    /// scheme registration, and the hash chain.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::InvalidTranscript`] for structural defects,
    /// [`CeremonyError::UnknownScheme`] /
    /// [`CeremonyError::NotADealerScheme`] for registry mismatches,
    /// [`CeremonyError::DigestMismatch`] when the recomputed chain
    /// head differs from `transcript.digest`.
    pub fn verify(transcript: &Transcript) -> Result<(), CeremonyError> {
        if transcript.version != TRANSCRIPT_VERSION {
            return Err(CeremonyError::InvalidTranscript {
                reason: format!("unsupported version {}", transcript.version),
            });
        }
        if registry::find(&transcript.scheme).is_none() {
            return Err(CeremonyError::UnknownScheme {
                name: transcript.scheme.clone(),
            });
        }
        if DealerScheme::from_name(&transcript.scheme).is_none() {
            return Err(CeremonyError::NotADealerScheme {
                name: transcript.scheme.clone(),
            });
        }

        let roster_len = transcript.parties.len();
        if roster_len == 0 || roster_len > MAX_PARTIES as usize {
            return Err(CeremonyError::InvalidTranscript {
                reason: format!("roster size {roster_len} out of range"),
            });
        }
        let party_count =
            u32::try_from(roster_len).map_err(|_| CeremonyError::InvalidTranscript {
                reason: "roster size overflow".to_owned(),
            })?;
        if transcript.threshold == 0 || transcript.threshold > party_count {
            return Err(CeremonyError::ThresholdOutOfRange {
                threshold: transcript.threshold,
                party_count,
            });
        }

        let mut seen = std::collections::HashSet::with_capacity(roster_len);
        if transcript
            .parties
            .iter()
            .any(|party| !seen.insert(party.as_str()))
        {
            return Err(CeremonyError::InvalidTranscript {
                reason: "duplicate party id".to_owned(),
            });
        }
        if transcript.share_deliveries.len() != roster_len {
            return Err(CeremonyError::InvalidTranscript {
                reason: format!(
                    "{} share deliveries for {roster_len} parties",
                    transcript.share_deliveries.len()
                ),
            });
        }
        for (pos, delivery) in transcript.share_deliveries.iter().enumerate() {
            if delivery.party != transcript.parties[pos] {
                return Err(CeremonyError::InvalidTranscript {
                    reason: format!(
                        "delivery {pos} records party '{}', roster has '{}'",
                        delivery.party, transcript.parties[pos]
                    ),
                });
            }
            if delivery.party_index != pos as u32 + 1 {
                return Err(CeremonyError::InvalidTranscript {
                    reason: format!(
                        "delivery {pos} records index {}, expected {}",
                        delivery.party_index,
                        pos + 1
                    ),
                });
            }
            if !is_canonical_digest(&delivery.share_digest) {
                return Err(CeremonyError::InvalidTranscript {
                    reason: format!("delivery {pos} share digest is not 64-char lowercase hex"),
                });
            }
            if let Some(commitment) = &delivery.commitment {
                if commitment.is_empty() || hex::decode(commitment).is_err() {
                    return Err(CeremonyError::InvalidTranscript {
                        reason: format!("delivery {pos} commitment is not hex"),
                    });
                }
            }
        }
        if transcript
            .commitments
            .as_ref()
            .is_some_and(String::is_empty)
        {
            return Err(CeremonyError::InvalidTranscript {
                reason: "transcript-level commitments must not be empty".to_owned(),
            });
        }
        if transcript
            .rotated_from
            .as_ref()
            .is_some_and(|prev| !is_canonical_digest(prev))
        {
            return Err(CeremonyError::InvalidTranscript {
                reason: "rotated_from is not a 64-char lowercase hex digest".to_owned(),
            });
        }

        let computed = transcript_digest(transcript);
        if computed != transcript.digest {
            return Err(CeremonyError::DigestMismatch {
                recorded: transcript.digest.clone(),
                computed,
            });
        }
        Ok(())
    }

    /// Record that the dealer destroyed the key material of a
    /// ceremony.
    ///
    /// With `dealer_signer: None` the attestation carries an unkeyed
    /// SHA-256 binding — it is **hash-bound, not signature-bound**
    /// (see the crate docs for the trust model). Passing
    /// [`DealerSigner::KeyedHash`] upgrades the binding to HMAC-SHA256
    /// under the dealer key.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::InvalidTranscript`] /
    /// [`CeremonyError::DigestMismatch`] if the transcript does not
    /// verify, or [`CeremonyError::InvalidAttestation`] if the HMAC
    /// rejects the key.
    pub fn attest_destruction(
        transcript: &Transcript,
        dealer_signer: Option<&DealerSigner>,
    ) -> Result<DestructionAttestation, CeremonyError> {
        Self::verify(transcript)?;
        let kind = match dealer_signer {
            None => AttestationKind::Digest,
            Some(DealerSigner::KeyedHash(_)) => AttestationKind::KeyedHash,
        };
        let attested_at = Timestamp::now();
        let dealer_key = dealer_signer.map(|DealerSigner::KeyedHash(key)| key.as_slice());
        let binding = compute_binding(kind, &transcript.digest, &attested_at, dealer_key)?;
        Ok(DestructionAttestation {
            version: ATTESTATION_VERSION,
            transcript_digest: transcript.digest.clone(),
            kind,
            attested_at,
            binding,
        })
    }

    /// Verify a destruction attestation against its transcript.
    ///
    /// `dealer_key` must be `None` for unkeyed ([`AttestationKind::Digest`])
    /// attestations and `Some(key)` for keyed
    /// ([`AttestationKind::KeyedHash`]) attestations.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::DealerKeyRequired`] /
    /// [`CeremonyError::UnexpectedDealerKey`] for key/kind mismatch,
    /// [`CeremonyError::InvalidAttestation`] for version, linkage, or
    /// binding mismatches, or the [`Ceremony::verify`] errors when the
    /// transcript itself is broken.
    pub fn verify_attestation(
        transcript: &Transcript,
        attestation: &DestructionAttestation,
        dealer_key: Option<&[u8]>,
    ) -> Result<(), CeremonyError> {
        Self::verify(transcript)?;
        if attestation.version != ATTESTATION_VERSION {
            return Err(CeremonyError::InvalidAttestation {
                reason: format!("unsupported version {}", attestation.version),
            });
        }
        if attestation.transcript_digest != transcript.digest {
            return Err(CeremonyError::InvalidAttestation {
                reason: format!(
                    "attestation binds digest '{}', transcript digest is '{}'",
                    attestation.transcript_digest, transcript.digest
                ),
            });
        }
        let expected = compute_binding(
            attestation.kind,
            &attestation.transcript_digest,
            &attestation.attested_at,
            dealer_key,
        )?;
        if expected != attestation.binding {
            return Err(CeremonyError::InvalidAttestation {
                reason: "binding value does not re-derive".to_owned(),
            });
        }
        Ok(())
    }

    /// Shared split path: validate, drive the dealer protocol, and
    /// seal the transcript, keeping the share blobs for delivery.
    fn split_with_origin(
        scheme: DealerScheme,
        key_material: &[u8],
        threshold: u32,
        party_count: u32,
        rotated_from: Option<String>,
    ) -> Result<(Transcript, ShareBlobs), CeremonyError> {
        if party_count == 0 || party_count > MAX_PARTIES {
            return Err(CeremonyError::PartyCountOutOfRange { party_count });
        }
        if threshold == 0 || threshold > party_count {
            return Err(CeremonyError::ThresholdOutOfRange {
                threshold,
                party_count,
            });
        }
        if registry::find(scheme.name()).is_none() {
            return Err(CeremonyError::UnknownScheme {
                name: scheme.name().to_owned(),
            });
        }

        let artifacts = run_dealer(scheme, key_material, threshold, party_count)?;
        let roster: Vec<String> = (0..party_count).map(|i| format!("p{i}")).collect();
        let share_deliveries: Vec<ShareDelivery> = artifacts
            .shares
            .iter()
            .enumerate()
            .map(|(pos, blob)| ShareDelivery {
                party: roster[pos].clone(),
                party_index: pos as u32 + 1,
                share_digest: hex::encode(Sha256::digest(blob.as_slice())),
                commitment: artifacts
                    .per_party_commitments
                    .as_ref()
                    .and_then(|commitments| commitments.get(pos))
                    .cloned(),
            })
            .collect();

        let mut transcript = Transcript {
            version: TRANSCRIPT_VERSION,
            ceremony_id: new_ceremony_id()?,
            scheme: scheme.name().to_owned(),
            threshold,
            parties: roster,
            public_key: artifacts.public_key,
            commitments: artifacts.commitments,
            share_deliveries,
            created_at: Timestamp::now(),
            rotated_from,
            digest: String::new(),
        };
        transcript.digest = transcript_digest(&transcript);
        let shares: ShareBlobs = artifacts.shares.into_iter().map(Zeroizing::new).collect();
        Ok((transcript, shares))
    }
}

/// Drive the scheme's in-process dealer ceremony and normalize the
/// public artifacts.
fn run_dealer(
    scheme: DealerScheme,
    key_material: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerArtifacts, CeremonyError> {
    match scheme {
        DealerScheme::Cmp20EcdsaP256 => {
            let expected = 32;
            if key_material.len() != expected {
                return Err(invalid_material(scheme, expected, key_material.len()));
            }
            let output = confium_tc_cmp20::inprocess::dealer_share(
                key_material,
                threshold,
                party_count as usize,
            )
            .map_err(|e| failed(scheme, &e))?;
            Ok(DealerArtifacts {
                public_key: hex::encode(&output.public_key),
                commitments: None,
                per_party_commitments: None,
                shares: output.shares,
            })
        }
        DealerScheme::Cmp20EcdsaP384 => {
            let expected = 48;
            if key_material.len() != expected {
                return Err(invalid_material(scheme, expected, key_material.len()));
            }
            let output = confium_tc_cmp20::inprocess::dealer_share_p384(
                key_material,
                threshold,
                party_count as usize,
            )
            .map_err(|e| failed(scheme, &e))?;
            Ok(DealerArtifacts {
                public_key: hex::encode(&output.public_key),
                commitments: None,
                per_party_commitments: None,
                shares: output.shares,
            })
        }
        DealerScheme::ShoupRsa2048 | DealerScheme::ShoupRsa3072 | DealerScheme::ShoupRsa4096 => {
            let material =
                confium_tc_rsa::RsaKeyMaterial::from_bytes(key_material).map_err(|e| {
                    CeremonyError::InvalidKeyMaterial {
                        name: scheme.name().to_owned(),
                        reason: e.to_string(),
                    }
                })?;
            let shares = confium_tc_rsa::dealer_share(&material, threshold, party_count).map_err(
                |e| match e {
                    confium_tc_rsa::RsaError::InvalidKeyMaterial(reason) => {
                        CeremonyError::InvalidKeyMaterial {
                            name: scheme.name().to_owned(),
                            reason: reason.to_owned(),
                        }
                    }
                    other => failed(scheme, &other),
                },
            )?;
            // Public key and Feldman commitment list from the first
            // share blob (every blob embeds the same public material).
            let first =
                confium_tc_rsa::RsaShare::from_bytes(&shares[0]).map_err(|e| failed(scheme, &e))?;
            let mut public_key = first.n.to_bytes_be();
            public_key.extend_from_slice(&first.e.to_bytes_be());
            let mut commitments = Vec::new();
            for c in &first.commitments {
                let bytes = c.to_bytes_be();
                commitments.extend_from_slice(
                    &u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes(),
                );
                commitments.extend_from_slice(&bytes);
            }
            Ok(DealerArtifacts {
                public_key: hex::encode(public_key),
                commitments: Some(hex::encode(commitments)),
                per_party_commitments: None,
                shares,
            })
        }
        DealerScheme::MlDsa44 => {
            ml_dsa_dealer::<ml_dsa::MlDsa44>(scheme, key_material, threshold, party_count)
        }
        DealerScheme::MlDsa65 => {
            ml_dsa_dealer::<ml_dsa::MlDsa65>(scheme, key_material, threshold, party_count)
        }
        DealerScheme::MlDsa87 => {
            ml_dsa_dealer::<ml_dsa::MlDsa87>(scheme, key_material, threshold, party_count)
        }
    }
}

/// ML-DSA dealer dispatch: the expanded key length is param-set
/// dependent, so length errors surface from the driver itself.
fn ml_dsa_dealer<P: ml_dsa::MlDsaParams>(
    scheme: DealerScheme,
    key_material: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerArtifacts, CeremonyError> {
    let output =
        confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(key_material, threshold, party_count)
            .map_err(|e| match e {
                confium_tc_ml_dsa::Error::InvalidKeyLength { expected, found } => {
                    CeremonyError::InvalidKeyMaterial {
                        name: scheme.name().to_owned(),
                        reason: format!("expected {expected} bytes, found {found}"),
                    }
                }
                other => failed(scheme, &other),
            })?;
    Ok(DealerArtifacts {
        public_key: hex::encode(&output.public_key),
        commitments: Some(hex::encode(output.commitment_digest)),
        per_party_commitments: Some(output.commitments.iter().map(hex::encode).collect()),
        shares: output.shares,
    })
}

/// Mint a random ceremony id: hex of 16 OS-random bytes.
fn new_ceremony_id() -> Result<String, CeremonyError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CeremonyError::EntropyUnavailable)?;
    Ok(hex::encode(bytes))
}

/// Key-material rejection with the expected/found lengths.
fn invalid_material(scheme: DealerScheme, expected: usize, found: usize) -> CeremonyError {
    CeremonyError::InvalidKeyMaterial {
        name: scheme.name().to_owned(),
        reason: format!("expected {expected} bytes, found {found}"),
    }
}

/// Protocol-driver failure carrying the driver's own description.
fn failed(scheme: DealerScheme, source: &impl std::fmt::Display) -> CeremonyError {
    CeremonyError::CeremonyFailed {
        name: scheme.name().to_owned(),
        reason: source.to_string(),
    }
}
