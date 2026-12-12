//! Threshold-PQC surface for the Node.js bindings — ML-DSA (FIPS 204)
//! dealer keygen + T-of-N threshold signing + standard verification,
//! and ML-KEM (FIPS 203) threshold decapsulation.
//!
//! Gated behind the crate's `threshold-pqc` Cargo feature (default
//! OFF). Output shapes mirror the Python `confium.tc_pqc` surface so
//! cross-binding parity tests work uniformly:
//!
//! ```js
//! const kg  = MlDsa.generateKey("ML-DSA-65");
//! const out = MlDsa.dealerKeygen(kg.expandedKey, 3, 5, "ML-DSA-65");
//! const sig = MlDsa.thresholdSign(out.shares.slice(0, 3), 3, msg, "ML-DSA-65");
//! MlDsa.verify(out.publicKey, msg, sig, "ML-DSA-65"); // -> true
//! ```

use napi::bindgen_prelude::Buffer;
use napi::bindgen_prelude::Result as NapiResult;
use napi_derive::napi;
use zeroize::Zeroize;

use ml_dsa::signature::Keypair as _;

use crate::map_err;

// ===== ML-DSA =====

/// Which FIPS 204 parameter set a call targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MlDsaKind {
    Dsa44,
    Dsa65,
    Dsa87,
}

/// Parse a parameter-set name (`"ML-DSA-65"`, case-insensitive, bare
/// strength accepted) into the dispatch tag.
fn parse_mldsa_kind(params: &str) -> NapiResult<MlDsaKind> {
    match params.trim().to_ascii_uppercase().as_str() {
        "ML-DSA-44" | "44" => Ok(MlDsaKind::Dsa44),
        "ML-DSA-65" | "65" => Ok(MlDsaKind::Dsa65),
        "ML-DSA-87" | "87" => Ok(MlDsaKind::Dsa87),
        other => Err(map_err(format!(
            "unknown ML-DSA parameter set {other:?}: expected ML-DSA-44, ML-DSA-65, or ML-DSA-87"
        ))),
    }
}

/// Generate a fresh expanded ML-DSA key (dealer input layout).
fn mldsa_generate_key<P: ml_dsa::MlDsaParams>() -> NapiResult<(Vec<u8>, Vec<u8>)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(map_err)?;
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&seed.into());
    seed.zeroize();
    // `to_expanded` is the only byte-serialization path for the
    // expanded key in ml-dsa 0.1 and is marked deprecated in favor of
    // the seed form; the dealer consumes exactly these bytes.
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let public_key = ssk.verifying_key().encode().to_vec();
    Ok((expanded, public_key))
}

/// Standard empty-context FIPS 204 verification.
fn mldsa_verify<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> NapiResult<bool> {
    let pk_enc: ml_dsa::EncodedVerifyingKey<P> = public_key.try_into().map_err(|_| {
        map_err(format!(
            "public_key has the wrong length for this parameter set (got {})",
            public_key.len()
        ))
    })?;
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk_enc);
    // Malformed signature length is a REJECTION (the verify contract
    // returns false for bad signatures), not a caller error — the
    // conformance corpus's truncated-signature case enforces this.
    let Ok(sig_enc): Result<ml_dsa::EncodedSignature<P>, _> = signature.try_into() else {
        return Ok(false);
    };
    // Undecodable signature bytes are a REJECTION per the verify
    // contract (same as a wrong-length signature).
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig_enc) else {
        return Ok(false);
    };
    Ok(vk.verify_with_context(message, &[], &sig))
}

/// Threshold ML-DSA (FIPS 204): dealer keygen, T-of-N signing, and
/// standard verification. Mirrors `confium.tc_pqc.MlDsa` (Python).
#[napi]
pub struct MlDsa;

#[napi]
impl MlDsa {
    /// Generate a fresh ML-DSA keypair. `expandedKey` is sensitive:
    /// pass it to `dealerKeygen` and discard it.
    #[napi]
    pub fn generate_key(params: String) -> NapiResult<MlDsaKeypair> {
        let (expanded, public_key) = match parse_mldsa_kind(&params)? {
            MlDsaKind::Dsa44 => mldsa_generate_key::<ml_dsa::MlDsa44>()?,
            MlDsaKind::Dsa65 => mldsa_generate_key::<ml_dsa::MlDsa65>()?,
            MlDsaKind::Dsa87 => mldsa_generate_key::<ml_dsa::MlDsa87>()?,
        };
        Ok(MlDsaKeypair {
            expanded_key: expanded.into(),
            public_key: public_key.into(),
        })
    }

    /// Dealer-split an expanded signing key for `partyCount` parties at
    /// `threshold`. The returned share blobs plug into `thresholdSign`
    /// unchanged.
    #[napi]
    pub fn dealer_keygen(
        expanded_key: Buffer,
        threshold: u32,
        party_count: u32,
        params: String,
    ) -> NapiResult<MlDsaDealerOutput> {
        let expanded = expanded_key.to_vec();
        let out = match parse_mldsa_kind(&params)? {
            MlDsaKind::Dsa44 => confium_tc_ml_dsa::inprocess::dealer_keygen::<ml_dsa::MlDsa44>(
                &expanded,
                threshold,
                party_count,
            ),
            MlDsaKind::Dsa65 => confium_tc_ml_dsa::inprocess::dealer_keygen::<ml_dsa::MlDsa65>(
                &expanded,
                threshold,
                party_count,
            ),
            MlDsaKind::Dsa87 => confium_tc_ml_dsa::inprocess::dealer_keygen::<ml_dsa::MlDsa87>(
                &expanded,
                threshold,
                party_count,
            ),
        }
        .map_err(map_err)?;
        Ok(MlDsaDealerOutput {
            shares: out.shares.into_iter().map(Into::into).collect(),
            public_key: out.public_key.into(),
            commitments: out
                .commitments
                .into_iter()
                .map(|c| Buffer::from(c.as_slice()))
                .collect(),
            commitment_digest: out.commitment_digest.to_vec().into(),
        })
    }

    /// Threshold-sign `message` with `shares` (T of N share blobs).
    /// Returns the standard FIPS 204 signature, which `verify` (and any
    /// unmodified ML-DSA verifier, empty context) accepts.
    #[napi]
    pub fn threshold_sign(
        shares: Vec<Buffer>,
        threshold: u32,
        message: Buffer,
        params: String,
    ) -> NapiResult<Buffer> {
        let share_blobs: Vec<Vec<u8>> = shares.into_iter().map(|b| b.to_vec()).collect();
        let supplied = share_blobs.len();
        let msg = message.to_vec();
        let sig = match parse_mldsa_kind(&params)? {
            MlDsaKind::Dsa44 => confium_tc_ml_dsa::inprocess::threshold_sign::<ml_dsa::MlDsa44>(
                &share_blobs,
                threshold,
                &msg,
            ),
            MlDsaKind::Dsa65 => confium_tc_ml_dsa::inprocess::threshold_sign::<ml_dsa::MlDsa65>(
                &share_blobs,
                threshold,
                &msg,
            ),
            MlDsaKind::Dsa87 => confium_tc_ml_dsa::inprocess::threshold_sign::<ml_dsa::MlDsa87>(
                &share_blobs,
                threshold,
                &msg,
            ),
        }
        .map_err(|e| {
            crate::threshold_err("MlDsa.thresholdSign", &e.to_string(), supplied, threshold)
        })?;
        Ok(sig.into())
    }

    /// Verify a standard ML-DSA signature (empty context) against
    /// `publicKey`. Returns `false` — not an error — on a bad signature.
    #[napi]
    pub fn verify(
        public_key: Buffer,
        message: Buffer,
        signature: Buffer,
        params: String,
    ) -> NapiResult<bool> {
        let pk = public_key.to_vec();
        let msg = message.to_vec();
        let sig = signature.to_vec();
        match parse_mldsa_kind(&params)? {
            MlDsaKind::Dsa44 => mldsa_verify::<ml_dsa::MlDsa44>(&pk, &msg, &sig),
            MlDsaKind::Dsa65 => mldsa_verify::<ml_dsa::MlDsa65>(&pk, &msg, &sig),
            MlDsaKind::Dsa87 => mldsa_verify::<ml_dsa::MlDsa87>(&pk, &msg, &sig),
        }
    }
}

/// Outcome of `MlDsa.generateKey`.
#[napi(object)]
pub struct MlDsaKeypair {
    /// Expanded FIPS 204 signing key (dealer input). Sensitive.
    #[napi(js_name = "expandedKey")]
    pub expanded_key: Buffer,
    /// Standard ML-DSA public key.
    #[napi(js_name = "publicKey")]
    pub public_key: Buffer,
}

/// Outcome of `MlDsa.dealerKeygen`.
#[napi(object)]
pub struct MlDsaDealerOutput {
    /// One share blob per party, index `i` carrying x-coordinate `i+1`.
    pub shares: Vec<Buffer>,
    /// Aggregate public key — identical to the original key's.
    #[napi(js_name = "publicKey")]
    pub public_key: Buffer,
    /// Per-party commitments (32 bytes each), in party order.
    pub commitments: Vec<Buffer>,
    /// Digest over the commitment list; equal in every share blob.
    #[napi(js_name = "commitmentDigest")]
    pub commitment_digest: Buffer,
}

// ===== ML-KEM =====

/// Parse a parameter-set name (`"ML-KEM-768"`, case-insensitive, bare
/// strength accepted) into the FIPS 203 enum.
fn parse_mlkem_params(params: &str) -> NapiResult<confium_tc_ml_kem::params::ParameterSet> {
    use confium_tc_ml_kem::params::ParameterSet;
    match params.trim().to_ascii_uppercase().as_str() {
        "ML-KEM-512" | "512" => Ok(ParameterSet::MlKem512),
        "ML-KEM-768" | "768" => Ok(ParameterSet::MlKem768),
        "ML-KEM-1024" | "1024" => Ok(ParameterSet::MlKem1024),
        other => Err(map_err(format!(
            "unknown ML-KEM parameter set {other:?}: expected ML-KEM-512, ML-KEM-768, or ML-KEM-1024"
        ))),
    }
}

/// Threshold ML-KEM (FIPS 203): standard keygen/encapsulation and
/// T-of-N threshold decapsulation. Mirrors `confium.tc_pqc.MlKem`
/// (Python).
#[napi]
pub struct MlKem;

#[napi]
impl MlKem {
    /// Generate a fresh ML-KEM keypair. `decapsulationSeed` is
    /// sensitive: pass it to `dealerKeygen` and discard it.
    #[napi]
    pub fn keygen(params: String) -> NapiResult<MlKemKeypair> {
        let set = parse_mlkem_params(&params)?;
        let kp = confium_tc_ml_kem::inprocess::keygen(set).map_err(map_err)?;
        Ok(MlKemKeypair {
            encapsulation_key: kp.encapsulation_key.into(),
            decapsulation_seed: kp.decapsulation_seed.into(),
        })
    }

    /// Dealer-split a decapsulation seed for `partyCount` parties at
    /// `threshold`.
    #[napi]
    pub fn dealer_keygen(
        decapsulation_seed: Buffer,
        threshold: u32,
        party_count: u32,
        params: String,
    ) -> NapiResult<MlKemDealerOutput> {
        let seed = decapsulation_seed.to_vec();
        let set = parse_mlkem_params(&params)?;
        let out = confium_tc_ml_kem::inprocess::dealer_keygen(&seed, set, threshold, party_count)
            .map_err(map_err)?;
        Ok(MlKemDealerOutput {
            encapsulation_key: out.encapsulation_key.into(),
            shares: out.shares.into_iter().map(Into::into).collect(),
            commitments: out
                .commitments
                .into_iter()
                .map(|c| Buffer::from(c.as_slice()))
                .collect(),
            commitment_digest: out.commitment_digest.to_vec().into(),
        })
    }

    /// Encapsulate a fresh shared secret to an encapsulation key. The
    /// ciphertext travels to the threshold holders; the shared secret
    /// stays with the encryptor (authenticate it with an AEAD).
    #[napi]
    pub fn encapsulate(
        encapsulation_key: Buffer,
        params: String,
    ) -> NapiResult<MlKemEncapsulation> {
        let ek = encapsulation_key.to_vec();
        let set = parse_mlkem_params(&params)?;
        let (ciphertext, shared_secret) =
            confium_tc_ml_kem::inprocess::encapsulate(set, &ek).map_err(map_err)?;
        Ok(MlKemEncapsulation {
            ciphertext: ciphertext.into(),
            shared_secret: shared_secret.into(),
        })
    }

    /// Threshold-decapsulate `ciphertext` with `shares` (T of N share
    /// blobs). Returns the 32-byte shared secret; the parameter set is
    /// derived from the share blobs themselves. A corrupted ciphertext
    /// is *not* an error (FIPS 203 implicit rejection): the result is a
    /// pseudorandom value that will fail AEAD authentication.
    #[napi]
    pub fn threshold_decapsulate(
        shares: Vec<Buffer>,
        threshold: u32,
        ciphertext: Buffer,
    ) -> NapiResult<Buffer> {
        let share_blobs: Vec<Vec<u8>> = shares.into_iter().map(|b| b.to_vec()).collect();
        let supplied = share_blobs.len();
        let ct = ciphertext.to_vec();
        let shared =
            confium_tc_ml_kem::inprocess::threshold_decapsulate(&share_blobs, threshold, &ct)
                .map_err(|e| {
                    crate::threshold_err(
                        "MlKem.thresholdDecapsulate",
                        &e.to_string(),
                        supplied,
                        threshold,
                    )
                })?;
        Ok(shared.into())
    }
}

/// Outcome of `MlKem.keygen`.
#[napi(object)]
pub struct MlKemKeypair {
    /// Standard FIPS 203 encapsulation key.
    #[napi(js_name = "encapsulationKey")]
    pub encapsulation_key: Buffer,
    /// 64-byte decapsulation seed `(d, z)`. Sensitive.
    #[napi(js_name = "decapsulationSeed")]
    pub decapsulation_seed: Buffer,
}

/// Outcome of `MlKem.dealerKeygen`.
#[napi(object)]
pub struct MlKemDealerOutput {
    /// Standard FIPS 203 encapsulation key derived from the seed.
    #[napi(js_name = "encapsulationKey")]
    pub encapsulation_key: Buffer,
    /// One share blob per party, index `i` carrying x-coordinate `i+1`.
    pub shares: Vec<Buffer>,
    /// Per-party commitments (32 bytes each), in party order.
    pub commitments: Vec<Buffer>,
    /// Digest over the commitment list; equal in every share blob.
    #[napi(js_name = "commitmentDigest")]
    pub commitment_digest: Buffer,
}

/// Outcome of `MlKem.encapsulate`.
#[napi(object)]
pub struct MlKemEncapsulation {
    /// Ciphertext traveling to the threshold holders.
    pub ciphertext: Buffer,
    /// 32-byte shared secret held by the encryptor.
    #[napi(js_name = "sharedSecret")]
    pub shared_secret: Buffer,
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"bindings-pqc node round trip";

    /// `Buffer` implements neither `Clone` nor `PartialEq` (napi 3), so
    /// tests copy bytes out of buffers for slicing and comparison.
    fn copied(shares: &[Buffer], take: usize) -> Vec<Buffer> {
        shares[..take]
            .iter()
            .map(|b| Buffer::from(b.to_vec()))
            .collect()
    }

    fn eq(a: &Buffer, b: &Buffer) -> bool {
        a.as_ref() == b.as_ref()
    }

    fn expect_threshold_err<T>(result: NapiResult<T>) {
        match result {
            Ok(_) => panic!("expected a threshold error"),
            Err(e) => assert!(e.to_string().contains("threshold"), "{e}"),
        }
    }

    #[test]
    fn mldsa65_dealer_sign_verify_round_trip() {
        let kp = MlDsa::generate_key("ML-DSA-65".into()).expect("keygen");
        let out = MlDsa::dealer_keygen(
            Buffer::from(kp.expanded_key.to_vec()),
            3,
            5,
            "ML-DSA-65".into(),
        )
        .expect("dealer");
        assert_eq!(out.shares.len(), 5);
        assert!(
            eq(&out.public_key, &kp.public_key),
            "aggregate pk unchanged"
        );

        let sig = MlDsa::threshold_sign(
            copied(&out.shares, 3),
            3,
            Buffer::from(MSG),
            "ML-DSA-65".into(),
        )
        .expect("threshold sign");
        assert_eq!(sig.len(), 3309);
        assert!(
            MlDsa::verify(
                Buffer::from(kp.public_key.to_vec()),
                Buffer::from(MSG),
                Buffer::from(sig.to_vec()),
                "ML-DSA-65".into(),
            )
            .expect("verify")
        );
        assert!(
            !MlDsa::verify(
                Buffer::from(kp.public_key.to_vec()),
                Buffer::from(b"other".as_slice()),
                Buffer::from(sig.to_vec()),
                "ML-DSA-65".into(),
            )
            .expect("verify")
        );
    }

    #[test]
    fn mldsa_threshold_sign_rejects_below_threshold() {
        let kp = MlDsa::generate_key("ML-DSA-65".into()).expect("keygen");
        let out = MlDsa::dealer_keygen(
            Buffer::from(kp.expanded_key.to_vec()),
            3,
            5,
            "ML-DSA-65".into(),
        )
        .expect("dealer");
        expect_threshold_err(MlDsa::threshold_sign(
            copied(&out.shares, 2),
            3,
            Buffer::from(MSG),
            "ML-DSA-65".into(),
        ));
    }

    #[test]
    fn mlkem768_dealer_encapsulate_decapsulate_round_trip() {
        let kp = MlKem::keygen("ML-KEM-768".into()).expect("keygen");
        let out = MlKem::dealer_keygen(
            Buffer::from(kp.decapsulation_seed.to_vec()),
            3,
            5,
            "ML-KEM-768".into(),
        )
        .expect("dealer");
        assert_eq!(out.shares.len(), 5);
        assert!(eq(&out.encapsulation_key, &kp.encapsulation_key));

        let enc = MlKem::encapsulate(
            Buffer::from(kp.encapsulation_key.to_vec()),
            "ML-KEM-768".into(),
        )
        .expect("encapsulate");
        assert_eq!(enc.ciphertext.len(), 1088);
        let recovered = MlKem::threshold_decapsulate(
            copied(&out.shares, 3),
            3,
            Buffer::from(enc.ciphertext.to_vec()),
        )
        .expect("threshold decapsulate");
        assert!(eq(&recovered, &enc.shared_secret));
        assert_eq!(recovered.len(), 32);
    }

    #[test]
    fn mlkem_threshold_decapsulate_rejects_below_threshold() {
        let kp = MlKem::keygen("ML-KEM-512".into()).expect("keygen");
        let out = MlKem::dealer_keygen(
            Buffer::from(kp.decapsulation_seed.to_vec()),
            2,
            3,
            "ML-KEM-512".into(),
        )
        .expect("dealer");
        let enc = MlKem::encapsulate(
            Buffer::from(kp.encapsulation_key.to_vec()),
            "ML-KEM-512".into(),
        )
        .expect("encapsulate");
        expect_threshold_err(MlKem::threshold_decapsulate(
            copied(&out.shares, 1),
            2,
            Buffer::from(enc.ciphertext.to_vec()),
        ));
    }

    #[test]
    fn parse_helpers_reject_unknown_sets() {
        assert!(parse_mldsa_kind("ML-DSA-99").is_err());
        assert!(parse_mlkem_params("kyber").is_err());
        assert_eq!(parse_mldsa_kind("ml-dsa-65").unwrap(), MlDsaKind::Dsa65);
        assert!(parse_mlkem_params("ML-KEM-1024").is_ok());
    }
}
