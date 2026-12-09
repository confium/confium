//! ML-DSA (FIPS 204) verifier surface for the WASM package.
//!
//! Enabled via the `threshold-pqc` Cargo feature. **Verify-side only**
//! per the package's design principle — browsers verify, servers sign.
//! The verification path is the unmodified `ml-dsa` crate's
//! `ML-DSA.Verify` with the empty context, so any signature produced by
//! a standards-conformant signer (including the threshold
//! `confium-tc-ml-dsa` aggregate) verifies here.

use wasm_bindgen::prelude::*;

/// Which FIPS 204 parameter set a verifier instance targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MlDsaKind {
    Dsa44,
    Dsa65,
    Dsa87,
}

/// Parse a parameter-set name (`"ML-DSA-65"`, case-insensitive, bare
/// strength accepted) into the dispatch tag.
fn parse_mldsa_kind(params: &str) -> Result<MlDsaKind, JsValue> {
    match params.trim().to_ascii_uppercase().as_str() {
        "ML-DSA-44" | "44" => Ok(MlDsaKind::Dsa44),
        "ML-DSA-65" | "65" => Ok(MlDsaKind::Dsa65),
        "ML-DSA-87" | "87" => Ok(MlDsaKind::Dsa87),
        other => Err(JsValue::from_str(&format!(
            "unknown ML-DSA parameter set {other:?}: expected ML-DSA-44, ML-DSA-65, or ML-DSA-87"
        ))),
    }
}

/// Standard empty-context FIPS 204 verification for one parameter set.
fn mldsa_verify<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsValue> {
    let pk_enc: ml_dsa::EncodedVerifyingKey<P> = public_key.try_into().map_err(|_| {
        JsValue::from_str(&format!(
            "public_key has the wrong length for this parameter set (got {})",
            public_key.len()
        ))
    })?;
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk_enc);
    let sig_enc: ml_dsa::EncodedSignature<P> = signature.try_into().map_err(|_| {
        JsValue::from_str(&format!(
            "signature has the wrong length for this parameter set (got {})",
            signature.len()
        ))
    })?;
    let sig = ml_dsa::Signature::<P>::decode(&sig_enc)
        .ok_or_else(|| JsValue::from_str("signature failed to decode"))?;
    Ok(vk.verify_with_context(message, &[], &sig))
}

/// ML-DSA (FIPS 204) verifier. Construct one per parameter set and
/// reuse it across signatures:
///
/// ```ts
/// const vk = new MlDsaVerifier("ML-DSA-65");
/// const ok = vk.verify(publicKeyBytes, messageBytes, signatureBytes);
/// ```
#[wasm_bindgen]
pub struct MlDsaVerifier {
    kind: MlDsaKind,
}

#[wasm_bindgen]
impl MlDsaVerifier {
    /// Build a verifier for `params` (`"ML-DSA-44"`, `"ML-DSA-65"`, or
    /// `"ML-DSA-87"`; case-insensitive).
    #[wasm_bindgen(constructor)]
    pub fn new(params: &str) -> Result<MlDsaVerifier, JsValue> {
        Ok(MlDsaVerifier {
            kind: parse_mldsa_kind(params)?,
        })
    }

    /// Verify a standard ML-DSA signature (empty context) against
    /// `public_key`. Returns `false` — not an error — on a bad
    /// signature; throws only for malformed inputs (unknown parameter
    /// set, wrong key/signature length for the parameter set).
    #[wasm_bindgen]
    pub fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, JsValue> {
        match self.kind {
            MlDsaKind::Dsa44 => mldsa_verify::<ml_dsa::MlDsa44>(public_key, message, signature),
            MlDsaKind::Dsa65 => mldsa_verify::<ml_dsa::MlDsa65>(public_key, message, signature),
            MlDsaKind::Dsa87 => mldsa_verify::<ml_dsa::MlDsa87>(public_key, message, signature),
        }
    }
}
