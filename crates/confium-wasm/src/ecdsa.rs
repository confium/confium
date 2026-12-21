//! Multi-curve ECDSA verifier surface (P-256 / P-384 / P-521 / brainpoolP512r1
//! / secp256k1) for the WASM package.

use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CurveKind {
    P256,
    #[cfg(feature = "verify-ecdsa")]
    P384,
    #[cfg(feature = "verify-ecdsa")]
    P521,
    #[cfg(feature = "verify-ecdsa")]
    Bp512,
    #[cfg(feature = "verify-ecdsa")]
    Secp256k1,
}

fn parse_curve(curve: &str) -> Result<CurveKind, JsValue> {
    match curve.trim().to_ascii_uppercase().as_str() {
        "P-256" | "P256" | "CMP20-ECDSA-P256" => Ok(CurveKind::P256),
        #[cfg(feature = "verify-ecdsa")]
        "P-384" | "P384" | "CMP20-ECDSA-P384" => Ok(CurveKind::P384),
        #[cfg(feature = "verify-ecdsa")]
        "P-521" | "P521" | "CMP20-ECDSA-P521" => Ok(CurveKind::P521),
        #[cfg(feature = "verify-ecdsa")]
        "BP512" | "BRAINPOOLP512R1" | "CMP20-ECDSA-BP512" => Ok(CurveKind::Bp512),
        #[cfg(feature = "verify-ecdsa")]
        "SECP256K1" | "CMP20-ECDSA-SECP256K1" => Ok(CurveKind::Secp256k1),
        other => Err(JsValue::from_str(&format!(
            "unsupported ECDSA curve {other:?}: expected P-256, P-384, P-521, brainpoolP512r1, or secp256k1"
        ))),
    }
}

/// Standard ECDSA verifier covering P-256 (always enabled) plus P-384,
/// P-521, brainpoolP512r1, and secp256k1 (when compiled with
/// `--features verify-ecdsa`).
#[wasm_bindgen]
pub struct EcdsaVerifier {
    kind: CurveKind,
}

#[wasm_bindgen]
impl EcdsaVerifier {
    /// Create a verifier for `curve` (`P-256`, `P-384`, `P-521`, `BP512`,
    /// `SECP256K1`; aliases and `CMP20-ECDSA-*` names are accepted).
    #[wasm_bindgen(constructor)]
    pub fn new(curve: &str) -> Result<EcdsaVerifier, JsValue> {
        Ok(EcdsaVerifier {
            kind: parse_curve(curve)?,
        })
    }

    /// Verify a raw `(r || s)` ECDSA signature against a SEC1 public key.
    /// Malformed keys or signatures return `false`.
    #[wasm_bindgen]
    pub fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        match self.kind {
            CurveKind::P256 => {
                use p256::ecdsa::signature::Verifier as _;
                let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                    return false;
                };
                let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                vk.verify(message, &sig).is_ok()
            }
            #[cfg(feature = "verify-ecdsa")]
            CurveKind::P384 => {
                use p384::ecdsa::signature::Verifier as _;
                let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                    return false;
                };
                let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                vk.verify(message, &sig).is_ok()
            }
            #[cfg(feature = "verify-ecdsa")]
            CurveKind::P521 => {
                use p521::ecdsa::signature::Verifier as _;
                let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                    return false;
                };
                let Ok(sig) = p521::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                vk.verify(message, &sig).is_ok()
            }
            #[cfg(feature = "verify-ecdsa")]
            CurveKind::Bp512 => {
                use confium_bp512::ecdsa::signature::Verifier as _;
                let Ok(vk) = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                    return false;
                };
                let Ok(sig) = confium_bp512::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                vk.verify(message, &sig).is_ok()
            }
            #[cfg(feature = "verify-ecdsa")]
            CurveKind::Secp256k1 => {
                use k256::ecdsa::signature::Verifier as _;
                let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                    return false;
                };
                let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                    return false;
                };
                vk.verify(message, &sig).is_ok()
            }
        }
    }
}
