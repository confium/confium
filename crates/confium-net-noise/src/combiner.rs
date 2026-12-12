//! Pluggable hybrid KEM combiners for the `hybrid://` transport (issue #482).
//!
//! Each combiner registers itself at link time via [`crate::register_combiner!`]
//! (powered by `inventory`), so adding a new CFRG or custom hybrid profile
//! requires zero edits to [`crate::hybrid`].
//!
//! # Built-in profiles and specification mapping
//!
//! | `combiner=` ID | Aliases | Wire tag | Seed / EK / CT bytes | Specification |
//! |---|---|---|---|---|
//! | `mlkem768` *(default)* | `default`, `confium-v1` | `0x01` | 64 / 1184 / 1088 | FIPS 203 ML-KEM-768 + Noise_XX static binding (wire-compatible v1) |
//! | `mlkem768-x25519` | `xwing`, `x-wing` | `0x02` | 32 / 1216 / 1120 | `draft-irtf-cfrg-concrete-hybrid-kems` §MLKEM768-X25519 / X-Wing (`\.//^\`) |
//! | `mlkem768-p256` | — | `0x03` | 32 / 1249 / 1153 | `draft-irtf-cfrg-concrete-hybrid-kems` §MLKEM768-P256 |
//! | `mlkem1024-p384` | — | `0x04` | 32 / 1665 / 1665 | `draft-irtf-cfrg-concrete-hybrid-kems` §MLKEM1024-P384 |
//! | `mlkem1024-p521` | — | `0x05` | 32 / 1701 / 1701 | Confium CG extension (`confium-hybrid-kem` MLKEM1024-P521) |
//!
//! All four CFRG CG instances delegate directly to [`confium_hybrid_kem`],
//! whose key derivation and C2PRI combiner (`SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`)
//! are verified against the official draft test vectors.
//!
//! Cross-combiner negotiation is intentionally absent: the URL pins the
//! combiner and the first post-Noise frame carries its `wire_tag`. Any
//! mismatch fails closed on frame 1 before confirmation.

use sha3::Digest as _;
use sha3::Sha3_256;

use confium_hybrid_kem::{MlKem768P256, MlKem768X25519, MlKem1024P384, MlKem1024P521};
use confium_tc_ml_kem::ParameterSet;
use confium_tc_ml_kem::SEED_SIZE as ML_KEM_SEED_SIZE;
use confium_tc_ml_kem::kem::{decapsulate, encapsulate, encapsulation_key_from_seed};

/// Domain string for the original v1 ML-KEM-768 outer key schedule.
const V1_KEY_DOMAIN: &[u8] = b"confium-hybrid-transport-v1";

/// Domain string for combiner-tagged v2 outer key schedules.
const V2_KEY_DOMAIN: &[u8] = b"confium-hybrid-transport-v2";

/// A pluggable KEM + combiner profile backing the `hybrid://` outer layer.
pub trait TransportCombiner: Send + Sync {
    /// Canonical `combiner=` URL identifier (lowercase ASCII).
    fn id(&self) -> &'static str;

    /// Accepted URL aliases (e.g. `xwing` for `mlkem768-x25519`).
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }

    /// Single-byte wire tag carried at byte 0 of the post-Noise KEM frame.
    fn wire_tag(&self) -> u8;

    /// Specification / IETF draft citation implemented by this profile.
    fn draft_ref(&self) -> &'static str;

    /// Expected `pqseed=` length in bytes.
    fn seed_size(&self) -> usize;

    /// Expected `pkek=` encapsulation key length in bytes.
    fn encapsulation_key_size(&self) -> usize;

    /// Expected ciphertext length in bytes.
    fn ciphertext_size(&self) -> usize;

    /// Deterministically derive the encapsulation key from `pqseed=`.
    fn derive_encapsulation_key(&self, seed: &[u8]) -> std::result::Result<Vec<u8>, String>;

    /// Encapsulate to `pkek=`, returning `(ciphertext, shared_secret)`.
    fn encapsulate(&self, ek: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), String>;

    /// Decapsulate `ciphertext` under `pqseed=`, returning `shared_secret`.
    fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> std::result::Result<Vec<u8>, String>;

    /// Derive a 32-byte directional AES-256-GCM outer key binding the
    /// hybrid shared secret, the responder's Noise static public key, and
    /// the direction byte (`0x00` = initiator->responder, `0x01` = reverse).
    fn derive_outer_key(
        &self,
        shared_secret: &[u8],
        responder_static: &[u8; 32],
        direction: u8,
    ) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(V2_KEY_DOMAIN);
        hasher.update(self.id().as_bytes());
        hasher.update([0x00]);
        hasher.update(shared_secret);
        hasher.update(responder_static);
        hasher.update([direction]);
        hasher.finalize().into()
    }
}

/// Registry entry submitted by [`crate::register_combiner!`].
pub struct CombinerEntry {
    /// Static combiner instance.
    pub combiner: &'static dyn TransportCombiner,
}

inventory::collect!(CombinerEntry);

/// Register a [`TransportCombiner`] implementation at link time.
#[macro_export]
macro_rules! register_combiner {
    ($combiner:expr) => {
        ::inventory::submit! {
            $crate::combiner::CombinerEntry {
                combiner: &$combiner,
            }
        }
    };
}

/// Look up a registered combiner by canonical ID or alias (case-insensitive).
#[must_use]
pub fn find(name: &str) -> Option<&'static dyn TransportCombiner> {
    inventory::iter::<CombinerEntry>()
        .map(|e| e.combiner)
        .find(|c| {
            c.id().eq_ignore_ascii_case(name)
                || c.aliases().iter().any(|a| a.eq_ignore_ascii_case(name))
        })
}

/// The default combiner used when `combiner=` is omitted from a `hybrid://` URL.
#[must_use]
pub fn default_combiner() -> &'static dyn TransportCombiner {
    &ML_KEM_768_COMBINER
}

/// All registered combiners, ordered by wire tag.
#[must_use]
pub fn all() -> Vec<&'static dyn TransportCombiner> {
    let mut list: Vec<&'static dyn TransportCombiner> = inventory::iter::<CombinerEntry>()
        .map(|e| e.combiner)
        .collect();
    list.sort_by_key(|c| c.wire_tag());
    list
}

// ---------------------------------------------------------------------------
// Built-in combiner implementations
// ---------------------------------------------------------------------------

/// Default v1 profile: FIPS 203 ML-KEM-768 bound to the Noise_XX static key.
pub struct MlKem768Combiner;

static ML_KEM_768_COMBINER: MlKem768Combiner = MlKem768Combiner;

impl TransportCombiner for MlKem768Combiner {
    fn id(&self) -> &'static str {
        "mlkem768"
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["default", "confium-v1"]
    }

    fn wire_tag(&self) -> u8 {
        0x01
    }

    fn draft_ref(&self) -> &'static str {
        "FIPS 203 ML-KEM-768 + Noise_XX static binding (confium-hybrid-transport-v1)"
    }

    fn seed_size(&self) -> usize {
        ML_KEM_SEED_SIZE
    }

    fn encapsulation_key_size(&self) -> usize {
        ParameterSet::MlKem768.encapsulation_key_size()
    }

    fn ciphertext_size(&self) -> usize {
        ParameterSet::MlKem768.ciphertext_size()
    }

    fn derive_encapsulation_key(&self, seed: &[u8]) -> std::result::Result<Vec<u8>, String> {
        encapsulation_key_from_seed(ParameterSet::MlKem768, seed).map_err(|e| e.to_string())
    }

    fn encapsulate(&self, ek: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
        encapsulate(ParameterSet::MlKem768, ek).map_err(|e| e.to_string())
    }

    fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> std::result::Result<Vec<u8>, String> {
        decapsulate(ParameterSet::MlKem768, seed, ct).map_err(|e| e.to_string())
    }

    fn derive_outer_key(
        &self,
        shared_secret: &[u8],
        responder_static: &[u8; 32],
        direction: u8,
    ) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(V1_KEY_DOMAIN);
        hasher.update(shared_secret);
        hasher.update(responder_static);
        hasher.update([direction]);
        hasher.finalize().into()
    }
}

register_combiner!(ML_KEM_768_COMBINER);

macro_rules! cfrg_cg_combiner {
    (
        $struct_name:ident,
        $static_name:ident,
        $kem:ty,
        id = $id:literal,
        aliases = $aliases:expr,
        tag = $tag:literal,
        draft = $draft:literal,
        doc = $doc:literal
    ) => {
        #[doc = $doc]
        pub struct $struct_name;

        static $static_name: $struct_name = $struct_name;

        impl TransportCombiner for $struct_name {
            fn id(&self) -> &'static str {
                $id
            }

            fn aliases(&self) -> &'static [&'static str] {
                $aliases
            }

            fn wire_tag(&self) -> u8 {
                $tag
            }

            fn draft_ref(&self) -> &'static str {
                $draft
            }

            fn seed_size(&self) -> usize {
                <$kem>::SEED_SIZE
            }

            fn encapsulation_key_size(&self) -> usize {
                <$kem>::NEK_SIZE
            }

            fn ciphertext_size(&self) -> usize {
                <$kem>::NCT_SIZE
            }

            fn derive_encapsulation_key(
                &self,
                seed: &[u8],
            ) -> std::result::Result<Vec<u8>, String> {
                <$kem>::derive_key_pair(seed)
                    .map(|(_dk, ek)| ek)
                    .map_err(|e| e.to_string())
            }

            fn encapsulate(&self, ek: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
                // `confium-hybrid-kem` returns `(ss, ct)`; normalize to `(ct, ss)`.
                <$kem>::encapsulate(ek)
                    .map(|(ss, ct)| (ct, ss))
                    .map_err(|e| e.to_string())
            }

            fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> std::result::Result<Vec<u8>, String> {
                <$kem>::decapsulate(seed, ct).map_err(|e| e.to_string())
            }
        }

        register_combiner!($static_name);
    };
}

cfrg_cg_combiner!(
    MlKem768X25519Combiner,
    ML_KEM_768_X25519_COMBINER,
    MlKem768X25519,
    id = "mlkem768-x25519",
    aliases = &["xwing", "x-wing"],
    tag = 0x02,
    draft = "draft-irtf-cfrg-concrete-hybrid-kems §MLKEM768-X25519 (X-Wing)",
    doc = "CFRG `MLKEM768-X25519` / X-Wing combiner (`\\./^\\`, SHA3-256)."
);

cfrg_cg_combiner!(
    MlKem768P256Combiner,
    ML_KEM_768_P256_COMBINER,
    MlKem768P256,
    id = "mlkem768-p256",
    aliases = &[],
    tag = 0x03,
    draft = "draft-irtf-cfrg-concrete-hybrid-kems §MLKEM768-P256",
    doc = "CFRG `MLKEM768-P256` combiner (ML-KEM-768 + NIST P-256, SHA3-256)."
);

cfrg_cg_combiner!(
    MlKem1024P384Combiner,
    ML_KEM_1024_P384_COMBINER,
    MlKem1024P384,
    id = "mlkem1024-p384",
    aliases = &[],
    tag = 0x04,
    draft = "draft-irtf-cfrg-concrete-hybrid-kems §MLKEM1024-P384",
    doc = "CFRG `MLKEM1024-P384` combiner (ML-KEM-1024 + NIST P-384, SHA3-256)."
);

cfrg_cg_combiner!(
    MlKem1024P521Combiner,
    ML_KEM_1024_P521_COMBINER,
    MlKem1024P521,
    id = "mlkem1024-p521",
    aliases = &[],
    tag = 0x05,
    draft = "confium-hybrid-kem MLKEM1024-P521 (CG framework extension)",
    doc = "Confium `MLKEM1024-P521` combiner (ML-KEM-1024 + NIST P-521, SHA3-256)."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_contains_all_five_distinct_wire_tags() {
        let registered = all();
        assert_eq!(registered.len(), 5);
        let tags: Vec<u8> = registered.iter().map(|c| c.wire_tag()).collect();
        assert_eq!(tags, vec![0x01, 0x02, 0x03, 0x04, 0x05]);
    }

    #[test]
    fn aliases_resolve_case_insensitively() {
        assert_eq!(find("xwing").expect("xwing").id(), "mlkem768-x25519");
        assert_eq!(find("X-WING").expect("x-wing").id(), "mlkem768-x25519");
        assert_eq!(find("confium-v1").expect("v1").id(), "mlkem768");
        assert_eq!(find("default").expect("default").id(), "mlkem768");
        assert!(find("nonexistent-combiner").is_none());
    }

    #[test]
    fn outer_keys_are_domain_separated_across_combiners() {
        let ss = [0x42u8; 32];
        let rstatic = [0x99u8; 32];
        let keys: Vec<[u8; 32]> = all()
            .into_iter()
            .map(|c| c.derive_outer_key(&ss, &rstatic, 0x00))
            .collect();
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "combiner {i} and {j} collided");
            }
        }
    }
}
