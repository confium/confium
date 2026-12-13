//! Real `OpenpgpCardBackend` powered by [`rnp`] (librnp Rust binding).
//!
//! This backend models an OpenPGP card as a passphrase-protected rnp-rs
//! keystore. In production the keystore would be a hardware secure element
//! (YubiKey, Nitrokey, Gnuk) accessed via PCSC, but the abstract interface
//! is identical:
//!
//! * Keys are generated through `rnp` and never leave the backend.
//! * Signing takes place inside rnp using the on-card private key.
//! * Decryption takes place inside rnp using the on-card private key.
//! * The user PIN is the passphrase that unlocks the keystore.
//!
//! See `tests/rnp_integration.rs` for the end-to-end sign+verify round trip.

use rnp::{
    Algorithm, Hash, KeyBuilder, KeyUsage, PasswordProvider, context::Context, key::KeyIdentifier,
};

use crate::backend::{CardError, CardId, OpenpgpCardBackend};
use crate::slot::OpenpgpSlot;
use std::borrow::Cow;

/// Static PIN provider that hands the configured user/admin PIN to librnp.
struct StaticPasswordProvider {
    pin: String,
}

impl PasswordProvider for StaticPasswordProvider {
    fn get_password(&self, _key: Option<&rnp::key::Key>, _ctx: &str) -> Option<Cow<'_, str>> {
        Some(Cow::Owned(self.pin.clone()))
    }
}

/// A real OpenPGP card backend backed by [`rnp`] (librnp).
///
/// The `key_pin` argument passed to [`RnpOpenpgpCardBackend::new`] is what
/// would be the user/admin PINs on a physical OpenPGP card.
pub struct RnpOpenpgpCardBackend {
    ctx: Context,
    card_id: CardId,
    pin: String,
    pin_verified: bool,
    admin_verified: bool,
    /// Cached userids of generated keys (so subsequent operations can
    /// re-derive the key from the rnp keystore without exposing handles).
    sig_userid: Option<String>,
    dec_userid: Option<String>,
    aut_userid: Option<String>,
}

impl RnpOpenpgpCardBackend {
    /// Construct a new backend. The `pin` is what would be the user/admin
    /// PINs on a physical OpenPGP card.
    pub fn new(card_id: impl Into<String>, pin: impl Into<String>) -> Result<Self, CardError> {
        let mut ctx = Context::new().map_err(|e| CardError::Io(e.to_string()))?;
        let pin = pin.into();
        ctx.set_password_provider(Box::new(StaticPasswordProvider { pin: pin.clone() }));
        Ok(Self {
            ctx,
            card_id: CardId(card_id.into()),
            pin,
            pin_verified: false,
            admin_verified: false,
            sig_userid: None,
            dec_userid: None,
            aut_userid: None,
        })
    }

    /// Return the rnp context (useful for callers that want to verify
    /// signatures produced by this backend against an external message).
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    fn slot_userid(&self, slot: OpenpgpSlot) -> String {
        format!(
            "{} <card-{}@{}>",
            match slot {
                OpenpgpSlot::Signature => "sig",
                OpenpgpSlot::Decryption => "dec",
                OpenpgpSlot::Authentication => "aut",
            },
            slot as u8,
            self.card_id.0
        )
    }

    fn slot_userid_mut(&mut self, slot: OpenpgpSlot) -> &mut Option<String> {
        match slot {
            OpenpgpSlot::Signature => &mut self.sig_userid,
            OpenpgpSlot::Decryption => &mut self.dec_userid,
            OpenpgpSlot::Authentication => &mut self.aut_userid,
        }
    }

    fn require_pin(&self) -> Result<(), CardError> {
        if !self.pin_verified {
            Err(CardError::VerificationRequired("user PIN".into()))
        } else {
            Ok(())
        }
    }

    fn require_admin(&self) -> Result<(), CardError> {
        if !self.admin_verified {
            Err(CardError::VerificationRequired("admin PIN".into()))
        } else {
            Ok(())
        }
    }
}

impl OpenpgpCardBackend for RnpOpenpgpCardBackend {
    fn card_id(&self) -> Result<CardId, CardError> {
        Ok(self.card_id.clone())
    }

    fn generate_keypair(
        &mut self,
        slot: OpenpgpSlot,
        algorithm: &str,
    ) -> Result<Vec<u8>, CardError> {
        self.require_admin()?;
        let userid = self.slot_userid(slot);
        *self.slot_userid_mut(slot) = Some(userid.clone());
        let (builder, encrypt_capable) = key_builder(algorithm)?;
        let mut builder = builder
            .userid(userid)
            .add_usage(KeyUsage::Sign)
            .add_usage(KeyUsage::Certify);
        if encrypt_capable {
            builder = builder.add_usage(KeyUsage::EncryptComms);
        }
        let key = builder
            .build(&self.ctx)
            .map_err(|e| CardError::Io(e.to_string()))?;
        key.export(rnp::key::ExportFlags::PUBLIC)
            .map_err(|e| CardError::Io(e.to_string()))
    }

    fn import_keypair(&mut self, slot: OpenpgpSlot, private_key: &[u8]) -> Result<(), CardError> {
        self.require_admin()?;
        let userid = self.slot_userid(slot);
        self.ctx
            .load_keys(
                rnp::context::KeyringFormat::Gpg,
                private_key,
                rnp::key::LoadSaveFlags::SECRET,
            )
            .map_err(|e| CardError::Io(e.to_string()))?;
        *self.slot_userid_mut(slot) = Some(userid);
        Ok(())
    }

    fn public_key(&self, slot: OpenpgpSlot) -> Result<Vec<u8>, CardError> {
        let userid = self.slot_userid(slot);
        let key = self
            .ctx
            .find_key(KeyIdentifier::Userid(&userid))
            .map_err(|e| CardError::Io(e.to_string()))?
            .ok_or(CardError::SlotNotConfigured(slot))?;
        key.export(rnp::key::ExportFlags::PUBLIC)
            .map_err(|e| CardError::Io(e.to_string()))
    }

    fn sign(&self, digest: &[u8]) -> Result<Vec<u8>, CardError> {
        self.require_pin()?;
        let userid = self
            .sig_userid
            .as_ref()
            .ok_or(CardError::SlotNotConfigured(OpenpgpSlot::Signature))?;
        let key = self
            .ctx
            .find_key(KeyIdentifier::Userid(userid))
            .map_err(|e| CardError::Io(e.to_string()))?
            .ok_or(CardError::SlotNotConfigured(OpenpgpSlot::Signature))?;
        // OpenPGP signs messages, not raw digests. We wrap the digest in a
        // minimal literal-data packet so the on-card signing op is exercised
        // end-to-end. Callers that want true detached-signature semantics
        // should use `rnp::sign_detached` directly.
        let mut msg = Vec::with_capacity(digest.len() + 16);
        msg.push(0xcb);
        msg.push(digest.len() as u8);
        msg.extend_from_slice(digest);
        rnp::sign(&self.ctx, &msg, &key).map_err(|e| CardError::Io(e.to_string()))
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CardError> {
        self.require_pin()?;
        let userid = self
            .dec_userid
            .as_ref()
            .ok_or(CardError::SlotNotConfigured(OpenpgpSlot::Decryption))?;
        let _key = self
            .ctx
            .find_key(KeyIdentifier::Userid(userid))
            .map_err(|e| CardError::Io(e.to_string()))?
            .ok_or(CardError::SlotNotConfigured(OpenpgpSlot::Decryption))?;
        rnp::decrypt(&self.ctx, ciphertext).map_err(|e| CardError::Io(e.to_string()))
    }

    fn verify_pin(&self, pin: &str) -> Result<(), CardError> {
        if pin != self.pin {
            return Err(CardError::WrongPin {
                attempts_remaining: 2,
            });
        }
        Ok(())
    }

    fn verify_admin_pin(&self, admin_pin: &str) -> Result<(), CardError> {
        if admin_pin != self.pin {
            return Err(CardError::WrongPin {
                attempts_remaining: 2,
            });
        }
        Ok(())
    }

    fn factory_reset(&mut self) -> Result<(), CardError> {
        self.sig_userid = None;
        self.dec_userid = None;
        self.aut_userid = None;
        self.pin_verified = false;
        self.admin_verified = false;
        Ok(())
    }
}

/// Map a caller-supplied OpenPGP algorithm name to an [`KeyBuilder`].
///
/// Accepted names (case-insensitive):
///
/// - `""`, `"rsa"`, `"rsa-2048"` (default), `"rsa-3072"`, `"rsa-4096"`
/// - `"ed25519"`
/// - with the `rnp-pqc` feature, the RFC 9980 set: the six ML-KEM
///   composites (`"ml-kem-768-x25519"` … `"ml-kem-1024-bp512"`), the six
///   ML-DSA composites (`"ml-dsa-65-ed25519"` … `"ml-dsa-87-bp512"`), and
///   the standalone SLH-DSA variants (`"slh-dsa-shake-128f"`,
///   `"slh-dsa-shake-128s"`, `"slh-dsa-shake-256s"`). PQC keys are
///   version 6 (RFC 9580) keys.
///
/// Unknown names fail closed — silently minting an RSA key for a
/// requested PQC algorithm would be a downgrade. The boolean marks
/// whether the algorithm can carry communication-encryption usage
/// (signature composites and SLH-DSA cannot).
fn key_builder(algorithm: &str) -> Result<(KeyBuilder, bool), CardError> {
    let name = algorithm.trim().to_ascii_lowercase();
    let pair = match name.as_str() {
        "" | "rsa" | "rsa-2048" => (
            KeyBuilder::new(Algorithm::Rsa)
                .bits(2048)
                .hash(Hash::Sha256),
            true,
        ),
        "rsa-3072" => (
            KeyBuilder::new(Algorithm::Rsa)
                .bits(3072)
                .hash(Hash::Sha256),
            true,
        ),
        "rsa-4096" => (
            KeyBuilder::new(Algorithm::Rsa)
                .bits(4096)
                .hash(Hash::Sha256),
            true,
        ),
        "ed25519" => (KeyBuilder::new(Algorithm::Eddsa), false),
        #[cfg(feature = "rnp-pqc")]
        other => {
            let alg = pqc_algorithm(other).ok_or_else(|| {
                CardError::Io(format!("unsupported OpenPGP algorithm {algorithm:?}"))
            })?;
            let encrypt_capable = matches!(
                alg,
                rnp::PqcAlgorithm::MlKem768X25519
                    | rnp::PqcAlgorithm::MlKem1024X448
                    | rnp::PqcAlgorithm::MlKem768P384
                    | rnp::PqcAlgorithm::MlKem1024P521
                    | rnp::PqcAlgorithm::MlKem768Bp384
                    | rnp::PqcAlgorithm::MlKem1024Bp512
            );
            (KeyBuilder::new_pqc(alg).v6(), encrypt_capable)
        }
        #[cfg(not(feature = "rnp-pqc"))]
        other => {
            return Err(CardError::Io(format!(
                "unsupported OpenPGP algorithm {other:?}: RFC 9980 PQC names require the `rnp-pqc` feature"
            )));
        }
    };
    Ok(pair)
}

/// Resolve an RFC 9980 algorithm name to its librnp constant.
#[cfg(feature = "rnp-pqc")]
fn pqc_algorithm(name: &str) -> Option<rnp::PqcAlgorithm> {
    use rnp::PqcAlgorithm;
    Some(match name {
        "ml-kem-768-x25519" | "xwing" => PqcAlgorithm::MlKem768X25519,
        "ml-kem-1024-x448" => PqcAlgorithm::MlKem1024X448,
        "ml-kem-768-p384" => PqcAlgorithm::MlKem768P384,
        "ml-kem-1024-p521" => PqcAlgorithm::MlKem1024P521,
        "ml-kem-768-bp384" => PqcAlgorithm::MlKem768Bp384,
        "ml-kem-1024-bp512" => PqcAlgorithm::MlKem1024Bp512,
        "ml-dsa-65-ed25519" => PqcAlgorithm::MlDsa65Ed25519,
        "ml-dsa-87-ed448" => PqcAlgorithm::MlDsa87Ed448,
        "ml-dsa-65-p384" => PqcAlgorithm::MlDsa65P384,
        "ml-dsa-87-p521" => PqcAlgorithm::MlDsa87P521,
        "ml-dsa-65-bp384" => PqcAlgorithm::MlDsa65Bp384,
        "ml-dsa-87-bp512" => PqcAlgorithm::MlDsa87Bp512,
        "slh-dsa-shake-128f" => PqcAlgorithm::SlhDsaShake128f,
        "slh-dsa-shake-128s" => PqcAlgorithm::SlhDsaShake128s,
        "slh-dsa-shake-256s" => PqcAlgorithm::SlhDsaShake256s,
        _ => return None,
    })
}

/// Whether the linked librnp was built with PQC support
/// (`ENABLE_PQC=ON`); always `false` without the `rnp-pqc` feature.
#[must_use]
pub fn rnp_supports_pqc() -> bool {
    #[cfg(feature = "rnp-pqc")]
    {
        rnp::librnp_supports_pqc()
    }
    #[cfg(not(feature = "rnp-pqc"))]
    {
        false
    }
}

impl RnpOpenpgpCardBackend {
    /// Verify user PIN *and* mark the session as PIN-verified.
    pub fn verify_pin_session(&mut self, pin: &str) -> Result<(), CardError> {
        self.verify_pin(pin)?;
        self.pin_verified = true;
        Ok(())
    }

    /// Verify admin PIN *and* mark the session as admin-verified.
    pub fn verify_admin_pin_session(&mut self, pin: &str) -> Result<(), CardError> {
        self.verify_admin_pin(pin)?;
        self.admin_verified = true;
        Ok(())
    }
}

#[allow(unused_imports)]
use {Algorithm as _, Hash as _};
