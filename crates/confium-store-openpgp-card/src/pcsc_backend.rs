//! Real OpenPGP card backend over PC/SC.
//!
//! Speaks the OpenPGP card v3.x specification directly to a physical
//! smartcard (YubiKey OpenPGP applet, Nitrokey, Gnuk) through the
//! system PC/SC stack. No vendor SDKs: `openpgp-card` implements the
//! card protocol and `card-backend-pcsc` supplies the transport.
//!
//! A fresh card transaction is opened for every operation. The PINs
//! verified through [`OpenpgpCardBackend::verify_pin`] and
//! [`OpenpgpCardBackend::verify_admin_pin`] are retained for the
//! lifetime of the backend and re-presented to the card inside each
//! operation's transaction (PIN verification state is per card session,
//! not per transaction, but re-verifying keeps every call self-contained
//! even if the card was powered off and back on in between).

use std::cell::RefCell;

use card_backend_pcsc::PcscBackend;
use openpgp_card::ocard::algorithm::{AlgoSimple, AlgorithmAttributes, Curve};
use openpgp_card::ocard::crypto::{Cryptogram, EccPub, EccType, Hash, PublicKeyMaterial};
use openpgp_card::ocard::data::{Fingerprint, KeyGenerationTime};
use openpgp_card::ocard::{KeyType, StatusBytes};
use openpgp_card::state::Open;
use openpgp_card::{Card, Error as OpenpgpError};
use secrecy::SecretString;
use sha1::{Digest, Sha1};

use crate::backend::{CardError, CardId, OpenpgpCardBackend};
use crate::slot::OpenpgpSlot;

/// An OpenPGP card reached through the system PC/SC stack.
///
/// Construct with [`PcscOpenpgpCardBackend::open`] to attach to the
/// first PC/SC reader holding an OpenPGP card.
///
/// # Supported operations
///
/// | Operation | Behaviour |
/// |-----------|-----------|
/// | `card_id` | Card application identifier (`D276000124…`), spaces removed |
/// | `public_key` | Raw public key: Ed25519/X25519 = 32 bytes (OpenPGP `0x40` prefix stripped), NIST = uncompressed point, RSA = modulus |
/// | `sign` | On-card PSO: COMPUTE DIGITAL SIGNATURE over the supplied digest |
/// | `decrypt` | On-card PSO: DECIPHER (ECDH partial decrypt for ECC keys, raw RSA for RSA keys) |
/// | `verify_pin` / `verify_admin_pin` | PW1 (user and signing modes) / PW3 verification against the card |
/// | `generate_keypair` | On-card GENERATE ASYMMETRIC KEY PAIR with an OpenPGP v4 fingerprint |
/// | `factory_reset` | Card-level reset (wipes on-card keys) |
/// | `import_keypair` | Not supported: private-key upload needs an OpenPGP certificate builder, which this crate does not ship |
pub struct PcscOpenpgpCardBackend {
    card: RefCell<Card<Open>>,
    user_pin: RefCell<Option<Vec<u8>>>,
    admin_pin: RefCell<Option<Vec<u8>>>,
}

impl PcscOpenpgpCardBackend {
    /// Open the first PC/SC smartcard that presents an OpenPGP card
    /// application (SELECT by the OpenPGP application AID).
    ///
    /// # Errors
    ///
    /// [`CardError::NotPresent`] when no PC/SC reader exposes an OpenPGP
    /// card, or [`CardError::Io`] when the PC/SC context cannot be
    /// established.
    pub fn open() -> Result<Self, CardError> {
        let backends = PcscBackend::card_backends(None)
            .map_err(|err| CardError::Io(format!("PC/SC unavailable: {err}")))?;
        let mut last_error: Option<String> = None;
        for backend in backends {
            match backend {
                Ok(backend) => match Card::new(backend) {
                    Ok(card) => return Ok(Self::from_card(card)),
                    Err(err) => last_error = Some(err.to_string()),
                },
                Err(err) => last_error = Some(err.to_string()),
            }
        }
        Err(CardError::NotPresent(last_error.unwrap_or_else(|| {
            "no PC/SC smartcard reader with an OpenPGP card".to_string()
        })))
    }

    /// Wrap an already-opened [`openpgp_card::Card`].
    pub fn from_card(card: Card<Open>) -> Self {
        Self {
            card: RefCell::new(card),
            user_pin: RefCell::new(None),
            admin_pin: RefCell::new(None),
        }
    }
}

fn key_type(slot: OpenpgpSlot) -> KeyType {
    match slot {
        OpenpgpSlot::Signature => KeyType::Signing,
        OpenpgpSlot::Decryption => KeyType::Decryption,
        OpenpgpSlot::Authentication => KeyType::Authentication,
    }
}

fn map_error(err: OpenpgpError) -> CardError {
    match err {
        OpenpgpError::CardStatus(StatusBytes::PasswordNotChecked(remaining)) => {
            CardError::WrongPin {
                attempts_remaining: u32::from(remaining),
            }
        }
        OpenpgpError::CardStatus(StatusBytes::AuthenticationMethodBlocked) => CardError::PinBlocked,
        OpenpgpError::CardStatus(StatusBytes::SecurityStatusNotSatisfied) => {
            CardError::VerificationRequired("PIN".into())
        }
        OpenpgpError::NotFound(msg) => CardError::NotPresent(msg),
        other => CardError::Io(other.to_string()),
    }
}

/// Raw public key bytes for an ECC slot: strip the OpenPGP native
/// `0x40` point prefix for the 25519/448 curves so callers get the
/// bare key (32 bytes for Ed25519/X25519, 57 for Ed448/X448).
///
/// `openpgp-card` hands out the point value itself (no TLV wrapper).
fn ecc_public_bytes(ecc: &EccPub) -> Result<Vec<u8>, CardError> {
    let point = ecc.data();
    let is_montgomery_or_edwards = match ecc.algo() {
        AlgorithmAttributes::Ecc(attrs) => matches!(
            attrs.curve(),
            Curve::Ed25519 | Curve::Curve25519 | Curve::Ed448 | Curve::X448
        ),
        AlgorithmAttributes::Rsa(_) | AlgorithmAttributes::Unknown(_) => false,
    };
    if is_montgomery_or_edwards {
        Ok(point.strip_prefix(&[0x40]).unwrap_or(point).to_vec())
    } else {
        Ok(point.to_vec())
    }
}

fn public_material_bytes(material: &PublicKeyMaterial) -> Result<Vec<u8>, CardError> {
    match material {
        PublicKeyMaterial::E(ecc) => ecc_public_bytes(ecc),
        PublicKeyMaterial::R(rsa) => Ok(rsa.n().to_vec()),
    }
}

/// Encode an OpenPGP MPI: 2-byte big-endian bit length + big-endian value.
fn mpi(bytes: &[u8]) -> Vec<u8> {
    let bytes = match bytes.iter().position(|&b| b != 0) {
        Some(start) => &bytes[start..],
        None => &[],
    };
    let bits: u16 = match bytes.first() {
        Some(&first) => {
            let lead_bits = 8 - first.leading_zeros() as u16;
            lead_bits + 8 * (bytes.len() as u16 - 1)
        }
        None => 0,
    };
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.extend_from_slice(&bits.to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// OpenPGP v4 fingerprint callback for on-card key generation: SHA-1
/// over the public key packet (`0x99 || len || body`).
fn v4_fingerprint(
    material: &PublicKeyMaterial,
    time: KeyGenerationTime,
    _key_type: KeyType,
) -> Result<Fingerprint, OpenpgpError> {
    let mut body = Vec::new();
    body.push(4u8);
    body.extend_from_slice(&u32::from(&time).to_be_bytes());
    match material {
        PublicKeyMaterial::R(rsa) => {
            body.push(1);
            body.extend_from_slice(&mpi(rsa.n()));
            body.extend_from_slice(&mpi(rsa.v()));
        }
        PublicKeyMaterial::E(ecc) => {
            let attrs = match ecc.algo() {
                AlgorithmAttributes::Ecc(attrs) => attrs,
                AlgorithmAttributes::Rsa(_) | AlgorithmAttributes::Unknown(_) => {
                    return Err(OpenpgpError::ParseError(
                        "ECC key without ECC algorithm attributes".into(),
                    ));
                }
            };
            body.push(match attrs.ecc_type() {
                EccType::EdDSA => 22,
                EccType::ECDSA => 19,
                EccType::ECDH => 18,
            });
            let oid = attrs.curve().oid();
            body.push(oid.len() as u8);
            body.extend_from_slice(oid);
            body.extend_from_slice(&mpi(ecc.data()));
            if matches!(attrs.ecc_type(), EccType::ECDH) {
                // RFC 6637 KDF parameters: len 3, reserved 1, SHA-256 (8), AES-128 (7).
                body.extend_from_slice(&[3, 1, 8, 7]);
            }
        }
    }

    let mut hasher = Sha1::new();
    hasher.update([0x99]);
    hasher.update((body.len() as u16).to_be_bytes());
    hasher.update(&body);
    let digest: [u8; 20] = hasher.finalize().into();
    Ok(Fingerprint::from(digest))
}

fn parse_algorithm(algorithm: &str) -> Result<AlgoSimple, CardError> {
    let name = algorithm.trim().to_ascii_lowercase();
    Ok(match name.as_str() {
        "rsa-1024" | "rsa1024" => AlgoSimple::RSA1k,
        "" | "rsa" | "rsa-2048" | "rsa2048" => AlgoSimple::RSA2k,
        "rsa-3072" | "rsa3072" => AlgoSimple::RSA3k,
        "rsa-4096" | "rsa4096" => AlgoSimple::RSA4k,
        "p-256" | "p256" | "nist256" | "nist-p256" | "ecdsa-p256" => AlgoSimple::NIST256,
        "p-384" | "p384" | "nist384" | "nist-p384" | "ecdsa-p384" => AlgoSimple::NIST384,
        "p-521" | "p521" | "nist521" | "nist-p521" | "ecdsa-p521" => AlgoSimple::NIST521,
        // AlgoSimple::Curve25519 selects Ed25519 on signing/authentication
        // slots and Curve25519 (ECDH) on the decryption slot.
        "ed25519" | "curve25519" | "cv25519" | "x25519" => AlgoSimple::Curve25519,
        other => {
            return Err(CardError::Io(format!(
                "unsupported OpenPGP card algorithm {other:?}"
            )));
        }
    })
}

impl OpenpgpCardBackend for PcscOpenpgpCardBackend {
    fn card_id(&self) -> Result<CardId, CardError> {
        let mut card = self.card.borrow_mut();
        let tx = card.transaction().map_err(map_error)?;
        let aid = tx.application_identifier().map_err(map_error)?;
        Ok(CardId(aid.to_string().replace(' ', "")))
    }

    fn generate_keypair(
        &mut self,
        slot: OpenpgpSlot,
        algorithm: &str,
    ) -> Result<Vec<u8>, CardError> {
        let kt = key_type(slot);
        let algo = parse_algorithm(algorithm)?;
        let admin_pin = self
            .admin_pin
            .borrow()
            .clone()
            .ok_or_else(|| CardError::VerificationRequired("admin PIN".into()))?;
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.verify_admin_pin(SecretString::new(
            String::from_utf8(admin_pin)
                .map_err(|_| CardError::Io("admin PIN is not valid UTF-8".into()))?,
        ))
        .map_err(map_error)?;
        let mut admin = tx.to_admin_card(None::<SecretString>).map_err(map_error)?;
        admin.set_algorithm(kt, algo).map_err(map_error)?;
        let (material, _time) = admin.generate_key(v4_fingerprint, kt).map_err(map_error)?;
        public_material_bytes(&material)
    }

    fn import_keypair(&mut self, _slot: OpenpgpSlot, _private_key: &[u8]) -> Result<(), CardError> {
        Err(CardError::Io(
            "import_keypair is not supported by the PC/SC backend: private-key upload needs \
             an OpenPGP certificate builder, which this crate does not ship; generate the key \
             on the card instead"
                .into(),
        ))
    }

    fn public_key(&self, slot: OpenpgpSlot) -> Result<Vec<u8>, CardError> {
        let kt = key_type(slot);
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        let material = tx.public_key_material(kt).map_err(|err| match err {
            OpenpgpError::CardStatus(StatusBytes::ReferencedDataNotFound) => {
                CardError::SlotNotConfigured(slot)
            }
            other => map_error(other),
        })?;
        public_material_bytes(&material)
    }

    fn sign(&self, digest: &[u8]) -> Result<Vec<u8>, CardError> {
        let pin = self
            .user_pin
            .borrow()
            .clone()
            .ok_or_else(|| CardError::VerificationRequired("user PIN".into()))?;
        let pin = String::from_utf8(pin)
            .map_err(|_| CardError::Io("user PIN is not valid UTF-8".into()))?;
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.verify_user_signing_pin(SecretString::new(pin))
            .map_err(map_error)?;
        let algorithm = tx
            .algorithm_attributes(KeyType::Signing)
            .map_err(map_error)?;
        let hash = match algorithm {
            AlgorithmAttributes::Ecc(attrs) => match attrs.ecc_type() {
                EccType::EdDSA => Hash::EdDSA(digest),
                EccType::ECDSA => Hash::ECDSA(digest),
                EccType::ECDH => {
                    return Err(CardError::Io(
                        "signing slot is configured for ECDH, not signing".into(),
                    ));
                }
            },
            AlgorithmAttributes::Rsa(_) => match digest.len() {
                20 => Hash::SHA1(
                    digest
                        .try_into()
                        .map_err(|_| CardError::Io("bad SHA-1 digest length".into()))?,
                ),
                32 => Hash::SHA256(
                    digest
                        .try_into()
                        .map_err(|_| CardError::Io("bad SHA-256 digest length".into()))?,
                ),
                48 => Hash::SHA384(
                    digest
                        .try_into()
                        .map_err(|_| CardError::Io("bad SHA-384 digest length".into()))?,
                ),
                64 => Hash::SHA512(
                    digest
                        .try_into()
                        .map_err(|_| CardError::Io("bad SHA-512 digest length".into()))?,
                ),
                other => {
                    return Err(CardError::Io(format!(
                        "RSA signing needs a 20/32/48/64-byte digest, got {other} bytes"
                    )));
                }
            },
            AlgorithmAttributes::Unknown(_) => {
                return Err(CardError::Io(
                    "unsupported signing algorithm attributes on card".into(),
                ));
            }
        };
        tx.card().signature_for_hash(hash).map_err(map_error)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CardError> {
        let pin = self
            .user_pin
            .borrow()
            .clone()
            .ok_or_else(|| CardError::VerificationRequired("user PIN".into()))?;
        let pin = String::from_utf8(pin)
            .map_err(|_| CardError::Io("user PIN is not valid UTF-8".into()))?;
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.verify_user_pin(SecretString::new(pin))
            .map_err(map_error)?;
        let algorithm = tx
            .algorithm_attributes(KeyType::Decryption)
            .map_err(map_error)?;
        let is_curve25519 = matches!(
            &algorithm,
            AlgorithmAttributes::Ecc(attrs) if matches!(attrs.curve(), Curve::Curve25519)
        );
        let cryptogram = match algorithm {
            AlgorithmAttributes::Rsa(_) => Cryptogram::RSA(ciphertext),
            AlgorithmAttributes::Ecc(_) => Cryptogram::ECDH(ciphertext),
            AlgorithmAttributes::Unknown(_) => {
                return Err(CardError::Io(
                    "unsupported decryption algorithm attributes on card".into(),
                ));
            }
        };
        let mut output = tx.card().decipher(cryptogram).map_err(map_error)?;
        if is_curve25519 {
            // The card may return the shared secret with a point prefix;
            // normalise to the 32-byte X25519 shared secret.
            if output.len() == 33 {
                let prefix = output[0];
                if prefix == 0x40 || prefix == 0x41 || prefix == 0x04 || (prefix & !1) == 0x02 {
                    output.remove(0);
                }
            }
            if output.len() < 32 {
                let mut padded = vec![0u8; 32 - output.len()];
                padded.extend_from_slice(&output);
                output = padded;
            }
        }
        Ok(output)
    }

    fn verify_pin(&self, pin: &str) -> Result<(), CardError> {
        let pin_bytes = pin.as_bytes().to_vec();
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.verify_user_pin(SecretString::new(pin.to_string()))
            .map_err(map_error)?;
        tx.verify_user_signing_pin(SecretString::new(pin.to_string()))
            .map_err(map_error)?;
        *self.user_pin.borrow_mut() = Some(pin_bytes);
        Ok(())
    }

    fn verify_admin_pin(&self, admin_pin: &str) -> Result<(), CardError> {
        let pin_bytes = admin_pin.as_bytes().to_vec();
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.verify_admin_pin(SecretString::new(admin_pin.to_string()))
            .map_err(map_error)?;
        *self.admin_pin.borrow_mut() = Some(pin_bytes);
        Ok(())
    }

    fn factory_reset(&mut self) -> Result<(), CardError> {
        let mut card = self.card.borrow_mut();
        let mut tx = card.transaction().map_err(map_error)?;
        tx.factory_reset().map_err(map_error)?;
        *self.user_pin.borrow_mut() = None;
        *self.admin_pin.borrow_mut() = None;
        Ok(())
    }
}
