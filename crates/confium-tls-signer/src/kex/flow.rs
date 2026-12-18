//! The two handshake flows, running the component cryptography
//! directly on the `ml-kem`, `x25519-dalek`, `p256` and `p384` crates.
//!
//! The client generates the two component key pairs: the ML-KEM
//! decapsulation key (its wire share carries the encapsulation key)
//! and an ephemeral classical secret. The server encapsulates against
//! the client share in one shot ([`server_encapsulate`]). Both sides
//! derive the TLS handshake shared secret as the per-group
//! concatenation of the component secrets
//! (draft-ietf-tls-ecdhe-mlkem §4.3):
//!
//! | TLS group | Shared secret |
//! |-----------|---------------|
//! | X25519MLKEM768 | `ML-KEM ss (32) \|\| X25519 ss (32)` = 64 B |
//! | SecP256r1MLKEM768 | `P-256 ss (32) \|\| ML-KEM ss (32)` = 64 B |
//! | SecP384r1MLKEM1024 | `P-384 ss (48) \|\| ML-KEM ss (32)` = 80 B |
//!
//! where the classical secret is the x-coordinate of the
//! Diffie-Hellman result (the raw u-coordinate for X25519) per
//! RFC 8446 §7.4.2, and both sides MUST apply RFC 8446 §7.4.2
//! semantics including the all-zero check for X25519, aborting with
//! `illegal_parameter` ([`KexError::DegenerateX25519Share`]). ML-KEM
//! decapsulation applies FIPS 203 implicit rejection: a tampered
//! ciphertext yields a deterministic pseudorandom secret on both
//! peers, never an error.

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, Key, MlKem512, MlKem768, MlKem1024, Seed,
};
use p256::elliptic_curve::Generate as _;
use x25519_dalek::{
    PublicKey as X25519PublicKey, SharedSecret as X25519SharedSecret,
    StaticSecret as X25519StaticSecret,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::kex::{KemGroup, KemShare, KexError, ShareSide};

/// The ML-KEM decapsulation-seed length: the 64-byte `(d, z)` pair of
/// FIPS 203 §7.1 (`ml_kem::Seed`).
const ML_KEM_SEED_LEN: usize = 64;

/// The ML-KEM component operations for one group's parameter set.
enum MlKemParams {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemParams {
    /// The group's ML-KEM parameter set.
    fn of(group: KemGroup) -> Self {
        match group {
            KemGroup::X25519MlKem768 | KemGroup::SecP256r1MlKem768 | KemGroup::MlKem768 => {
                Self::MlKem768
            }
            KemGroup::SecP384r1MlKem1024 | KemGroup::MlKem1024 => Self::MlKem1024,
            KemGroup::MlKem512 => Self::MlKem512,
        }
    }

    /// Fresh key generation: `(seed, encapsulation key)` in the
    /// standard FIPS 203 encodings. Panics on OS-RNG failure per the
    /// `getrandom` convention of the `ml-kem` crate.
    fn generate_key_pair(&self) -> (Vec<u8>, Vec<u8>) {
        match self {
            Self::MlKem512 => {
                let (dk, ek) = MlKem512::generate_keypair();
                (
                    dk.to_seed()
                        .expect("generated ML-KEM key carries its seed")
                        .to_vec(),
                    ek.to_bytes().to_vec(),
                )
            }
            Self::MlKem768 => {
                let (dk, ek) = MlKem768::generate_keypair();
                (
                    dk.to_seed()
                        .expect("generated ML-KEM key carries its seed")
                        .to_vec(),
                    ek.to_bytes().to_vec(),
                )
            }
            Self::MlKem1024 => {
                let (dk, ek) = MlKem1024::generate_keypair();
                (
                    dk.to_seed()
                        .expect("generated ML-KEM key carries its seed")
                        .to_vec(),
                    ek.to_bytes().to_vec(),
                )
            }
        }
    }

    /// The encapsulation key of a `(d, z)` seed (FIPS 203 §7.1
    /// key generation).
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidSeedLength`] for a wrong-size seed.
    fn encapsulation_key(&self, seed: &[u8]) -> Result<Vec<u8>, KexError> {
        let seed = Seed::try_from(seed).map_err(|_| KexError::InvalidSeedLength {
            expected: ML_KEM_SEED_LEN,
            found: seed.len(),
        })?;
        Ok(match self {
            Self::MlKem512 => DecapsulationKey::<MlKem512>::from_seed(seed)
                .encapsulation_key()
                .to_bytes()
                .to_vec(),
            Self::MlKem768 => DecapsulationKey::<MlKem768>::from_seed(seed)
                .encapsulation_key()
                .to_bytes()
                .to_vec(),
            Self::MlKem1024 => DecapsulationKey::<MlKem1024>::from_seed(seed)
                .encapsulation_key()
                .to_bytes()
                .to_vec(),
        })
    }

    /// Encapsulate against a wire-encoded encapsulation key:
    /// `(shared secret, ciphertext)`. `Encapsulate::encapsulate`
    /// panics on OS-RNG failure per the `getrandom` convention.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidMlKemComponent`] when the key fails the
    /// standard decoder (the draft obliges the server to reject it).
    fn encapsulate(&self, group: KemGroup, ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KexError> {
        let invalid = || KexError::InvalidMlKemComponent {
            group,
            side: ShareSide::Client,
        };
        match self {
            Self::MlKem512 => {
                let encoded =
                    <Key<EncapsulationKey<MlKem512>>>::try_from(ek).map_err(|_| invalid())?;
                let key = EncapsulationKey::<MlKem512>::new(&encoded).map_err(|_| invalid())?;
                let (ct, ss) = key.encapsulate();
                Ok((ss.as_slice().to_vec(), ct.as_slice().to_vec()))
            }
            Self::MlKem768 => {
                let encoded =
                    <Key<EncapsulationKey<MlKem768>>>::try_from(ek).map_err(|_| invalid())?;
                let key = EncapsulationKey::<MlKem768>::new(&encoded).map_err(|_| invalid())?;
                let (ct, ss) = key.encapsulate();
                Ok((ss.as_slice().to_vec(), ct.as_slice().to_vec()))
            }
            Self::MlKem1024 => {
                let encoded =
                    <Key<EncapsulationKey<MlKem1024>>>::try_from(ek).map_err(|_| invalid())?;
                let key = EncapsulationKey::<MlKem1024>::new(&encoded).map_err(|_| invalid())?;
                let (ct, ss) = key.encapsulate();
                Ok((ss.as_slice().to_vec(), ct.as_slice().to_vec()))
            }
        }
    }

    /// Decapsulate a wire-encoded ciphertext with the `(d, z)` seed.
    /// FIPS 203 implicit rejection: a corrupted ciphertext yields a
    /// deterministic pseudorandom secret, never an error.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidMlKemComponent`] when the ciphertext does
    /// not have the parameter set's shape.
    fn decapsulate(&self, group: KemGroup, seed: &[u8], ct: &[u8]) -> Result<Vec<u8>, KexError> {
        let seed = Seed::try_from(seed).expect("seed validated at key-pair construction");
        let invalid = || KexError::InvalidMlKemComponent {
            group,
            side: ShareSide::Server,
        };
        match self {
            Self::MlKem512 => {
                let dk = DecapsulationKey::<MlKem512>::from_seed(seed);
                let ct = <Ciphertext<MlKem512>>::try_from(ct).map_err(|_| invalid())?;
                Ok(dk.decapsulate(&ct).as_slice().to_vec())
            }
            Self::MlKem768 => {
                let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
                let ct = <Ciphertext<MlKem768>>::try_from(ct).map_err(|_| invalid())?;
                Ok(dk.decapsulate(&ct).as_slice().to_vec())
            }
            Self::MlKem1024 => {
                let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
                let ct = <Ciphertext<MlKem1024>>::try_from(ct).map_err(|_| invalid())?;
                Ok(dk.decapsulate(&ct).as_slice().to_vec())
            }
        }
    }
}

/// The classical component's secret key: an X25519 scalar (clamping
/// happens inside the DH, per RFC 7748) or a P-curve secret scalar.
/// All three key types zeroize on drop.
enum ClassicalSecret {
    X25519(X25519StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl ClassicalSecret {
    /// Fresh OS randomness. Panics on OS-RNG failure per the
    /// `getrandom` convention of the component crates (the same
    /// convention the ML-KEM keygen applies).
    fn random(group: KemGroup) -> Self {
        match group {
            KemGroup::X25519MlKem768 => Self::X25519(X25519StaticSecret::random()),
            KemGroup::SecP256r1MlKem768 => Self::P256(p256::SecretKey::generate()),
            KemGroup::SecP384r1MlKem1024 => Self::P384(p384::SecretKey::generate()),
            other => unreachable!("{other:?} is a pure ML-KEM group with no classical component"),
        }
    }

    /// Deterministic construction from the canonical scalar encoding
    /// (X25519: the 32-byte scalar; P-256: 32 bytes big-endian;
    /// P-384: 48 bytes big-endian).
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidClassicalSecret`] for a wrong-size scalar or
    /// one the curve rejects (zero, outside the scalar field).
    fn from_scalar(group: KemGroup, scalar: &[u8]) -> Result<Self, KexError> {
        match group {
            KemGroup::X25519MlKem768 => {
                let bytes = <&[u8; 32]>::try_from(scalar)
                    .map_err(|_| KexError::InvalidClassicalSecret { group })?;
                Ok(Self::X25519(X25519StaticSecret::from(*bytes)))
            }
            KemGroup::SecP256r1MlKem768 => {
                if scalar.len() != 32 {
                    return Err(KexError::InvalidClassicalSecret { group });
                }
                p256::SecretKey::from_slice(scalar)
                    .map(Self::P256)
                    .map_err(|_| KexError::InvalidClassicalSecret { group })
            }
            KemGroup::SecP384r1MlKem1024 => {
                if scalar.len() != 48 {
                    return Err(KexError::InvalidClassicalSecret { group });
                }
                p384::SecretKey::from_slice(scalar)
                    .map(Self::P384)
                    .map_err(|_| KexError::InvalidClassicalSecret { group })
            }
            KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => {
                Err(KexError::InvalidClassicalSecret { group })
            }
        }
    }

    /// The wire-encoded public share: the X25519 u-coordinate, or the
    /// uncompressed SEC1 point for the P-curves.
    fn public_share(&self) -> Vec<u8> {
        match self {
            Self::X25519(secret) => X25519PublicKey::from(secret).as_bytes().to_vec(),
            Self::P256(secret) => secret.public_key().to_sec1_bytes().into(),
            Self::P384(secret) => secret.public_key().to_sec1_bytes().into(),
        }
    }

    /// The classical shared secret with the peer's wire-encoded
    /// share: the x-coordinate of the DH result (the raw u-coordinate
    /// for X25519), per RFC 8446 §7.4.2. The X25519 path applies the
    /// all-zero (contributory-behaviour) check both sides owe the
    /// draft (§4.3 via RFC 8446 §7.4.2).
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidClassicalComponent`] when the peer share is
    /// not a valid curve element, [`KexError::DegenerateX25519Share`]
    /// when the X25519 shared secret is all-zero.
    fn diffie_hellman(
        &self,
        group: KemGroup,
        side: ShareSide,
        peer: &[u8],
    ) -> Result<Vec<u8>, KexError> {
        match self {
            Self::X25519(secret) => {
                let bytes = <&[u8; 32]>::try_from(peer)
                    .map_err(|_| KexError::InvalidClassicalComponent { group, side })?;
                let peer_key = X25519PublicKey::from(*bytes);
                let ss: X25519SharedSecret = secret.diffie_hellman(&peer_key);
                if !ss.was_contributory() {
                    return Err(KexError::DegenerateX25519Share { group });
                }
                Ok(ss.as_bytes().to_vec())
            }
            Self::P256(secret) => {
                let peer_key = p256::PublicKey::from_sec1_bytes(peer)
                    .map_err(|_| KexError::InvalidClassicalComponent { group, side })?;
                Ok(secret.diffie_hellman(&peer_key).raw_secret_bytes().to_vec())
            }
            Self::P384(secret) => {
                let peer_key = p384::PublicKey::from_sec1_bytes(peer)
                    .map_err(|_| KexError::InvalidClassicalComponent { group, side })?;
                Ok(secret.diffie_hellman(&peer_key).raw_secret_bytes().to_vec())
            }
        }
    }
}

/// The TLS handshake shared secret: the per-group concatenation of
/// the component secrets (draft-ietf-tls-ecdhe-mlkem §4.3) —
/// ML-KEM-first for X25519MLKEM768, classical-first for the two
/// P-curve groups.
fn shared_secret(group: KemGroup, classical_ss: &[u8], ml_kem_ss: &[u8]) -> Vec<u8> {
    match group {
        KemGroup::X25519MlKem768 => [ml_kem_ss, classical_ss].concat(),
        KemGroup::SecP256r1MlKem768 | KemGroup::SecP384r1MlKem1024 => {
            [classical_ss, ml_kem_ss].concat()
        }
        // Pure ML-KEM (draft-ietf-tls-mlkem §4.3): the ML-KEM shared
        // secret is the handshake secret.
        KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => ml_kem_ss.to_vec(),
    }
}

/// An in-progress client-side hybrid key exchange: holds the ML-KEM
/// decapsulation seed and the classical secret (both zeroized on
/// drop), and the wire-encoded client share.
///
/// This is the library-level shape of rustls'
/// [`rustls::crypto::ActiveKeyExchange`]; the rustls adapter in
/// [`crate::kex`] wraps it.
pub struct ClientKeyExchange {
    group: KemGroup,
    /// The ML-KEM decapsulation seed `(d, z)`; zeroized on drop.
    ml_kem_seed: Vec<u8>,
    /// The classical secret key; zeroizes on drop via its type. `None`
    /// for the pure ML-KEM groups (no classical component).
    classical: Option<ClassicalSecret>,
    /// The TLS wire-encoded client share.
    share: Vec<u8>,
}

impl core::fmt::Debug for ClientKeyExchange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The seed is the decapsulation key: never emit it.
        f.debug_struct("ClientKeyExchange")
            .field("group", &self.group)
            .field("ml_kem_seed", &"[redacted]")
            .field("classical", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ClientKeyExchange {
    /// Start a client exchange for the group with fresh OS randomness
    /// for both components (the TLS-normal path). Panics on OS-RNG
    /// failure per the component crates' `getrandom` convention.
    pub fn new(group: KemGroup) -> Self {
        let (ml_kem_seed, ek) = MlKemParams::of(group).generate_key_pair();
        let classical = group.is_hybrid().then(|| ClassicalSecret::random(group));
        Self::from_keys(group, ml_kem_seed, classical, &ek)
    }

    /// Start a client exchange from caller-supplied component
    /// secrets — the deterministic entry point for seeds derived
    /// outside this process (e.g. threshold ceremonies):
    ///
    /// - `ml_kem_seed`: the 64-byte ML-KEM `(d, z)` decapsulation
    ///   seed (FIPS 203 §7.1);
    /// - `classical_secret`: the group's classical scalar (X25519:
    ///   32 bytes; P-256: 32 bytes big-endian; P-384: 48 bytes
    ///   big-endian).
    ///
    /// This replaces the combiner framework's single-seed
    /// `DeriveKeyPair`: the draft fixes no hybrid seed derivation, so
    /// the two component secrets are constructed independently with
    /// the component crates' own deterministic construction, and the
    /// wire share is byte-identical on repeated calls.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidSeedLength`] for a wrong-size ML-KEM seed,
    /// [`KexError::InvalidClassicalSecret`] for a wrong-size or
    /// rejected classical scalar.
    pub fn from_seed(
        group: KemGroup,
        ml_kem_seed: &[u8],
        classical_secret: &[u8],
    ) -> Result<Self, KexError> {
        let ek = MlKemParams::of(group).encapsulation_key(ml_kem_seed)?;
        let classical = if group.is_hybrid() {
            Some(ClassicalSecret::from_scalar(group, classical_secret)?)
        } else if classical_secret.is_empty() {
            None
        } else {
            return Err(KexError::InvalidClassicalSecret { group });
        };
        Ok(Self::from_keys(group, ml_kem_seed.to_vec(), classical, &ek))
    }

    /// Frame the component public keys into the group's TLS wire
    /// layout (draft §4.1).
    fn from_keys(
        group: KemGroup,
        ml_kem_seed: Vec<u8>,
        classical: Option<ClassicalSecret>,
        ek: &[u8],
    ) -> Self {
        let public_share = classical
            .as_ref()
            .map(|c| c.public_share())
            .unwrap_or_default();
        let share = KemShare::from_components(group, ShareSide::Client, ek, &public_share)
            .expect("generated component lengths match the group")
            .to_wire();
        Self {
            group,
            ml_kem_seed,
            classical,
            share,
        }
    }

    /// The negotiated group.
    pub fn group(&self) -> KemGroup {
        self.group
    }

    /// The wire-encoded client share (draft §4.1) to send in the
    /// `ClientHello` key_share entry.
    pub fn pub_key(&self) -> &[u8] {
        &self.share
    }

    /// Complete the exchange against the wire-encoded server share:
    /// decapsulate its ML-KEM ciphertext (implicit rejection) and run
    /// the classical DH, then concatenate the component secrets in
    /// the group's §4.3 order. Returns the TLS handshake shared
    /// secret.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidShareLength`] for a wrongly framed server
    /// share, [`KexError::InvalidMlKemComponent`] for a ciphertext of
    /// a wrong shape, [`KexError::InvalidClassicalComponent`] for a
    /// rejected classical element, [`KexError::DegenerateX25519Share`]
    /// for X25519's all-zero shared secret (draft §4.3: abort with
    /// `illegal_parameter`).
    pub fn complete(self, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>, KexError> {
        let parsed = KemShare::parse(self.group, ShareSide::Server, server_share)?;
        let ml_kem_ss = MlKemParams::of(self.group).decapsulate(
            self.group,
            &self.ml_kem_seed,
            parsed.ml_kem(),
        )?;
        let classical_ss = match &self.classical {
            Some(classical) => {
                classical.diffie_hellman(self.group, ShareSide::Server, parsed.classical())?
            }
            None => Vec::new(),
        };
        Ok(Zeroizing::new(shared_secret(
            self.group,
            &classical_ss,
            &ml_kem_ss,
        )))
    }
}

impl Drop for ClientKeyExchange {
    fn drop(&mut self) {
        self.ml_kem_seed.zeroize();
    }
}

/// The server-side one-shot encapsulation result: the wire-encoded
/// server share for the `ServerHello` key_share entry and the shared
/// secret.
pub struct ServerEncapsulation {
    /// The wire-encoded server share (draft §4.2).
    pub share: Vec<u8>,
    /// The TLS handshake shared secret (zeroized on drop).
    pub shared_secret: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for ServerEncapsulation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The shared secret feeds the TLS key schedule: never emit it.
        f.debug_struct("ServerEncapsulation")
            .field("share", &self.share)
            .field("shared_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Encapsulate against a wire-encoded client share: validate its
/// ML-KEM encapsulation key, encapsulate, generate the ephemeral
/// classical share, and frame the server share (draft §4.2).
///
/// This is the library-level shape of rustls'
/// [`rustls::crypto::SupportedKxGroup::start_and_complete`]; the
/// rustls adapter in [`crate::kex`] wraps it.
///
/// # Errors
///
/// [`KexError::InvalidShareLength`] for a wrongly framed client
/// share, [`KexError::InvalidMlKemComponent`] for an encapsulation
/// key the standard decoder rejects (the draft obliges the server to
/// reject it), [`KexError::InvalidClassicalComponent`] for a rejected
/// classical element, [`KexError::DegenerateX25519Share`] for X25519's
/// all-zero shared secret.
pub fn server_encapsulate(
    group: KemGroup,
    client_share: &[u8],
) -> Result<ServerEncapsulation, KexError> {
    let parsed = KemShare::parse(group, ShareSide::Client, client_share)?;
    let (ml_kem_ss, ct) = MlKemParams::of(group).encapsulate(group, parsed.ml_kem())?;
    let (share, ss) = if group.is_hybrid() {
        let classical = ClassicalSecret::random(group);
        let classical_ss =
            classical.diffie_hellman(group, ShareSide::Client, parsed.classical())?;
        (
            KemShare::from_components(group, ShareSide::Server, &ct, &classical.public_share())
                .expect("generated component lengths match the group")
                .to_wire(),
            shared_secret(group, &classical_ss, &ml_kem_ss),
        )
    } else {
        (
            KemShare::from_components(group, ShareSide::Server, &ct, &[])
                .expect("generated component lengths match the group")
                .to_wire(),
            shared_secret(group, &[], &ml_kem_ss),
        )
    };
    Ok(ServerEncapsulation {
        share,
        shared_secret: Zeroizing::new(ss),
    })
}
