//! The two handshake flows, delegating all component cryptography to
//! `confium-hybrid-kem`.
//!
//! The client generates a hybrid key pair from OS randomness (or a
//! caller-supplied seed, e.g. a future threshold-derived seed): its
//! wire share is the hybrid encapsulation key re-framed per the
//! negotiated group, and [`ClientKeyExchange::complete`] decapsulates
//! the server's share. The server encapsulates against the client
//! share in one shot ([`server_encapsulate`]); its wire share is the
//! hybrid ciphertext re-framed per the group. Both flows derive the
//! same 32-byte CG-combiner shared secret, byte-identical to
//! `confium-hybrid-kem`'s instances.

use zeroize::{Zeroize as _, Zeroizing};

use crate::kex::{HybridGroup, HybridShare, KexError, ShareSide};

/// Generate a hybrid key pair for the group with OS randomness:
/// `(seed, encapsulation key)` in `confium-hybrid-kem`'s (PQ, T)
/// layout.
fn generate_key_pair(group: HybridGroup) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
    match group {
        HybridGroup::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::generate_key_pair(),
        HybridGroup::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::generate_key_pair(),
        HybridGroup::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::generate_key_pair(),
    }
}

/// Derive a hybrid key pair for the group from a 32-byte seed
/// (`confium-hybrid-kem` CG `DeriveKeyPair`).
fn derive_key_pair(
    group: HybridGroup,
    seed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
    match group {
        HybridGroup::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::derive_key_pair(seed),
        HybridGroup::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::derive_key_pair(seed),
        HybridGroup::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::derive_key_pair(seed),
    }
}

/// Encapsulate against the client's hybrid encapsulation key:
/// `(shared secret, hybrid ciphertext)` in the (PQ, T) layout.
fn encapsulate(
    group: HybridGroup,
    ek: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
    match group {
        HybridGroup::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::encapsulate(ek),
        HybridGroup::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::encapsulate(ek),
        HybridGroup::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::encapsulate(ek),
    }
}

/// Decapsulate the server's hybrid ciphertext with the hybrid seed.
fn decapsulate(
    group: HybridGroup,
    seed: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, confium_hybrid_kem::Error> {
    match group {
        HybridGroup::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::decapsulate(seed, ct),
        HybridGroup::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::decapsulate(seed, ct),
        HybridGroup::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::decapsulate(seed, ct),
    }
}

/// An in-progress client-side hybrid key exchange: holds the hybrid
/// seed (the decapsulation key, zeroized on drop) and the wire-encoded
/// client share.
///
/// This is the library-level shape of rustls'
/// [`rustls::crypto::ActiveKeyExchange`]; the rustls adapter in
/// [`crate::kex`] wraps it.
pub struct ClientKeyExchange {
    group: HybridGroup,
    /// The hybrid decapsulation seed; zeroized on drop.
    seed: Vec<u8>,
    /// The TLS wire-encoded client share.
    share: Vec<u8>,
}

impl core::fmt::Debug for ClientKeyExchange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The seed is the decapsulation key: never emit it.
        f.debug_struct("ClientKeyExchange")
            .field("group", &self.group)
            .field("seed", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ClientKeyExchange {
    /// Start a client exchange for the group with fresh OS randomness.
    ///
    /// # Errors
    ///
    /// [`KexError::Hybrid`] when the randomness source fails or a
    /// degenerate seed fails scalar derivation.
    pub fn new(group: HybridGroup) -> Result<Self, KexError> {
        let (seed, ek) = generate_key_pair(group)?;
        Ok(Self::from_parts(group, seed, ek))
    }

    /// Start a client exchange from a caller-supplied 32-byte hybrid
    /// seed (CG `DeriveKeyPair`) — the entry point for seeds derived
    /// outside this process (e.g. threshold ceremonies).
    ///
    /// # Errors
    ///
    /// [`KexError::Hybrid`] for a wrong-size seed or a degenerate
    /// seed's scalar-derivation failure.
    pub fn from_seed(group: HybridGroup, seed: &[u8]) -> Result<Self, KexError> {
        let (seed, ek) = derive_key_pair(group, seed)?;
        Ok(Self::from_parts(group, seed, ek))
    }

    /// Frame the combiner's encapsulation key into the group's TLS
    /// wire layout.
    fn from_parts(group: HybridGroup, seed: Vec<u8>, ek: Vec<u8>) -> Self {
        let share = HybridShare::from_cg_encoding(group, ShareSide::Client, &ek)
            .expect("combiner key length matches the group")
            .to_wire();
        Self { group, seed, share }
    }

    /// The negotiated group.
    pub fn group(&self) -> HybridGroup {
        self.group
    }

    /// The wire-encoded client share (draft §4.1) to send in the
    /// `ClientHello` key_share entry.
    pub fn pub_key(&self) -> &[u8] {
        &self.share
    }

    /// Complete the exchange against the wire-encoded server share:
    /// re-frame it into the combiner's (PQ, T) layout and decapsulate.
    /// Returns the 32-byte CG-combiner shared secret.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidShareLength`] for a wrongly framed server
    /// share, [`KexError::Hybrid`] for a component the combiner
    /// rejects.
    pub fn complete(self, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>, KexError> {
        let ct = HybridShare::parse(self.group, ShareSide::Server, server_share)?.to_cg_encoding();
        let ss = decapsulate(self.group, &self.seed, &ct)?;
        Ok(Zeroizing::new(ss))
    }
}

impl Drop for ClientKeyExchange {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// The server-side one-shot encapsulation result: the wire-encoded
/// server share for the `ServerHello` key_share entry and the shared
/// secret.
#[derive(Debug)]
pub struct ServerEncapsulation {
    /// The wire-encoded server share (draft §4.2).
    pub share: Vec<u8>,
    /// The 32-byte CG-combiner shared secret (zeroized on drop).
    pub shared_secret: Zeroizing<Vec<u8>>,
}

/// Encapsulate against a wire-encoded client share: re-frame it into
/// the combiner's (PQ, T) layout, run the hybrid KEM encapsulation,
/// and frame the hybrid ciphertext as the server share.
///
/// This is the library-level shape of rustls'
/// [`rustls::crypto::SupportedKxGroup::start_and_complete`]; the
/// rustls adapter in [`crate::kex`] wraps it.
///
/// # Errors
///
/// [`KexError::InvalidShareLength`] for a wrongly framed client
/// share, [`KexError::Hybrid`] for a component the combiner rejects
/// (including ML-KEM or classical encapsulation-key validation
/// failures, which the draft obliges the server to reject).
pub fn server_encapsulate(
    group: HybridGroup,
    client_share: &[u8],
) -> Result<ServerEncapsulation, KexError> {
    let ek = HybridShare::parse(group, ShareSide::Client, client_share)?.to_cg_encoding();
    let (ss, ct) = encapsulate(group, &ek)?;
    let share = HybridShare::from_cg_encoding(group, ShareSide::Server, &ct)
        .expect("combiner ciphertext length matches the group")
        .to_wire();
    Ok(ServerEncapsulation {
        share,
        shared_secret: Zeroizing::new(ss),
    })
}
