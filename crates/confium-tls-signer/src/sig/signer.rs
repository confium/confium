//! The rustls signing adapters: [`MlDsaSigningKey`] wrapping the
//! `ml-dsa` crate's FIPS 204 signing keys (seed or expanded form) and
//! implementing [`rustls::sign::SigningKey`], its per-handshake
//! signers ([`MlDsaSigner`] implementing [`rustls::sign::Signer`]),
//! and the runtime-dispatched [`ErasedSigningKey`].
//!
//! `SigningKey::algorithm()` reports rustls's PQ placeholder
//! (`SignatureAlgorithm::Unknown(0)`) — the same value rustls's own
//! aws-lc-rs ML-DSA keys return, because the RFC 5246-era
//! `SignatureAlgorithm` byte (u8) predates ML-DSA and the real
//! codepoint travels in [`rustls::sign::Signer::scheme`].

use ml_dsa::SignatureEncoding as _;
use ml_dsa::{ExpandedSigningKey, Generate, Keypair, Seed, Signature, SigningKey};
use zeroize::Zeroize as _;

use crate::sig::verifier::{ErasedVerifier, MlDsaVerifier};
use crate::sig::{MlDsa44, MlDsa65, MlDsa87, MlDsaScheme, SchemeSet, SigError};

/// The FIPS 204 signing key forms [`MlDsaSigningKey`] wraps. Both
/// sign deterministically (FIPS 204 §5.4) with the empty context
/// string and zeroize their key material on drop (the `ml-dsa`
/// crate's `zeroize` feature).
enum KeyForm<P: ml_dsa::MlDsaParams> {
    /// The seed form: the key retains its 32-byte seed (FIPS 204
    /// §5.3) so it can be re-exported.
    Seed(SigningKey<P>),
    /// The expanded form: the seed was consumed by expansion and is
    /// not retained — the in-memory-only shape for signers that never
    /// re-export the key.
    Expanded(ExpandedSigningKey<P>),
}

/// The ML-DSA signing key behind a TLS signing adapter: wraps the
/// `ml-dsa` crate's FIPS 204 signing key (seed or expanded form) and
/// plugs into rustls as a [`rustls::sign::SigningKey`] — construct a
/// [`rustls::sign::CertifiedKey`] with `key: Arc::new(signing_key)`
/// to serve it from `ResolvesServerCert`/`ResolvesClientCert`.
///
/// Generic over the FIPS 204 parameter set ([`SchemeSet`]); for
/// runtime-negotiated sets use [`ErasedSigningKey`].
pub struct MlDsaSigningKey<P: SchemeSet> {
    form: KeyForm<P>,
}

impl<P: SchemeSet> MlDsaSigningKey<P> {
    /// Construct from the 32-byte ξ seed (FIPS 204 §5.5
    /// ML-DSA.KeyGen_internal): the deterministic entry point for
    /// seeds derived outside this process (threshold ceremonies, HSM
    /// exports).
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidSeedLength`] for a wrong-size seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, SigError> {
        let mut seed = Self::seed_of(seed)?;
        let key = SigningKey::from_seed(&seed);
        seed.as_mut_slice().zeroize();
        Ok(Self {
            form: KeyForm::Seed(key),
        })
    }

    /// Construct the expanded form from the seed: the seed is consumed
    /// by expansion and never retained by the key. Produces the same
    /// verifying key — and the same deterministic signatures — as
    /// [`MlDsaSigningKey::from_seed`].
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidSeedLength`] for a wrong-size seed.
    pub fn expanded_from_seed(seed: &[u8]) -> Result<Self, SigError> {
        let mut seed = Self::seed_of(seed)?;
        let key = ExpandedSigningKey::from_seed(&seed);
        seed.as_mut_slice().zeroize();
        Ok(Self {
            form: KeyForm::Expanded(key),
        })
    }

    /// Generate with OS randomness (FIPS 204 ML-DSA.KeyGen), seed
    /// form.
    ///
    /// # Panics
    ///
    /// On OS-RNG failure, per the `getrandom` convention the `ml-dsa`
    /// crate's key generation applies (the same convention the
    /// [`crate::kex`] component keygen follows).
    pub fn generate() -> Self {
        Self {
            form: KeyForm::Seed(SigningKey::generate()),
        }
    }

    /// Validate a caller-supplied seed against the FIPS 204 §5.3
    /// length.
    fn seed_of(seed: &[u8]) -> Result<Seed, SigError> {
        Seed::try_from(seed).map_err(|_| SigError::InvalidSeedLength {
            expected: MlDsaScheme::SEED_LEN,
            found: seed.len(),
        })
    }

    /// The negotiated TLS signature scheme.
    pub const fn scheme(&self) -> MlDsaScheme {
        P::SCHEME
    }

    /// The verifying key for this signing key.
    pub fn verifying_key(&self) -> MlDsaVerifier<P> {
        let inner = match &self.form {
            KeyForm::Seed(k) => k.verifying_key(),
            KeyForm::Expanded(k) => k.verifying_key(),
        };
        MlDsaVerifier { inner }
    }
}

impl<P: SchemeSet> Clone for MlDsaSigningKey<P> {
    fn clone(&self) -> Self {
        Self {
            form: match &self.form {
                KeyForm::Seed(k) => KeyForm::Seed(k.clone()),
                KeyForm::Expanded(k) => KeyForm::Expanded(k.clone()),
            },
        }
    }
}

impl<P: SchemeSet> core::fmt::Debug for MlDsaSigningKey<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The signing key is secret key material: never emit it.
        f.debug_struct("MlDsaSigningKey")
            .field("scheme", &P::SCHEME)
            .finish_non_exhaustive()
    }
}

impl<P: SchemeSet> ml_dsa::Signer<Signature<P>> for MlDsaSigningKey<P> {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature<P>, ml_dsa::Error> {
        match &self.form {
            KeyForm::Seed(k) => k.try_sign(msg),
            KeyForm::Expanded(k) => k.try_sign(msg),
        }
    }
}

impl<P: SchemeSet + 'static> rustls::sign::SigningKey for MlDsaSigningKey<P> {
    /// Select this key's ML-DSA scheme when the peer offers it.
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        let scheme = P::SCHEME.rustls_scheme();
        offered
            .contains(&scheme)
            .then(|| Box::new(MlDsaSigner { key: self.clone() }) as Box<dyn rustls::sign::Signer>)
    }

    /// The RFC 9881 SubjectPublicKeyInfo for the verifying key (the
    /// `id-ml-dsa-44/65/87` algorithm identifier over the FIPS 204
    /// §7.2 key encoding).
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(rustls::sign::public_key_to_spki(
            &P::SCHEME.algorithm_identifier(),
            self.verifying_key().encoded_verifying_key(),
        ))
    }

    /// The PQ placeholder rustls's own ML-DSA keys report: the
    /// RFC 5246-era algorithm byte has no ML-DSA value; the real
    /// codepoint travels in the signer's `scheme()`.
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::Unknown(0)
    }
}

/// The rustls signer for one ML-DSA key: signs the message rustls
/// hands over (for CertificateVerify, the RFC 8446 §4.4.3 framed
/// transcript hash) with the deterministic FIPS 204 path and reports
/// the negotiated scheme.
pub struct MlDsaSigner<P: SchemeSet> {
    key: MlDsaSigningKey<P>,
}

impl<P: SchemeSet> rustls::sign::Signer for MlDsaSigner<P> {
    /// The standard FIPS 204 signature encoding, at the set's fixed
    /// length.
    ///
    /// # Errors
    ///
    /// [`rustls::Error::General`] when the deterministic signing
    /// internal fails (the trait's `Result` shape is rustls's; the
    /// FIPS 204 signing loop cannot be cancelled by the caller).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        <MlDsaSigningKey<P> as ml_dsa::Signer<Signature<P>>>::try_sign(&self.key, message)
            .map(|sig| sig.to_vec())
            .map_err(|_| rustls::Error::General("ML-DSA signing failed".into()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        P::SCHEME.rustls_scheme()
    }
}

impl<P: SchemeSet> core::fmt::Debug for MlDsaSigner<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The signer carries the signing key: never emit it.
        f.debug_struct("MlDsaSigner")
            .field("scheme", &P::SCHEME)
            .finish_non_exhaustive()
    }
}

/// A runtime-negotiated ML-DSA signing key: the three FIPS 204
/// parameter sets behind one [`rustls::sign::SigningKey`], the shape
/// a configuration-driven TLS endpoint needs
/// ([`MlDsaScheme::from_iana_value`] on the wire codepoint). All
/// variants are boxed: the expanded ML-DSA keys are tens of
/// kilobytes each.
#[derive(Debug)]
pub enum ErasedSigningKey {
    /// ML-DSA-44 (`0x0904`).
    MlDsa44(Box<MlDsaSigningKey<MlDsa44>>),
    /// ML-DSA-65 (`0x0905`).
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
    /// ML-DSA-87 (`0x0906`).
    MlDsa87(Box<MlDsaSigningKey<MlDsa87>>),
}

impl ErasedSigningKey {
    /// Construct from the 32-byte ξ seed for `scheme`.
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidSeedLength`] for a wrong-size seed.
    pub fn from_seed(scheme: MlDsaScheme, seed: &[u8]) -> Result<Self, SigError> {
        Ok(match scheme {
            MlDsaScheme::MlDsa44 => {
                Self::MlDsa44(Box::new(MlDsaSigningKey::<MlDsa44>::from_seed(seed)?))
            }
            MlDsaScheme::MlDsa65 => {
                Self::MlDsa65(Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(seed)?))
            }
            MlDsaScheme::MlDsa87 => {
                Self::MlDsa87(Box::new(MlDsaSigningKey::<MlDsa87>::from_seed(seed)?))
            }
        })
    }

    /// Construct the expanded form from the seed for `scheme` (the
    /// seed is consumed by expansion and not retained).
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidSeedLength`] for a wrong-size seed.
    pub fn expanded_from_seed(scheme: MlDsaScheme, seed: &[u8]) -> Result<Self, SigError> {
        Ok(match scheme {
            MlDsaScheme::MlDsa44 => Self::MlDsa44(Box::new(
                MlDsaSigningKey::<MlDsa44>::expanded_from_seed(seed)?,
            )),
            MlDsaScheme::MlDsa65 => Self::MlDsa65(Box::new(
                MlDsaSigningKey::<MlDsa65>::expanded_from_seed(seed)?,
            )),
            MlDsaScheme::MlDsa87 => Self::MlDsa87(Box::new(
                MlDsaSigningKey::<MlDsa87>::expanded_from_seed(seed)?,
            )),
        })
    }

    /// Generate with OS randomness (FIPS 204 ML-DSA.KeyGen) for
    /// `scheme`.
    ///
    /// # Panics
    ///
    /// On OS-RNG failure, per the `getrandom` convention the
    /// `ml-dsa` crate's key generation applies.
    pub fn generate(scheme: MlDsaScheme) -> Self {
        match scheme {
            MlDsaScheme::MlDsa44 => Self::MlDsa44(Box::new(MlDsaSigningKey::<MlDsa44>::generate())),
            MlDsaScheme::MlDsa65 => Self::MlDsa65(Box::new(MlDsaSigningKey::<MlDsa65>::generate())),
            MlDsaScheme::MlDsa87 => Self::MlDsa87(Box::new(MlDsaSigningKey::<MlDsa87>::generate())),
        }
    }

    /// The negotiated TLS signature scheme.
    pub const fn scheme(&self) -> MlDsaScheme {
        match self {
            Self::MlDsa44(_) => MlDsaScheme::MlDsa44,
            Self::MlDsa65(_) => MlDsaScheme::MlDsa65,
            Self::MlDsa87(_) => MlDsaScheme::MlDsa87,
        }
    }

    /// The verifying key for this signing key.
    pub fn verifying_key(&self) -> ErasedVerifier {
        match self {
            Self::MlDsa44(k) => ErasedVerifier::MlDsa44(k.verifying_key()),
            Self::MlDsa65(k) => ErasedVerifier::MlDsa65(k.verifying_key()),
            Self::MlDsa87(k) => ErasedVerifier::MlDsa87(k.verifying_key()),
        }
    }
}

impl rustls::sign::SigningKey for ErasedSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        match self {
            Self::MlDsa44(k) => k.choose_scheme(offered),
            Self::MlDsa65(k) => k.choose_scheme(offered),
            Self::MlDsa87(k) => k.choose_scheme(offered),
        }
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        match self {
            Self::MlDsa44(k) => k.public_key(),
            Self::MlDsa65(k) => k.public_key(),
            Self::MlDsa87(k) => k.public_key(),
        }
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::Unknown(0)
    }
}
