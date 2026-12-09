//! ML-DSA (FIPS 204) support: SPKI, PKCS#10 CSR, certificates, and CMS.
//!
//! Implements the RFC 9881 X.509/CSR conventions, the RFC 9882 CMS
//! SignedData conventions, and the [`crate::pqc::oids`] ML-DSA OIDs on
//! top of the RustCrypto [`ml_dsa`] crate. Available behind the
//! `ml-dsa-pki` feature.
//!
//! # Wire format (FIPS 204 / RFC 9881)
//!
//! | Parameter set | Category | Public key (ρ‖t₁) | Signature (c̃‖z‖h) |
//! |---------------|---------:|------------------:|-------------------:|
//! | ML-DSA-44     | 2        | 1312 B            | 2420 B             |
//! | ML-DSA-65     | 3        | 1952 B            | 3309 B             |
//! | ML-DSA-87     | 5        | 2592 B            | 4627 B             |
//!
//! SubjectPublicKeyInfo and CSR signature AlgorithmIdentifiers carry the
//! pure ML-DSA OID with parameters ABSENT (RFC 9881 §4). CMS
//! SignedData signs the content directly (pure mode, RFC 9882) with
//! `id-shake256` as the digest algorithm, parameters omitted.
//!
//! # Out of scope
//!
//! Hashed (pre-hash) ML-DSA (`HASH-ML-DSA-*`, CSOR arcs 32–34) and
//! composite/hybrid *certificates* (X-Wing etc.) are not implemented;
//! composite algorithm *identifiers* are available in
//! [`crate::pqc::oids`].

use crate::pqc::PqcError;
use crate::pqc::oids;
use der::asn1::{BitString, ObjectIdentifier};
use der::{Decode, Encode};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    SigningKey, VerifyingKey,
};
use rand_core::RngCore as _;
use x509_cert::attr::Attributes;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, Version};
use x509_cert::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// The CMS `id-data` content type (RFC 5652) used by the ML-DSA
/// SignedData builder.
#[cfg(feature = "cms")]
const CMS_CONTENT_TYPE_DATA: &str = "1.2.840.113549.1.7.1";

/// An ML-DSA parameter set (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaAlgorithm {
    /// ML-DSA-44 — NIST security category 2.
    MlDsa44,
    /// ML-DSA-65 — NIST security category 3 (the migration default).
    MlDsa65,
    /// ML-DSA-87 — NIST security category 5.
    MlDsa87,
}

/// Local view of an `ml-dsa` parameter set, tying the crate's
/// [`MlDsaParams`] to the [`MlDsaAlgorithm`] tag it implements.
trait MlDsaSet: MlDsaParams {
    /// The [`MlDsaAlgorithm`] this parameter set implements.
    const ALGORITHM: MlDsaAlgorithm;
}

impl MlDsaSet for MlDsa44 {
    const ALGORITHM: MlDsaAlgorithm = MlDsaAlgorithm::MlDsa44;
}

impl MlDsaSet for MlDsa65 {
    const ALGORITHM: MlDsaAlgorithm = MlDsaAlgorithm::MlDsa65;
}

impl MlDsaSet for MlDsa87 {
    const ALGORITHM: MlDsaAlgorithm = MlDsaAlgorithm::MlDsa87;
}

impl MlDsaAlgorithm {
    /// Every parameter set this crate supports.
    pub const ALL: [MlDsaAlgorithm; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The pure ML-DSA algorithm OID (RFC 9881 / NIST CSOR).
    #[must_use]
    pub const fn oid(self) -> &'static str {
        match self {
            Self::MlDsa44 => oids::ML_DSA_44,
            Self::MlDsa65 => oids::ML_DSA_65,
            Self::MlDsa87 => oids::ML_DSA_87,
        }
    }

    /// Resolve a pure ML-DSA algorithm from its OID string.
    #[must_use]
    pub fn from_oid(oid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.oid() == oid)
    }

    /// The parameter-set name (e.g. `"ML-DSA-65"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Encoded public-key length in bytes (FIPS 204 ρ‖t₁ encoding).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Encoded signature length in bytes (FIPS 204 c̃‖z‖h encoding).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// The `AlgorithmIdentifier` for this algorithm: the pure ML-DSA
    /// OID with parameters ABSENT (RFC 9881 §4).
    fn algorithm_identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            oid: ObjectIdentifier::new_unwrap(self.oid()),
            parameters: None,
        }
    }
}

/// A generated ML-DSA key pair: the raw encoded public key plus the
/// signing key.
#[derive(Clone)]
pub struct MlDsaKeyPair {
    algorithm: MlDsaAlgorithm,
    public_key: Vec<u8>,
    signing: MlDsaSigningKey,
}

#[derive(Clone)]
enum MlDsaSigningKey {
    MlDsa44(SigningKey<MlDsa44>),
    MlDsa65(SigningKey<MlDsa65>),
    MlDsa87(SigningKey<MlDsa87>),
}

impl MlDsaKeyPair {
    /// Generate a fresh key pair from the OS RNG.
    ///
    /// The 32-byte seed is drawn from `rand_core::OsRng` and expanded
    /// via `ML-DSA.KeyGen_internal` (FIPS 204, Algorithm 6).
    #[must_use]
    pub fn generate(algorithm: MlDsaAlgorithm) -> Self {
        use ml_dsa::Keypair as _;
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        let signing = match algorithm {
            MlDsaAlgorithm::MlDsa44 => {
                MlDsaSigningKey::MlDsa44(SigningKey::<MlDsa44>::from_seed(&seed.into()))
            }
            MlDsaAlgorithm::MlDsa65 => {
                MlDsaSigningKey::MlDsa65(SigningKey::<MlDsa65>::from_seed(&seed.into()))
            }
            MlDsaAlgorithm::MlDsa87 => {
                MlDsaSigningKey::MlDsa87(SigningKey::<MlDsa87>::from_seed(&seed.into()))
            }
        };
        let public_key = match &signing {
            MlDsaSigningKey::MlDsa44(sk) => sk.verifying_key().encode().to_vec(),
            MlDsaSigningKey::MlDsa65(sk) => sk.verifying_key().encode().to_vec(),
            MlDsaSigningKey::MlDsa87(sk) => sk.verifying_key().encode().to_vec(),
        };
        debug_assert_eq!(public_key.len(), algorithm.public_key_len());
        Self {
            algorithm,
            public_key,
            signing,
        }
    }

    /// The parameter set of this key pair.
    #[must_use]
    pub const fn algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    /// The raw encoded public key (ρ‖t₁).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign a message (the deterministic FIPS 204 variant), returning
    /// the raw encoded signature (c̃‖z‖h).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        use ml_dsa::Signer as _;
        match &self.signing {
            MlDsaSigningKey::MlDsa44(sk) => sk.sign(message).encode().to_vec(),
            MlDsaSigningKey::MlDsa65(sk) => sk.sign(message).encode().to_vec(),
            MlDsaSigningKey::MlDsa87(sk) => sk.sign(message).encode().to_vec(),
        }
    }
}

/// Verify an ML-DSA signature over `message` with the raw public key,
/// dispatching on the parameter set implied by `algorithm`.
///
/// # Errors
///
/// Size errors for malformed inputs;
/// [`PqcError::VerificationFailed`] when the signature does not verify.
pub fn verify_mldsa_signature(
    algorithm: MlDsaAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    match algorithm {
        MlDsaAlgorithm::MlDsa44 => verify_with_set::<MlDsa44>(public_key, message, signature),
        MlDsaAlgorithm::MlDsa65 => verify_with_set::<MlDsa65>(public_key, message, signature),
        MlDsaAlgorithm::MlDsa87 => verify_with_set::<MlDsa87>(public_key, message, signature),
    }
}

fn verify_with_set<P: MlDsaSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    let algorithm = P::ALGORITHM;
    let set = algorithm.name();
    if public_key.len() != algorithm.public_key_len() {
        return Err(PqcError::InvalidPublicKey {
            set,
            expected: algorithm.public_key_len(),
            found: public_key.len(),
        });
    }
    if signature.len() != algorithm.signature_len() {
        return Err(PqcError::InvalidSignature {
            set,
            expected: algorithm.signature_len(),
            found: signature.len(),
        });
    }
    let encoded_vk: EncodedVerifyingKey<P> =
        public_key
            .try_into()
            .map_err(|_| PqcError::InvalidPublicKey {
                set,
                expected: algorithm.public_key_len(),
                found: public_key.len(),
            })?;
    let vk = VerifyingKey::<P>::decode(&encoded_vk);
    let encoded_sig: EncodedSignature<P> =
        signature
            .try_into()
            .map_err(|_| PqcError::InvalidSignature {
                set,
                expected: algorithm.signature_len(),
                found: signature.len(),
            })?;
    let sig = Signature::<P>::decode(&encoded_sig).ok_or(PqcError::InvalidSignature {
        set,
        expected: algorithm.signature_len(),
        found: signature.len(),
    })?;
    use ml_dsa::signature::Verifier as _;
    vk.verify(message, &sig)
        .map_err(|_| PqcError::VerificationFailed { set })
}

/// Build a `SubjectPublicKeyInfo` for an ML-DSA public key: the pure
/// ML-DSA OID with parameters ABSENT and the raw ρ‖t₁ key bytes as a
/// zero-unused-bit BIT STRING (RFC 9881).
///
/// # Errors
///
/// [`PqcError::InvalidPublicKey`] when the key length does not match
/// the parameter set; [`PqcError::Der`] on encoding failures.
pub fn mldsa_subject_public_key_info(
    algorithm: MlDsaAlgorithm,
    public_key: &[u8],
) -> Result<SubjectPublicKeyInfo, PqcError> {
    if public_key.len() != algorithm.public_key_len() {
        return Err(PqcError::InvalidPublicKey {
            set: algorithm.name(),
            expected: algorithm.public_key_len(),
            found: public_key.len(),
        });
    }
    Ok(SubjectPublicKeyInfo {
        algorithm: algorithm.algorithm_identifier(),
        subject_public_key: BitString::new(0, public_key)?,
    })
}

/// Parse and validate an ML-DSA `SubjectPublicKeyInfo`, returning the
/// parameter set and the raw public-key bytes.
///
/// # Errors
///
/// [`PqcError::UnsupportedAlgorithm`] when the OID is not a pure
/// ML-DSA OID; [`PqcError::UnexpectedParameters`] when parameters are
/// present (RFC 9881 requires them absent);
/// [`PqcError::InvalidPublicKey`] on key-length mismatches.
pub fn parse_mldsa_spki(
    spki: &SubjectPublicKeyInfo,
) -> Result<(MlDsaAlgorithm, Vec<u8>), PqcError> {
    let oid = spki.algorithm.oid.to_string();
    let algorithm = MlDsaAlgorithm::from_oid(&oid).ok_or(PqcError::UnsupportedAlgorithm(oid))?;
    if spki.algorithm.parameters.is_some() {
        return Err(PqcError::UnexpectedParameters(algorithm.name().to_string()));
    }
    let bytes = spki.subject_public_key.as_bytes().unwrap_or(&[]).to_vec();
    if bytes.len() != algorithm.public_key_len() {
        return Err(PqcError::InvalidPublicKey {
            set: algorithm.name(),
            expected: algorithm.public_key_len(),
            found: bytes.len(),
        });
    }
    Ok((algorithm, bytes))
}

/// Parse an ML-DSA `SubjectPublicKeyInfo` from DER bytes.
///
/// See [`parse_mldsa_spki`] for the validation performed.
///
/// # Errors
///
/// See [`parse_mldsa_spki`]; plus [`PqcError::Der`] on malformed DER.
pub fn parse_mldsa_spki_der(der_bytes: &[u8]) -> Result<(MlDsaAlgorithm, Vec<u8>), PqcError> {
    let spki = SubjectPublicKeyInfo::from_der(der_bytes)?;
    parse_mldsa_spki(&spki)
}

/// Create a PKCS#10 certification request signed with an ML-DSA key
/// pair (RFC 2986 structure, RFC 9881 algorithm identifiers).
///
/// The signature covers the DER-encoded `CertificationRequestInfo`.
///
/// # Errors
///
/// [`PqcError::Der`] on encoding failures.
pub fn create_mldsa_csr(subject: &Name, key_pair: &MlDsaKeyPair) -> Result<Vec<u8>, PqcError> {
    let public_key = mldsa_subject_public_key_info(key_pair.algorithm(), key_pair.public_key())?;
    let info = CertReqInfo {
        version: Version::default(),
        subject: subject.clone(),
        public_key,
        attributes: Attributes::default(),
    };
    let info_der = info.to_der()?;
    let signature = key_pair.sign(&info_der);
    let req = CertReq {
        info,
        algorithm: key_pair.algorithm().algorithm_identifier(),
        signature: BitString::new(0, signature)?,
    };
    Ok(req.to_der()?)
}

/// A parsed ML-DSA PKCS#10 certification request.
#[derive(Debug, Clone)]
pub struct MlDsaCsr {
    info: CertReqInfo,
    algorithm: MlDsaAlgorithm,
    signature: Vec<u8>,
    raw_der: Vec<u8>,
}

impl MlDsaCsr {
    /// Parse an ML-DSA CSR from DER bytes, validating the algorithm
    /// identifier (pure ML-DSA OID, parameters absent) and the
    /// signature/key lengths against the parameter set.
    ///
    /// # Errors
    ///
    /// [`PqcError::Der`] on malformed DER;
    /// [`PqcError::UnsupportedAlgorithm`] for non-ML-DSA signature
    /// algorithms; [`PqcError::UnexpectedParameters`] when the
    /// algorithm identifier carries parameters; size errors for
    /// malformed keys and signatures.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self, PqcError> {
        let req = CertReq::from_der(der_bytes)?;
        let oid = req.algorithm.oid.to_string();
        let algorithm =
            MlDsaAlgorithm::from_oid(&oid).ok_or(PqcError::UnsupportedAlgorithm(oid))?;
        if req.algorithm.parameters.is_some() {
            return Err(PqcError::UnexpectedParameters(algorithm.name().to_string()));
        }
        parse_mldsa_spki(&req.info.public_key)?;
        let signature = req.signature.as_bytes().unwrap_or(&[]).to_vec();
        if signature.len() != algorithm.signature_len() {
            return Err(PqcError::InvalidSignature {
                set: algorithm.name(),
                expected: algorithm.signature_len(),
                found: signature.len(),
            });
        }
        Ok(Self {
            info: req.info,
            algorithm,
            signature,
            raw_der: der_bytes.to_vec(),
        })
    }

    /// Verify the CSR self-signature over the (canonically re-encoded)
    /// `CertificationRequestInfo` with the carried ML-DSA public key.
    ///
    /// # Errors
    ///
    /// Size and verification errors from [`verify_mldsa_signature`];
    /// [`PqcError::Der`] if the request info cannot be re-encoded.
    pub fn verify_self_signature(&self) -> Result<(), PqcError> {
        let info_der = self.info.to_der()?;
        verify_mldsa_signature(
            self.algorithm,
            self.public_key(),
            &info_der,
            &self.signature,
        )
    }

    /// The requested subject name.
    #[must_use]
    pub fn subject(&self) -> &Name {
        &self.info.subject
    }

    /// The parameter set used to sign this CSR.
    #[must_use]
    pub const fn algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    /// The raw public-key bytes carried in the SPKI.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.info
            .public_key
            .subject_public_key
            .as_bytes()
            .unwrap_or(&[])
    }

    /// The subject public key info.
    #[must_use]
    pub fn subject_public_key_info(&self) -> &SubjectPublicKeyInfo {
        &self.info.public_key
    }

    /// The full DER encoding of this CSR.
    #[must_use]
    pub fn to_der(&self) -> &[u8] {
        &self.raw_der
    }

    /// The PEM encoding of this CSR (`CERTIFICATE REQUEST` label).
    #[must_use]
    pub fn to_pem(&self) -> String {
        crate::cert::der_to_pem(self.to_der(), "CERTIFICATE REQUEST")
    }
}

// --- Pure ML-DSA X.509 certificates (CMS signer material) ---

use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    DynSignatureAlgorithmIdentifier, EncodePublicKey, SignatureBitStringEncoding,
};
use x509_cert::time::Validity;

/// Builder profile for a self-signed ML-DSA root: no extensions,
/// issuer = subject.
struct SelfSignedProfile {
    subject: Name,
}

impl BuilderProfile for SelfSignedProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> core::result::Result<Vec<x509_cert::ext::Extension>, x509_cert::builder::Error> {
        Ok(Vec::new())
    }
}

/// `signature`-crate wrapper around the raw ML-DSA signature bytes so
/// the `x509-cert` builder can BIT STRING-encode them.
#[derive(Clone)]
struct MlDsaCertSignature(Vec<u8>);

impl SignatureBitStringEncoding for MlDsaCertSignature {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::new(0, self.0.clone())
    }
}

/// The `x509-cert`-builder signer for a pure ML-DSA self-signed
/// certificate, generic over the parameter set.
struct MlDsaCertSigner<P: MlDsaSet> {
    signing: SigningKey<P>,
    algorithm: MlDsaAlgorithm,
}

/// Verifying-key half of [`MlDsaCertSigner`].
#[derive(Clone)]
struct MlDsaCertVerifyingKey<P: MlDsaSet> {
    verifying: VerifyingKey<P>,
    algorithm: MlDsaAlgorithm,
}

impl<P: MlDsaSet> DynSignatureAlgorithmIdentifier for MlDsaCertSigner<P> {
    fn signature_algorithm_identifier(
        &self,
    ) -> core::result::Result<AlgorithmIdentifier, x509_cert::spki::Error> {
        Ok(self.algorithm.algorithm_identifier())
    }
}

impl<P: MlDsaSet> ml_dsa::signature::Keypair for MlDsaCertSigner<P> {
    type VerifyingKey = MlDsaCertVerifyingKey<P>;

    fn verifying_key(&self) -> Self::VerifyingKey {
        MlDsaCertVerifyingKey {
            verifying: self.signing.verifying_key(),
            algorithm: self.algorithm,
        }
    }
}

impl<P: MlDsaSet> EncodePublicKey for MlDsaCertVerifyingKey<P> {
    fn to_public_key_der(&self) -> core::result::Result<der::Document, x509_cert::spki::Error> {
        let encoded = self.verifying.encode().to_vec();
        let spki = mldsa_subject_public_key_info(self.algorithm, &encoded)
            .map_err(|_| x509_cert::spki::Error::KeyMalformed)?;
        let der = spki.to_der().map_err(x509_cert::spki::Error::Asn1)?;
        der::Document::try_from(der.as_slice()).map_err(x509_cert::spki::Error::Asn1)
    }
}

impl<P: MlDsaSet> ml_dsa::signature::Signer<MlDsaCertSignature> for MlDsaCertSigner<P> {
    fn try_sign(
        &self,
        message: &[u8],
    ) -> core::result::Result<MlDsaCertSignature, ml_dsa::signature::Error> {
        Ok(MlDsaCertSignature(
            self.signing.sign(message).encode().to_vec(),
        ))
    }
}

/// Create a self-signed X.509 v3 certificate for an ML-DSA public key
/// (RFC 9881 algorithm identifiers in both `TBSCertificate.signature`
/// and the outer `signatureAlgorithm`).
///
/// This is the signer material for the CMS path ([`build_mldsa_cms`]):
/// a `SignerInfo` resolves its certificate by issuer and serial
/// number.
///
/// # Errors
///
/// [`PqcError::Der`] on encoding failures;
/// [`PqcError::Certificate`] when the `x509-cert` builder rejects the
/// structure.
pub fn create_mldsa_self_signed_cert(
    key_pair: &MlDsaKeyPair,
    subject: &Name,
    serial: u32,
    validity: core::time::Duration,
) -> Result<Vec<u8>, PqcError> {
    let algorithm = key_pair.algorithm();
    match &key_pair.signing {
        MlDsaSigningKey::MlDsa44(sk) => build_self_signed::<MlDsa44>(
            sk.clone(),
            algorithm,
            key_pair.public_key(),
            subject,
            serial,
            validity,
        ),
        MlDsaSigningKey::MlDsa65(sk) => build_self_signed::<MlDsa65>(
            sk.clone(),
            algorithm,
            key_pair.public_key(),
            subject,
            serial,
            validity,
        ),
        MlDsaSigningKey::MlDsa87(sk) => build_self_signed::<MlDsa87>(
            sk.clone(),
            algorithm,
            key_pair.public_key(),
            subject,
            serial,
            validity,
        ),
    }
}

fn build_self_signed<P: MlDsaSet>(
    signing: SigningKey<P>,
    algorithm: MlDsaAlgorithm,
    public_key: &[u8],
    subject: &Name,
    serial: u32,
    validity: core::time::Duration,
) -> Result<Vec<u8>, PqcError> {
    debug_assert_eq!(P::ALGORITHM, algorithm);
    let spki = mldsa_subject_public_key_info(algorithm, public_key)?;
    let profile = SelfSignedProfile {
        subject: subject.clone(),
    };
    let builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity::from_now(validity)?,
        spki,
    )
    .map_err(|e| PqcError::Certificate(e.to_string()))?;
    let signer = MlDsaCertSigner::<P> { signing, algorithm };
    let cert: Certificate = builder
        .build::<_, MlDsaCertSignature>(&signer)
        .map_err(|e| PqcError::Certificate(e.to_string()))?;
    Ok(cert.to_der()?)
}

// --- RFC 9882 CMS SignedData (pure ML-DSA) ---

/// Build an RFC 9882 CMS `SignedData` over `content`, signed with an
/// ML-DSA key pair in pure mode.
///
/// The single `SignerInfo` identifies itself by issuer-and-serial,
/// taken from `cert_der` (which must carry `key_pair.public_key()`),
/// uses `id-shake256` as the digest algorithm with parameters omitted,
/// and the pure ML-DSA OID as the signature algorithm. The signature
/// covers the encapsulated content directly.
///
/// Requires the `cms` feature alongside `ml-dsa-pki`.
///
/// # Errors
///
/// [`PqcError::Der`] when `cert_der` cannot be parsed for the issuer
/// name and serial number.
#[cfg(feature = "cms")]
pub fn build_mldsa_cms(
    content: &[u8],
    key_pair: &MlDsaKeyPair,
    cert_der: Vec<u8>,
) -> Result<crate::cms::SignedData, PqcError> {
    let signature = key_pair.sign(content);
    let signer_info = crate::cms::SignerInfo {
        version: 1,
        sid: crate::cms::SignerIdentifier::IssuerAndSerialNumber {
            issuer_der: cert_issuer_der(cert_der.as_slice())?,
            serial_number: cert_serial_bytes(cert_der.as_slice())?,
        },
        digest_algorithm: crate::cms::AlgorithmIdentifier {
            oid: oids::SHAKE256.to_string(),
            parameters: None,
        },
        signed_attrs: Vec::new(),
        signature_algorithm: crate::cms::AlgorithmIdentifier {
            oid: key_pair.algorithm().oid().to_string(),
            parameters: None,
        },
        signature,
        unsigned_attrs: Vec::new(),
    };
    let mut signed_data =
        crate::cms::SignedData::new(CMS_CONTENT_TYPE_DATA, Some(content.to_vec()));
    signed_data.add_certificate(cert_der);
    signed_data.add_signer(signer_info);
    Ok(signed_data)
}

/// Verify an RFC 9882 CMS `SignedData` whose signers are pure ML-DSA
/// signers, resolving each signer's certificate from the embedded
/// certificate set.
///
/// # Errors
///
/// [`PqcError::Cms`] when a signer's algorithm is not a pure ML-DSA
/// algorithm or certificate resolution fails.
#[cfg(feature = "cms")]
pub fn verify_mldsa_cms(
    signed_data: &crate::cms::SignedData,
    payload: &[u8],
) -> Result<crate::cms::CmsVerificationResult, PqcError> {
    crate::cms::verify_signed_data(
        signed_data,
        payload,
        |index, public_key, message, signature| {
            let signer = signed_data
                .signer_infos
                .get(index)
                .ok_or_else(|| "signer index out of range".to_string())?;
            let algorithm =
                MlDsaAlgorithm::from_oid(&signer.signature_algorithm.oid).ok_or_else(|| {
                    format!(
                        "not a pure ML-DSA signature algorithm: {}",
                        signer.signature_algorithm.oid
                    )
                })?;
            verify_mldsa_signature(algorithm, public_key, message, signature)
                .map_err(|e| e.to_string())
        },
    )
    .map_err(|e| PqcError::Cms(e.to_string()))
}

/// Extract the DER issuer name from a certificate for the CMS
/// issuer-and-serial signer identifier.
#[cfg(feature = "cms")]
fn cert_issuer_der(cert_der: &[u8]) -> Result<Vec<u8>, PqcError> {
    let cert = Certificate::from_der(cert_der)?;
    Ok(cert.tbs_certificate().issuer().to_der()?)
}

/// Extract the raw serial-number bytes from a certificate for the CMS
/// issuer-and-serial signer identifier.
#[cfg(feature = "cms")]
fn cert_serial_bytes(cert_der: &[u8]) -> Result<Vec<u8>, PqcError> {
    let cert = Certificate::from_der(cert_der)?;
    Ok(cert.tbs_certificate().serial_number().as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr as _;

    #[test]
    fn algorithm_metadata_matches_fips204() {
        assert_eq!(MlDsaAlgorithm::MlDsa44.public_key_len(), 1312);
        assert_eq!(MlDsaAlgorithm::MlDsa44.signature_len(), 2420);
        assert_eq!(MlDsaAlgorithm::MlDsa65.public_key_len(), 1952);
        assert_eq!(MlDsaAlgorithm::MlDsa65.signature_len(), 3309);
        assert_eq!(MlDsaAlgorithm::MlDsa87.public_key_len(), 2592);
        assert_eq!(MlDsaAlgorithm::MlDsa87.signature_len(), 4627);
        for alg in MlDsaAlgorithm::ALL {
            assert_eq!(MlDsaAlgorithm::from_oid(alg.oid()), Some(alg));
            assert!(crate::pqc::oids::is_pqc_signature_algorithm(alg.oid()));
        }
    }

    #[test]
    fn sign_verify_round_trip_per_parameter_set() {
        for algorithm in MlDsaAlgorithm::ALL {
            let kp = MlDsaKeyPair::generate(algorithm);
            assert_eq!(kp.public_key().len(), algorithm.public_key_len());
            let message = b"confium ml-dsa round trip";
            let signature = kp.sign(message);
            assert_eq!(signature.len(), algorithm.signature_len());
            assert!(
                verify_mldsa_signature(algorithm, kp.public_key(), message, &signature).is_ok()
            );
            // Wrong key fails.
            let other = MlDsaKeyPair::generate(algorithm);
            assert!(
                verify_mldsa_signature(algorithm, other.public_key(), message, &signature).is_err()
            );
            // Tampered message fails.
            assert!(
                verify_mldsa_signature(algorithm, kp.public_key(), b"tampered", &signature)
                    .is_err()
            );
            // Tampered signature fails.
            let mut bad = signature.clone();
            bad[10] ^= 0x01;
            assert!(verify_mldsa_signature(algorithm, kp.public_key(), message, &bad).is_err());
        }
    }

    #[test]
    fn spki_round_trip_and_rejections() {
        for algorithm in MlDsaAlgorithm::ALL {
            let kp = MlDsaKeyPair::generate(algorithm);
            let spki = mldsa_subject_public_key_info(algorithm, kp.public_key()).unwrap();
            let (parsed_alg, parsed_pk) = parse_mldsa_spki(&spki).unwrap();
            assert_eq!(parsed_alg, algorithm);
            assert_eq!(parsed_pk, kp.public_key());
            // DER round trip.
            let der = spki.to_der().unwrap();
            let (parsed_alg2, parsed_pk2) = parse_mldsa_spki_der(&der).unwrap();
            assert_eq!(parsed_alg2, algorithm);
            assert_eq!(parsed_pk2, kp.public_key());
            // Truncated key rejected.
            assert!(mldsa_subject_public_key_info(algorithm, &kp.public_key()[..16]).is_err());
            // Parameters-present rejection (RFC 9881 requires absence).
            let mut with_params =
                mldsa_subject_public_key_info(algorithm, kp.public_key()).unwrap();
            with_params.algorithm.parameters =
                Some(der::asn1::Any::new(der::Tag::Null, Vec::new()).unwrap());
            assert!(matches!(
                parse_mldsa_spki(&with_params),
                Err(PqcError::UnexpectedParameters(_))
            ));
        }
    }

    #[test]
    fn csr_round_trip_per_parameter_set() {
        let subject = Name::from_str("CN=mldsa-csr,O=Confium,C=DE").unwrap();
        for algorithm in MlDsaAlgorithm::ALL {
            let kp = MlDsaKeyPair::generate(algorithm);
            let csr_der = create_mldsa_csr(&subject, &kp).unwrap();
            let csr = MlDsaCsr::from_der(&csr_der).unwrap();
            assert_eq!(csr.algorithm(), algorithm);
            assert_eq!(csr.subject(), &subject);
            assert_eq!(csr.public_key(), kp.public_key());
            assert!(csr.verify_self_signature().is_ok());
            // DER and PEM round trips.
            assert_eq!(csr.to_der(), &csr_der);
            let pem = csr.to_pem();
            assert!(pem.contains("-----BEGIN CERTIFICATE REQUEST-----"));
            // Tampered CertificationRequestInfo breaks the signature.
            let mut tampered = csr_der.clone();
            let idx = tampered.len() / 2;
            tampered[idx] ^= 0x01;
            let parsed = MlDsaCsr::from_der(&tampered).unwrap();
            assert!(parsed.verify_self_signature().is_err());
        }
    }

    #[test]
    fn csr_rejects_wrong_signature_length() {
        let subject = Name::from_str("CN=short-sig").unwrap();
        let algorithm = MlDsaAlgorithm::MlDsa65;
        let kp = MlDsaKeyPair::generate(algorithm);
        // Hand-build a well-formed CSR whose BIT STRING signature is
        // far shorter than the 3309-byte ML-DSA-65 encoding.
        let info = CertReqInfo {
            version: Version::default(),
            subject: subject.clone(),
            public_key: mldsa_subject_public_key_info(algorithm, kp.public_key()).unwrap(),
            attributes: Attributes::default(),
        };
        let req = CertReq {
            info,
            algorithm: algorithm.algorithm_identifier(),
            signature: BitString::new(0, [0u8; 100]).unwrap(),
        };
        let csr_der = req.to_der().unwrap();
        assert!(matches!(
            MlDsaCsr::from_der(&csr_der),
            Err(PqcError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn non_mldsa_algorithm_identifier_rejected() {
        // sha256WithRSAEncryption must be rejected as unsupported for a
        // pure ML-DSA CSR.
        let algorithm = MlDsaAlgorithm::MlDsa44;
        let info = CertReqInfo {
            version: Version::default(),
            subject: Name::from_str("CN=rsa-impostor").unwrap(),
            public_key: mldsa_subject_public_key_info(algorithm, &[0u8; 1312]).unwrap(),
            attributes: Attributes::default(),
        };
        let req = CertReq {
            info,
            algorithm: AlgorithmIdentifier {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
                parameters: None,
            },
            signature: BitString::new(0, vec![0u8; 2420]).unwrap(),
        };
        let csr_der = req.to_der().unwrap();
        assert!(matches!(
            MlDsaCsr::from_der(&csr_der),
            Err(PqcError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn self_signed_cert_round_trip() {
        let subject = Name::from_str("CN=mldsa-root,O=Confium,C=DE").unwrap();
        for algorithm in MlDsaAlgorithm::ALL {
            let kp = MlDsaKeyPair::generate(algorithm);
            let cert_der = create_mldsa_self_signed_cert(
                &kp,
                &subject,
                7,
                core::time::Duration::from_secs(90 * 24 * 3600),
            )
            .unwrap();
            let cert = crate::cert::Certificate::from_der(&cert_der).unwrap();
            // The certificate embeds the ML-DSA SPKI.
            assert_eq!(cert.public_key_bytes(), kp.public_key());
            // The signature algorithm OID is the pure ML-DSA OID.
            let sig_alg = cert.as_inner().signature_algorithm().oid.to_string();
            assert_eq!(sig_alg, algorithm.oid());
            // The raw signature verifies against the cert's TBS bytes.
            let tbs = cert.as_inner().tbs_certificate();
            verify_mldsa_signature(
                algorithm,
                cert.public_key_bytes(),
                tbs.to_der().unwrap().as_slice(),
                cert.as_inner().signature().as_bytes().unwrap_or(&[]),
            )
            .unwrap();
        }
    }
}
