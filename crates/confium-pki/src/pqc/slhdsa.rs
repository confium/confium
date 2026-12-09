//! SLH-DSA (FIPS 205) support: SPKI and PKCS#10 CSR.
//!
//! Implements the RFC 9909 X.509/CSR conventions for the two 128-bit
//! "small" parameter sets — SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s —
//! on top of the RustCrypto [`slh_dsa`] crate. Available behind the
//! `slh-dsa-pki` feature.
//!
//! # Wire format (FIPS 205 / RFC 9909)
//!
//! Both 128s parameter sets use a 32-byte public key (SK.seed ‖ PK.seed)
//! and produce 7856-byte signatures. SubjectPublicKeyInfo and CSR
//! signature AlgorithmIdentifiers carry the SLH-DSA OID with parameters
//! ABSENT (RFC 9909 §4).
//!
//! The remaining FIPS 205 parameter sets (128f/192s/192f/256s/256f in
//! both SHA2 and SHAKE flavors) have their OIDs in
//! [`crate::pqc::oids`] but no key/sign/verify paths here — add them by
//! extending [`SlhDsaAlgorithm`] when the `slh-dsa` crate features
//! needed for the larger sets are wired in.
//!
//! # Out of scope
//!
//! Hashed (pre-hash) SLH-DSA (`HASH-SLH-DSA-*`, CSOR arcs 35–46) and
//! stateful hash-based signatures (HSS/LMS/XMSS, RFC 9802) are not
//! implemented.

use crate::pqc::PqcError;
use crate::pqc::oids;
use der::asn1::{BitString, ObjectIdentifier};
use der::{Decode, Encode};
use rand_core::RngCore as _;
use slh_dsa::{Sha2_128s, Shake128s, Signature, SigningKey, VerifyingKey};
use x509_cert::attr::Attributes;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, Version};
use x509_cert::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// The SLH-DSA-SHA2-128s public-key length in bytes (FIPS 205).
pub const SLHDSA_128S_PUBLIC_KEY_LEN: usize = 32;
/// The SLH-DSA-SHA2-128s signature length in bytes (FIPS 205).
pub const SLHDSA_128S_SIGNATURE_LEN: usize = 7856;

/// An SLH-DSA parameter set (FIPS 205) supported by this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlhDsaAlgorithm {
    /// SLH-DSA-SHA2-128s — security category 1, small signatures.
    Sha2_128s,
    /// SLH-DSA-SHAKE-128s — security category 1, small signatures.
    Shake128s,
}

/// Local view of an `slh-dsa` parameter set, tying the crate's
/// parameter-set types to the [`SlhDsaAlgorithm`] tag they implement.
trait SlhDsaSet: slh_dsa::ParameterSet {
    /// The [`SlhDsaAlgorithm`] this parameter set implements.
    const ALGORITHM: SlhDsaAlgorithm;
}

impl SlhDsaSet for Sha2_128s {
    const ALGORITHM: SlhDsaAlgorithm = SlhDsaAlgorithm::Sha2_128s;
}

impl SlhDsaSet for Shake128s {
    const ALGORITHM: SlhDsaAlgorithm = SlhDsaAlgorithm::Shake128s;
}

impl SlhDsaAlgorithm {
    /// Every parameter set this crate supports.
    pub const ALL: [SlhDsaAlgorithm; 2] = [Self::Sha2_128s, Self::Shake128s];

    /// The pure SLH-DSA algorithm OID (RFC 9909 / NIST CSOR).
    #[must_use]
    pub const fn oid(self) -> &'static str {
        match self {
            Self::Sha2_128s => oids::SLH_DSA_SHA2_128S,
            Self::Shake128s => oids::SLH_DSA_SHAKE_128S,
        }
    }

    /// Resolve an SLH-DSA algorithm from its OID string.
    #[must_use]
    pub fn from_oid(oid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.oid() == oid)
    }

    /// The parameter-set name (e.g. `"SLH-DSA-SHA2-128s"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
        }
    }

    /// Encoded public-key length in bytes (FIPS 205).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        SLHDSA_128S_PUBLIC_KEY_LEN
    }

    /// Encoded signature length in bytes (FIPS 205).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        SLHDSA_128S_SIGNATURE_LEN
    }

    /// The `AlgorithmIdentifier` for this algorithm: the pure SLH-DSA
    /// OID with parameters ABSENT (RFC 9909 §4).
    fn algorithm_identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            oid: ObjectIdentifier::new_unwrap(self.oid()),
            parameters: None,
        }
    }
}

/// A generated SLH-DSA key pair: the raw encoded public key plus the
/// signing key.
#[derive(Clone)]
pub struct SlhDsaKeyPair {
    algorithm: SlhDsaAlgorithm,
    public_key: Vec<u8>,
    signing: SlhDsaSigningKey,
}

#[derive(Clone)]
enum SlhDsaSigningKey {
    Sha2_128s(SigningKey<Sha2_128s>),
    Shake128s(SigningKey<Shake128s>),
}

impl SlhDsaKeyPair {
    /// Generate a fresh key pair from the OS RNG.
    ///
    /// The three 16-byte seeds (SK.seed, SK.prf, PK.seed) are drawn
    /// from `rand_core::OsRng` and expanded via
    /// `SLH-DSA.KeyGen_internal` (FIPS 205, Algorithm 18). Generation
    /// is RNG-version decoupled: only the seed bytes flow through the
    /// public API.
    #[must_use]
    pub fn generate(algorithm: SlhDsaAlgorithm) -> Self {
        use slh_dsa::signature::Keypair as _;
        let mut sk_seed = [0u8; 16];
        let mut sk_prf = [0u8; 16];
        let mut pk_seed = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut sk_seed);
        rand_core::OsRng.fill_bytes(&mut sk_prf);
        rand_core::OsRng.fill_bytes(&mut pk_seed);
        let signing = match algorithm {
            SlhDsaAlgorithm::Sha2_128s => SlhDsaSigningKey::Sha2_128s(
                SigningKey::<Sha2_128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed),
            ),
            SlhDsaAlgorithm::Shake128s => SlhDsaSigningKey::Shake128s(
                SigningKey::<Shake128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed),
            ),
        };
        let public_key = match &signing {
            SlhDsaSigningKey::Sha2_128s(sk) => sk.verifying_key().to_vec(),
            SlhDsaSigningKey::Shake128s(sk) => sk.verifying_key().to_vec(),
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
    pub const fn algorithm(&self) -> SlhDsaAlgorithm {
        self.algorithm
    }

    /// The raw encoded public key (SK.seed ‖ PK.seed).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign a message (deterministic FIPS 205 signing), returning the
    /// raw encoded signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        use slh_dsa::signature::Signer as _;
        match &self.signing {
            SlhDsaSigningKey::Sha2_128s(sk) => sk.sign(message).to_vec(),
            SlhDsaSigningKey::Shake128s(sk) => sk.sign(message).to_vec(),
        }
    }
}

/// Verify an SLH-DSA signature over `message` with the raw public key,
/// dispatching on the parameter set implied by `algorithm`.
///
/// # Errors
///
/// Size errors for malformed inputs;
/// [`PqcError::VerificationFailed`] when the signature does not verify.
pub fn verify_slhdsa_signature(
    algorithm: SlhDsaAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    match algorithm {
        SlhDsaAlgorithm::Sha2_128s => verify_with_set::<Sha2_128s>(public_key, message, signature),
        SlhDsaAlgorithm::Shake128s => verify_with_set::<Shake128s>(public_key, message, signature),
    }
}

fn verify_with_set<S: SlhDsaSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    let algorithm = S::ALGORITHM;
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
    let vk = VerifyingKey::<S>::try_from(public_key).map_err(|_| PqcError::InvalidPublicKey {
        set,
        expected: algorithm.public_key_len(),
        found: public_key.len(),
    })?;
    let sig = Signature::<S>::try_from(signature).map_err(|_| PqcError::InvalidSignature {
        set,
        expected: algorithm.signature_len(),
        found: signature.len(),
    })?;
    use slh_dsa::signature::Verifier as _;
    vk.verify(message, &sig)
        .map_err(|_| PqcError::VerificationFailed { set })
}

/// Build a `SubjectPublicKeyInfo` for an SLH-DSA public key: the pure
/// SLH-DSA OID with parameters ABSENT and the raw key bytes as a
/// zero-unused-bit BIT STRING (RFC 9909).
///
/// # Errors
///
/// [`PqcError::InvalidPublicKey`] when the key length does not match
/// the parameter set; [`PqcError::Der`] on encoding failures.
pub fn slhdsa_subject_public_key_info(
    algorithm: SlhDsaAlgorithm,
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

/// Parse and validate an SLH-DSA `SubjectPublicKeyInfo`, returning the
/// parameter set and the raw public-key bytes.
///
/// # Errors
///
/// [`PqcError::UnsupportedAlgorithm`] when the OID is not a supported
/// pure SLH-DSA OID; [`PqcError::UnexpectedParameters`] when parameters
/// are present (RFC 9909 requires them absent);
/// [`PqcError::InvalidPublicKey`] on key-length mismatches.
pub fn parse_slhdsa_spki(
    spki: &SubjectPublicKeyInfo,
) -> Result<(SlhDsaAlgorithm, Vec<u8>), PqcError> {
    let oid = spki.algorithm.oid.to_string();
    let algorithm = SlhDsaAlgorithm::from_oid(&oid).ok_or(PqcError::UnsupportedAlgorithm(oid))?;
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

/// Parse an SLH-DSA `SubjectPublicKeyInfo` from DER bytes.
///
/// See [`parse_slhdsa_spki`] for the validation performed.
///
/// # Errors
///
/// See [`parse_slhdsa_spki`]; plus [`PqcError::Der`] on malformed DER.
pub fn parse_slhdsa_spki_der(der_bytes: &[u8]) -> Result<(SlhDsaAlgorithm, Vec<u8>), PqcError> {
    let spki = SubjectPublicKeyInfo::from_der(der_bytes)?;
    parse_slhdsa_spki(&spki)
}

/// Create a PKCS#10 certification request signed with an SLH-DSA key
/// pair (RFC 2986 structure, RFC 9909 algorithm identifiers).
///
/// The signature covers the DER-encoded `CertificationRequestInfo`.
///
/// # Errors
///
/// [`PqcError::Der`] on encoding failures.
pub fn create_slhdsa_csr(subject: &Name, key_pair: &SlhDsaKeyPair) -> Result<Vec<u8>, PqcError> {
    let public_key = slhdsa_subject_public_key_info(key_pair.algorithm(), key_pair.public_key())?;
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

/// A parsed SLH-DSA PKCS#10 certification request.
#[derive(Debug, Clone)]
pub struct SlhDsaCsr {
    info: CertReqInfo,
    algorithm: SlhDsaAlgorithm,
    signature: Vec<u8>,
    raw_der: Vec<u8>,
}

impl SlhDsaCsr {
    /// Parse an SLH-DSA CSR from DER bytes, validating the algorithm
    /// identifier (pure SLH-DSA OID, parameters absent) and the
    /// signature/key lengths against the parameter set.
    ///
    /// # Errors
    ///
    /// [`PqcError::Der`] on malformed DER;
    /// [`PqcError::UnsupportedAlgorithm`] for non-SLH-DSA signature
    /// algorithms; [`PqcError::UnexpectedParameters`] when the
    /// algorithm identifier carries parameters; size errors for
    /// malformed keys and signatures.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self, PqcError> {
        let req = CertReq::from_der(der_bytes)?;
        let oid = req.algorithm.oid.to_string();
        let algorithm =
            SlhDsaAlgorithm::from_oid(&oid).ok_or(PqcError::UnsupportedAlgorithm(oid))?;
        if req.algorithm.parameters.is_some() {
            return Err(PqcError::UnexpectedParameters(algorithm.name().to_string()));
        }
        parse_slhdsa_spki(&req.info.public_key)?;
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
    /// `CertificationRequestInfo` with the carried SLH-DSA public key.
    ///
    /// # Errors
    ///
    /// Size and verification errors from [`verify_slhdsa_signature`];
    /// [`PqcError::Der`] if the request info cannot be re-encoded.
    pub fn verify_self_signature(&self) -> Result<(), PqcError> {
        let info_der = self.info.to_der()?;
        verify_slhdsa_signature(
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
    pub const fn algorithm(&self) -> SlhDsaAlgorithm {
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr as _;

    #[test]
    fn algorithm_metadata_matches_fips205() {
        assert_eq!(SLHDSA_128S_PUBLIC_KEY_LEN, 32);
        assert_eq!(SLHDSA_128S_SIGNATURE_LEN, 7856);
        for alg in SlhDsaAlgorithm::ALL {
            assert_eq!(SlhDsaAlgorithm::from_oid(alg.oid()), Some(alg));
            assert!(crate::pqc::oids::is_pqc_signature_algorithm(alg.oid()));
        }
    }

    #[test]
    fn sign_verify_round_trip_per_parameter_set() {
        for algorithm in SlhDsaAlgorithm::ALL {
            let kp = SlhDsaKeyPair::generate(algorithm);
            assert_eq!(kp.public_key().len(), 32);
            let message = b"confium slh-dsa round trip";
            let signature = kp.sign(message);
            assert_eq!(signature.len(), 7856);
            assert!(
                verify_slhdsa_signature(algorithm, kp.public_key(), message, &signature).is_ok()
            );
            // Wrong key fails.
            let other = SlhDsaKeyPair::generate(algorithm);
            assert!(
                verify_slhdsa_signature(algorithm, other.public_key(), message, &signature)
                    .is_err()
            );
            // Tampered message fails.
            assert!(
                verify_slhdsa_signature(algorithm, kp.public_key(), b"tampered", &signature)
                    .is_err()
            );
            // Tampered signature fails.
            let mut bad = signature.clone();
            bad[100] ^= 0x01;
            assert!(verify_slhdsa_signature(algorithm, kp.public_key(), message, &bad).is_err());
        }
    }

    #[test]
    fn spki_round_trip_and_rejections() {
        for algorithm in SlhDsaAlgorithm::ALL {
            let kp = SlhDsaKeyPair::generate(algorithm);
            let spki = slhdsa_subject_public_key_info(algorithm, kp.public_key()).unwrap();
            let (parsed_alg, parsed_pk) = parse_slhdsa_spki(&spki).unwrap();
            assert_eq!(parsed_alg, algorithm);
            assert_eq!(parsed_pk, kp.public_key());
            // DER round trip.
            let der = spki.to_der().unwrap();
            let (parsed_alg2, parsed_pk2) = parse_slhdsa_spki_der(&der).unwrap();
            assert_eq!(parsed_alg2, algorithm);
            assert_eq!(parsed_pk2, kp.public_key());
            // Truncated key rejected.
            assert!(slhdsa_subject_public_key_info(algorithm, &kp.public_key()[..16]).is_err());
            // Parameters-present rejection (RFC 9909 requires absence).
            let mut with_params =
                slhdsa_subject_public_key_info(algorithm, kp.public_key()).unwrap();
            with_params.algorithm.parameters =
                Some(der::asn1::Any::new(der::Tag::Null, Vec::new()).unwrap());
            assert!(matches!(
                parse_slhdsa_spki(&with_params),
                Err(PqcError::UnexpectedParameters(_))
            ));
        }
    }

    #[test]
    fn csr_round_trip_per_parameter_set() {
        let subject = Name::from_str("CN=slhdsa-csr,O=Confium,C=DE").unwrap();
        for algorithm in SlhDsaAlgorithm::ALL {
            let kp = SlhDsaKeyPair::generate(algorithm);
            let csr_der = create_slhdsa_csr(&subject, &kp).unwrap();
            let csr = SlhDsaCsr::from_der(&csr_der).unwrap();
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
            let parsed = SlhDsaCsr::from_der(&tampered).unwrap();
            assert!(parsed.verify_self_signature().is_err());
        }
    }

    #[test]
    fn non_slhdsa_algorithm_identifier_rejected() {
        // An ML-DSA OID in a would-be SLH-DSA CSR must be rejected.
        let algorithm = SlhDsaAlgorithm::Sha2_128s;
        let kp = SlhDsaKeyPair::generate(algorithm);
        let info = CertReqInfo {
            version: Version::default(),
            subject: Name::from_str("CN=mldsa-impostor").unwrap(),
            public_key: slhdsa_subject_public_key_info(algorithm, kp.public_key()).unwrap(),
            attributes: Attributes::default(),
        };
        let req = CertReq {
            info,
            algorithm: AlgorithmIdentifier {
                oid: ObjectIdentifier::new_unwrap(oids::ML_DSA_65),
                parameters: None,
            },
            signature: BitString::new(0, vec![0u8; 7856]).unwrap(),
        };
        let csr_der = req.to_der().unwrap();
        assert!(matches!(
            SlhDsaCsr::from_der(&csr_der),
            Err(PqcError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn cross_family_signature_rejected() {
        // A SHA2-128s signature cannot verify as SHAKE-128s.
        let sha2 = SlhDsaKeyPair::generate(SlhDsaAlgorithm::Sha2_128s);
        let shake = SlhDsaKeyPair::generate(SlhDsaAlgorithm::Shake128s);
        let message = b"cross family";
        let sig = sha2.sign(message);
        assert!(
            verify_slhdsa_signature(
                SlhDsaAlgorithm::Shake128s,
                shake.public_key(),
                message,
                &sig
            )
            .is_err()
        );
    }
}
