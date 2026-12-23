//! Yubico PIV attestation verification: hardware-rooted device identity.
//!
//! A YubiKey 4.3+ / 5 attests keys generated on the device with an X.509
//! certificate issued by the device attestation key (PIV slot F9). The
//! certificate chains to the Yubico Attestation Root through Yubico's
//! intermediate CAs and carries Yubico-specific extensions
//! (`1.3.6.1.4.1.41482.3.*`): firmware version, serial number, PIN and
//! touch policy, form factor, and FIPS/CSPN status. Because the card
//! only issues an attestation certificate for keys generated on-device,
//! a valid chain is proof that the attested private key is
//! non-exportable and originated inside the device.
//!
//! [`verify_yubico_piv_attestation`] verifies the whole chain — issuer
//! names, validity windows, CA constraints (including path length), and
//! RSA PKCS#1 v1.5 signatures up to the trusted root — and extracts
//! the evidence as a [`PivAttestation`].

use data_encoding::HEXLOWER;
use der::{Decode, Encode};
use jiff::Timestamp;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::ext::pkix::BasicConstraints;

use crate::cert::Certificate;

/// Yubico's PIV attestation extension arc (`1.3.6.1.4.1.41482.3`).
pub const YUBICO_ATTESTATION_OID_ARC: &str = "1.3.6.1.4.1.41482.3";
/// Firmware version extension: three bytes, e.g. `05 08 00` = 5.8.0.
pub const YUBICO_PIV_EXT_FIRMWARE: &str = "1.3.6.1.4.1.41482.3.3";
/// Device serial number extension (DER INTEGER).
pub const YUBICO_PIV_EXT_SERIAL: &str = "1.3.6.1.4.1.41482.3.7";
/// PIN and touch policy extension: two bytes (PIN policy, touch policy).
pub const YUBICO_PIV_EXT_POLICY: &str = "1.3.6.1.4.1.41482.3.8";
/// Form factor extension: one byte; the `0x80` bit marks FIPS devices.
pub const YUBICO_PIV_EXT_FORM_FACTOR: &str = "1.3.6.1.4.1.41482.3.9";
/// FIPS-certified device extension (on the factory slot-F9 certificate).
pub const YUBICO_PIV_EXT_FIPS: &str = "1.3.6.1.4.1.41482.3.10";
/// CSPN-certified device extension (on the factory slot-F9 certificate).
pub const YUBICO_PIV_EXT_CSPN: &str = "1.3.6.1.4.1.41482.3.11";

const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// Key provenance recorded for an attested PIV slot key.
pub const KEY_ORIGIN_ON_DEVICE: &str = "generated-on-device";

/// PIV PIN policy recorded in the attestation certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PivPinPolicy {
    /// PIN never required (`0x01`).
    Never,
    /// PIN once per session (`0x02`).
    Once,
    /// PIN required for every use (`0x03`).
    Always,
    /// A value this crate does not know.
    Other(u8),
}

impl PivPinPolicy {
    /// Decode the PIN-policy byte from the attestation extension.
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x01 => Self::Never,
            0x02 => Self::Once,
            0x03 => Self::Always,
            other => Self::Other(other),
        }
    }

    /// Lower-case policy name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Once => "once",
            Self::Always => "always",
            Self::Other(_) => "other",
        }
    }
}

/// PIV touch policy recorded in the attestation certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PivTouchPolicy {
    /// Touch never required (`0x01`).
    Never,
    /// Touch required for every use (`0x02`).
    Always,
    /// Touch cached for 15 seconds (`0x03`).
    Cached15s,
    /// A value this crate does not know.
    Other(u8),
}

impl PivTouchPolicy {
    /// Decode the touch-policy byte from the attestation extension.
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x01 => Self::Never,
            0x02 => Self::Always,
            0x03 => Self::Cached15s,
            other => Self::Other(other),
        }
    }

    /// Lower-case policy name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Always => "always",
            Self::Cached15s => "cached-15s",
            Self::Other(_) => "other",
        }
    }
}

/// YubiKey form factor recorded in the attestation certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YubiKeyFormFactor {
    /// USB-A keychain (`0x01`).
    UsbAKeychain,
    /// USB-A nano (`0x02`).
    UsbANano,
    /// USB-C keychain (`0x03`).
    UsbCKeychain,
    /// USB-C nano (`0x04`).
    UsbCNano,
    /// Lightning and USB-C (`0x05`).
    LightningAndUsbC,
    /// A shape value this crate does not know.
    Unknown(u8),
}

impl YubiKeyFormFactor {
    /// Decode the form-factor nibble (the `0x80` FIPS bit is stripped).
    #[must_use]
    pub fn from_nibble(nibble: u8) -> Self {
        match nibble {
            0x01 => Self::UsbAKeychain,
            0x02 => Self::UsbANano,
            0x03 => Self::UsbCKeychain,
            0x04 => Self::UsbCNano,
            0x05 => Self::LightningAndUsbC,
            other => Self::Unknown(other),
        }
    }

    /// Lower-case form-factor name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UsbAKeychain => "usb-a-keychain",
            Self::UsbANano => "usb-a-nano",
            Self::UsbCKeychain => "usb-c-keychain",
            Self::UsbCNano => "usb-c-nano",
            Self::LightningAndUsbC => "lightning-and-usb-c",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Verified hardware-attestation evidence extracted from a Yubico PIV
/// attestation chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivAttestation {
    /// Device firmware version, `major.minor.patch`.
    pub firmware: String,
    /// Device serial number.
    pub serial: u32,
    /// PIN policy of the attested key.
    pub pin_policy: PivPinPolicy,
    /// Touch policy of the attested key.
    pub touch_policy: PivTouchPolicy,
    /// Device form factor.
    pub form_factor: YubiKeyFormFactor,
    /// FIPS-certified device (extension on the factory slot-F9 cert).
    pub fips: bool,
    /// CSPN-certified device (extension on the factory slot-F9 cert).
    pub cspn: bool,
    /// Key provenance. Attestation certificates are only issued for keys
    /// generated on the device, so a verified chain always reads
    /// [`KEY_ORIGIN_ON_DEVICE`].
    pub key_origin: String,
    /// The attested public key: the leaf certificate's SPKI subject
    /// public key bytes (for ECC, the uncompressed point: 65 bytes for
    /// P-256).
    pub attested_public_key: Vec<u8>,
    /// SHA-256 fingerprint of the leaf attestation certificate (hex).
    pub attestation_cert_sha256: String,
    /// Number of certificates in the verified chain (leaf through root).
    pub chain_length: usize,
}

impl PivAttestation {
    /// Whether the attested public key equals `spki_public_key` — the
    /// SPKI `subjectPublicKey` bytes of the key an application is about
    /// to trust (for a P-256 key, the SEC1 uncompressed point).
    #[must_use]
    pub fn attests_public_key(&self, spki_public_key: &[u8]) -> bool {
        self.attested_public_key == spki_public_key
    }
}

/// Errors from PIV attestation verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    /// The attestation chain contains no certificates.
    #[error("attestation chain is empty")]
    EmptyChain,
    /// A certificate is outside its validity window at the check time.
    #[error("certificate outside its validity window: {0}")]
    NotWithinValidity(String),
    /// A chain link does not connect (issuer ≠ parent subject).
    #[error("attestation chain link mismatch: {0}")]
    ChainLink(String),
    /// A certificate in issuing position is not a CA.
    #[error("issuing certificate is not a CA: {0}")]
    NotCa(String),
    /// A CA's path-length constraint is exceeded.
    #[error("path length constraint exceeded at {0}")]
    PathLength(String),
    /// A certificate signature failed verification.
    #[error("certificate signature verification failed: {0}")]
    BadSignature(String),
    /// A certificate uses a signature algorithm this verifier does not
    /// support.
    #[error("unsupported certificate signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// A DER encoding/decoding operation failed.
    #[error("certificate encoding error: {0}")]
    Encoding(String),
    /// A required Yubico extension is missing or malformed.
    #[error("malformed Yubico attestation extension: {0}")]
    MalformedExtension(String),
}

/// Verify a Yubico PIV attestation chain and extract the device evidence.
///
/// `intermediates` is ordered from leaf-adjacent to root-adjacent and
/// must include the device attestation certificate (slot F9) and the
/// Yubico intermediate CAs. `root` is the trusted Yubico Attestation
/// Root anchor. The leaf is the per-slot attestation certificate
/// (e.g. `CN=YubiKey PIV Attestation 9c`).
///
/// # Errors
///
/// Returns an [`AttestationError`] when the chain does not verify, the
/// signatures are invalid, a certificate is outside its validity window
/// at `now`, or the Yubico attestation extensions are missing or
/// malformed.
pub fn verify_yubico_piv_attestation(
    leaf: &Certificate,
    intermediates: &[Certificate],
    root: &Certificate,
    now: Timestamp,
) -> Result<PivAttestation, AttestationError> {
    let mut chain: Vec<&Certificate> = Vec::with_capacity(intermediates.len() + 2);
    chain.push(leaf);
    chain.extend(intermediates.iter());
    chain.push(root);

    for cert in &chain {
        if !certificate_valid_at(cert, now) {
            return Err(AttestationError::NotWithinValidity(
                cert.fingerprint_sha256(),
            ));
        }
    }

    // Verify every link: issuer name == parent subject, parent is a CA
    // (within its path-length constraint), and the signature checks out.
    for i in 0..chain.len() - 1 {
        let child = chain[i];
        let parent = chain[i + 1];
        let child_issuer = child
            .as_inner()
            .tbs_certificate()
            .issuer()
            .to_der()
            .map_err(|e| AttestationError::Encoding(format!("child issuer: {e}")))?;
        let parent_subject = parent
            .as_inner()
            .tbs_certificate()
            .subject()
            .to_der()
            .map_err(|e| AttestationError::Encoding(format!("parent subject: {e}")))?;
        if child_issuer != parent_subject {
            return Err(AttestationError::ChainLink(format!(
                "issuer of {} does not match subject of {}",
                child.fingerprint_sha256(),
                parent.fingerprint_sha256()
            )));
        }

        let constraints = basic_constraints(parent);
        if !constraints.as_ref().is_some_and(|bc| bc.ca) {
            return Err(AttestationError::NotCa(parent.fingerprint_sha256()));
        }
        if let Some(limit) = constraints.and_then(|bc| bc.path_len_constraint) {
            // CA certificates below `parent` (the leaf is not a CA).
            let ca_below = chain[1..=i]
                .iter()
                .filter(|c| basic_constraints(c).is_some_and(|bc| bc.ca))
                .count();
            if ca_below > usize::from(limit) {
                return Err(AttestationError::PathLength(parent.fingerprint_sha256()));
            }
        }

        verify_rsa_signature(child, parent)?;
    }

    // The anchor must be self-signed.
    verify_rsa_signature(root, root)?;

    let (firmware, serial, pin_policy, touch_policy, form_factor) = extract_leaf_extensions(leaf)?;
    let fips = chain.iter().any(|c| has_extension(c, YUBICO_PIV_EXT_FIPS));
    let cspn = chain.iter().any(|c| has_extension(c, YUBICO_PIV_EXT_CSPN));

    Ok(PivAttestation {
        firmware,
        serial,
        pin_policy,
        touch_policy,
        form_factor,
        fips,
        cspn,
        key_origin: KEY_ORIGIN_ON_DEVICE.to_string(),
        attested_public_key: leaf.public_key_bytes().to_vec(),
        attestation_cert_sha256: leaf.fingerprint_sha256(),
        chain_length: chain.len(),
    })
}

/// Whether `cert` is within its validity window at `now`, compared
/// on UTC calendar fields.
///
/// Not `Certificate::is_within_validity`: Yubico's attestation
/// certificates use the "never expires" bound of
/// 9999-12-31T23:59:59Z, which overflows `jiff::Timestamp` and makes
/// the `jiff`-based conversion panic.
fn certificate_valid_at(cert: &Certificate, now: Timestamp) -> bool {
    let utc = now.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let now_fields = (
        i32::from(utc.year()),
        u8::try_from(utc.month()).unwrap_or(0),
        u8::try_from(utc.day()).unwrap_or(0),
        u8::try_from(utc.hour()).unwrap_or(0),
        u8::try_from(utc.minute()).unwrap_or(0),
        u8::try_from(utc.second()).unwrap_or(0),
    );
    let fields = |dt: der::DateTime| {
        (
            i32::from(dt.year()),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minutes(),
            dt.seconds(),
        )
    };
    now_fields >= fields(cert.not_before()) && now_fields <= fields(cert.not_after())
}

fn basic_constraints(cert: &Certificate) -> Option<BasicConstraints> {
    let extensions = cert.as_inner().tbs_certificate().extensions()?;
    let ext = extensions
        .iter()
        .find(|ext| ext.extn_id.to_string() == OID_BASIC_CONSTRAINTS)?;
    BasicConstraints::from_der(ext.extn_value.as_bytes()).ok()
}

fn has_extension(cert: &Certificate, oid: &str) -> bool {
    cert.as_inner()
        .tbs_certificate()
        .extensions()
        .is_some_and(|exts| exts.iter().any(|ext| ext.extn_id.to_string() == oid))
}

fn extension_value<'a>(cert: &'a Certificate, oid: &str) -> Option<&'a [u8]> {
    cert.as_inner()
        .tbs_certificate()
        .extensions()?
        .iter()
        .find(|ext| ext.extn_id.to_string() == oid)
        .map(|ext| ext.extn_value.as_bytes())
}

/// Verify `child`'s certificate signature with `parent`'s RSA public key
/// (PKCS#1 v1.5 with SHA-256/384/512 — the algorithms Yubico's
/// attestation certificates use).
fn verify_rsa_signature(child: &Certificate, parent: &Certificate) -> Result<(), AttestationError> {
    let tbs = child
        .as_inner()
        .tbs_certificate()
        .to_der()
        .map_err(|e| AttestationError::Encoding(format!("TBS DER: {e}")))?;
    let spki = parent
        .as_inner()
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| AttestationError::Encoding(format!("SPKI DER: {e}")))?;
    let key = PublicKey::from_public_key_der(&spki)
        .map_err(|e| AttestationError::BadSignature(format!("issuer public key: {e}")))?;
    let signature = child.as_inner().signature().raw_bytes();
    let oid = child.as_inner().signature_algorithm().oid.to_string();
    let verified = match oid.as_str() {
        OID_SHA256_WITH_RSA => key.verify(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(&tbs),
            signature,
        ),
        OID_SHA384_WITH_RSA => key.verify(
            Pkcs1v15Sign::new::<Sha384>(),
            &Sha384::digest(&tbs),
            signature,
        ),
        OID_SHA512_WITH_RSA => key.verify(
            Pkcs1v15Sign::new::<Sha512>(),
            &Sha512::digest(&tbs),
            signature,
        ),
        other => return Err(AttestationError::UnsupportedAlgorithm(other.to_string())),
    };
    verified
        .map_err(|e| AttestationError::BadSignature(format!("{}: {e}", child.fingerprint_sha256())))
}

fn extract_leaf_extensions(
    leaf: &Certificate,
) -> Result<(String, u32, PivPinPolicy, PivTouchPolicy, YubiKeyFormFactor), AttestationError> {
    let firmware = extension_value(leaf, YUBICO_PIV_EXT_FIRMWARE)
        .ok_or_else(|| {
            AttestationError::MalformedExtension(format!(
                "missing firmware extension {YUBICO_PIV_EXT_FIRMWARE}"
            ))
        })
        .and_then(|value| match value {
            [major, minor, patch] => Ok(format!("{major}.{minor}.{patch}")),
            other => Err(AttestationError::MalformedExtension(format!(
                "firmware extension is {} bytes, expected 3",
                other.len()
            ))),
        })?;

    let serial = extension_value(leaf, YUBICO_PIV_EXT_SERIAL)
        .ok_or_else(|| {
            AttestationError::MalformedExtension(format!(
                "missing serial extension {YUBICO_PIV_EXT_SERIAL}"
            ))
        })
        .and_then(|value| {
            let uint = der::asn1::UintRef::from_der(value).map_err(|e| {
                AttestationError::MalformedExtension(format!("serial INTEGER: {e}"))
            })?;
            let bytes = uint.as_bytes();
            if bytes.len() > 4 {
                return Err(AttestationError::MalformedExtension(format!(
                    "serial integer is {} bytes, expected at most 4",
                    bytes.len()
                )));
            }
            let mut buf = [0u8; 4];
            buf[4 - bytes.len()..].copy_from_slice(bytes);
            Ok(u32::from_be_bytes(buf))
        })?;

    let (pin_policy, touch_policy) = extension_value(leaf, YUBICO_PIV_EXT_POLICY)
        .ok_or_else(|| {
            AttestationError::MalformedExtension(format!(
                "missing policy extension {YUBICO_PIV_EXT_POLICY}"
            ))
        })
        .and_then(|value| match value {
            [pin, touch] => Ok((
                PivPinPolicy::from_byte(*pin),
                PivTouchPolicy::from_byte(*touch),
            )),
            other => Err(AttestationError::MalformedExtension(format!(
                "policy extension is {} bytes, expected 2",
                other.len()
            ))),
        })?;

    let form_factor = extension_value(leaf, YUBICO_PIV_EXT_FORM_FACTOR)
        .ok_or_else(|| {
            AttestationError::MalformedExtension(format!(
                "missing form-factor extension {YUBICO_PIV_EXT_FORM_FACTOR}"
            ))
        })
        .and_then(|value| match value {
            [byte] => Ok(YubiKeyFormFactor::from_nibble(byte & 0x7F)),
            other => Err(AttestationError::MalformedExtension(format!(
                "form-factor extension is {} bytes, expected 1",
                other.len()
            ))),
        })?;

    Ok((firmware, serial, pin_policy, touch_policy, form_factor))
}

/// Lower-case hex encoding helper for callers formatting fingerprints.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}
