//! TPM 2.0 session wiring behind the `tpm` feature.
//!
//! Establishes an ESYS context from the configured TCTI (a device path
//! or a TCTI string such as `swtpm:host=127.0.0.1,port=2321`), resolves
//! the wrapping parent key (a configured persistent handle, or a fresh
//! transient primary storage key under the configured hierarchy), and
//! seals/unseals caller bytes with `TPM2_Create`, `TPM2_Load`, and
//! `TPM2_Unseal`.
//!
//! Sealed objects are returned as opaque blobs: a 4-byte magic, the
//! marshalled private area, and the marshalled public area. The blobs
//! are bound to the TPM and parent key they were created under; loading
//! them under a different TPM or parent fails.

use std::str::FromStr;

use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::handles::{KeyHandle, ObjectHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy as TpmHierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, Digest, KeyedHashScheme, Private, Public, PublicBuilder, PublicKeyedHashParameters,
    RsaExponent, SensitiveData, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::create_restricted_decryption_rsa_public;

use confium_store::error::{Result, WrappedSnafu};

use crate::config::{Hierarchy, TpmConfig};

/// Magic prefix of a serialized sealed object blob.
const BLOB_MAGIC: &[u8; 4] = b"CTS1";

fn tpm_error(context: &str, err: tss_esapi::Error) -> confium_store::Error {
    WrappedSnafu {
        message: format!("tpm {context}: {err}"),
    }
    .build()
}

fn blob_error(detail: &str) -> confium_store::Error {
    WrappedSnafu {
        message: format!("malformed TPM sealed blob: {detail}"),
    }
    .build()
}

fn tpm_hierarchy(hierarchy: Hierarchy) -> TpmHierarchy {
    match hierarchy {
        Hierarchy::Owner => TpmHierarchy::Owner,
        Hierarchy::Platform => TpmHierarchy::Platform,
        Hierarchy::Endorsement => TpmHierarchy::Endorsement,
    }
}

/// Resolve the TCTI configuration: a TCTI string (`swtpm:...`,
/// `mssim:...`, `device:...`, `tabrmd...`) is parsed directly; any
/// other value is treated as a device path. With no device configured,
/// fall back to the `TPM2TOOLS_TCTI` / `TCTI` / `TEST_TCTI`
/// environment variables, then to `/dev/tpm0`.
fn tcti_for(config: &TpmConfig) -> Result<TctiNameConf> {
    if let Some(path) = &config.device {
        let raw = path.to_str().ok_or_else(|| {
            WrappedSnafu {
                message: "tpm_device is not valid UTF-8".to_string(),
            }
            .build()
        })?;
        if raw.starts_with("swtpm")
            || raw.starts_with("mssim")
            || raw.starts_with("device:")
            || raw.starts_with("tabrmd")
        {
            return TctiNameConf::from_str(raw).map_err(|e| tpm_error("tcti", e));
        }
        let device = DeviceConfig::from_str(raw).map_err(|e| tpm_error("device tcti", e))?;
        return Ok(TctiNameConf::Device(device));
    }
    if let Ok(tcti) = TctiNameConf::from_environment_variable() {
        return Ok(tcti);
    }
    Ok(TctiNameConf::Device(DeviceConfig::default()))
}

/// Template for a restricted RSA-2048 storage parent key.
fn storage_key_template() -> Result<Public> {
    create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_256_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )
    .map_err(|e| tpm_error("storage template", e))
}

/// Template for a sealed data object (a KeyedHash object with a Null
/// scheme, fixed to TPM and parent, authorized by its own empty auth).
fn sealed_object_template() -> Result<Public> {
    let object_attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .build()
        .map_err(|e| tpm_error("sealed attributes", e))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(|e| tpm_error("sealed template", e))
}

/// An open ESYS context bound to a wrapping parent key.
pub struct TpmSession {
    context: Context,
    parent: KeyHandle,
    parent_auth: Option<Auth>,
}

impl TpmSession {
    /// Open a TPM context and resolve the wrapping parent key.
    pub fn connect(config: &TpmConfig) -> Result<Self> {
        let tcti = tcti_for(config)?;
        let mut context = Context::new(tcti).map_err(|e| tpm_error("context", e))?;

        let parent = match config.parent_handle {
            Some(handle) => {
                let tpm_handle =
                    TpmHandle::try_from(handle.raw()).map_err(|e| tpm_error("handle", e))?;
                let object = context
                    .tr_from_tpm_public(tpm_handle)
                    .map_err(|e| tpm_error("resolve parent", e))?;
                KeyHandle::from(object)
            }
            None => {
                let template = storage_key_template()?;
                let hierarchy = tpm_hierarchy(config.hierarchy);
                let created = context
                    .execute_with_nullauth_session(|ctx| {
                        ctx.create_primary(hierarchy, template, None, None, None, None)
                    })
                    .map_err(|e| tpm_error("create primary", e))?;
                created.key_handle
            }
        };

        let parent_auth = if config.parent_password.is_empty() {
            None
        } else {
            let auth = Auth::try_from(config.parent_password.clone())
                .map_err(|e| tpm_error("parent password", e))?;
            context
                .tr_set_auth(ObjectHandle::from(parent), auth.clone())
                .map_err(|e| tpm_error("set parent auth", e))?;
            Some(auth)
        };

        Ok(Self {
            context,
            parent,
            parent_auth,
        })
    }

    /// Seal `plaintext` under the parent key, returning the serialized
    /// sealed blob.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let public = sealed_object_template()?;
        let sensitive =
            SensitiveData::try_from(plaintext.to_vec()).map_err(|e| tpm_error("sealed data", e))?;
        let parent = self.parent;
        let created = if self.parent_auth.is_some() {
            self.context
                .execute_with_session(Some(AuthSession::Password), |ctx| {
                    ctx.create(parent, public, None, Some(sensitive), None, None)
                })
                .map_err(|e| tpm_error("seal", e))?
        } else {
            self.context
                .execute_with_nullauth_session(|ctx| {
                    ctx.create(parent, public, None, Some(sensitive), None, None)
                })
                .map_err(|e| tpm_error("seal", e))?
        };
        let private = created.out_private.value().to_vec();
        let public_bytes = created
            .out_public
            .marshall()
            .map_err(|e| tpm_error("marshal public", e))?;
        encode_blob(&private, &public_bytes)
    }

    /// Load and unseal a blob produced by [`TpmSession::seal`].
    pub fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>> {
        let (private_bytes, public_bytes) = decode_blob(blob)?;
        let private = Private::try_from(private_bytes.to_vec())
            .map_err(|e| tpm_error("sealed private", e))?;
        let public = Public::unmarshall(public_bytes).map_err(|e| tpm_error("sealed public", e))?;
        let parent = self.parent;

        let sensitive = if self.parent_auth.is_some() {
            self.context
                .execute_with_session(Some(AuthSession::Password), |ctx| {
                    load_and_unseal(ctx, parent, private, public)
                })
                .map_err(|e| tpm_error("unseal", e))?
        } else {
            self.context
                .execute_with_nullauth_session(|ctx| load_and_unseal(ctx, parent, private, public))
                .map_err(|e| tpm_error("unseal", e))?
        };
        Ok(sensitive.value().to_vec())
    }
}

fn load_and_unseal(
    ctx: &mut Context,
    parent: KeyHandle,
    private: Private,
    public: Public,
) -> tss_esapi::Result<SensitiveData> {
    let handle = ctx.load(parent, private, public)?;
    let out = ctx.unseal(handle.into());
    let _ = ctx.flush_context(handle.into());
    out
}

fn encode_blob(private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
    let private_len =
        u32::try_from(private.len()).map_err(|_| blob_error("private area exceeds u32 length"))?;
    let public_len =
        u32::try_from(public.len()).map_err(|_| blob_error("public area exceeds u32 length"))?;
    let mut out = Vec::with_capacity(12 + private.len() + public.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&private_len.to_be_bytes());
    out.extend_from_slice(private);
    out.extend_from_slice(&public_len.to_be_bytes());
    out.extend_from_slice(public);
    Ok(out)
}

fn decode_blob(blob: &[u8]) -> Result<(&[u8], &[u8])> {
    if blob.len() < 12 || &blob[..4] != BLOB_MAGIC {
        return Err(blob_error("bad magic or truncated header"));
    }
    let private_len = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    let public_len_at = 8usize
        .checked_add(private_len)
        .ok_or_else(|| blob_error("private length overflow"))?;
    let public_start = public_len_at
        .checked_add(4)
        .ok_or_else(|| blob_error("public length overflow"))?;
    if blob.len() < public_start {
        return Err(blob_error("truncated private area"));
    }
    let public_len = u32::from_be_bytes([
        blob[public_len_at],
        blob[public_len_at + 1],
        blob[public_len_at + 2],
        blob[public_len_at + 3],
    ]) as usize;
    let end = public_start
        .checked_add(public_len)
        .ok_or_else(|| blob_error("public area overflow"))?;
    if blob.len() != end {
        return Err(blob_error("length mismatch"));
    }
    Ok((&blob[8..public_len_at], &blob[public_start..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_round_trips_private_and_public() {
        let blob = encode_blob(b"private-bytes", b"public-bytes").expect("encode");
        let (private, public) = decode_blob(&blob).expect("decode");
        assert_eq!(private, b"private-bytes");
        assert_eq!(public, b"public-bytes");
    }

    #[test]
    fn blob_rejects_bad_magic_and_truncation() {
        let blob = encode_blob(b"p", b"q").expect("encode");
        assert!(decode_blob(&blob[1..]).is_err());
        assert!(decode_blob(&blob[..blob.len() - 1]).is_err());
        assert!(decode_blob(b"CTS1").is_err());
    }
}
