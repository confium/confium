//! Azure Key Vault backend.
//!
//! Talks to Key Vault via
//! [`azure_security_keyvault_keys::KeyClient`]. Auth goes through
//! `azure_identity`'s `ClientSecretCredential` built from the
//! `tenant_id` / `client_id` / `client_secret` options; the credential
//! is surfaced to the client at construction time.
//!
//! # Wire name
//!
//! Registered as `"azure-keyvault"`.
//!
//! # Options
//!
//! | key            | meaning                                              |
//! |----------------|------------------------------------------------------|
//! | `vault_url`    | Key Vault DNS name, e.g. `https://my-vault.vault.azure.net`. |
//! | `tenant_id`    | Azure AD tenant for service-principal auth.         |
//! | `client_id`    | Service-principal app ID.                            |
//! | `client_secret`| Service-principal secret.                            |
//!
//! # KMS API status
//!
//! Construction and [`StoreInstance::sign`] are wired to the real Key
//! Vault API (`Sign`); the remaining [`StoreInstance`] methods return
//! [`NotImplemented`](confium_store::error::Error::NotImplemented)
//! pending the `cfmp_sign_with_handle` plugin contract (issue #533).
//! Key Vault, like the other two cloud providers, returns opaque key
//! identifiers (`https://<vault>/keys/<name>/<version>`) rather than
//! raw key bytes; a signature plugin invokes `Sign` against the
//! identifier returned by `get_secret`.

#![allow(unsafe_code)]
use std::ffi::c_void;

use confium_store::backend::{Compartment, Options, StoreBackend, StoreInstance};
use confium_store::error::{Error, Result};
use confium_store::register_backend;

/// Options key naming the Key Vault DNS URL.
pub const OPT_VAULT_URL: &str = "vault_url";

/// Options key naming the Azure AD tenant.
pub const OPT_TENANT_ID: &str = "tenant_id";

/// Options key naming the service-principal app ID.
pub const OPT_CLIENT_ID: &str = "client_id";

/// Options key naming the service-principal secret.
pub const OPT_CLIENT_SECRET: &str = "client_secret";

/// Factory for the Azure Key Vault backend.
pub struct AzureKeyVaultBackend;

impl StoreBackend for AzureKeyVaultBackend {
    fn name(&self) -> &'static str {
        "azure-keyvault"
    }

    fn open(&self, opts: &Options) -> Result<Box<dyn StoreInstance>> {
        // Capture the resolved configuration now. The actual
        // `KeyClient::new(...)` call needs a token credential that is
        // built from these inputs; the token credential construction is
        // fallible and the trait is not, so we defer client construction
        // to the first call that needs it.
        Ok(Box::new(AzureKeyVaultInstance {
            config: AzureKeyVaultConfig {
                vault_url: opts.get(OPT_VAULT_URL).cloned(),
                tenant_id: opts.get(OPT_TENANT_ID).cloned(),
                client_id: opts.get(OPT_CLIENT_ID).cloned(),
                client_secret: opts.get(OPT_CLIENT_SECRET).cloned(),
            },
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::Wrapped {
                    message: format!("azure-keyvault tokio runtime: {e}"),
                })?,
            client: std::sync::OnceLock::new(),
        }))
    }
}

register_backend!(AzureKeyVaultBackend);

/// Resolved Azure-side configuration captured at `open` time. Read once
/// Held by the instance for the lazy client construction.
#[allow(dead_code)]
#[derive(Clone, Debug, Default)]
struct AzureKeyVaultConfig {
    vault_url: Option<String>,
    tenant_id: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// One open Key Vault connection.
///
/// The [`azure_security_keyvault_keys::KeyClient`] is built lazily on
/// first use. The token credential construction in `azure_identity` is
/// fallible; this stub defers it so the synchronous trait stays
/// honoured.
///
/// Read by the lazy client construction on first use.
pub struct AzureKeyVaultInstance {
    config: AzureKeyVaultConfig,
    rt: tokio::runtime::Runtime,
    client: std::sync::OnceLock<azure_security_keyvault_keys::KeyClient>,
}

impl AzureKeyVaultInstance {
    /// Build the Key Vault client on first use: a client-secret
    /// credential (tenant_id + client_id + client_secret options)
    /// against the vault_url option.
    fn ensure_client(&self) -> Result<&azure_security_keyvault_keys::KeyClient> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let required = |v: &Option<String>, opt: &str| -> Result<String> {
            v.clone().ok_or_else(|| Error::Wrapped {
                message: format!("azure-keyvault: option '{opt}' is required"),
            })
        };
        let tenant_id = required(&self.config.tenant_id, "tenant_id")?;
        let client_id = required(&self.config.client_id, "client_id")?;
        let client_secret = required(&self.config.client_secret, "client_secret")?;
        let vault_url = required(&self.config.vault_url, "vault_url")?;

        let cred = azure_identity::ClientSecretCredential::new(
            &tenant_id,
            client_id,
            azure_core::credentials::Secret::new(client_secret),
            None,
        )
        .map_err(|e| Error::Wrapped {
            message: format!("azure-keyvault credential: {e}"),
        })?;
        let built =
            azure_security_keyvault_keys::KeyClient::new(&vault_url, cred, None).map_err(|e| {
                Error::Wrapped {
                    message: format!("azure-keyvault client: {e}"),
                }
            })?;
        Ok(self.client.get_or_init(|| built))
    }

    /// Split a Key Vault key identifier into its name and optional
    /// version. Accepts a bare key name (the historical input) or a full
    /// key identifier URL such as
    /// `https://<vault>/keys/<name>/<version>` (as returned by
    /// `get_key`).
    fn split_key_id(key_id: &str) -> Result<(String, Option<String>)> {
        if key_id.starts_with("http://") || key_id.starts_with("https://") {
            let id: azure_security_keyvault_keys::ResourceId =
                key_id.parse().map_err(|e| Error::Wrapped {
                    message: format!("azure-keyvault sign: invalid key id '{key_id}': {e}"),
                })?;
            Ok((id.name, id.version))
        } else {
            Ok((key_id.to_string(), None))
        }
    }
}

impl StoreInstance for AzureKeyVaultInstance {
    fn put_secret(
        &mut self,
        _module: &str,
        _app: &str,
        _key_id: &str,
        _key: *mut c_void,
    ) -> Result<()> {
        self.ensure_client()?;
        // Key Vault keys are created via `CreateKey`. Deferred to the
        // post-#533 revision.
        Err(Error::NotImplemented {
            what: "azure-keyvault put_secret",
        })
    }

    fn get_secret(&self, _module: &str, _app: &str, _key_id: &str) -> Result<*mut c_void> {
        Err(Error::NotImplemented {
            what: "azure-keyvault get_secret",
        })
    }

    fn put_public(
        &mut self,
        _module: &str,
        _app: &str,
        _identity: &str,
        _key: *mut c_void,
        _sig: &[u8],
    ) -> Result<()> {
        self.ensure_client()?;
        Err(Error::NotImplemented {
            what: "azure-keyvault put_public",
        })
    }

    fn get_public(
        &self,
        _module: &str,
        _app: &str,
        _identity: &str,
    ) -> Result<(*mut c_void, Vec<u8>)> {
        Err(Error::NotImplemented {
            what: "azure-keyvault get_public",
        })
    }

    fn enumerate(
        &self,
        _module: &str,
        _app: &str,
        _compartment: Compartment,
    ) -> Result<Vec<(*mut c_void, String)>> {
        // `KeyClient::list_key_properties(...)` is the eventual backing
        // call.
        Err(Error::NotImplemented {
            what: "azure-keyvault enumerate",
        })
    }
    fn sign(
        &self,
        _module: &str,
        _app: &str,
        key_id: &str,
        algorithm: &str,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        use azure_security_keyvault_keys::models::{
            KeyClientSignOptions, SignParameters, SignatureAlgorithm,
        };
        use sha2::{Digest as _, Sha256};

        let client = self.ensure_client()?;
        let alg = match algorithm {
            "ES256" => SignatureAlgorithm::Es256,
            "ES256K" => SignatureAlgorithm::Es256K,
            "PS256" => SignatureAlgorithm::Ps256,
            "RS256" => SignatureAlgorithm::Rs256,
            _ => {
                return Err(Error::Wrapped {
                    message: format!(
                        "azure-keyvault sign: unsupported algorithm '{algorithm}' \
                         (Key Vault signs digests; ES256/ES256K/PS256/RS256 hash with SHA-256)"
                    ),
                });
            }
        };
        let (key_name, key_version) = Self::split_key_id(key_id)?;
        // Key Vault signs digests; the contract hands us the message,
        // so hash it client-side. The SDK encodes the digest as
        // base64url on the wire. (ES384/RS384/PS384 and the 512 families
        // extend this match when needed.)
        let digest: Vec<u8> = Sha256::digest(message).to_vec();
        let parameters = SignParameters {
            algorithm: Some(alg),
            value: Some(digest),
        };
        let request = parameters.try_into().map_err(|e| Error::Wrapped {
            message: format!("azure-keyvault sign: request encoding: {e}"),
        })?;
        let options = KeyClientSignOptions {
            key_version,
            ..Default::default()
        };
        let result = self
            .rt
            .block_on(client.sign(&key_name, request, Some(options)))
            .map_err(|e| Error::Wrapped {
                message: format!("azure-keyvault sign: {e}"),
            })?
            .into_model()
            .map_err(|e| Error::Wrapped {
                message: format!("azure-keyvault sign: {e}"),
            })?;
        result.result.ok_or_else(|| Error::Wrapped {
            message: "azure-keyvault sign: response did not include a signature".to_string(),
        })
    }
}

// SAFETY: `azure_security_keyvault_keys::KeyClient` wraps a `Pipeline`
// over an `Arc`'d, `Send + Sync` HTTP transport and is `Send + Sync`.
// The config is plain owned strings.
unsafe impl Send for AzureKeyVaultInstance {}
unsafe impl Sync for AzureKeyVaultInstance {}

#[cfg(test)]
mod tests {
    use super::*;

    // Distinct non-null sentinel pointer so the tests can pass a handle
    // into `put_secret` without allocating real key material. The
    // backend treats it as an opaque token. Mirrors the same helper in
    // `confium_store::backends::memory`.
    fn sentinel(n: usize) -> *mut c_void {
        n as *mut c_void
    }

    #[test]
    fn name_is_stable_wire_name() {
        assert_eq!(AzureKeyVaultBackend.name(), "azure-keyvault");
    }

    #[test]
    fn open_returns_instance_without_calling_azure() {
        let opts = Options::new();
        let mut instance = AzureKeyVaultBackend.open(&opts).expect("open");
        assert!(instance.put_secret("m", "a", "k", sentinel(1)).is_err());
    }

    // Construction is real: missing required options surface as
    // Wrapped errors naming the option; with all four provided the
    // NotImplemented contract (pending the sign plugin contract) is
    // what surfaces.
    #[test]
    fn put_secret_without_options_names_the_missing_option() {
        let mut instance = AzureKeyVaultBackend.open(&Options::new()).expect("open");
        let err = instance.put_secret("m", "a", "k", sentinel(1)).unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(message.contains("tenant_id"), "message: {message}");
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn put_secret_with_full_config_is_not_implemented() {
        let mut opts = Options::new();
        opts.insert(OPT_TENANT_ID.to_string(), "tenant".to_string());
        opts.insert(OPT_CLIENT_ID.to_string(), "client".to_string());
        opts.insert(OPT_CLIENT_SECRET.to_string(), "secret".to_string());
        opts.insert(
            OPT_VAULT_URL.to_string(),
            "https://vault.vault.azure.net".to_string(),
        );
        let mut instance = AzureKeyVaultBackend.open(&opts).expect("open");
        let err = instance.put_secret("m", "a", "k", sentinel(1)).unwrap_err();
        assert!(
            matches!(err, Error::NotImplemented { .. }),
            "unexpected: {err:?}"
        );
    }

    #[test]
    fn sign_rejects_unsupported_algorithms_before_the_wire() {
        let mut opts = Options::new();
        opts.insert(OPT_TENANT_ID.to_string(), "tenant".to_string());
        opts.insert(OPT_CLIENT_ID.to_string(), "client".to_string());
        opts.insert(OPT_CLIENT_SECRET.to_string(), "secret".to_string());
        opts.insert(
            OPT_VAULT_URL.to_string(),
            "https://vault.vault.azure.net".to_string(),
        );
        let instance = AzureKeyVaultBackend.open(&opts).expect("open");
        let err = instance
            .sign("m", "a", "my-key", "ECDSA_SHA_256", b"msg")
            .unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(
                    message.contains("unsupported algorithm"),
                    "message: {message}"
                );
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn split_key_id_accepts_bare_names_and_key_identifiers() {
        let (name, version) = AzureKeyVaultInstance::split_key_id("my-key").expect("bare name");
        assert_eq!(name, "my-key");
        assert_eq!(version, None);

        let (name, version) = AzureKeyVaultInstance::split_key_id(
            "https://vault.vault.azure.net/keys/my-key/version1",
        )
        .expect("key identifier");
        assert_eq!(name, "my-key");
        assert_eq!(version.as_deref(), Some("version1"));

        assert!(
            AzureKeyVaultInstance::split_key_id("https://vault.vault.azure.net/secrets/x").is_err()
        );
    }

    #[test]
    fn backend_is_registered() {
        let backend = confium_store::backend::find("azure-keyvault")
            .expect("azure-keyvault backend registered");
        assert_eq!(backend.name(), "azure-keyvault");
    }
}
