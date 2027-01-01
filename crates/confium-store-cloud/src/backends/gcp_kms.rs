//! Google Cloud Key Management Service backend.
//!
//! Talks to Cloud KMS via the
//! [`google_cloud_kms_v1::client::KeyManagementService`] async client.
//! Construction goes through `KeyManagementService::builder()`; explicit
//! credentials come from the `credentials` / `credentials_json` options,
//! and otherwise Application Default Credentials are resolved from
//! `GOOGLE_APPLICATION_CREDENTIALS`, the gcloud ADC file, or the GCE
//! metadata server — exactly the same chain every other
//! google-cloud-rust crate uses.
//!
//! # Wire name
//!
//! Registered as `"gcp-kms"`.
//!
//! # Options
//!
//! | key               | meaning                                              |
//! |-------------------|------------------------------------------------------|
//! | `credentials`     | Path to a service-account JSON key file.             |
//! | `credentials_json`| Inline service-account JSON (useful for sealed secrets).|
//! | `project`         | GCP project ID (used as the default key ring scope). |
//! | `location`        | KMS location (e.g. `global`, `us-central1`).         |
//! | `key_ring`        | Default key ring for `put_secret`.                   |
//!
//! # KMS API status
//!
//! Construction and [`StoreInstance::sign`] are wired to the real Cloud
//! KMS API (`AsymmetricSign`); the remaining [`StoreInstance`] methods
//! return [`NotImplemented`](confium_store::error::Error::NotImplemented)
//! pending the `cfmp_sign_with_handle` plugin contract (issue #533).
//! Cloud KMS, like AWS KMS, never exports raw key material; it returns
//! opaque resource names (`projects/.../keyRings/.../cryptoKeys/...`)
//! that a signature plugin must use to invoke `AsymmetricSign`.

#![allow(unsafe_code)]
use std::ffi::c_void;

use confium_store::backend::{Compartment, Options, StoreBackend, StoreInstance};
use confium_store::error::{Error, Result};
use confium_store::register_backend;

/// Options key naming the path to a service-account JSON credentials
/// file. Falls back to `GOOGLE_APPLICATION_CREDENTIALS`.
pub const OPT_CREDENTIALS: &str = "credentials";

/// Options key naming inline service-account JSON. Useful when the
/// credentials are provisioned via a sealed secret rather than a file.
pub const OPT_CREDENTIALS_JSON: &str = "credentials_json";

/// Options key naming the GCP project ID.
pub const OPT_PROJECT: &str = "project";

/// Options key naming the KMS location (e.g. `global`).
pub const OPT_LOCATION: &str = "location";

/// Options key naming the default key ring.
pub const OPT_KEY_RING: &str = "key_ring";

/// Factory for the Google Cloud KMS backend.
pub struct GcpKmsBackend;

impl StoreBackend for GcpKmsBackend {
    fn name(&self) -> &'static str {
        "gcp-kms"
    }

    fn open(&self, opts: &Options) -> Result<Box<dyn StoreInstance>> {
        // Capture the resolved configuration now. Building the
        // `KeyManagementService` client is async and the trait is
        // synchronous, so we stash the inputs and defer client
        // construction to the first call that needs it.
        Ok(Box::new(GcpKmsInstance {
            config: GcpKmsConfig {
                credentials: opts.get(OPT_CREDENTIALS).cloned(),
                credentials_json: opts.get(OPT_CREDENTIALS_JSON).cloned(),
                project: opts.get(OPT_PROJECT).cloned(),
                location: opts.get(OPT_LOCATION).cloned(),
                key_ring: opts.get(OPT_KEY_RING).cloned(),
            },
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::Wrapped {
                    message: format!("gcp-kms tokio runtime: {e}"),
                })?,
            client: std::sync::OnceLock::new(),
        }))
    }
}

register_backend!(GcpKmsBackend);

/// Resolved GCP-side configuration captured at `open` time. Read once
/// Held by the instance for the lazy client construction.
#[allow(dead_code)]
#[derive(Clone, Debug, Default)]
struct GcpKmsConfig {
    credentials: Option<String>,
    credentials_json: Option<String>,
    project: Option<String>,
    location: Option<String>,
    key_ring: Option<String>,
}

/// Build [`google_cloud_auth::credentials::Credentials`] from an ADC JSON
/// document. Mirrors the credential types the legacy `CredentialsFile`
/// loader accepted: service account keys, authorized-user refresh
/// tokens, impersonated service accounts, and external accounts.
fn credentials_from_json(
    json: &str,
) -> std::result::Result<google_cloud_auth::credentials::Credentials, String> {
    use google_cloud_auth::credentials as auth;
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let credential_type = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "missing `type` field".to_string())?;
    let built = match credential_type {
        "service_account" => auth::service_account::Builder::new(value).build(),
        "authorized_user" => auth::user_account::Builder::new(value).build(),
        "impersonated_service_account" => auth::impersonated::Builder::new(value).build(),
        "external_account" => auth::external_account::Builder::new(value).build(),
        "external_account_authorized_user" => {
            auth::external_account_authorized_user::Builder::new(value).build()
        }
        other => return Err(format!("unsupported credential type '{other}'")),
    };
    built.map_err(|e| e.to_string())
}

/// One open Cloud KMS connection.
///
/// The [`google_cloud_kms_v1::client::KeyManagementService`] is built
/// lazily on first use — the SDK's auth chain is async and the trait is
/// not. A per-instance tokio runtime drives the deferred load.
///
pub struct GcpKmsInstance {
    config: GcpKmsConfig,
    rt: tokio::runtime::Runtime,
    client: std::sync::OnceLock<google_cloud_kms_v1::client::KeyManagementService>,
}

impl GcpKmsInstance {
    /// Build the Cloud KMS client on first use: an explicit
    /// service-account file (`credentials`), inline JSON
    /// (`credentials_json`), or the default ADC chain
    /// (`GOOGLE_APPLICATION_CREDENTIALS`, the gcloud ADC file, or the
    /// metadata server). `OnceLock` lets read-side calls construct it
    /// too.
    fn ensure_client(&self) -> Result<&google_cloud_kms_v1::client::KeyManagementService> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let mut builder = google_cloud_kms_v1::client::KeyManagementService::builder();
        if let Some(path) = &self.config.credentials {
            let contents = std::fs::read_to_string(path).map_err(|e| Error::Wrapped {
                message: format!("gcp-kms credentials file: {e}"),
            })?;
            let cred = credentials_from_json(&contents).map_err(|e| Error::Wrapped {
                message: format!("gcp-kms credentials file: {e}"),
            })?;
            builder = builder.with_credentials(cred);
        } else if let Some(json) = &self.config.credentials_json {
            let cred = credentials_from_json(json).map_err(|e| Error::Wrapped {
                message: format!("gcp-kms credentials json: {e}"),
            })?;
            builder = builder.with_credentials(cred);
        }
        let built = self.rt.block_on(builder.build()).map_err(|e| {
            let message = if e.is_default_credentials() {
                format!("gcp-kms application default credentials: {e}")
            } else {
                format!("gcp-kms client: {e}")
            };
            Error::Wrapped { message }
        })?;
        Ok(self.client.get_or_init(|| built))
    }
    /// Resolve the crypto key version resource name. Accepts a full
    /// `projects/.../cryptoKeyVersions/N` path, or a bare crypto key
    /// name combined with the `project`/`location`/`key_ring` options
    /// and the `key_version` option (default `1`).
    fn crypto_key_version_path(&self, key_id: &str) -> Result<String> {
        if key_id.starts_with("projects/") {
            if key_id.contains("/cryptoKeyVersions/") {
                return Ok(key_id.to_string());
            }
            return Ok(format!("{key_id}/cryptoKeyVersions/1"));
        }
        let project = self
            .config
            .project
            .as_deref()
            .ok_or_else(|| Error::Wrapped {
                message: "gcp-kms sign: option 'project' is required for a bare key id".to_string(),
            })?;
        let location = self.config.location.as_deref().unwrap_or("global");
        let key_ring = self
            .config
            .key_ring
            .as_deref()
            .ok_or_else(|| Error::Wrapped {
                message: "gcp-kms sign: option 'key_ring' is required for a bare key id"
                    .to_string(),
            })?;
        Ok(format!(
            "projects/{project}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{key_id}/cryptoKeyVersions/1"
        ))
    }
}

impl StoreInstance for GcpKmsInstance {
    fn put_secret(
        &mut self,
        _module: &str,
        _app: &str,
        _key_id: &str,
        _key: *mut c_void,
    ) -> Result<()> {
        self.ensure_client()?;
        // Cloud KMS key rings / crypto keys are created via
        // `CreateKeyRing` / `CreateCryptoKey`. Deferred to the
        // post-#533 revision.
        Err(Error::NotImplemented {
            what: "gcp-kms put_secret",
        })
    }

    fn get_secret(&self, _module: &str, _app: &str, _key_id: &str) -> Result<*mut c_void> {
        Err(Error::NotImplemented {
            what: "gcp-kms get_secret",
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
        let _ = self.ensure_client()?;
        Err(Error::NotImplemented {
            what: "gcp-kms put_public",
        })
    }

    fn get_public(
        &self,
        _module: &str,
        _app: &str,
        _identity: &str,
    ) -> Result<(*mut c_void, Vec<u8>)> {
        Err(Error::NotImplemented {
            what: "gcp-kms get_public",
        })
    }

    fn enumerate(
        &self,
        _module: &str,
        _app: &str,
        _compartment: Compartment,
    ) -> Result<Vec<(*mut c_void, String)>> {
        // `client.list_key_rings(...)` / `list_crypto_keys(...)` is the
        // eventual backing call.
        Err(Error::NotImplemented {
            what: "gcp-kms enumerate",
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
        if algorithm.is_empty() {
            return Err(Error::Wrapped {
                message: "gcp-kms sign: algorithm is required (it is only a hint for ".to_string()
                    + "logging; the key version's own algorithm signs)",
            });
        }
        let name = self.crypto_key_version_path(key_id)?;
        let client = self.ensure_client()?;
        let resp = self
            .rt
            .block_on(
                client
                    .asymmetric_sign()
                    .set_name(name)
                    .set_data(message.to_vec())
                    .send(),
            )
            .map_err(|e| Error::Wrapped {
                message: format!("gcp-kms AsymmetricSign: {e}"),
            })?;
        Ok(resp.signature.to_vec())
    }
}

// SAFETY: `google_cloud_kms_v1::client::KeyManagementService` holds an
// `Arc`'d, `Send + Sync` stub and is `Send + Sync`. The config is plain
// owned strings.
unsafe impl Send for GcpKmsInstance {}
unsafe impl Sync for GcpKmsInstance {}

#[cfg(test)]
mod tests {
    use super::*;

    // Distinct non-null sentinel pointer so the tests can pass a handle
    // into `put_secret` without allocating real key material. The
    // backend treats it as an opaque token. Mirrors the same helper in
    // `confium_store::backends::memory`.
    // Credential chain reads process env; pin it off for hermetic tests.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvVarGuard(&'static str, Option<String>);

    impl EnvVarGuard {
        fn remove(name: &'static str) -> Self {
            let prev = std::env::var(name).ok();
            // SAFETY: every env-touching GCP test holds ENV_LOCK.
            unsafe { std::env::remove_var(name) };
            Self(name, prev)
        }

        fn set(name: &'static str, value: String) -> Self {
            let prev = std::env::var(name).ok();
            // SAFETY: every env-touching GCP test holds ENV_LOCK.
            unsafe { std::env::set_var(name, value) };
            Self(name, prev)
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.1 {
                // SAFETY: as above.
                Some(v) => unsafe { std::env::set_var(self.0, v) },
                // SAFETY: as above.
                None => unsafe { std::env::remove_var(self.0) },
            }
        }
    }

    fn sentinel(n: usize) -> *mut c_void {
        n as *mut c_void
    }

    #[test]
    fn name_is_stable_wire_name() {
        assert_eq!(GcpKmsBackend.name(), "gcp-kms");
    }

    // Construction is lazy: `open` succeeds even when the configured
    // credentials path does not exist; the error only surfaces when the
    // first call builds the client.
    #[test]
    fn open_returns_instance_without_calling_gcp() {
        let mut opts = Options::new();
        opts.insert(
            OPT_CREDENTIALS.to_string(),
            "/nonexistent/gcp-credentials.json".to_string(),
        );
        let mut instance = GcpKmsBackend.open(&opts).expect("open");
        assert!(instance.put_secret("m", "a", "k", sentinel(1)).is_err());
    }

    // Client construction is real: the ADC chain resolves
    // `GOOGLE_APPLICATION_CREDENTIALS` at build time. Pointing it at a
    // missing file makes the auth failure surface as a Wrapped error
    // instead of the old NotImplemented stub (and avoids the metadata
    // server probe of a credential-less machine).
    #[test]
    fn put_secret_with_missing_adc_file_surfaces_the_auth_error() {
        let _env = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-adc.json");
        let _g1 = EnvVarGuard::set(
            "GOOGLE_APPLICATION_CREDENTIALS",
            missing.to_string_lossy().into_owned(),
        );
        let _g2 = EnvVarGuard::remove("GOOGLE_APPLICATION_CREDENTIALS_JSON");
        let mut instance = GcpKmsBackend.open(&Options::new()).expect("open");
        let err = instance.put_secret("m", "a", "k", sentinel(1)).unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(message.contains("gcp-kms"), "message: {message}");
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn put_secret_with_malformed_credentials_reports_the_parse_error() {
        let _env = ENV_LOCK.lock().unwrap();
        let _g1 = EnvVarGuard::remove("GOOGLE_APPLICATION_CREDENTIALS");
        let _g2 = EnvVarGuard::remove("GOOGLE_APPLICATION_CREDENTIALS_JSON");
        let mut opts = Options::new();
        opts.insert(OPT_CREDENTIALS_JSON.to_string(), "not json".to_string());
        let mut instance = GcpKmsBackend.open(&opts).expect("open");
        let err = instance.put_secret("m", "a", "k", sentinel(1)).unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(message.contains("credentials json"), "message: {message}");
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn sign_rejects_a_bare_key_id_without_project_options() {
        let _env = ENV_LOCK.lock().unwrap();
        let _g1 = EnvVarGuard::remove("GOOGLE_APPLICATION_CREDENTIALS");
        let _g2 = EnvVarGuard::remove("GOOGLE_APPLICATION_CREDENTIALS_JSON");
        let instance = GcpKmsBackend.open(&Options::new()).expect("open");
        let err = instance
            .sign("m", "a", "my-key", "EC_SIGN_P256_SHA256", b"msg")
            .unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(message.contains("project"), "message: {message}");
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn sign_requires_an_algorithm() {
        let instance = GcpKmsBackend.open(&Options::new()).expect("open");
        let err = instance
            .sign(
                "m",
                "a",
                "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                "",
                b"msg",
            )
            .unwrap_err();
        match err {
            Error::Wrapped { message } => {
                assert!(message.contains("algorithm"), "message: {message}");
            }
            other => panic!("expected Wrapped, got {other:?}"),
        }
    }

    #[test]
    fn backend_is_registered() {
        let backend = confium_store::backend::find("gcp-kms").expect("gcp-kms backend registered");
        assert_eq!(backend.name(), "gcp-kms");
    }
}
