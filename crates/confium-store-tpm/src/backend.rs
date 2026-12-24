//! TPM 2.0 backend for [`confium-store`].
//!
//! Implements [`StoreBackend`](confium_store::backend::StoreBackend) and
//! [`StoreInstance`](confium_store::backend::StoreInstance) on top of
//! `tss-esapi` behind the `tpm` feature.
//!
//! ## Operations
//!
//! With the `tpm` feature enabled, the backend stores private keys as
//! TPM-sealed blobs: `put_secret` treats the caller's handle as the
//! opaque `Box<Vec<u8>>` byte container used by the filesystem backend,
//! seals the bytes under the configured parent key, and writes the
//! sealed blob to `<seal_dir>/<module>/<app>/private/<key_id>`.
//! `get_secret` reads the blob, loads it under the parent key, unseals
//! it on the TPM, and returns a fresh byte handle. Blob confidentiality
//! and binding to the TPM/parent key come from the TPM; the directory
//! only holds sealed ciphertext. `put_public`/`get_public` store public
//! keys and their detached signatures unsealed (public keys are not
//! secret). `enumerate` lists one compartment's entries.
//!
//! Without the feature (the default, and the only mode available on
//! platforms without the native TSS2 libraries), every operation
//! returns [`NotImplemented`](confium_store::Error::NotImplemented).
//!
//! ## Wire name
//!
//! The backend advertises itself as `"tpm"` so the FFI create path can
//! look it up via [`confium_store::backend::find`].
//!
//! ## Options
//!
//! | key               | meaning                                                    |
//! |-------------------|------------------------------------------------------------|
//! | `tpm_device`      | device path, or a TCTI string (`swtpm:host=...,port=...`)  |
//! | `hierarchy`       | `owner` / `platform` / `endorsement` (default `owner`)     |
//! | `parent_handle`   | persistent parent key handle (hex); absent ⇒ transient    |
//! | `parent_password` | authorisation value for the parent key (default empty)     |
//! | `seal_dir`        | sealed-blob directory (default `~/.local/share/confium/store-tpm/`) |

#![allow(unsafe_code)]
use std::ffi::c_void;
#[cfg(feature = "tpm")]
use std::path::{Path, PathBuf};
#[cfg(feature = "tpm")]
use std::sync::Mutex;

use confium_store::backend::{Compartment, Options, StoreBackend, StoreInstance};
use confium_store::error::Result;
#[cfg(not(feature = "tpm"))]
use confium_store::error::{Error, NotImplementedSnafu};
#[cfg(feature = "tpm")]
use confium_store::error::{InvalidPathSnafu, IoSnafu, ValueNotFoundSnafu, WrappedSnafu};
use confium_store::register_backend;
#[cfg(feature = "tpm")]
use snafu::IntoError as _;

#[cfg(feature = "tpm")]
use crate::config::OPT_SEAL_DIR;
use crate::config::TpmConfig;

/// What is unimplemented without the `tpm` feature. Centralised so the
/// wire message is consistent across every stub and the tests can match
/// on the string.
#[cfg(not(feature = "tpm"))]
const SKELETON_NOT_IMPLEMENTED: &str = "tpm 2.0 backend (enable the `tpm` feature)";

/// Default directory for sealed blob files.
#[cfg(feature = "tpm")]
const DEFAULT_SEAL_DIR: &str = "~/.local/share/confium/store-tpm/";

/// Factory for the TPM backend. Stateless — all per-keystore state lives
/// in [`TpmInstance`].
///
/// Construct directly (`TpmBackend`) or look up via the link-time
/// registry under the wire name `"tpm"`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TpmBackend;

impl StoreBackend for TpmBackend {
    fn name(&self) -> &'static str {
        "tpm"
    }

    fn open(&self, opts: &Options) -> Result<Box<dyn StoreInstance>> {
        // Parse the options eagerly so configuration errors surface at
        // open time rather than on the first storage call.
        let config = TpmConfig::from_options(opts)?;
        #[cfg(feature = "tpm")]
        {
            let sealed_dir = sealed_dir_from_options(opts);
            let session = crate::tpm::TpmSession::connect(&config)?;
            Ok(Box::new(TpmInstance::with_session(
                config, sealed_dir, session,
            )))
        }
        #[cfg(not(feature = "tpm"))]
        {
            Ok(Box::new(TpmInstance::from_config(config)))
        }
    }
}

register_backend!(TpmBackend);

/// One open TPM-backed keystore connection.
///
/// Carries the parsed [`TpmConfig`] as a public field so callers (and
/// tests) can inspect the resolved configuration after `open`. With the
/// `tpm` feature enabled it additionally owns the ESYS session and the
/// sealed-blob directory.
pub struct TpmInstance {
    /// Resolved configuration parsed from [`Options`] at open time.
    pub config: TpmConfig,

    #[cfg(feature = "tpm")]
    sealed_dir: PathBuf,

    /// The live ESYS session. `None` for instances constructed via
    /// [`TpmInstance::from_config`] (which establishes no TPM
    /// connection).
    #[cfg(feature = "tpm")]
    session: Option<Mutex<crate::tpm::TpmSession>>,
}

impl TpmInstance {
    /// Construct an instance directly from a parsed config. Useful for
    /// tests and for callers that already have a typed config rather
    /// than the string-keyed options map. With the `tpm` feature, no
    /// TPM connection is established; open a real instance through
    /// [`TpmBackend::open`] / [`StoreBackend::open`].
    pub fn from_config(config: TpmConfig) -> Self {
        Self {
            config,
            #[cfg(feature = "tpm")]
            sealed_dir: expand_tilde(DEFAULT_SEAL_DIR),
            #[cfg(feature = "tpm")]
            session: None,
        }
    }

    #[cfg(feature = "tpm")]
    fn with_session(
        config: TpmConfig,
        sealed_dir: PathBuf,
        session: crate::tpm::TpmSession,
    ) -> Self {
        Self {
            config,
            sealed_dir,
            session: Some(Mutex::new(session)),
        }
    }

    /// Helper that builds the canonical stub error (no `tpm` feature).
    #[cfg(not(feature = "tpm"))]
    fn not_implemented() -> Error {
        NotImplementedSnafu {
            what: SKELETON_NOT_IMPLEMENTED,
        }
        .build()
    }

    #[cfg(feature = "tpm")]
    fn session(&self) -> Result<std::sync::MutexGuard<'_, crate::tpm::TpmSession>> {
        let cell = self.session.as_ref().ok_or_else(|| {
            WrappedSnafu {
                message: "tpm session not established (open via TpmBackend::open)".to_string(),
            }
            .build()
        })?;
        cell.lock().map_err(|_| {
            WrappedSnafu {
                message: "tpm session mutex poisoned".to_string(),
            }
            .build()
        })
    }

    #[cfg(feature = "tpm")]
    fn scope_dir(&self, module: &str, app: &str) -> Result<PathBuf> {
        validate_component(module)?;
        validate_component(app)?;
        Ok(self.sealed_dir.join(module).join(app))
    }

    #[cfg(feature = "tpm")]
    fn private_path(&self, module: &str, app: &str, key_id: &str) -> Result<PathBuf> {
        validate_component(key_id)?;
        Ok(self.scope_dir(module, app)?.join("private").join(key_id))
    }

    #[cfg(feature = "tpm")]
    fn public_path(&self, module: &str, app: &str, identity: &str) -> Result<PathBuf> {
        let identity = sanitize_identity(identity);
        validate_component(&identity)?;
        Ok(self.scope_dir(module, app)?.join("public").join(identity))
    }

    #[cfg(feature = "tpm")]
    fn sig_path(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(".sig");
        PathBuf::from(name)
    }
}

impl StoreInstance for TpmInstance {
    fn put_secret(
        &mut self,
        module: &str,
        app: &str,
        key_id: &str,
        key: *mut c_void,
    ) -> Result<()> {
        #[cfg(feature = "tpm")]
        {
            let path = self.private_path(module, app, key_id)?;
            // SAFETY: the caller honours the StoreInstance contract and
            // passes an opaque `Box<Vec<u8>>` handle (or null).
            let bytes = unsafe { key_bytes(key) };
            let blob = self.session()?.seal(&bytes)?;
            atomic_write(&path, &blob)
        }
        #[cfg(not(feature = "tpm"))]
        {
            let _ = (module, app, key_id, key);
            Err(Self::not_implemented())
        }
    }

    fn get_secret(&self, module: &str, app: &str, key_id: &str) -> Result<*mut c_void> {
        #[cfg(feature = "tpm")]
        {
            let path = self.private_path(module, app, key_id)?;
            let blob = match std::fs::read(&path) {
                Ok(blob) => blob,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ValueNotFoundSnafu.build());
                }
                Err(e) => return Err(IoSnafu {}.into_error(e)),
            };
            let plaintext = self.session()?.unseal(&blob)?;
            Ok(encode_key(plaintext))
        }
        #[cfg(not(feature = "tpm"))]
        {
            let _ = (module, app, key_id);
            Err(Self::not_implemented())
        }
    }

    fn put_public(
        &mut self,
        module: &str,
        app: &str,
        identity: &str,
        key: *mut c_void,
        sig: &[u8],
    ) -> Result<()> {
        #[cfg(feature = "tpm")]
        {
            let path = self.public_path(module, app, identity)?;
            // SAFETY: the caller honours the StoreInstance contract and
            // passes an opaque `Box<Vec<u8>>` handle (or null).
            let bytes = unsafe { key_bytes(key) };
            atomic_write(&path, &bytes)?;
            atomic_write(&Self::sig_path(&path), sig)
        }
        #[cfg(not(feature = "tpm"))]
        {
            let _ = (module, app, identity, key, sig);
            Err(Self::not_implemented())
        }
    }

    fn get_public(
        &self,
        module: &str,
        app: &str,
        identity: &str,
    ) -> Result<(*mut c_void, Vec<u8>)> {
        #[cfg(feature = "tpm")]
        {
            let path = self.public_path(module, app, identity)?;
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ValueNotFoundSnafu.build());
                }
                Err(e) => return Err(IoSnafu {}.into_error(e)),
            };
            let sig = match std::fs::read(Self::sig_path(&path)) {
                Ok(sig) => sig,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(IoSnafu {}.into_error(e)),
            };
            Ok((encode_key(bytes), sig))
        }
        #[cfg(not(feature = "tpm"))]
        {
            let _ = (module, app, identity);
            Err(Self::not_implemented())
        }
    }

    fn enumerate(
        &self,
        module: &str,
        app: &str,
        compartment: Compartment,
    ) -> Result<Vec<(*mut c_void, String)>> {
        #[cfg(feature = "tpm")]
        {
            let dir = match compartment {
                Compartment::Private => self.scope_dir(module, app)?.join("private"),
                Compartment::Public => self.scope_dir(module, app)?.join("public"),
            };
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(IoSnafu {}.into_error(e)),
            };
            let mut out = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| IoSnafu {}.into_error(e))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || name.ends_with(".tmp") || name.ends_with(".sig") {
                    continue;
                }
                let handle = match compartment {
                    Compartment::Private => self.get_secret(module, app, &name)?,
                    Compartment::Public => self.get_public(module, app, &name)?.0,
                };
                out.push((handle, name));
            }
            out.sort_by(|a, b| a.1.cmp(&b.1));
            Ok(out)
        }
        #[cfg(not(feature = "tpm"))]
        {
            let _ = (module, app, compartment);
            Err(Self::not_implemented())
        }
    }
}

// SAFETY: the instance carries a parsed config, a directory path, and an
// ESYS session behind a Mutex. tss-esapi's Context documents that
// commands are serialized by its `&mut self` API and that thread
// safety with multiple context objects is the client's responsibility;
// the Mutex serializes every context command issued through this
// instance, so sharing it across threads is sound.
unsafe impl Send for TpmInstance {}
unsafe impl Sync for TpmInstance {}

// --- sealed-blob filesystem helpers (tpm feature) ----------------------

#[cfg(feature = "tpm")]
fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if raw == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(raw)
}

#[cfg(feature = "tpm")]
fn sealed_dir_from_options(opts: &Options) -> PathBuf {
    let raw = opts
        .get(OPT_SEAL_DIR)
        .map(String::as_str)
        .unwrap_or(DEFAULT_SEAL_DIR);
    expand_tilde(raw)
}

#[cfg(feature = "tpm")]
fn validate_component(component: &str) -> Result<()> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
        || component.contains('\0')
    {
        return Err(InvalidPathSnafu {
            component: component.to_string(),
        }
        .build());
    }
    Ok(())
}

#[cfg(feature = "tpm")]
fn sanitize_identity(identity: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        identity
            .chars()
            .map(|c| match c {
                ':' | '<' | '>' | '"' | '|' | '?' | '*' | '/' | '\\' => '_',
                other => other,
            })
            .collect()
    }
    #[cfg(not(target_os = "windows"))]
    {
        identity
            .chars()
            .map(|c| match c {
                '/' | '\\' | '\0' => '_',
                other => other,
            })
            .collect()
    }
}

/// Treat the opaque `key` handle as `*mut Box<Vec<u8>>` and copy the
/// inner bytes, matching the filesystem backend's byte-container codec.
///
/// # Safety
///
/// `key` must be null or a valid, non-aliased pointer to a
/// `Box<Vec<u8>>` produced by the Engine's keyfmt codec or
/// [`encode_key`].
#[cfg(feature = "tpm")]
unsafe fn key_bytes(key: *mut c_void) -> Vec<u8> {
    if key.is_null() {
        return Vec::new();
    }
    // SAFETY: caller guarantees `key` points to a `Box<Vec<u8>>`.
    let boxed: &Vec<u8> = unsafe { &*(key as *mut Box<Vec<u8>>) };
    boxed.clone()
}

#[cfg(feature = "tpm")]
fn encode_key(bytes: Vec<u8>) -> *mut c_void {
    Box::into_raw(Box::new(Box::new(bytes))) as *mut c_void
}

#[cfg(feature = "tpm")]
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use snafu::ResultExt as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context(IoSnafu {})?;
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("confium");
    let tmp = dir.join(format!(".{file_name}.tmp"));
    std::fs::write(&tmp, bytes).context(IoSnafu {})?;
    std::fs::rename(&tmp, path).context(IoSnafu {})?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Hierarchy;
    use confium_store::error::Error;
    use std::collections::HashMap;

    /// Open the backend with a minimal options map. Exercises the
    /// config-parse path that runs in `open`.
    fn open() -> TpmInstance {
        let mut opts: Options = HashMap::new();
        opts.insert("tpm_device".into(), "/dev/tpmrmis0".into());
        opts.insert("hierarchy".into(), "owner".into());
        opts.insert("parent_handle".into(), "0x81000001".into());
        #[cfg(not(feature = "tpm"))]
        {
            let boxed = TpmBackend.open(&opts).expect("tpm backend opens");
            // The `open` contract returns a `Box<dyn StoreInstance>`; the
            // concrete type is `TpmInstance`. Reconstruct it through the
            // raw pointer to read the parsed config fields.
            //
            // SAFETY: `boxed` was just produced by `TpmBackend::open`; its
            // concrete type is `TpmInstance`.
            let raw = Box::into_raw(boxed) as *mut TpmInstance;
            unsafe { *Box::from_raw(raw) }
        }
        #[cfg(feature = "tpm")]
        {
            // With the `tpm` feature the real `open` connects to a TPM;
            // config-only tests construct the instance from the parsed
            // options without establishing a session.
            TpmInstance::from_config(TpmConfig::from_options(&opts).expect("parse"))
        }
    }

    /// Sentinel non-null pointer; without the `tpm` feature the backend
    /// treats `*mut c_void` as opaque so identity does not matter.
    #[cfg(not(feature = "tpm"))]
    fn sentinel(n: usize) -> *mut c_void {
        n as *mut c_void
    }

    #[test]
    fn backend_advertises_tpm_wire_name() {
        assert_eq!(TpmBackend.name(), "tpm");
    }

    #[test]
    fn backend_is_registered() {
        // The link-time registry must surface the tpm backend by its
        // wire name so the FFI create path can find it. This is the
        // single most important contract for a backend.
        let backend = confium_store::backend::find("tpm").expect("tpm backend registered");
        assert_eq!(backend.name(), "tpm");
    }

    #[test]
    fn open_parses_config() {
        let inst = open();
        // The parsed config survives the `open` path intact.
        assert_eq!(inst.config.hierarchy, Hierarchy::Owner);
        assert_eq!(
            inst.config.device.as_deref(),
            Some(std::path::Path::new("/dev/tpmrmis0"))
        );
        assert_eq!(inst.config.parent_handle.unwrap().raw(), 0x8100_0001);
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn put_secret_returns_not_implemented() {
        let mut ks = open();
        let err = ks
            .put_secret("mod", "app", "k1", sentinel(0x1000))
            .unwrap_err();
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn get_secret_returns_not_implemented() {
        let ks = open();
        let err = ks.get_secret("mod", "app", "k1").unwrap_err();
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn put_public_returns_not_implemented() {
        let mut ks = open();
        let err = ks
            .put_public("mod", "app", "id", sentinel(0x2000), &[0u8])
            .unwrap_err();
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn get_public_returns_not_implemented() {
        let ks = open();
        let err = ks.get_public("mod", "app", "id").unwrap_err();
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn enumerate_returns_not_implemented() {
        let ks = open();
        let err = ks
            .enumerate("mod", "app", Compartment::Private)
            .unwrap_err();
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[test]
    fn from_config_preserves_config() {
        // Callers that already have a typed config can construct the
        // instance directly without going through the options map.
        let cfg = TpmConfig {
            device: Some(std::path::PathBuf::from("/dev/tpm0")),
            hierarchy: Hierarchy::Endorsement,
            parent_handle: Some(crate::config::ParentHandle(0x8100_0042)),
            parent_password: b"pw".to_vec(),
        };
        let inst = TpmInstance::from_config(cfg.clone());
        assert_eq!(inst.config, cfg);
    }

    // -------------------------------------------------------------------
    // Hardware-backed tests (swtpm simulator).
    //
    // The following tests exercise the TPM operations against the
    // `swtpm` software TPM simulator. They are skipped unless the
    // `CFM_TPM_TEST` environment variable is set *and* the `tpm` feature
    // is enabled. Configure the simulator endpoint with `CFM_TPM_TCTI`
    // (default `swtpm:host=127.0.0.1,port=2321`).
    //
    //   swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm-state \
    //     --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
    //     --flags not-need-init,startup-clear --daemon
    //   CFM_TPM_TEST=1 cargo test -p confium-store-tpm --features tpm
    //
    // On CI (Linux), the simulator is provisioned by the TPM workflow and
    // `CFM_TPM_TEST=1` is exported. See `.github/workflows/tpm.yml`.
    #[cfg(feature = "tpm")]
    fn hw_available() -> bool {
        std::env::var_os("CFM_TPM_TEST").is_some()
    }

    #[cfg(feature = "tpm")]
    fn hw_instance(sealed_dir: &std::path::Path) -> TpmInstance {
        let mut opts: Options = HashMap::new();
        let tcti = std::env::var("CFM_TPM_TCTI")
            .unwrap_or_else(|_| "swtpm:host=127.0.0.1,port=2321".into());
        opts.insert("tpm_device".into(), tcti);
        opts.insert("seal_dir".into(), sealed_dir.display().to_string());
        let boxed = TpmBackend.open(&opts).expect("open tpm backend");
        // SAFETY: `boxed` was just produced by `TpmBackend::open`; its
        // concrete type is `TpmInstance`.
        let raw = Box::into_raw(boxed) as *mut TpmInstance;
        unsafe { *Box::from_raw(raw) }
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn put_get_secret_round_trip_on_simulator() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ks = hw_instance(dir.path());
        ks.put_secret("mod", "app", "k1", encode_key(b"sealed-key-bytes".to_vec()))
            .expect("seal secret");
        let handle = ks.get_secret("mod", "app", "k1").expect("unseal secret");
        // SAFETY: `handle` was produced by `encode_key` in `get_secret`.
        let bytes = unsafe { key_bytes(handle) };
        assert_eq!(bytes, b"sealed-key-bytes");

        let blob = std::fs::read(dir.path().join("mod/app/private/k1")).expect("blob file");
        assert!(
            !blob
                .windows(b"sealed-key-bytes".len())
                .any(|w| w == b"sealed-key-bytes"),
            "sealed blob must not contain plaintext"
        );
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn enumerate_lists_private_entries_on_simulator() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ks = hw_instance(dir.path());
        ks.put_secret("mod", "app", "k2", encode_key(b"two".to_vec()))
            .expect("seal k2");
        ks.put_secret("mod", "app", "k1", encode_key(b"one".to_vec()))
            .expect("seal k1");
        let entries = ks
            .enumerate("mod", "app", Compartment::Private)
            .expect("enumerate");
        let names: Vec<String> = entries.iter().map(|(_, name)| name.clone()).collect();
        assert_eq!(names, vec!["k1".to_string(), "k2".to_string()]);
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn public_round_trip_on_simulator() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ks = hw_instance(dir.path());
        ks.put_public(
            "mod",
            "app",
            "alice@example.com",
            encode_key(b"public-key".to_vec()),
            b"signature-bytes",
        )
        .expect("put public");
        let (handle, sig) = ks
            .get_public("mod", "app", "alice@example.com")
            .expect("get public");
        // SAFETY: `handle` was produced by `encode_key` in `get_public`.
        let bytes = unsafe { key_bytes(handle) };
        assert_eq!(bytes, b"public-key");
        assert_eq!(sig, b"signature-bytes");
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn tampered_blob_is_rejected_on_simulator() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ks = hw_instance(dir.path());
        ks.put_secret("mod", "app", "k1", encode_key(b"secret".to_vec()))
            .expect("seal secret");
        let path = dir.path().join("mod/app/private/k1");
        let mut blob = std::fs::read(&path).expect("read blob");
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        std::fs::write(&path, &blob).expect("write tampered blob");
        assert!(ks.get_secret("mod", "app", "k1").is_err());
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn sealed_blob_survives_reopen_on_simulator() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut ks = hw_instance(dir.path());
            ks.put_secret("mod", "app", "k1", encode_key(b"persisted".to_vec()))
                .expect("seal secret");
        }
        let ks = hw_instance(dir.path());
        let handle = ks
            .get_secret("mod", "app", "k1")
            .expect("unseal after reopen");
        // SAFETY: `handle` was produced by `encode_key` in `get_secret`.
        let bytes = unsafe { key_bytes(handle) };
        assert_eq!(bytes, b"persisted");
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn missing_secret_is_value_not_found() {
        if !hw_available() {
            eprintln!("skipping TPM simulator test: set CFM_TPM_TEST=1 and start swtpm to enable");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let ks = hw_instance(dir.path());
        let err = ks.get_secret("mod", "app", "absent").unwrap_err();
        assert!(matches!(err, Error::ValueNotFound));
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn invalid_path_components_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = TpmConfig::default();
        let mut ks = TpmInstance::from_config(cfg);
        ks.sealed_dir = dir.path().to_path_buf();
        let err = ks.get_secret("../escape", "app", "k1").unwrap_err();
        assert!(matches!(err, Error::InvalidPath { .. }));
    }
}
