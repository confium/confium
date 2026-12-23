//! PKCS#11 backend for [`confium-store`].
//!
//! Implements [`StoreBackend`](confium_store::backend::StoreBackend) on top
//! of the [`cryptoki`] crate (Apache-2.0), giving Confium a
//! hardware-backed keystore for HSMs (YubiHSM, Thales, Utimaco),
//! smartcards, and software tokens such as [SoftHSM2].
//!
//! The factory loads and initialises the PKCS#11 module, resolves the
//! configured slot, and opens a logged-in R/W session. Against that
//! session the backend implements `sign` (signs with the token-held
//! private key whose `CKA_LABEL` is `key_id`), `get_secret` (returns
//! that key's PKCS#11 object handle as an opaque `*mut c_void`), and
//! `enumerate` (lists the token's key objects with their labels).
//! `put_secret`, `put_public` and `get_public` return
//! [`NotImplemented`](confium_store::error::Error::NotImplemented): an
//! opaque keyfmt handle has no exportable byte representation, and
//! token keys are provisioned in the token itself. See
//! `TODO.roadmap/18-hardware-keystore-backends.md`.
//!
//! ## Wire name
//!
//! The backend advertises itself as `"pkcs11"` so the FFI create path
//! can look it up via [`confium_store::backend::find`].
//!
//! ## Key-handle semantics
//!
//! Like the other hardware backends, the PKCS#11 store does not return
//! raw key bytes from `get_secret`; it returns the PKCS#11 object
//! handle (an opaque `*mut c_void`). `StoreInstance::sign` is the
//! sign-with-handle contract: it signs with the token-resident private
//! key labelled `key_id` without the key material leaving the HSM.
//!
//! [SoftHSM2]: https://www.opendnssec.org/softhsm/

use std::sync::{Mutex, OnceLock};

use confium_store::backend::{Options, StoreBackend, StoreInstance};
use confium_store::error::{Error, NotImplementedSnafu, Result};
use confium_store::register_backend;

use crate::config::Config;
use crate::error::{IntoStoreError, map_cryptoki};
use crate::instance::Pkcs11Instance;

/// Message carried by the `NotImplemented` operations. Centralised so
/// the wire message is consistent across every stub and the tests can
/// match on the string.
const SKELETON_NOT_IMPLEMENTED: &str = "pkcs#11 backend: storing opaque keyfmt handles in the token is not supported; \n         provision keys in the token and use sign()/get_secret()";

/// Factory for the PKCS#11 backend. Stateless — all per-keystore state
/// lives in [`Pkcs11Instance`].
///
/// Construct directly (`Pkcs11Backend`) or look up via the link-time
/// registry under the wire name `"pkcs11"`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Pkcs11Backend;

impl StoreBackend for Pkcs11Backend {
    fn name(&self) -> &'static str {
        "pkcs11"
    }

    fn open(&self, opts: &Options) -> Result<Box<dyn StoreInstance>> {
        // Parse options eagerly so configuration errors surface at open
        // time rather than on the first storage call.
        let config = Config::from_options(opts)?;

        // Load and initialise the PKCS#11 module. `OS_LOCKING_OK` tells
        // the module it may use the platform's native threading
        // primitives, which is what makes the resulting client
        // `Send + Sync`.
        let client = load_and_init(&config.pkcs11_module)?;

        // Resolve the slot. If a token label is supplied, we assert it
        // matches the slot we resolved by id — defensive, so a
        // misconfiguration surfaces at open time rather than silently
        // addressing the wrong token.
        let slot = resolve_slot(&client, &config)?;

        // Open a read/write session so both put and get paths work
        // against the same handle.
        let session = map_cryptoki(client.open_rw_session(slot), "open session")?;

        // Log in as the normal user if a PIN was supplied. If absent,
        // leave the session unauthenticated — operations that require
        // `CKU_USER` will surface a `Wrapped` cryptoki error at call
        // time, which is the right behaviour for an operator-prompted
        // flow.
        if let Some(pin) = config.pin.as_deref() {
            let auth = cryptoki::types::AuthPin::new(pin.to_string().into_boxed_str());
            match session.login(cryptoki::session::UserType::User, Some(&auth)) {
                Ok(()) => {}
                // The PKCS#11 login state is per token, not per session:
                // another open session in this process may already be
                // logged in as the user.
                Err(cryptoki::error::Error::Pkcs11(
                    cryptoki::error::RvError::UserAlreadyLoggedIn,
                    _,
                )) => {}
                Err(e) => return Err(e.into_store_error("login")),
            }
        }

        Ok(Box::new(Pkcs11Instance::new(config, client, session)))
    }
}

register_backend!(Pkcs11Backend);

/// Process-wide list of loaded PKCS#11 modules, kept alive so the
/// shared library is never unloaded while threads that used it exist.
static LOADED_MODULES: OnceLock<Mutex<Vec<cryptoki::context::Pkcs11>>> = OnceLock::new();

/// Load and initialise a PKCS#11 module, serialised process-wide.
///
/// The initialisation state is process-global (a second `C_Initialize`
/// returns `CKR_CRYPTOKI_ALREADY_INITIALIZED`, which is accepted), and
/// concurrent load/init calls from several threads race inside the
/// PKCS#11 shared library (observed as a segfault with SoftHSM2). The
/// context is kept alive for the rest of the process: dropping the last
/// `Pkcs11` unloads the shared library (`dlclose`), which crashes when
/// a worker thread later exits and the module's thread-local
/// destructors run against unmapped code.
fn load_and_init(module_path: &str) -> Result<cryptoki::context::Pkcs11> {
    let mut loaded = LOADED_MODULES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let client = cryptoki::context::Pkcs11::new(module_path)
        .map_err(|e| e.into_store_error("load pkcs11 module"))?;
    match client.initialize(cryptoki::context::CInitializeArgs::new(
        cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
    )) {
        Ok(()) => {}
        Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(e) => return Err(e.into_store_error("initialize")),
    }
    loaded.push(client.clone());
    Ok(client)
}

/// Resolve the configured slot. Uses the explicit `slot_id`; if a
/// `token_label` is also present, asserts that the slot's token label
/// matches (defensive — surfaces a misconfiguration at open time
/// instead of silently addressing the wrong token).
fn resolve_slot(
    client: &cryptoki::context::Pkcs11,
    config: &Config,
) -> Result<cryptoki::slot::Slot> {
    let slots = map_cryptoki(client.get_slots_with_token(), "get slots")?;
    let by_id = *slots
        .iter()
        .find(|s| s.id() == config.slot_id)
        .ok_or_else(|| Error::Wrapped {
            message: format!(
                "pkcs#11: no token-present slot with id {} (have: {:?})",
                config.slot_id,
                slots.iter().map(|s| s.id()).collect::<Vec<_>>()
            ),
        })?;

    if let Some(label) = config.token_label.as_deref() {
        let info = map_cryptoki(client.get_token_info(by_id), "get token info")?;
        // PKCS#11 pads the label to 32 bytes with trailing spaces; trim
        // before comparing.
        let actual = info.label().trim_end();
        if actual != label {
            return Err(Error::Wrapped {
                message: format!(
                    "pkcs#11: slot {} token label mismatch: expected {:?}, got {:?}",
                    config.slot_id, label, actual
                ),
            });
        }
    }

    Ok(by_id)
}

/// Helper used by the instance stubs. Kept here (rather than on
/// `Pkcs11Instance`) so the message source is co-located with the
/// backend's other skeleton plumbing.
pub(crate) fn not_implemented() -> Error {
    NotImplementedSnafu {
        what: SKELETON_NOT_IMPLEMENTED,
    }
    .build()
}

// SAFETY notes for the trait object: `cryptoki::context::Pkcs11` and
// `cryptoki::session::Session` are `Send + Sync` per upstream docs
// (the underlying `C_Initialize(CKF_OS_LOCKING_OK)` call makes the
// module thread-safe). `Config` is plain owned data. We therefore do
// not need a manual `unsafe impl Send/Sync`.

#[cfg(test)]
mod tests {
    use super::*;
    use confium_store::backend::Compartment;
    use std::collections::HashMap;
    use std::ffi::c_void;

    /// Sentinel non-null pointer; the backend treats `*mut c_void` as
    /// opaque in this skeleton so identity does not matter.
    fn sentinel(n: usize) -> *mut c_void {
        n as *mut c_void
    }

    #[test]
    fn backend_advertises_pkcs11_wire_name() {
        assert_eq!(Pkcs11Backend.name(), "pkcs11");
    }

    #[test]
    fn backend_is_registered() {
        // The link-time registry must surface the pkcs11 backend by its
        // wire name so the FFI create path can find it.
        let backend = confium_store::backend::find("pkcs11").expect("pkcs11 backend registered");
        assert_eq!(backend.name(), "pkcs11");
    }

    #[test]
    fn open_rejects_missing_module_option() {
        let opts: Options = HashMap::new();
        let err = match Pkcs11Backend.open(&opts) {
            Err(e) => e,
            Ok(_) => panic!("expected config error, got Ok"),
        };
        // Config parse failure surfaces as Wrapped.
        assert!(matches!(err, Error::Wrapped { .. }));
        assert!(format!("{err}").contains("pkcs11_module"));
    }

    #[test]
    fn open_rejects_missing_slot_option() {
        let mut opts: Options = HashMap::new();
        opts.insert("pkcs11_module".into(), "/nonexistent/libpkcs11.so".into());
        let err = match Pkcs11Backend.open(&opts) {
            Err(e) => e,
            Ok(_) => panic!("expected config error, got Ok"),
        };
        assert!(format!("{err}").contains("slot_id"));
    }

    #[test]
    fn not_implemented_carries_skeleton_message() {
        let err = not_implemented();
        assert!(matches!(err, Error::NotImplemented { .. }));
        assert!(format!("{err}").contains("pkcs#11 backend"));
    }

    // -----------------------------------------------------------------
    // Integration tests against SoftHSM2.
    //
    // These tests exercise the wired-up session plumbing (module load,
    // initialize, slot resolve, open R/W session, login) against a real
    // (software) token. They are skipped unless the `TEST_PKCS11_MODULE`
    // environment variable points at a usable PKCS#11 shared object.
    // The storage-operation stubs still return `NotImplemented`, so
    // these tests assert the open path succeeds rather than exercising
    // real object storage.
    //
    // Setup (macOS, with SoftHSM2 from Homebrew):
    //
    //   brew install softhsm
    //   softhsm2-util --init-token --slot 0 --label confium \
    //     --so-pin 1234 --pin 1234
    //
    //   TEST_PKCS11_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so \
    //   TEST_PKCS11_SLOT=0 TEST_PKCS11_PIN=1234 \
    //     cargo test -p confium-store-pkcs11
    //
    // On CI (Linux) the workflow provisions SoftHSM2 and exports the
    // variables automatically. See
    // `TODO.roadmap/18-hardware-keystore-backends.md` for the full plan.
    fn integration_opts() -> Option<Options> {
        let module = std::env::var_os("TEST_PKCS11_MODULE")?;
        let slot = std::env::var_os("TEST_PKCS11_SLOT")?;
        let pin = std::env::var_os("TEST_PKCS11_PIN")?;
        let mut opts: Options = HashMap::new();
        opts.insert("pkcs11_module".into(), module.into_string().ok()?);
        opts.insert("slot_id".into(), slot.into_string().ok()?);
        opts.insert("pin".into(), pin.into_string().ok()?);
        if let Some(label) = std::env::var_os("TEST_PKCS11_LABEL") {
            opts.insert("token_label".into(), label.into_string().ok()?);
        }
        Some(opts)
    }

    #[test]
    fn open_against_softhsm2_opens_session() {
        let opts = match integration_opts() {
            Some(o) => o,
            None => {
                eprintln!(
                    "skipping SoftHSM2 test: set TEST_PKCS11_MODULE, TEST_PKCS11_SLOT, \
                     TEST_PKCS11_PIN to enable"
                );
                return;
            }
        };
        let _store = Pkcs11Backend.open(&opts).expect("open against SoftHSM2");
    }

    #[test]
    fn put_secret_against_softhsm2_is_not_implemented_in_skeleton() {
        let opts = match integration_opts() {
            Some(o) => o,
            None => {
                eprintln!(
                    "skipping SoftHSM2 test: set TEST_PKCS11_MODULE, TEST_PKCS11_SLOT, \
                     TEST_PKCS11_PIN to enable"
                );
                return;
            }
        };
        let mut store = Pkcs11Backend.open(&opts).expect("open against SoftHSM2");
        let result = store.put_secret("mod", "app", "k1", sentinel(0x1000));
        let err = match result {
            Err(e) => e,
            Ok(()) => panic!("expected NotImplemented, got Ok"),
        };
        assert!(matches!(err, Error::NotImplemented { .. }));
    }

    #[test]
    fn enumerate_against_softhsm2_returns_object_list() {
        let opts = match integration_opts() {
            Some(o) => o,
            None => {
                eprintln!(
                    "skipping SoftHSM2 test: set TEST_PKCS11_MODULE, TEST_PKCS11_SLOT, \
                     TEST_PKCS11_PIN to enable"
                );
                return;
            }
        };
        let store = Pkcs11Backend.open(&opts).expect("open against SoftHSM2");
        // Enumerating a compartment is now a plain PKCS#11 object search;
        // an empty result is fine, the call itself must succeed.
        store
            .enumerate("mod", "app", Compartment::Private)
            .expect("enumerate private compartment");
    }

    /// Provision a fresh EC P-256 key pair with `label` on the token using
    /// a separate cryptoki context. Returns nothing — the objects are
    /// token-persistent and destroyed by the test after use.
    fn provision_ec_key(
        label: &str,
    ) -> (
        cryptoki::context::Pkcs11,
        cryptoki::session::Session,
        cryptoki::object::ObjectHandle,
        cryptoki::object::ObjectHandle,
    ) {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::object::Attribute;

        let opts = integration_opts().expect("softHSM opts");
        let module = opts.get("pkcs11_module").expect("pkcs11_module");
        let slot_id: u64 = opts
            .get("slot_id")
            .expect("slot_id")
            .parse()
            .expect("u64 slot");
        let pin = opts.get("pin").expect("pin");

        let client = super::load_and_init(module).expect("load module");
        let slots = client.get_slots_with_token().expect("slots");
        let slot = *slots.iter().find(|s| s.id() == slot_id).expect("slot");
        let session = client.open_rw_session(slot).expect("rw session");
        let auth = cryptoki::types::AuthPin::new(pin.clone().into_boxed_str());
        match session.login(cryptoki::session::UserType::User, Some(&auth)) {
            Ok(()) => {}
            Err(cryptoki::error::Error::Pkcs11(
                cryptoki::error::RvError::UserAlreadyLoggedIn,
                _,
            )) => {}
            Err(e) => panic!("login: {e}"),
        }
        // DER encoding of the P-256 curve OID (1.2.840.10045.3.1.7).
        let p256_params = vec![0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        let pub_template = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::EcParams(p256_params),
            Attribute::Verify(true),
            Attribute::Label(format!("{label}-pub").into_bytes()),
        ];
        let priv_template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sign(true),
            Attribute::Sensitive(true),
            Attribute::Label(label.as_bytes().to_vec()),
        ];
        let (pub_handle, priv_handle) = session
            .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
            .expect("generate key pair");
        (client, session, pub_handle, priv_handle)
    }

    #[test]
    fn sign_get_secret_and_enumerate_against_softhsm2() {
        if integration_opts().is_none() {
            eprintln!(
                "skipping SoftHSM2 test: set TEST_PKCS11_MODULE, TEST_PKCS11_SLOT, \
                 TEST_PKCS11_PIN to enable"
            );
            return;
        }
        let label = format!("confium-test-{}", std::process::id());
        let (client, session, pub_handle, priv_handle) = provision_ec_key(&label);

        let store = Pkcs11Backend
            .open(&integration_opts().expect("opts"))
            .expect("open");
        let sig = store
            .sign("mod", "app", &label, "ECDSA_SHA_256", b"hello softHSM")
            .expect("sign");
        assert!(!sig.is_empty(), "signature must not be empty");

        let handle = store
            .get_secret("mod", "app", &label)
            .expect("get_secret returns the object handle");
        assert!(!handle.is_null());

        let entries = store
            .enumerate("mod", "app", Compartment::Private)
            .expect("enumerate");
        assert!(
            entries.iter().any(|(_, name)| name == &label),
            "private-key label {label} must appear in enumerate"
        );

        // Clean up the token objects before dropping the helper session.
        session.destroy_object(priv_handle).expect("destroy priv");
        session.destroy_object(pub_handle).expect("destroy pub");
        drop(session);
        drop(client);
    }
}
