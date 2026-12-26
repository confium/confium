//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::store_pkcs11` (feature `store-pkcs11`); this crate's API is not a
//! stable surface.
//!
#![allow(rustdoc::broken_intra_doc_links)]
#![allow(rustdoc::bare_urls)]
#![allow(rustdoc::redundant_explicit_links)]
#![allow(rustdoc::private_intra_doc_links)]
#![allow(rustdoc::invalid_html_tags)]

//! Confium Store PKCS#11 backend.
//!
//! Wraps the [PKCS#11] standard via the [`cryptoki`] Rust crate
//! (Apache-2.0), giving Confium a hardware-backed `StoreBackend` for
//! HSMs (YubiHSM, Thales, Utimaco), smartcards, and software tokens
//! such as [SoftHSM2].
//!
//! The backend implements [`confium_store::backend::StoreBackend`] and
//! registers itself at link time under the wire name `"pkcs11"`. It is
//! a drop-in replacement for the filesystem and memory backends that
//! ship in `confium-store` — same Rust API, different storage.
//!
//! # Configuration
//!
//! Open-time options (passed via
//! [`confium_store::backend::Options`]):
//!
//! | key              | meaning                                            |
//! |------------------|----------------------------------------------------|
//! | `pkcs11_module`  | filesystem path to the PKCS#11 `.so` / `.dylib`    |
//! | `slot_id`        | HSM slot, as a decimal `u64`                       |
//! | `pin`            | user PIN (prompted at runtime if absent)           |
//! | `token_label`    | token label for slot discovery (optional)          |
//!
//! # Status
//!
//! The factory loads and initializes the PKCS#11 module, resolves the
//! configured slot, and opens a logged-in R/W session. Against that
//! session: `sign` signs with the token-held private key labelled
//! `key_id`; `get_secret` returns the private key's PKCS#11 object
//! handle (an opaque `*mut c_void` — no raw key bytes leave the token);
//! `enumerate` lists the token's private / public key objects with
//! their labels. `put_secret`, `put_public` and `get_public` return
//! [`confium_store::error::Error::NotImplemented`]: an opaque keyfmt
//! handle has no exportable byte representation, and token keys are
//! provisioned in the token itself. See
//! `TODO.roadmap/18-hardware-keystore-backends.md`.
//!
//! # Tests
//!
//! Integration tests exercise a real HSM via SoftHSM2; they are skipped
//! automatically when the `TEST_PKCS11_MODULE` environment variable is
//! unset (so CI environments without an HSM do not spuriously fail).
//!
//! [PKCS#11]: https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html
//! [SoftHSM2]: https://www.opendnssec.org/softhsm/

#![deny(unsafe_code)]
pub mod backend;
pub mod config;
pub mod error;
pub mod instance;

pub use backend::Pkcs11Backend;
pub use config::{Config, OPT_PIN, OPT_PKCS11_MODULE, OPT_SLOT_ID, OPT_TOKEN_LABEL};
pub use instance::Pkcs11Instance;
