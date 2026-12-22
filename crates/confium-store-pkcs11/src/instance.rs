//! One open PKCS#11-backed keystore connection.
//!
//! [`Pkcs11Instance`] carries the resolved [`Config`], the live
//! [`cryptoki`] client, and the open R/W [`Session`](cryptoki::session::Session)
//! established by [`crate::backend::Pkcs11Backend::open`].
//!
//! ## Status
//!
//! Implemented against the authenticated session: `sign` (remote
//! signing with a token-held private key labelled `key_id`),
//! `get_secret` (returns the PKCS#11 object handle of the private key
//! labelled `key_id` — no raw key bytes leave the token), and
//! `enumerate` (lists the token's private / public key objects with
//! their labels). `put_secret`, `put_public` and `get_public` remain
//! [`NotImplemented`](confium_store::error::Error::NotImplemented):
//! an opaque keyfmt handle has no exportable byte representation, and
//! token keys are provisioned in the token itself.

#![allow(unsafe_code)]
use std::ffi::c_void;

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};

use confium_store::backend::{Compartment, StoreInstance};
use confium_store::error::{Error, Result};

use crate::backend::not_implemented;
use crate::config::Config;
use crate::error::map_cryptoki;

/// One open PKCS#11-backed keystore connection.
///
/// Owns the `cryptoki` client and the live session. Both are
/// `Send + Sync` (the underlying PKCS#11 module was initialised with
/// `CKF_OS_LOCKING_OK`), so the trait object is sound without a manual
/// `unsafe impl`.
pub struct Pkcs11Instance {
    /// Resolved configuration parsed from `Options` at open time.
    pub config: Config,

    /// The logged-in R/W session. Operations issue `C_FindObjects`,
    /// `C_GetAttributeValue` and `C_Sign` against this handle.
    ///
    /// Declared before `client` so the session is dropped (and closed)
    /// before the client's `C_Finalize` runs — closing a session after
    /// finalization is undefined behaviour (segfault in SoftHSM2).
    #[allow(dead_code)]
    session: cryptoki::session::Session,

    /// The `cryptoki` client. Held for the lifetime of the instance so
    /// `C_Finalize` runs on drop.
    #[allow(dead_code)]
    client: cryptoki::context::Pkcs11,
}

impl Pkcs11Instance {
    /// Construct an instance from already-established primitives.
    /// Called by [`crate::backend::Pkcs11Backend::open`] after the
    /// session is open and (optionally) logged in.
    pub(crate) fn new(
        config: Config,
        client: cryptoki::context::Pkcs11,
        session: cryptoki::session::Session,
    ) -> Self {
        Self {
            config,
            session,
            client,
        }
    }
}

impl Pkcs11Instance {
    /// List PKCS#11 object handles of `class`, optionally filtered by label.
    fn find_objects(&self, class: ObjectClass, label: Option<&str>) -> Result<Vec<ObjectHandle>> {
        let mut template = vec![Attribute::Class(class)];
        if let Some(label) = label {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        map_cryptoki(self.session.find_objects(&template), "find objects")
    }

    /// Turn a PKCS#11 object handle into the opaque `*mut c_void` handle
    /// the [`StoreInstance`] contract carries.
    fn handle_to_ptr(handle: ObjectHandle) -> *mut c_void {
        handle.handle() as usize as *mut c_void
    }

    /// Read the `CKA_LABEL` attribute of an object, lossily decoded.
    fn label_of(&self, handle: ObjectHandle) -> Result<String> {
        let attrs = map_cryptoki(
            self.session.get_attributes(handle, &[AttributeType::Label]),
            "get attribute label",
        )?;
        Ok(attrs
            .into_iter()
            .find_map(|attr| match attr {
                Attribute::Label(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
                _ => None,
            })
            .unwrap_or_default())
    }

    /// Map a provider algorithm name to a PKCS#11 signing mechanism.
    fn signing_mechanism(algorithm: &str) -> Result<Mechanism<'static>> {
        Ok(match algorithm {
            "ECDSA_SHA_256" | "ECDSA-P256-SHA256" | "ES256" => Mechanism::EcdsaSha256,
            "ECDSA_SHA_384" | "ECDSA-P384-SHA384" | "ES384" => Mechanism::EcdsaSha384,
            "ECDSA_SHA_512" | "ES512" => Mechanism::EcdsaSha512,
            // `ECDSA` and `RSA_PKCS` expect a pre-hashed digest as input.
            "ECDSA" => Mechanism::Ecdsa,
            "RSA_PKCS_SHA_256" | "RS256" => Mechanism::Sha256RsaPkcs,
            "RSA_PKCS_SHA_384" | "RS384" => Mechanism::Sha384RsaPkcs,
            "RSA_PKCS_SHA_512" | "RS512" => Mechanism::Sha512RsaPkcs,
            "RSA_PKCS" => Mechanism::RsaPkcs,
            other => {
                return Err(Error::Wrapped {
                    message: format!("pkcs#11 sign: unsupported algorithm {other:?}"),
                });
            }
        })
    }
}

impl StoreInstance for Pkcs11Instance {
    fn put_secret(
        &mut self,
        _module: &str,
        _app: &str,
        _key_id: &str,
        _key: *mut c_void,
    ) -> Result<()> {
        // The key handle is an opaque keyfmt pointer with no exportable
        // byte representation, so it cannot be imported into the token.
        // Secrets are provisioned in the token directly and addressed by
        // label via `get_secret` / `sign`.
        Err(not_implemented())
    }

    fn get_secret(&self, _module: &str, _app: &str, key_id: &str) -> Result<*mut c_void> {
        // Returns the PKCS#11 object handle of the private key labelled
        // `key_id` (the hardware-backend convention: no raw key bytes
        // leave the token).
        let handle = self
            .find_objects(ObjectClass::PRIVATE_KEY, Some(key_id))?
            .into_iter()
            .next()
            .ok_or(Error::ValueNotFound)?;
        Ok(Self::handle_to_ptr(handle))
    }

    fn put_public(
        &mut self,
        _module: &str,
        _app: &str,
        _identity: &str,
        _key: *mut c_void,
        _sig: &[u8],
    ) -> Result<()> {
        Err(not_implemented())
    }

    fn get_public(
        &self,
        _module: &str,
        _app: &str,
        _identity: &str,
    ) -> Result<(*mut c_void, Vec<u8>)> {
        Err(not_implemented())
    }

    fn enumerate(
        &self,
        _module: &str,
        _app: &str,
        compartment: Compartment,
    ) -> Result<Vec<(*mut c_void, String)>> {
        let class = match compartment {
            Compartment::Private => ObjectClass::PRIVATE_KEY,
            Compartment::Public => ObjectClass::PUBLIC_KEY,
        };
        let handles = self.find_objects(class, None)?;
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            let label = self.label_of(handle)?;
            out.push((Self::handle_to_ptr(handle), label));
        }
        Ok(out)
    }

    fn sign(
        &self,
        _module: &str,
        _app: &str,
        key_id: &str,
        algorithm: &str,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        let mechanism = Self::signing_mechanism(algorithm)?;
        let key = self
            .find_objects(ObjectClass::PRIVATE_KEY, Some(key_id))?
            .into_iter()
            .next()
            .ok_or(Error::ValueNotFound)?;
        map_cryptoki(self.session.sign(&mechanism, key, message), "sign")
    }
}

// SAFETY: `cryptoki::context::Pkcs11` and `cryptoki::session::Session`
// are `Send` per upstream; `cryptoki::session::Session` is not marked
// `Sync` upstream (the crate conservatively refuses to claim it), but
// the underlying PKCS#11 module initialised with `CKF_OS_LOCKING_OK`
// is thread-safe per the PKCS#11 v2.40 specification, and the
// `StoreInstance` trait only ever hands out `&self` for read-side
// operations (`get_*`, `enumerate`) — the cryptoki `Session` read
// methods take `&self` and internally serialise through the module's
// own locking. `Config` is plain owned data. The manual `Sync` impl
// therefore preserves soundness for the trait object.
unsafe impl Sync for Pkcs11Instance {}
