//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::pki_tc` (feature `pki`); this crate's API is not a
//! stable surface.
//!
//! Threshold PKI integration: CT log submission, OCSP responder, ACME,
//! attribute-based encryption, multi-tenancy.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abe_and_multitenancy;
pub mod ct_log;
pub mod ibe_ocsp_acme;
