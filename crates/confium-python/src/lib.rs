//! Confium Python bindings — entry point.
//!
//! Exposes:
//!
//! - `confium.version()`, `confium.core_version()` — version info
//! - `confium.composite.CompositeSignature` — composite signature verify
//! - `confium.transparency.MerkleTree` — RFC 6962 transparency log
//!
//! Built-in verifiers cover Ed25519 and ECDSA-P256. ML-DSA / SLH-DSA
//! will land alongside the upstream Rust verifiers.
//!
//! With the `threshold-pqc` feature (default OFF), an additional
//! `confium.tc_pqc` submodule exposes threshold ML-DSA (FIPS 204)
//! dealer keygen + T-of-N signing + standard verification and threshold
//! ML-KEM (FIPS 203) decapsulation.

// PyO3 0.22's `#[pymethods]` and `#[pymodule]` macros emit unsafe-op-
// in-unsafe-fn under edition 2024. The macro output is correct; the
// warnings are upstream noise pending a PyO3 0.23+ bump.
#![allow(unsafe_op_in_unsafe_fn)]
// Idiomatic PyO3 wrapper pattern: `.map_err(|e| PyValueError::new_err(...))?`
// in a function returning `PyResult<T>` does PyErr -> PyErr via `From`,
// which clippy::useless_conversion flags. The `?` is correct (it short-
// circuits on Err and unwraps on Ok) and the alternative (`.map(...)?`
// chains) is less readable. Allow the lint at the crate level.
#![allow(clippy::useless_conversion)]

use pyo3::prelude::*;

pub mod attributes;
pub mod composite;
pub mod deployment;
pub mod ers;
pub mod ots;
pub mod pki;
pub mod signatif;
pub mod tc;
#[cfg(feature = "threshold-pqc")]
pub mod tc_pqc;
pub mod transparency;
pub mod version;
pub mod xmldsig;

/// Register the Python module.
#[pymodule]
fn confium(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;

    m.add_function(wrap_pyfunction!(version::version, m)?)?;
    m.add_function(wrap_pyfunction!(version::core_version, m)?)?;

    attributes::register_module(py, m)?;
    composite::register_module(py, m)?;
    deployment::register_module(py, m)?;
    ers::register_module(py, m)?;
    ots::register_module(py, m)?;
    pki::register_module(py, m)?;
    signatif::register_module(py, m)?;
    tc::register_module(py, m)?;
    #[cfg(feature = "threshold-pqc")]
    tc_pqc::register_module(py, m)?;
    transparency::register_module(py, m)?;
    xmldsig::register_module(py, m)?;

    Ok(())
}
