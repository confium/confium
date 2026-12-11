//! Threshold-PQC bindings — ML-DSA (FIPS 204) threshold signing and
//! ML-KEM (FIPS 203) threshold decapsulation.
//!
//! Gated behind the crate's `threshold-pqc` Cargo feature (default
//! OFF). Exposes two classes on the `confium.tc_pqc` submodule:
//!
//! - `confium.tc_pqc.MlDsa` — dealer keygen + T-of-N threshold signing
//!   producing **standard** FIPS 204 signatures, plus standard
//!   verification (empty-context `ML-DSA.Verify`).
//! - `confium.tc_pqc.MlKem` — standard keygen/encapsulation and
//!   T-of-N threshold decapsulation.
//!
//! Parameter sets are named by their FIPS strings (`"ML-DSA-65"`,
//! `"ML-KEM-768"`; case-insensitive, bare strength accepted). Both
//! classes wrap the in-process drivers of `confium-tc-ml-dsa` /
//! `confium-tc-ml-kem`, mirroring `src/tc.rs`'s CMP20/GG18 surface so
//! the `confium.errors` translator classifies threshold failures
//! identically.

use pyo3::Bound;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use confium_tc_ml_dsa::inprocess as mldsa_inprocess;
use confium_tc_ml_dsa::scheme::SchemeSet;
use confium_tc_ml_kem::inprocess as mlkem_inprocess;
use confium_tc_ml_kem::params::ParameterSet;
use ml_dsa::signature::Keypair as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey};
use zeroize::Zeroize;

use crate::tc::{bytes_arg_to_vec, threshold_err};

// ===== ML-DSA =====

/// Which FIPS 204 parameter set a call targets. Parsed from the
/// user-facing name and dispatched to the statically-typed helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MlDsaKind {
    Dsa44,
    Dsa65,
    Dsa87,
}

/// Parse a parameter-set name (`"ML-DSA-44"`, case-insensitive, bare
/// strength accepted) into the dispatch tag.
fn parse_mldsa_kind(params: &str) -> PyResult<MlDsaKind> {
    match params.trim().to_ascii_uppercase().as_str() {
        "ML-DSA-44" | "44" => Ok(MlDsaKind::Dsa44),
        "ML-DSA-65" | "65" => Ok(MlDsaKind::Dsa65),
        "ML-DSA-87" | "87" => Ok(MlDsaKind::Dsa87),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown ML-DSA parameter set {other:?}: expected ML-DSA-44, ML-DSA-65, or ML-DSA-87"
        ))),
    }
}

/// Generate a fresh expanded ML-DSA key for `P`. Returns
/// `(expanded_key_bytes, public_key_bytes)` — the expanded key uses the
/// `ExpandedSigningKey::to_expanded()` layout the dealer consumes.
fn mldsa_generate_key<P: MlDsaParams>() -> PyResult<(Vec<u8>, Vec<u8>)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("randomness: {e}")))?;
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&seed.into());
    seed.zeroize();
    // `to_expanded` is the only byte-serialization path for the
    // expanded key in ml-dsa 0.1 and is marked deprecated in favor of
    // the seed form; the dealer consumes exactly these bytes.
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let public_key = ssk.verifying_key().encode().to_vec();
    Ok((expanded, public_key))
}

/// Dealer-split an expanded key: wrap [`mldsa_inprocess::dealer_keygen`]
/// and shape the output as a Python dict.
fn mldsa_dealer_keygen<'py, P: MlDsaParams>(
    py: Python<'py>,
    expanded_key: &[u8],
    threshold: u32,
    party_count: u32,
) -> PyResult<Bound<'py, PyDict>> {
    let out =
        mldsa_inprocess::dealer_keygen::<P>(expanded_key, threshold, party_count).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("MlDsa.dealer_keygen: {e}"))
        })?;
    let shares = PyList::empty(py);
    for s in &out.shares {
        shares.append(PyBytes::new(py, s))?;
    }
    let commitments = PyList::empty(py);
    for c in &out.commitments {
        commitments.append(PyBytes::new(py, c.as_slice()))?;
    }
    let d = PyDict::new(py);
    d.set_item("shares", shares)?;
    d.set_item("public_key", PyBytes::new(py, &out.public_key))?;
    d.set_item("commitments", commitments)?;
    d.set_item(
        "commitment_digest",
        PyBytes::new(py, out.commitment_digest.as_slice()),
    )?;
    Ok(d)
}

/// Threshold-sign via the in-process driver. Returns the standard
/// FIPS 204 signature bytes.
fn mldsa_threshold_sign<P: SchemeSet>(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    message: &[u8],
) -> PyResult<Vec<u8>> {
    mldsa_inprocess::threshold_sign::<P>(share_blobs, threshold, message).map_err(|e| {
        threshold_err(
            "MlDsa.threshold_sign",
            &e.to_string(),
            share_blobs.len(),
            threshold as usize,
        )
    })
}

/// Standard empty-context FIPS 204 verification.
fn mldsa_verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> PyResult<bool> {
    let pk_enc: EncodedVerifyingKey<P> = public_key.try_into().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "public_key has the wrong length for this parameter set (got {})",
            public_key.len()
        ))
    })?;
    let vk = VerifyingKey::<P>::decode(&pk_enc);
    // Malformed signature length is a REJECTION (the verify contract
    // returns False for bad signatures), not a caller error.
    let Ok(sig_enc): Result<EncodedSignature<P>, _> = signature.try_into() else {
        return Ok(false);
    };
    // Undecodable signature bytes are a REJECTION per the verify
    // contract (same as a wrong-length signature).
    let Some(sig) = Signature::<P>::decode(&sig_enc) else {
        return Ok(false);
    };
    Ok(vk.verify_with_context(message, &[], &sig))
}

/// Threshold ML-DSA (FIPS 204): dealer keygen, T-of-N signing, and
/// standard verification.
///
/// ```python
/// kg  = confium.tc_pqc.MlDsa.generate_key("ML-DSA-65")
/// out = confium.tc_pqc.MlDsa.dealer_keygen(kg["expanded_key"], 3, 5, "ML-DSA-65")
/// sig = confium.tc_pqc.MlDsa.threshold_sign(out["shares"][:3], 3, b"msg", "ML-DSA-65")
/// assert confium.tc_pqc.MlDsa.verify(out["public_key"], b"msg", sig, "ML-DSA-65")
/// ```
#[pyclass(name = "MlDsa")]
pub struct PyMlDsa;

#[pymethods]
impl PyMlDsa {
    /// Generate a fresh ML-DSA keypair. Returns
    /// `{"expanded_key": bytes, "public_key": bytes}`. The expanded key
    /// is sensitive; pass it to `dealer_keygen` and discard it.
    #[staticmethod]
    fn generate_key<'py>(py: Python<'py>, params: &str) -> PyResult<Bound<'py, PyDict>> {
        let (expanded, public_key) = match parse_mldsa_kind(params)? {
            MlDsaKind::Dsa44 => mldsa_generate_key::<ml_dsa::MlDsa44>()?,
            MlDsaKind::Dsa65 => mldsa_generate_key::<ml_dsa::MlDsa65>()?,
            MlDsaKind::Dsa87 => mldsa_generate_key::<ml_dsa::MlDsa87>()?,
        };
        let d = PyDict::new(py);
        d.set_item("expanded_key", PyBytes::new(py, &expanded))?;
        d.set_item("public_key", PyBytes::new(py, &public_key))?;
        Ok(d)
    }

    /// Dealer-split an expanded signing key for `party_count` parties
    /// at `threshold`. Returns
    /// `{"shares": [bytes], "public_key": bytes, "commitments": [bytes],
    /// "commitment_digest": bytes}`. Share blobs plug into
    /// `threshold_sign` unchanged.
    #[staticmethod]
    #[pyo3(signature = (expanded_key, threshold, party_count, params))]
    fn dealer_keygen<'py>(
        py: Python<'py>,
        expanded_key: &Bound<'py, PyAny>,
        threshold: u32,
        party_count: u32,
        params: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let expanded = bytes_arg_to_vec(expanded_key)?;
        match parse_mldsa_kind(params)? {
            MlDsaKind::Dsa44 => {
                mldsa_dealer_keygen::<ml_dsa::MlDsa44>(py, &expanded, threshold, party_count)
            }
            MlDsaKind::Dsa65 => {
                mldsa_dealer_keygen::<ml_dsa::MlDsa65>(py, &expanded, threshold, party_count)
            }
            MlDsaKind::Dsa87 => {
                mldsa_dealer_keygen::<ml_dsa::MlDsa87>(py, &expanded, threshold, party_count)
            }
        }
    }

    /// Threshold-sign `message` with `shares` (T of N share blobs).
    /// Returns the standard FIPS 204 signature, which `verify` (and any
    /// unmodified ML-DSA verifier, empty context) accepts.
    #[staticmethod]
    #[pyo3(signature = (shares, threshold, message, params))]
    fn threshold_sign<'py>(
        py: Python<'py>,
        shares: &Bound<'_, PyList>,
        threshold: u32,
        message: &Bound<'py, PyAny>,
        params: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut share_blobs: Vec<Vec<u8>> = Vec::with_capacity(shares.len());
        for item in shares.iter() {
            share_blobs.push(bytes_arg_to_vec(&item)?);
        }
        let msg = bytes_arg_to_vec(message)?;
        let sig = match parse_mldsa_kind(params)? {
            MlDsaKind::Dsa44 => {
                mldsa_threshold_sign::<ml_dsa::MlDsa44>(&share_blobs, threshold, &msg)?
            }
            MlDsaKind::Dsa65 => {
                mldsa_threshold_sign::<ml_dsa::MlDsa65>(&share_blobs, threshold, &msg)?
            }
            MlDsaKind::Dsa87 => {
                mldsa_threshold_sign::<ml_dsa::MlDsa87>(&share_blobs, threshold, &msg)?
            }
        };
        Ok(PyBytes::new(py, &sig))
    }

    /// Verify a standard ML-DSA signature (empty context) against
    /// `public_key`. Returns `False` — not an error — on a bad signature.
    #[staticmethod]
    #[pyo3(signature = (public_key, message, signature, params))]
    fn verify<'py>(
        py: Python<'py>,
        public_key: &Bound<'py, PyAny>,
        message: &Bound<'py, PyAny>,
        signature: &Bound<'py, PyAny>,
        params: &str,
    ) -> PyResult<bool> {
        let _ = py; // symmetric signature with the other methods
        let pk = bytes_arg_to_vec(public_key)?;
        let msg = bytes_arg_to_vec(message)?;
        let sig = bytes_arg_to_vec(signature)?;
        match parse_mldsa_kind(params)? {
            MlDsaKind::Dsa44 => mldsa_verify::<ml_dsa::MlDsa44>(&pk, &msg, &sig),
            MlDsaKind::Dsa65 => mldsa_verify::<ml_dsa::MlDsa65>(&pk, &msg, &sig),
            MlDsaKind::Dsa87 => mldsa_verify::<ml_dsa::MlDsa87>(&pk, &msg, &sig),
        }
    }
}

// ===== ML-KEM =====

/// Parse a parameter-set name (`"ML-KEM-768"`, case-insensitive, bare
/// strength accepted) into the FIPS 203 enum.
fn parse_mlkem_params(params: &str) -> PyResult<ParameterSet> {
    match params.trim().to_ascii_uppercase().as_str() {
        "ML-KEM-512" | "512" => Ok(ParameterSet::MlKem512),
        "ML-KEM-768" | "768" => Ok(ParameterSet::MlKem768),
        "ML-KEM-1024" | "1024" => Ok(ParameterSet::MlKem1024),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown ML-KEM parameter set {other:?}: expected ML-KEM-512, ML-KEM-768, or ML-KEM-1024"
        ))),
    }
}

/// Threshold ML-KEM (FIPS 203): standard keygen/encapsulation and
/// T-of-N threshold decapsulation.
///
/// ```python
/// kp  = confium.tc_pqc.MlKem.keygen("ML-KEM-768")
/// out = confium.tc_pqc.MlKem.dealer_keygen(kp["decapsulation_seed"], 3, 5, "ML-KEM-768")
/// enc = confium.tc_pqc.MlKem.encapsulate(out["encapsulation_key"], "ML-KEM-768")
/// ss  = confium.tc_pqc.MlKem.threshold_decapsulate(out["shares"][:3], 3, enc["ciphertext"])
/// assert ss == enc["shared_secret"]
/// ```
#[pyclass(name = "MlKem")]
pub struct PyMlKem;

#[pymethods]
impl PyMlKem {
    /// Generate a fresh ML-KEM keypair. Returns
    /// `{"encapsulation_key": bytes, "decapsulation_seed": bytes}`. The
    /// seed is sensitive; pass it to `dealer_keygen` and discard it.
    #[staticmethod]
    fn keygen<'py>(py: Python<'py>, params: &str) -> PyResult<Bound<'py, PyDict>> {
        let set = parse_mlkem_params(params)?;
        let kp = mlkem_inprocess::keygen(set)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("MlKem.keygen: {e}")))?;
        let d = PyDict::new(py);
        d.set_item("encapsulation_key", PyBytes::new(py, &kp.encapsulation_key))?;
        d.set_item(
            "decapsulation_seed",
            PyBytes::new(py, &kp.decapsulation_seed),
        )?;
        Ok(d)
    }

    /// Dealer-split a decapsulation seed for `party_count` parties at
    /// `threshold`. Returns
    /// `{"encapsulation_key": bytes, "shares": [bytes],
    /// "commitments": [bytes], "commitment_digest": bytes}`.
    #[staticmethod]
    #[pyo3(signature = (decapsulation_seed, threshold, party_count, params))]
    fn dealer_keygen<'py>(
        py: Python<'py>,
        decapsulation_seed: &Bound<'py, PyAny>,
        threshold: u32,
        party_count: u32,
        params: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let seed = bytes_arg_to_vec(decapsulation_seed)?;
        let set = parse_mlkem_params(params)?;
        let out =
            mlkem_inprocess::dealer_keygen(&seed, set, threshold, party_count).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("MlKem.dealer_keygen: {e}"))
            })?;
        let shares = PyList::empty(py);
        for s in &out.shares {
            shares.append(PyBytes::new(py, s))?;
        }
        let commitments = PyList::empty(py);
        for c in &out.commitments {
            commitments.append(PyBytes::new(py, c.as_slice()))?;
        }
        let d = PyDict::new(py);
        d.set_item(
            "encapsulation_key",
            PyBytes::new(py, &out.encapsulation_key),
        )?;
        d.set_item("shares", shares)?;
        d.set_item("commitments", commitments)?;
        d.set_item(
            "commitment_digest",
            PyBytes::new(py, out.commitment_digest.as_slice()),
        )?;
        Ok(d)
    }

    /// Encapsulate a fresh shared secret to an encapsulation key.
    /// Returns `{"ciphertext": bytes, "shared_secret": bytes}` — the
    /// ciphertext travels to the threshold holders, the shared secret
    /// stays with the encryptor (authenticate it with an AEAD).
    #[staticmethod]
    fn encapsulate<'py>(
        py: Python<'py>,
        encapsulation_key: &Bound<'py, PyAny>,
        params: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let ek = bytes_arg_to_vec(encapsulation_key)?;
        let set = parse_mlkem_params(params)?;
        let (ct, ss) = mlkem_inprocess::encapsulate(set, &ek).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("MlKem.encapsulate: {e}"))
        })?;
        let d = PyDict::new(py);
        d.set_item("ciphertext", PyBytes::new(py, &ct))?;
        d.set_item("shared_secret", PyBytes::new(py, &ss))?;
        Ok(d)
    }

    /// Threshold-decapsulate `ciphertext` with `shares` (T of N share
    /// blobs). Returns the 32-byte shared secret. The parameter set is
    /// derived from the share blobs themselves. A corrupted ciphertext
    /// is *not* an error (FIPS 203 implicit rejection): the result is a
    /// pseudorandom value that will fail AEAD authentication.
    #[staticmethod]
    fn threshold_decapsulate<'py>(
        py: Python<'py>,
        shares: &Bound<'_, PyList>,
        threshold: u32,
        ciphertext: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut share_blobs: Vec<Vec<u8>> = Vec::with_capacity(shares.len());
        for item in shares.iter() {
            share_blobs.push(bytes_arg_to_vec(&item)?);
        }
        let ct = bytes_arg_to_vec(ciphertext)?;
        let ss =
            mlkem_inprocess::threshold_decapsulate(&share_blobs, threshold, &ct).map_err(|e| {
                threshold_err(
                    "MlKem.threshold_decapsulate",
                    &e.to_string(),
                    share_blobs.len(),
                    threshold as usize,
                )
            })?;
        Ok(PyBytes::new(py, &ss))
    }
}

/// Register the `tc_pqc` submodule (only compiled when the
/// `threshold-pqc` feature is enabled).
pub(crate) fn register_module(py: Python<'_>, parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let m = PyModule::new(py, "tc_pqc")?;
    m.add_class::<PyMlDsa>()?;
    m.add_class::<PyMlKem>()?;
    parent.add_submodule(&m)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"bindings-pqc round trip";

    #[test]
    fn mldsa65_dealer_sign_verify_round_trip() {
        let (expanded, pk) = mldsa_generate_key::<ml_dsa::MlDsa65>().expect("keygen");
        let out =
            mldsa_inprocess::dealer_keygen::<ml_dsa::MlDsa65>(&expanded, 3, 5).expect("dealer");
        assert_eq!(out.public_key, pk, "aggregate public key unchanged");

        let sig = mldsa_inprocess::threshold_sign::<ml_dsa::MlDsa65>(&out.shares[..3], 3, MSG)
            .expect("threshold sign");
        assert!(mldsa_verify::<ml_dsa::MlDsa65>(&pk, MSG, &sig).expect("verify"));
        assert!(!mldsa_verify::<ml_dsa::MlDsa65>(&pk, b"other", &sig).expect("verify"));
    }

    #[test]
    fn mldsa_threshold_sign_rejects_below_threshold() {
        let (expanded, _pk) = mldsa_generate_key::<ml_dsa::MlDsa65>().expect("keygen");
        let out =
            mldsa_inprocess::dealer_keygen::<ml_dsa::MlDsa65>(&expanded, 3, 5).expect("dealer");
        let err = mldsa_inprocess::threshold_sign::<ml_dsa::MlDsa65>(&out.shares[..2], 3, MSG)
            .unwrap_err();
        assert!(err.to_string().contains("threshold"), "{err}");
    }

    #[test]
    fn mlkem768_dealer_encapsulate_decapsulate_round_trip() {
        let kp = confium_tc_ml_kem::inprocess::keygen(ParameterSet::MlKem768).expect("keygen");
        let out = confium_tc_ml_kem::inprocess::dealer_keygen(
            &kp.decapsulation_seed,
            ParameterSet::MlKem768,
            3,
            5,
        )
        .expect("dealer");
        assert_eq!(out.encapsulation_key, kp.encapsulation_key);

        let (ct, ss) = confium_tc_ml_kem::inprocess::encapsulate(
            ParameterSet::MlKem768,
            &kp.encapsulation_key,
        )
        .expect("encapsulate");
        let recovered =
            confium_tc_ml_kem::inprocess::threshold_decapsulate(&out.shares[..3], 3, &ct)
                .expect("threshold decapsulate");
        assert_eq!(recovered, ss);
        assert_eq!(recovered.len(), 32);
    }

    #[test]
    fn mlkem_threshold_decapsulate_rejects_below_threshold() {
        let kp = confium_tc_ml_kem::inprocess::keygen(ParameterSet::MlKem512).expect("keygen");
        let out = confium_tc_ml_kem::inprocess::dealer_keygen(
            &kp.decapsulation_seed,
            ParameterSet::MlKem512,
            2,
            3,
        )
        .expect("dealer");
        let (ct, _ss) = confium_tc_ml_kem::inprocess::encapsulate(
            ParameterSet::MlKem512,
            &kp.encapsulation_key,
        )
        .expect("encapsulate");
        let err = confium_tc_ml_kem::inprocess::threshold_decapsulate(&out.shares[..1], 2, &ct)
            .unwrap_err();
        assert!(err.to_string().contains("threshold"), "{err}");
    }

    #[test]
    fn parse_helpers_reject_unknown_sets() {
        assert!(parse_mldsa_kind("ML-DSA-99").is_err());
        assert!(parse_mlkem_params("kyber").is_err());
        assert_eq!(parse_mldsa_kind("ml-dsa-65").unwrap(), MlDsaKind::Dsa65);
        assert_eq!(
            parse_mlkem_params("ML-KEM-1024").unwrap(),
            ParameterSet::MlKem1024
        );
    }
}
