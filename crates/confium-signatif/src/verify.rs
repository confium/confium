//! The deep verification entry: one interface for every surface.
//!
//! The [`Pipeline`] is the ordered hard/soft check engine, but its
//! constructor takes every dependency as a raw parameter, so each
//! transport adapter (browser WASM, HTTP, CLI, Python) used to
//! re-assemble the same wiring — a verifier fleet, a revocation view,
//! transparency inputs, an acceptance policy — just to reach it.
//! This module owns that assembly once.
//!
//! ```no_run
//! use confium_signatif::verify::{verify_trusted_artifact, VerifyOptions};
//! # use confium_signatif::artifact::TrustedArtifact;
//! # use confium_signatif::bundle::TrustAnchorBundle;
//! # use confium_signatif::graph::TrustGraph;
//! # use confium_signatif::registry::Registry;
//! # fn main() -> Result<(), confium_signatif::SignatifError> {
//! # let (artifact, bundle, graph, registry) = unimplemented!();
//! let options = VerifyOptions {
//!     transparency_included: true,
//!     accepted_labels: vec!["verified".into()],
//!     ..VerifyOptions::default()
//! };
//! let verdict = verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options)?;
//! assert!(verdict.accept);
//! # Ok(())
//! # }
//! ```
//!
//! Revocation checking currently runs with
//! [`NoRevocations`](crate::revocation::NoRevocations); this
//! function is the single place that changes when a surface grows a
//! revocation input. Schemes that need a [`CrlView`](crate::revocation::CrlView)
//! today assemble the [`Pipeline`] directly.
//!
//! # Post-quantum entries
//!
//! ML-DSA-44/65/87 (FIPS 204) and SLH-DSA-SHAKE-128s (FIPS 205) sit
//! on the same [`Fleet`] interface behind the `pqc` cargo feature.
//! With the feature, the entries verify against the *standard* key
//! and signature byte encodings exactly as the wire formats carry
//! them ([`AuthorityNode`](crate::graph::AuthorityNode)::`public_key`,
//! [`AnchorRoot`](crate::bundle::AnchorRoot)::`aggregate_key`,
//! [`CoSignatureBlock`](crate::artifact::CoSignatureBlock)::`signer_pubkey`
//! — base64 of the standard encodings in JSON; no format change).
//! Without the feature the entries exist (so wire names stay stable)
//! but refuse explicitly — [`SignatifError::UnsupportedAlgorithm`]
//! from [`verify_trusted_artifact`], never a silent skip.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::artifact::TrustedArtifact;
use crate::bundle::TrustAnchorBundle;
use crate::coverage::{Acceptance, AcceptancePolicy, CoverageReport};
use crate::graph::{SignatureVerifier, TrustGraph};
use crate::pipeline::{Pipeline, TransparencyInputs};
use crate::registry::Registry;
use crate::{SignatifError, SignatifResult};

/// Which signature algorithms a verifier checks.
///
/// The fleet is scheme policy, not per-surface code: pick a variant
/// instead of hand-writing a [`SignatureVerifier`]. The seam stays
/// open — exotic fleets (threshold, HSM) still implement the trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fleet {
    /// Ed25519 only — the browser/WASM verifier profile.
    #[serde(rename = "ed25519")]
    Ed25519,
    /// Ed25519 or ECDSA-P256 — the classical algorithms of the
    /// default registry.
    #[serde(rename = "ed25519_p256")]
    Ed25519P256,
    /// ML-DSA-44 only (FIPS 204, category 2). The public key is the
    /// standard 1312-byte encoded verification key. Requires the
    /// `pqc` feature; without it the entry refuses explicitly (see
    /// [`Fleet::unsupported_algorithm`]).
    #[serde(rename = "mldsa44")]
    MlDsa44,
    /// ML-DSA-65 only (FIPS 204, category 3). The public key is the
    /// standard 1952-byte encoded verification key. Requires the
    /// `pqc` feature.
    #[serde(rename = "mldsa65")]
    MlDsa65,
    /// ML-DSA-87 only (FIPS 204, category 5). The public key is the
    /// standard 2592-byte encoded verification key. Requires the
    /// `pqc` feature.
    #[serde(rename = "mldsa87")]
    MlDsa87,
    /// SLH-DSA-SHAKE-128s only (FIPS 205). The public key is the
    /// standard 32-byte encoded verification key (`PK.seed ‖
    /// PK.root`). Requires the `pqc` feature.
    #[serde(rename = "slh_dsa_shake_128s")]
    SlhDsaShake128s,
}

impl Fleet {
    /// The algorithm this entry requires but that was not compiled in
    /// — `Some` only when built without the `pqc` feature and this
    /// entry is post-quantum. [`verify_trusted_artifact`] turns this
    /// into an explicit [`SignatifError::UnsupportedAlgorithm`]
    /// verdict; surfaces assembling the [`Pipeline`] directly with a
    /// [`Fleet`] should check it too.
    pub fn unsupported_algorithm(&self) -> Option<&'static str> {
        match self {
            Fleet::Ed25519 | Fleet::Ed25519P256 => None,
            #[cfg(feature = "pqc")]
            Fleet::MlDsa44 | Fleet::MlDsa65 | Fleet::MlDsa87 | Fleet::SlhDsaShake128s => None,
            #[cfg(not(feature = "pqc"))]
            Fleet::MlDsa44 => Some("ML-DSA-44"),
            #[cfg(not(feature = "pqc"))]
            Fleet::MlDsa65 => Some("ML-DSA-65"),
            #[cfg(not(feature = "pqc"))]
            Fleet::MlDsa87 => Some("ML-DSA-87"),
            #[cfg(not(feature = "pqc"))]
            Fleet::SlhDsaShake128s => Some("SLH-DSA-SHAKE-128s"),
        }
    }
}

impl SignatureVerifier for Fleet {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        match self {
            Fleet::Ed25519 => ed25519(public_key, message, signature),
            Fleet::Ed25519P256 => {
                ed25519(public_key, message, signature) || p256(public_key, message, signature)
            }
            #[cfg(feature = "pqc")]
            Fleet::MlDsa44 => pqc::mldsa44(public_key, message, signature),
            #[cfg(feature = "pqc")]
            Fleet::MlDsa65 => pqc::mldsa65(public_key, message, signature),
            #[cfg(feature = "pqc")]
            Fleet::MlDsa87 => pqc::mldsa87(public_key, message, signature),
            #[cfg(feature = "pqc")]
            Fleet::SlhDsaShake128s => pqc::slh_dsa_shake128s(public_key, message, signature),
            // `pqc` off: unreachable through [`verify_trusted_artifact`]
            // (it refuses with `UnsupportedAlgorithm` first); through
            // this bool-returning trait the refusal can only be
            // `false`. Never treat it as an honest bad-signature.
            #[cfg(not(feature = "pqc"))]
            Fleet::MlDsa44 | Fleet::MlDsa65 | Fleet::MlDsa87 | Fleet::SlhDsaShake128s => false,
        }
    }
}

/// Post-quantum verification entries (compiled only with the `pqc`
/// feature). Keys and signatures are the standard FIPS 204/205 byte
/// encodings the SIGNATIF wire formats already carry.
#[cfg(feature = "pqc")]
mod pqc {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
        Signature as MlSignature, VerifyingKey,
    };
    use slh_dsa::{Shake128s, VerifyingKey as SlhVerifyingKey};

    /// The empty context: pure ML-DSA (FIPS 204 §5.3), no context
    /// string.
    const EMPTY_CONTEXT: &[u8] = &[];

    /// Verify ML-DSA over a standard-encoded key and signature.
    fn verify_mldsa<P: MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(encoded_vk) = EncodedVerifyingKey::<P>::try_from(public_key) else {
            return false;
        };
        let vk = VerifyingKey::<P>::decode(&encoded_vk);
        let Ok(encoded_sig) = EncodedSignature::<P>::try_from(signature) else {
            return false;
        };
        let Some(sig) = MlSignature::<P>::decode(&encoded_sig) else {
            return false;
        };
        vk.verify_with_context(message, EMPTY_CONTEXT, &sig)
    }

    /// Verify ML-DSA-44.
    pub(crate) fn mldsa44(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_mldsa::<MlDsa44>(public_key, message, signature)
    }

    /// Verify ML-DSA-65.
    pub(crate) fn mldsa65(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_mldsa::<MlDsa65>(public_key, message, signature)
    }

    /// Verify ML-DSA-87.
    pub(crate) fn mldsa87(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_mldsa::<MlDsa87>(public_key, message, signature)
    }

    /// Verify SLH-DSA-SHAKE-128s over a standard-encoded key and
    /// signature.
    pub(crate) fn slh_dsa_shake128s(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(vk) = SlhVerifyingKey::<Shake128s>::try_from(public_key) else {
            return false;
        };
        let Ok(sig) = slh_dsa::Signature::<Shake128s>::try_from(signature) else {
            return false;
        };
        use slh_dsa::signature::Verifier as _;
        vk.verify(message, &sig).is_ok()
    }
}

fn ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    confium_composite::ed25519_verifier(confium_composite::ED25519, public_key, message, signature)
        .is_ok()
}

fn p256(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    confium_composite::p256_verifier(
        confium_composite::ECDSA_P256,
        public_key,
        message,
        signature,
    )
    .is_ok()
}

/// The verification inputs a transport collects, in the shape every
/// surface already speaks: field names match the JSON options of the
/// HTTP endpoint, the browser binding, and the CLI flags.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct VerifyOptions {
    /// Which algorithms the verifier fleet checks.
    pub fleet: Fleet,
    /// Transparency inclusion was verified for this artifact.
    pub transparency_included: bool,
    /// An external time anchor was verified.
    pub time_anchored: bool,
    /// Externally-attested time (RFC 3339) from a verified time
    /// authority.
    pub time_attested_at: Option<String>,
    /// The M-of-K multi-log quorum was met.
    pub multi_log_quorum: bool,
    /// Classification labels this verifier accepts (empty = reject
    /// everything).
    pub accepted_labels: Vec<String>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            fleet: Fleet::Ed25519P256,
            transparency_included: false,
            time_anchored: false,
            time_attested_at: None,
            multi_log_quorum: false,
            accepted_labels: Vec::new(),
        }
    }
}

/// The graduated verification outcome: the objective coverage report,
/// the scheme's classification label, and this verifier's acceptance
/// decision — the triple every surface serializes.
#[derive(Debug, Serialize)]
pub struct Verdict {
    /// The scheme's classification label.
    pub label: String,
    /// The verifier's acceptance decision.
    pub accept: bool,
    /// The objective coverage report.
    pub coverage: CoverageReport,
}

/// Verify one trusted artifact through the full pipeline.
///
/// This is the single entry every transport adapter calls; the
/// pipeline assembly (fleet, revocation view, transparency inputs,
/// acceptance policy) lives here and nowhere else.
///
/// # Errors
///
/// Input decoding failures (including a malformed `time_attested_at`)
/// and hard-check failures surface as [`SignatifError`]; the error
/// names the failing check. A fleet entry that was not compiled in
/// (PQC without the `pqc` feature) refuses up front with
/// [`SignatifError::UnsupportedAlgorithm`] — never a silent skip.
pub fn verify_trusted_artifact(
    artifact: &TrustedArtifact,
    bundle: &TrustAnchorBundle,
    graph: &TrustGraph,
    registry: &Registry,
    options: &VerifyOptions,
) -> SignatifResult<Verdict> {
    if let Some(algorithm) = options.fleet.unsupported_algorithm() {
        return Err(SignatifError::UnsupportedAlgorithm {
            algorithm: algorithm.to_string(),
        });
    }
    let time_attested_at = match &options.time_attested_at {
        None => None,
        Some(s) => Some(
            s.parse::<Timestamp>()
                .map_err(|e| SignatifError::Encoding(format!("time_attested_at: {e}")))?,
        ),
    };
    let no_revocations = crate::revocation::NoRevocations;
    let acceptance = AcceptancePolicy {
        accepted_labels: options.accepted_labels.clone(),
    };
    let pipe = Pipeline::new(
        bundle,
        graph,
        registry,
        &options.fleet,
        &no_revocations,
        TransparencyInputs {
            artifact_included: options.transparency_included,
            time_anchored: options.time_anchored,
            time_attested_at,
            multi_log_quorum: options.multi_log_quorum,
            downgrades: vec![],
        },
        &acceptance,
    );
    let outcome = pipe.run(artifact, Timestamp::now())?;
    Ok(Verdict {
        label: outcome.label.0,
        accept: outcome.acceptance == Acceptance::Accept,
        coverage: outcome.report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        crate::artifact::TrustedArtifact,
        crate::bundle::TrustAnchorBundle,
        crate::graph::TrustGraph,
        crate::registry::Registry,
    ) {
        let f = crate::testing::Fixture::valid();
        (f.artifact, f.bundle, f.graph, f.registry)
    }

    #[test]
    fn verdict_ladders_and_accepts() {
        let (artifact, bundle, graph, registry) = fixture();
        let options = VerifyOptions {
            accepted_labels: vec!["unverified".into()],
            ..VerifyOptions::default()
        };
        let verdict =
            verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options).unwrap();
        assert_eq!(verdict.label, "unverified");
        assert!(verdict.accept);

        let options = VerifyOptions {
            transparency_included: true,
            time_anchored: true,
            time_attested_at: Some(Timestamp::now().to_string()),
            accepted_labels: vec!["verified".into()],
            ..VerifyOptions::default()
        };
        let verdict =
            verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options).unwrap();
        assert_eq!(verdict.label, "verified");
        assert!(verdict.accept);
    }

    #[test]
    fn tampered_artifact_hard_fails() {
        let (artifact, bundle, graph, registry) = fixture();
        let mut value = serde_json::to_value(&artifact).unwrap();
        value["payload"]["dose"] = serde_json::json!(999);
        let tampered: TrustedArtifact = serde_json::from_value(value).unwrap();
        let options = VerifyOptions::default();
        let err =
            verify_trusted_artifact(&tampered, &bundle, &graph, &registry, &options).unwrap_err();
        assert!(format!("{err}").contains("signature_validity"), "{err}");
    }

    #[test]
    fn malformed_time_is_an_input_error() {
        let (artifact, bundle, graph, registry) = fixture();
        let options = VerifyOptions {
            time_attested_at: Some("not-a-time".into()),
            ..VerifyOptions::default()
        };
        let err =
            verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options).unwrap_err();
        assert!(err.to_string().contains("time_attested_at"), "{err}");
    }

    #[test]
    fn options_deserialize_from_surface_json() {
        let json = r#"{
            "transparency_included": true,
            "time_anchored": true,
            "time_attested_at": "2026-08-19T00:00:00Z",
            "multi_log_quorum": false,
            "accepted_labels": ["verified"]
        }"#;
        let options: VerifyOptions = serde_json::from_str(json).unwrap();
        assert_eq!(options.fleet, Fleet::Ed25519P256);
        assert!(options.transparency_included);
        assert_eq!(options.accepted_labels, vec!["verified"]);

        let browser: VerifyOptions = serde_json::from_str(r#"{"fleet": "ed25519"}"#).unwrap();
        assert_eq!(browser.fleet, Fleet::Ed25519);
    }

    #[test]
    fn pqc_fleet_names_round_trip_through_surface_json() {
        for (json, fleet) in [
            (r#""mldsa44""#, Fleet::MlDsa44),
            (r#""mldsa65""#, Fleet::MlDsa65),
            (r#""mldsa87""#, Fleet::MlDsa87),
            (r#""slh_dsa_shake_128s""#, Fleet::SlhDsaShake128s),
        ] {
            assert_eq!(serde_json::from_str::<Fleet>(json).unwrap(), fleet);
            assert_eq!(serde_json::to_string(&fleet).unwrap(), json);
        }
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn pqc_fleet_entries_refuse_explicitly_without_the_feature() {
        let (artifact, bundle, graph, registry) = fixture();
        for fleet in [
            Fleet::MlDsa44,
            Fleet::MlDsa65,
            Fleet::MlDsa87,
            Fleet::SlhDsaShake128s,
        ] {
            let name = fleet.unsupported_algorithm().expect("PQC without pqc");
            let options = VerifyOptions {
                fleet,
                ..VerifyOptions::default()
            };
            let err = verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options)
                .unwrap_err();
            match err {
                SignatifError::UnsupportedAlgorithm { algorithm } => {
                    assert_eq!(algorithm, name);
                }
                other => panic!("expected UnsupportedAlgorithm, got {other:?}"),
            }
        }
        // Classical entries stay compiled in.
        assert_eq!(Fleet::Ed25519.unsupported_algorithm(), None);
        assert_eq!(Fleet::Ed25519P256.unsupported_algorithm(), None);
    }

    /// Fleet-level PQC tests: artifacts fully signed and verified by
    /// ML-DSA / SLH-DSA — the same crates sign in-test that the fleet
    /// verifies with.
    #[cfg(feature = "pqc")]
    mod pqc_tests {
        use super::*;
        use crate::artifact::ArtifactVersion;
        use crate::bundle::{AnchorRoot, TrustAnchorBundle};
        use crate::graph::{AuthorityKind, AuthorityNode, DelegationEdge, TrustGraph};
        use crate::registry::{DimensionTag, Registry};
        use crate::scope::ScopeDimensions;
        use jiff::{SignedDuration, Timestamp};

        /// A PQC test signer: the standard-encoded public key and
        /// signatures, produced by the same crates the fleet verifies
        /// through.
        trait TestSigner {
            /// The standard encoded verification key.
            fn public_key(&self) -> Vec<u8>;
            /// Sign `message`, returning the standard encoded signature.
            fn sign(&self, message: &[u8]) -> Vec<u8>;
        }

        fn random_seed() -> [u8; 32] {
            let mut seed = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
            seed
        }

        struct MlDsa65Signer(ml_dsa::SigningKey<ml_dsa::MlDsa65>);

        impl MlDsa65Signer {
            fn generate() -> Self {
                Self(ml_dsa::SigningKey::from_seed(&random_seed().into()))
            }
        }

        impl TestSigner for MlDsa65Signer {
            fn public_key(&self) -> Vec<u8> {
                use ml_dsa::signature::Keypair as _;
                self.0.verifying_key().encode().to_vec()
            }

            fn sign(&self, message: &[u8]) -> Vec<u8> {
                use ml_dsa::signature::Signer as _;
                self.0.sign(message).encode().to_vec()
            }
        }

        struct MlDsa87Signer(ml_dsa::SigningKey<ml_dsa::MlDsa87>);

        impl MlDsa87Signer {
            fn generate() -> Self {
                Self(ml_dsa::SigningKey::from_seed(&random_seed().into()))
            }
        }

        impl TestSigner for MlDsa87Signer {
            fn public_key(&self) -> Vec<u8> {
                use ml_dsa::signature::Keypair as _;
                self.0.verifying_key().encode().to_vec()
            }

            fn sign(&self, message: &[u8]) -> Vec<u8> {
                use ml_dsa::signature::Signer as _;
                self.0.sign(message).encode().to_vec()
            }
        }

        struct SlhDsa128sSigner(slh_dsa::SigningKey<slh_dsa::Shake128s>);

        impl SlhDsa128sSigner {
            /// Deterministic keygen (FIPS 205 §5.2) over fresh seeds —
            /// n = 16 for SLH-DSA-SHAKE-128s.
            fn generate() -> Self {
                use rand_core::RngCore as _;
                let mut sk_seed = [0u8; 16];
                let mut sk_prf = [0u8; 16];
                let mut pk_seed = [0u8; 16];
                rand_core::OsRng.fill_bytes(&mut sk_seed);
                rand_core::OsRng.fill_bytes(&mut sk_prf);
                rand_core::OsRng.fill_bytes(&mut pk_seed);
                Self(slh_dsa::SigningKey::slh_keygen_internal(
                    &sk_seed, &sk_prf, &pk_seed,
                ))
            }
        }

        impl TestSigner for SlhDsa128sSigner {
            fn public_key(&self) -> Vec<u8> {
                use slh_dsa::signature::Keypair as _;
                self.0.verifying_key().to_vec()
            }

            fn sign(&self, message: &[u8]) -> Vec<u8> {
                use slh_dsa::signature::Signer as _;
                self.0.sign(message).to_vec()
            }
        }

        /// A full PQC specimen, mirroring [`Fixture`](crate::testing::Fixture):
        /// root → end delegation, signed anchor bundle, and a
        /// data-dimension co-signature, all under one PQC algorithm.
        fn pqc_fixture(
            root: &dyn TestSigner,
            end: &dyn TestSigner,
            algorithm: &str,
        ) -> (TrustedArtifact, TrustAnchorBundle, TrustGraph, Registry) {
            let registry = Registry::with_initial_values();
            let root_node = AuthorityNode {
                id: "root".into(),
                kind: AuthorityKind::Root,
                public_key: root.public_key(),
                quorum: None,
                scope: ScopeDimensions::unconstrained(),
            };
            let end_node = AuthorityNode {
                id: "end".into(),
                kind: AuthorityKind::EndCertificate,
                public_key: end.public_key(),
                quorum: None,
                scope: ScopeDimensions::unconstrained(),
            };
            let mut graph = TrustGraph::new();
            graph.add_node(root_node.clone());
            graph.add_node(end_node.clone());
            graph
                .add_delegation(DelegationEdge {
                    parent: "root".into(),
                    child: "end".into(),
                    signature: root.sign(&end_node.binding_bytes().unwrap()),
                })
                .unwrap();

            let mut bundle = TrustAnchorBundle {
                bundle_version: "1".into(),
                valid_from: Timestamp::now() - SignedDuration::from_hours(1),
                valid_until: Timestamp::now() + SignedDuration::from_hours(30 * 24),
                roots: vec![AnchorRoot {
                    name: "root".into(),
                    aggregate_key: root.public_key(),
                    fingerprint: hex::encode(root.public_key()),
                    quorum: None,
                }],
                transparency_logs: vec![],
                update_log: None,
                bundle_signature: vec![],
            };
            bundle.bundle_signature = root.sign(&bundle.signing_bytes().unwrap());

            let mut artifact = TrustedArtifact::new(
                ArtifactVersion { major: 1, minor: 0 },
                "fixture-pqc",
                serde_json::json!({"dose": 500}),
                None,
            )
            .unwrap();
            artifact
                .sign(
                    DimensionTag::data(),
                    algorithm,
                    "end",
                    end.public_key(),
                    "root",
                    &|m| end.sign(m),
                    &registry,
                )
                .unwrap();

            (artifact, bundle, graph, registry)
        }

        fn verified_options(fleet: Fleet) -> VerifyOptions {
            VerifyOptions {
                fleet,
                transparency_included: true,
                time_anchored: true,
                time_attested_at: Some(Timestamp::now().to_string()),
                accepted_labels: vec!["verified".into()],
                ..VerifyOptions::default()
            }
        }

        #[test]
        fn mldsa65_fleet_verifies_pqc_artifacts() {
            let root = MlDsa65Signer::generate();
            let end = MlDsa65Signer::generate();
            let (artifact, bundle, graph, registry) = pqc_fixture(&root, &end, "ML-DSA-65");
            assert_eq!(Fleet::MlDsa65.unsupported_algorithm(), None);
            let verdict = verify_trusted_artifact(
                &artifact,
                &bundle,
                &graph,
                &registry,
                &verified_options(Fleet::MlDsa65),
            )
            .unwrap();
            assert_eq!(verdict.label, "verified");
            assert!(verdict.accept);
        }

        #[test]
        fn mldsa87_fleet_verifies_pqc_artifacts() {
            let root = MlDsa87Signer::generate();
            let end = MlDsa87Signer::generate();
            let (artifact, bundle, graph, registry) = pqc_fixture(&root, &end, "ML-DSA-87");
            let verdict = verify_trusted_artifact(
                &artifact,
                &bundle,
                &graph,
                &registry,
                &verified_options(Fleet::MlDsa87),
            )
            .unwrap();
            assert_eq!(verdict.label, "verified");
            assert!(verdict.accept);
        }

        #[test]
        fn slh_dsa_shake128s_fleet_verifies_pqc_artifacts() {
            let root = SlhDsa128sSigner::generate();
            let end = SlhDsa128sSigner::generate();
            let (artifact, bundle, graph, registry) = pqc_fixture(&root, &end, "SLH-DSA-128s");
            let verdict = verify_trusted_artifact(
                &artifact,
                &bundle,
                &graph,
                &registry,
                &verified_options(Fleet::SlhDsaShake128s),
            )
            .unwrap();
            assert_eq!(verdict.label, "verified");
            assert!(verdict.accept);
        }

        #[test]
        fn mldsa44_entry_round_trips_at_fleet_level() {
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&random_seed().into());
            use ml_dsa::signature::{Keypair as _, Signer as _};
            let pk = sk.verifying_key().encode().to_vec();
            let message = b"mldsa44 fleet entry";
            let signature = sk.sign(message).encode().to_vec();
            assert!(Fleet::MlDsa44.verify(&pk, message, &signature));
            // Wrong message.
            assert!(!Fleet::MlDsa44.verify(&pk, b"other", &signature));
            // Wrong key.
            let stranger = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&random_seed().into());
            let stranger_pk = stranger.verifying_key().encode().to_vec();
            assert!(!Fleet::MlDsa44.verify(&stranger_pk, message, &signature));
        }

        #[test]
        fn pqc_wrong_signing_key_is_a_hard_failure() {
            let root = MlDsa65Signer::generate();
            let end = MlDsa65Signer::generate();
            let stranger = MlDsa65Signer::generate();
            let (mut artifact, bundle, graph, registry) = pqc_fixture(&root, &end, "ML-DSA-65");
            // Re-place the co-signature with one from a key that is
            // not the end node's key.
            let input = artifact.cosign_input(&DimensionTag::data());
            artifact.co_signatures[0].signature = stranger.sign(&input);
            let options = VerifyOptions {
                fleet: Fleet::MlDsa65,
                ..VerifyOptions::default()
            };
            let err = verify_trusted_artifact(&artifact, &bundle, &graph, &registry, &options)
                .unwrap_err();
            assert!(format!("{err}").contains("signature_validity"), "{err}");
        }

        #[test]
        fn pqc_tampered_artifact_is_a_hard_failure() {
            let root = MlDsa65Signer::generate();
            let end = MlDsa65Signer::generate();
            let (artifact, bundle, graph, registry) = pqc_fixture(&root, &end, "ML-DSA-65");
            let mut value = serde_json::to_value(&artifact).unwrap();
            value["payload"]["dose"] = serde_json::json!(999);
            let tampered: TrustedArtifact = serde_json::from_value(value).unwrap();
            let options = VerifyOptions {
                fleet: Fleet::MlDsa65,
                ..VerifyOptions::default()
            };
            let err = verify_trusted_artifact(&tampered, &bundle, &graph, &registry, &options)
                .unwrap_err();
            assert!(format!("{err}").contains("signature_validity"), "{err}");
        }
    }
}
