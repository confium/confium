//! Self-scan conformance: the tool must be able to inventory its own
//! workspace and produce valid, meaningful CycloneDX 1.6 CBOM JSON.

use std::path::PathBuf;

use confium_cbom::{Bom, scan_to_cbom};

/// Locates the confium workspace root from the crate's compile-time path.
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn self_scan_produces_valid_non_empty_cbom() {
    let bom = scan_to_cbom(workspace_root()).expect("self scan must succeed");
    assert_eq!(bom.bom_format, "CycloneDX");
    assert_eq!(bom.spec_version, "1.6");
    assert_eq!(bom.version, 1);
    assert!(
        !bom.components.is_empty(),
        "the workspace uses crypto crates"
    );
    assert_eq!(bom.metadata.tools.components.len(), 1);
    assert_eq!(bom.metadata.tools.components[0].name, "confium-cbom");
}

#[test]
fn self_scan_json_parses_and_is_schema_shaped() {
    let bom = scan_to_cbom(workspace_root()).expect("self scan must succeed");
    let json = bom.to_json().expect("render");
    let parsed: Bom = serde_json::from_str(&json).expect("output must round-trip");
    assert_eq!(parsed, bom);

    let value: serde_json::Value = serde_json::from_str(&json).expect("parse raw JSON");
    assert_eq!(value["bomFormat"], "CycloneDX");
    assert_eq!(value["specVersion"], "1.6");
    assert!(value["components"].as_array().expect("array").len() > 10);
    for component in value["components"].as_array().expect("array") {
        assert!(component["type"].is_string());
        assert!(component["bom-ref"].is_string());
        assert!(component["name"].is_string());
        assert!(
            component["properties"].is_array(),
            "every asset carries provenance properties"
        );
    }
}

#[test]
fn self_scan_reports_pqc_and_ecc_entries() {
    let bom = scan_to_cbom(workspace_root()).expect("self scan must succeed");

    let by_name = |name: &str| {
        bom.components
            .iter()
            .filter(|component| component.name == name)
            .count()
    };

    // The workspace really uses these crates, so their algorithms must be
    // present with the expected post-quantum flags and provenance.
    for pq_algorithm in ["ML-DSA", "ML-KEM", "SLH-DSA"] {
        assert!(
            by_name(pq_algorithm) > 0,
            "{pq_algorithm} must be inventoried"
        );
    }
    for classical in ["P-256", "Ed25519", "SHA-2"] {
        assert!(by_name(classical) > 0, "{classical} must be inventoried");
    }

    let ml_dsa = bom
        .components
        .iter()
        .find(|component| component.name == "ML-DSA")
        .expect("ML-DSA entry");
    let pq_property = ml_dsa
        .properties
        .iter()
        .find(|property| property.name == "confium:cbom:post-quantum")
        .expect("pq property");
    assert_eq!(pq_property.value, "true");
    let manifest_property = ml_dsa
        .properties
        .iter()
        .find(|property| property.name == "confium:cbom:manifest")
        .expect("manifest property");
    assert!(
        manifest_property.value.ends_with("Cargo.toml"),
        "location must point at the manifest: {}",
        manifest_property.value
    );
}

#[test]
fn self_scan_is_deterministic() {
    let first = scan_to_cbom(workspace_root()).expect("self scan");
    let second = scan_to_cbom(workspace_root()).expect("self scan");
    assert_eq!(first.components, second.components);
}

#[test]
fn bom_refs_are_unique() {
    let bom = scan_to_cbom(workspace_root()).expect("self scan");
    let mut refs: Vec<&str> = bom.components.iter().map(|c| c.bom_ref.as_str()).collect();
    refs.sort_unstable();
    let count = refs.len();
    refs.dedup();
    assert_eq!(refs.len(), count, "bom-refs must be unique");
}
