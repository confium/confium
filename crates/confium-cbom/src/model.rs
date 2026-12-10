//! CycloneDX 1.6 CBOM JSON model.
//!
//! These types mirror the subset of the [CycloneDX 1.6 specification][spec]
//! needed for Cryptography Bill of Materials (CBOM) output. Serde field
//! names use the exact camelCase keys required by the CycloneDX JSON
//! schema, so [`Bom`] serializes to a schema-shaped document directly.
//!
//! Mapping of interest for CBOM:
//!
//! - `bomFormat` / `specVersion` — fixed to `CycloneDX` / `1.6`.
//! - `metadata.tools.components` — the generator tool, as a CycloneDX 1.6
//!   tool *component* (not the deprecated legacy `tools` array).
//! - `components[]` — one entry per detected cryptographic asset, with
//!   `type` `cryptographic-asset` (or `library` for general-purpose crypto
//!   libraries), plus `cryptoProperties`:
//!   - `assetType` — `algorithm` or `protocol` (required by the spec).
//!   - `oid` — dotted-decimal algorithm OID where a single standard OID
//!     identifies the asset.
//!   - `algorithmProperties.parameterSizes` — sizes in bits of the primary
//!     security parameter (modulus, curve order, digest/key size).
//!   - `algorithmProperties.classicalSecurityLevel` — bits of classical
//!     security (NIST SP 800-57 where applicable).
//!   - `algorithmProperties.nistQuantumSecurityLevel` — FIPS 203/204/205
//!     NIST PQC category (1–5) where the parameter set is known.
//! - `components[].properties` — non-normative extension properties under
//!   the `confium:cbom:` namespace carry post-quantum status, the detected
//!   dependency and the manifest location, since the CycloneDX 1.6 schema
//!   has no dedicated post-quantum boolean field.
//!
//! [spec]: https://cyclonedx.org/docs/1.6/json/

use serde::{Deserialize, Serialize};

/// Root document of a CycloneDX 1.6 CBOM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Bom {
    /// Fixed to `"CycloneDX"` by the specification.
    pub bom_format: String,
    /// CycloneDX specification version; fixed to `"1.6"`.
    pub spec_version: String,
    /// BOM revision counter; the scanner always emits `1`.
    pub version: u32,
    /// Document metadata (timestamp, generator tool, scan properties).
    pub metadata: Metadata,
    /// Detected cryptographic assets.
    pub components: Vec<Component>,
}

/// Document metadata block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// RFC 3339 UTC timestamp of when the document was generated.
    pub timestamp: String,
    /// Tool that produced the document.
    pub tools: Tools,
    /// Document-level extension properties.
    pub properties: Vec<Property>,
}

/// Tool container; CycloneDX 1.6 models tools as components.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Tools {
    /// Components describing the generating tools.
    pub components: Vec<Component>,
}

/// A CycloneDX component.
///
/// For CBOM output this is a cryptographic asset (`type` =
/// `cryptographic-asset`), a general-purpose crypto `library`, or the
/// generating `application` under `metadata.tools`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    /// CycloneDX component type (`cryptographic-asset`, `library`, ...).
    #[serde(rename = "type")]
    pub component_type: String,
    /// Unique identifier of this component inside the document.
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    /// Component name (algorithm name, protocol name, or library name).
    pub name: String,
    /// Resolved version of the detected dependency, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Human-readable description of the asset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Cryptographic details; only meaningful on crypto assets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_properties: Option<CryptoProperties>,
    /// Extension properties (confium:cbom: namespace).
    pub properties: Vec<Property>,
}

/// CycloneDX `cryptoProperties` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProperties {
    /// Kind of cryptographic asset (`algorithm` or `protocol` here).
    pub asset_type: String,
    /// Dotted-decimal OID identifying the algorithm, when standard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// Algorithm-specific properties.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    /// Protocol-specific properties.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
}

/// CycloneDX `algorithmProperties` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AlgorithmProperties {
    /// Sizes in bits of the primary security parameter.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub parameter_sizes: Vec<u32>,
    /// Bits of classical security, where known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classical_security_level: Option<u32>,
    /// NIST PQC category (1–5), where the parameter set is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nist_quantum_security_level: Option<u32>,
}

/// CycloneDX `protocolProperties` block.
///
/// The scanner detects protocol crates (TLS, Noise) at crate granularity;
/// version and cipher-suite enrichment is left to consumers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    /// Protocol version string, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Cipher suite names supported or negotiated.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub cipher_suites: Vec<String>,
}

/// CycloneDX extension property (`name`/`value` pair).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Property {
    /// Dotted property name (e.g. `confium:cbom:post-quantum`).
    pub name: String,
    /// String property value.
    pub value: String,
}

impl Bom {
    /// Builds the envelope of an empty CBOM (format, spec version, metadata).
    ///
    /// `scan_root` is recorded as a document-level property under
    /// `confium:cbom:scan-root`.
    #[must_use]
    pub fn new(scan_root: &std::path::Path) -> Self {
        Self {
            bom_format: "CycloneDX".to_owned(),
            spec_version: "1.6".to_owned(),
            version: 1,
            metadata: Metadata {
                timestamp: jiff::Timestamp::now().to_string(),
                tools: Tools {
                    components: vec![Component {
                        component_type: "application".to_owned(),
                        bom_ref: "cbom:tool:confium-cbom".to_owned(),
                        name: "confium-cbom".to_owned(),
                        version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                        description: Some(
                            "Cryptographic algorithm inventory (CBOM) scanner".to_owned(),
                        ),
                        crypto_properties: None,
                        properties: Vec::new(),
                    }],
                },
                properties: vec![Property {
                    name: "confium:cbom:scan-root".to_owned(),
                    value: scan_root.display().to_string(),
                }],
            },
            components: Vec::new(),
        }
    }

    /// Serializes the BOM to pretty-printed JSON in the CycloneDX 1.6 shape.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (cannot happen for this
    /// schema, but kept for caller ergonomics with `?`).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
