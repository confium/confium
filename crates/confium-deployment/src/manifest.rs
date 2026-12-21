//! Deployment manifest schema: types, TOML parsing and serialization.

use serde::{Deserialize, Serialize};

/// A Confium deployment manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Deployment identity header.
    pub deployment: DeploymentHeader,
    /// Deployment mode (Mode 1/2/3).
    #[serde(default)]
    pub mode: DeploymentMode,
    /// Delegation tiers (Mode 3 certificate PKI).
    #[serde(default)]
    pub tiers: Vec<Tier>,
    /// Transparency log configuration.
    #[serde(default)]
    pub transparency: TransparencyConfig,
    /// Async signing window configuration.
    #[serde(default)]
    pub async_signing: AsyncSigningConfig,
    /// Long-term archival configuration.
    #[serde(default)]
    pub archival: ArchivalConfig,
    /// Signing quorums.
    #[serde(default)]
    pub quorums: Vec<Quorum>,
    /// PKCS#11 server section (Mode 2).
    #[serde(default)]
    pub pkcs11_server: Option<Pkcs11ServerConfig>,
    /// Planned post-quantum migration targets.
    #[serde(default)]
    pub pqc_migration: Option<PqcMigrationPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Identity header of a deployment manifest.
pub struct DeploymentHeader {
    /// Human-readable deployment name.
    pub name: String,
    /// Organization operating the deployment.
    pub operator: String,
    /// Optional URL of the deployment charter.
    #[serde(default)]
    pub charter_url: Option<String>,
    /// Manifest format version (currently `1`).
    pub manifest_version: u32,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Deployment mode of the manifest (Modes 1–3).
pub enum DeploymentMode {
    /// Mode 1 — peer-to-peer threshold cryptography, no PKI required.
    PeerToPeer,
    /// Mode 2 — drop-in PKI replacement via the PKCS#11 server.
    Pkcs11Replacement,
    /// Mode 3 — threshold certificate PKI (default).
    #[default]
    CertificatePki,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// One delegation tier in a Mode 3 certificate PKI.
pub struct Tier {
    /// Tier name (unique within the manifest).
    pub name: String,
    /// Role the tier plays (e.g. `root`).
    pub role: String,
    /// Threshold signature algorithm for the tier.
    pub signing_algorithm: String,
    /// Optional threshold encryption algorithm.
    #[serde(default)]
    pub encryption_algorithm: Option<String>,
    /// Tier signing threshold.
    pub threshold: Threshold,
    /// Tier name this tier is delegated by, if any.
    #[serde(default)]
    pub delegated_by: Option<String>,
    /// Scope of the delegation, if any.
    #[serde(default)]
    pub delegation_scope: Option<String>,
    /// Ceremony requirements for the tier.
    #[serde(default)]
    pub ceremony: Option<Ceremony>,
    /// Attributes required of signers in this tier.
    #[serde(default)]
    pub attributes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
/// A `(t, n)` signing threshold.
pub struct Threshold {
    /// Threshold `t` (signatures needed).
    pub t: u32,
    /// Share count `n`.
    pub n: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Ceremony requirements attached to a tier.
pub struct Ceremony {
    /// Whether signers must be synchronized.
    pub sync_required: bool,
    /// Ceremony frequency (e.g. `monthly`), if established.
    #[serde(default)]
    pub frequency: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
/// Transparency log configuration for the deployment.
pub struct TransparencyConfig {
    /// Operator of the transparency log, if designated.
    #[serde(default)]
    pub log_operator: Option<String>,
    /// Anchoring methods (e.g. `bitcoin-ots`).
    #[serde(default)]
    pub anchors: Vec<String>,
    /// Whether gossip checks are enabled.
    #[serde(default)]
    pub gossip: bool,
    /// URLs of public mirrors of the log.
    #[serde(default)]
    pub public_mirror_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Asynchronous signing configuration.
pub struct AsyncSigningConfig {
    /// Default unlock window for async signing, in minutes (240).
    #[serde(default = "default_unlock_window")]
    pub default_unlock_window_minutes: u32,
    /// Operator of the async-signing coordinator.
    #[serde(default)]
    pub coordinator_operator: Option<String>,
}

fn default_unlock_window() -> u32 {
    240
}

impl Default for AsyncSigningConfig {
    fn default() -> Self {
        Self {
            default_unlock_window_minutes: default_unlock_window(),
            coordinator_operator: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
/// Long-term archival configuration.
pub struct ArchivalConfig {
    /// Certificate renewal period in years (5).
    #[serde(default = "default_renewal_period")]
    pub renewal_period_years: u32,
    /// Algorithm to re-sign archives under before deprecation.
    #[serde(default)]
    pub re_sign_under: Option<String>,
}

fn default_renewal_period() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A signing quorum entry.
pub struct Quorum {
    /// Quorum name.
    pub name: String,
    /// Quorum signing threshold.
    pub threshold: Threshold,
    /// Coordinator serving the quorum.
    pub coordinator: String,
    /// Share storage backend identifier, if specified.
    #[serde(default)]
    pub share_storage_backend: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// PKCS#11 server configuration (Mode 2).
pub struct Pkcs11ServerConfig {
    /// Number of PKCS#11 slots exposed.
    pub slot_count: u32,
    /// Default signing algorithm advertised.
    pub default_signing_algorithm: String,
    /// Default threshold for new keys.
    pub default_threshold: Threshold,
    /// Share storage backend for the server.
    pub share_storage: String,
    /// HSM module path backing the server.
    pub hsm_module: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
/// Planned post-quantum migration targets.
pub struct PqcMigrationPlan {
    /// Current (pre-migration) algorithm.
    #[serde(default)]
    pub current: Option<String>,
    /// Target algorithm for 2027.
    #[serde(default)]
    pub target_2027: Option<String>,
    /// Target algorithm for 2029.
    #[serde(default)]
    pub target_2029: Option<String>,
}

#[derive(Debug, thiserror::Error)]
/// Errors from manifest parsing and serialization.
pub enum ManifestError {
    /// TOML parse error.
    #[error("manifest TOML parse error: {0}")]
    Parse(#[from] toml::de::Error),
    /// TOML serialize error.
    #[error("manifest TOML serialize error: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// Validation failure.
    #[error("manifest validation failed: {0}")]
    Validation(String),
}

/// Parse a manifest from TOML text.
pub fn parse_manifest(toml_str: &str) -> Result<Manifest, ManifestError> {
    let manifest: Manifest = toml::from_str(toml_str)?;
    Ok(manifest)
}

/// Serialize a manifest to pretty-printed TOML.
pub fn manifest_to_toml(manifest: &Manifest) -> Result<String, ManifestError> {
    Ok(toml::to_string_pretty(manifest)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_mode3_manifest() {
        let toml_str = r#"
[deployment]
name = "Test Deployment"
operator = "Test Operator"
manifest_version = 1
mode = "certificate_pki"

[[tiers]]
name = "root"
role = "root"
signing_algorithm = "FROST-ed25519"
threshold = { t = 3, n = 5 }
"#;
        let manifest = parse_manifest(toml_str).expect("parse");
        assert_eq!(manifest.deployment.name, "Test Deployment");
        assert_eq!(manifest.mode, DeploymentMode::CertificatePki);
        assert_eq!(manifest.tiers.len(), 1);
        assert_eq!(manifest.tiers[0].threshold.t, 3);
        assert_eq!(manifest.tiers[0].threshold.n, 5);
    }

    #[test]
    fn parses_mode2_manifest_with_pkcs11_server() {
        let toml_str = r#"
mode = "pkcs11_replacement"

[deployment]
name = "Enterprise PKI"
operator = "Acme Corp"
manifest_version = 1

[pkcs11_server]
slot_count = 8
default_signing_algorithm = "FROST-P256"
default_threshold = { t = 3, n = 5 }
share_storage = "pkcs11-wrap"
hsm_module = "/usr/lib/pkcs11/yubihsm.so"
"#;
        let manifest = parse_manifest(toml_str).expect("parse");
        assert_eq!(manifest.mode, DeploymentMode::Pkcs11Replacement);
        let pkcs11 = manifest.pkcs11_server.expect("pkcs11_server");
        assert_eq!(pkcs11.slot_count, 8);
    }

    #[test]
    fn round_trips_manifest_through_toml() {
        let toml_str = r#"
[deployment]
name = "Round Trip"
operator = "Op"
manifest_version = 1

[transparency]
anchors = ["bitcoin-ots"]
gossip = false

[async_signing]
default_unlock_window_minutes = 120
"#;
        let manifest = parse_manifest(toml_str).expect("parse");
        let reserialized = manifest_to_toml(&manifest).expect("serialize");
        let reparsed = parse_manifest(&reserialized).expect("reparse");
        assert_eq!(manifest.deployment.name, reparsed.deployment.name);
        assert_eq!(
            manifest.async_signing.default_unlock_window_minutes,
            reparsed.async_signing.default_unlock_window_minutes
        );
    }
}
