// PGP signing of the generated manifest.
//
// detached ASCII-armored PGP signatures stored under `sigs/<publisher>.asc`.
// We shell out to the system `gpg` rather than embedding a crypto
// library: the publish ceremony already trusts the author's local GPG
// keyring, and shelling avoids pulling PGP into the Confium binary
// dependency surface.
//
// The `ml-dsa` feature adds a post-quantum alternative:
// [`sign_manifest_ml_dsa`] signs the manifest bytes with a
// `confium-transparency` checkpoint signer (ML-DSA-65/87 per FIPS
// 204; Ed25519 works too), and [`verify_manifest_signature`] checks a
// detached signature against the standard-encoded public key. The
// manifest format is unchanged — the signature stays detached (under
// `sigs/`), and only the signature itself plus the algorithm name are
// recorded.

use std::path::Path;
use std::process::Command;

#[cfg(feature = "ml-dsa")]
use snafu::IntoError;
use snafu::{ResultExt, Snafu};

#[derive(Snafu, Debug)]
pub enum SignError {
    #[snafu(display("gpg not found on PATH; install GnuPG to sign releases"))]
    GpgMissing { source: std::io::Error },

    #[snafu(display(
        "gpg exited with status {exit_code} while signing {}\nstderr: {stderr}",
        manifest_path.display()
    ))]
    GpgFailed {
        exit_code: i32,
        stderr: String,
        manifest_path: Box<Path>,
    },

    /// The manifest signature algorithm needs the `ml-dsa` cargo
    /// feature, which was not compiled in.
    #[cfg(feature = "ml-dsa")]
    #[snafu(display("manifest signature failed: {source}"))]
    Checkpoint {
        /// The underlying checkpoint-signing error.
        source: confium_transparency::CheckpointError,
    },

    /// The signature names an algorithm this build does not know.
    #[cfg(feature = "ml-dsa")]
    #[snafu(display("unknown manifest signature algorithm: {algorithm}"))]
    UnknownAlgorithm {
        /// The unrecognized algorithm name from the signature.
        algorithm: String,
    },
}

pub type Result<T> = std::result::Result<T, SignError>;

/// Sign the manifest at `manifest_path` with the publisher's key,
/// returning the detached ASCII-armored signature bytes.
///
/// `signing_key` is passed to `gpg --local-user`. It may be a key-id,
/// fingerprint, or path to a key file that gpg knows how to resolve.
/// When `dry_run` is true, returns a placeholder signature string
/// without invoking gpg or touching disk.
pub fn sign_manifest(manifest_path: &Path, signing_key: &str, dry_run: bool) -> Result<Vec<u8>> {
    if dry_run {
        return Ok(
            b"-----BEGIN PGP SIGNATURE-----\n[dry-run placeholder]\n-----END PGP SIGNATURE-----\n"
                .to_vec(),
        );
    }

    let output = Command::new("gpg")
        .args([
            "--detach-sign",
            "--armor",
            "--batch",
            "--yes",
            "--local-user",
            signing_key,
            "--output",
            "-", // stream signature to stdout
        ])
        .arg(manifest_path)
        .output()
        .context(GpgMissingSnafu)?;

    if !output.status.success() {
        let manifest_path_boxed: Box<Path> = Box::from(manifest_path);
        return GpgFailedSnafu {
            exit_code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            manifest_path: manifest_path_boxed,
        }
        .fail();
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_returns_placeholder_without_gpg() {
        let got = sign_manifest(std::path::Path::new("/nonexistent"), "key", true).unwrap();
        let s = String::from_utf8(got).unwrap();
        assert!(s.contains("BEGIN PGP SIGNATURE"));
        assert!(s.contains("dry-run placeholder"));
    }
}

// --- ML-DSA manifest signing (`ml-dsa` feature) ---

/// A detached manifest signature produced by an ML-DSA (or Ed25519)
/// signer: the algorithm's wire name, the standard-encoded public key,
/// and the standard-encoded signature over the manifest bytes. The
/// manifest format itself is unchanged — this rides alongside it.
#[cfg(feature = "ml-dsa")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSignature {
    /// The algorithm's wire name (`"ML-DSA-65"`, `"ML-DSA-87"`, or
    /// `"ed25519"`) as returned by
    /// [`confium_transparency::CheckpointAlgorithm::name`].
    pub algorithm: &'static str,
    /// The standard-encoded public key verifiers pin.
    pub public_key: Vec<u8>,
    /// The standard-encoded signature over the manifest bytes.
    pub signature: Vec<u8>,
}

/// Sign the manifest bytes with the given signer, returning the
/// detached [`ManifestSignature`].
///
/// Accepts any [`confium_transparency::CheckpointSigner`] variant —
/// ML-DSA-65/87 are the post-quantum path; the Ed25519 variant works
/// for the classical baseline. Signing is deterministic (RFC 8032 /
/// FIPS 204), so the same seed reproduces the same signature.
///
/// # Errors
///
/// [`SignError::Checkpoint`] — including
/// [`confium_transparency::CheckpointError::UnsupportedAlgorithm`]
/// when a post-quantum signer is passed but the build lacks the
/// `ml-dsa` backing feature.
#[cfg(feature = "ml-dsa")]
pub fn sign_manifest_ml_dsa(
    signer: &confium_transparency::CheckpointSigner,
    manifest_bytes: &[u8],
) -> Result<ManifestSignature> {
    let public_key = signer
        .public_key()
        .map_err(|source| CheckpointSnafu.into_error(source))?;
    let signature = signer
        .sign(manifest_bytes)
        .map_err(|source| CheckpointSnafu.into_error(source))?;
    Ok(ManifestSignature {
        algorithm: signer.algorithm_name(),
        public_key,
        signature,
    })
}

/// Verify a detached manifest signature against the standard-encoded
/// public key, dispatching on the algorithm's wire name.
///
/// # Errors
///
/// [`SignError::UnknownAlgorithm`] for a name no checkpoint algorithm
/// carries; [`SignError::Checkpoint`] for malformed encodings,
/// verification failures, and post-quantum algorithms in builds
/// without the `ml-dsa` backing feature.
#[cfg(feature = "ml-dsa")]
pub fn verify_manifest_signature(
    algorithm: &str,
    public_key: &[u8],
    manifest_bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    let alg = confium_transparency::CheckpointAlgorithm::from_name(algorithm)
        .ok_or_else(|| UnknownAlgorithmSnafu { algorithm }.build())?;
    alg.verify(public_key, manifest_bytes, signature)
        .map_err(|source| CheckpointSnafu.into_error(source))
}

#[cfg(feature = "ml-dsa")]
#[cfg(test)]
mod ml_dsa_tests {
    use super::*;
    use crate::manifest::{self, ManifestInput};
    use confium_transparency::CheckpointAlgorithm;
    use std::collections::BTreeMap;

    /// Realistic manifest bytes: the same shape the publishing flow
    /// writes to disk.
    fn manifest_bytes() -> Vec<u8> {
        let metadata = crate::load::PluginMetadata::default();
        let interfaces = BTreeMap::from([("hash".to_string(), 0u8)]);
        let algorithms = BTreeMap::from([("hash".to_string(), vec!["SHA-256".to_string()])]);
        let input = ManifestInput {
            metadata: &metadata,
            publisher: "ribose",
            cli_name: Some("botan"),
            cli_version: Some("3.2.0"),
            interfaces: &interfaces,
            algorithms: &algorithms,
            artifact_url: "https://example.com/x.dylib".into(),
            artifact_size: 1024,
            artifact_sha256: "abc123".into(),
            contract_version: 0,
            min_runtime: "0.3.0",
            mirrors: Vec::new(),
        };
        manifest::to_toml(&manifest::build(&input))
            .unwrap()
            .into_bytes()
    }

    fn sign_verify_round_trip(algorithm: confium_transparency::CheckpointAlgorithm) {
        let signer = confium_transparency::CheckpointSigner::from_seed(algorithm, &[5u8; 32]);
        let bytes = manifest_bytes();

        let sig = sign_manifest_ml_dsa(&signer, &bytes).unwrap();
        assert_eq!(sig.algorithm, algorithm.name());
        assert_eq!(sig.public_key.len(), algorithm.public_key_len());
        assert_eq!(sig.signature.len(), algorithm.signature_len());
        verify_manifest_signature(sig.algorithm, &sig.public_key, &bytes, &sig.signature).unwrap();
    }

    #[test]
    fn ml_dsa_65_manifest_sign_verify() {
        sign_verify_round_trip(CheckpointAlgorithm::MlDsa65);
    }

    #[test]
    fn ml_dsa_87_manifest_sign_verify() {
        sign_verify_round_trip(CheckpointAlgorithm::MlDsa87);
    }

    #[test]
    fn ed25519_manifest_sign_verify() {
        sign_verify_round_trip(CheckpointAlgorithm::Ed25519);
    }

    #[test]
    fn tampered_manifest_is_rejected() {
        let signer = confium_transparency::CheckpointSigner::generate(CheckpointAlgorithm::MlDsa65);
        let bytes = manifest_bytes();
        let sig = sign_manifest_ml_dsa(&signer, &bytes).unwrap();

        let mut tampered = bytes.clone();
        let flip = tampered.len() / 2;
        tampered[flip] ^= 0x01;
        assert!(
            verify_manifest_signature("ML-DSA-65", &sig.public_key, &tampered, &sig.signature)
                .is_err()
        );

        // Tampered signature rejected.
        let mut bad_sig = sig.signature.clone();
        bad_sig[64] ^= 0x01;
        assert!(verify_manifest_signature("ML-DSA-65", &sig.public_key, &bytes, &bad_sig).is_err());

        // Wrong public key rejected.
        let other = confium_transparency::CheckpointSigner::generate(CheckpointAlgorithm::MlDsa65);
        assert!(
            verify_manifest_signature(
                "ML-DSA-65",
                &other.public_key().unwrap(),
                &bytes,
                &sig.signature
            )
            .is_err()
        );
    }

    #[test]
    fn unknown_algorithm_is_rejected() {
        let err = verify_manifest_signature("RSA-PSS", &[0u8; 32], b"m", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, SignError::UnknownAlgorithm { .. }));
    }
}
