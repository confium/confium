//! Errors produced while scanning a source tree for cryptographic usage.

use std::path::PathBuf;

/// Errors emitted by [`crate::scan_to_cbom`] and [`crate::scan_entries`].
#[derive(Debug, thiserror::Error)]
pub enum CbomError {
    /// A `Cargo.toml` manifest could not be read.
    #[error("failed to read manifest {path}: {source}")]
    ReadManifest {
        /// Path of the manifest that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A `Cargo.toml` manifest could not be parsed as TOML.
    #[error("failed to parse manifest {path}: {source}")]
    Manifest {
        /// Path of the manifest that could not be parsed.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },
    /// A `Cargo.lock` could not be read.
    #[error("failed to read lockfile {path}: {source}")]
    ReadLockfile {
        /// Path of the lockfile that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A `Cargo.lock` could not be parsed as TOML.
    #[error("failed to parse lockfile {path}: {source}")]
    Lockfile {
        /// Path of the lockfile that could not be parsed.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },
    /// The scan root could not be traversed.
    #[error("failed to walk {path}: {source}")]
    Walk {
        /// Directory that could not be traversed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}
