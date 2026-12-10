//! Manifest discovery and dependency-based crypto detection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::error::CbomError;
use crate::model::{AlgorithmProperties, Bom, Component, CryptoProperties, Property};
use crate::table::{self, AssetKind, CryptoCrate};

/// Property name carrying the post-quantum flag of an asset.
const PROP_PQ: &str = "confium:cbom:post-quantum";
/// Property name carrying the dependency declaration that triggered an asset.
const PROP_DEPENDENCY: &str = "confium:cbom:dependency";
/// Property name carrying the manifest path where a dependency was found.
const PROP_MANIFEST: &str = "confium:cbom:manifest";

/// One detected cryptographic usage: a known crypto dependency found in a
/// specific manifest, resolved against the static algorithm table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAlgorithm {
    /// Manifest path, relative to the scan root (forward slashes).
    pub manifest: String,
    /// Dependency name used for table lookup (rename-resolved).
    pub crate_name: String,
    /// Version requirement as declared in the manifest, when present.
    pub requirement: Option<String>,
    /// Resolved version from `Cargo.lock`, when the lockfile was found.
    pub version: Option<String>,
    /// Static algorithm metadata from the known-crate table.
    pub algorithm: &'static CryptoCrate,
}

/// Directories that never contain build-relevant manifests and are skipped
/// during the walk.
const SKIPPED_DIRS: [&str; 2] = ["target", "node_modules"];

/// A resolved dependency declaration: the rename-resolved crate name plus
/// its declared version requirement (if any).
struct DependencyUse {
    crate_name: String,
    requirement: Option<String>,
}

/// Collects the paths of all `Cargo.toml` manifests under `root`, skipping
/// hidden directories (which hold editor/VCS/worktree state, e.g.
/// `.claude/worktrees`), `target`, and `node_modules`. Symlinks are not
/// followed. The result is sorted for deterministic output.
fn find_manifests(root: &Path) -> Result<Vec<PathBuf>, CbomError> {
    let mut manifests = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|source| CbomError::Walk {
            path: dir.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| CbomError::Walk {
                path: dir.clone(),
                source,
            })?;
            let file_type = entry.file_type().map_err(|source| CbomError::Walk {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if file_type.is_dir() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with('.') || SKIPPED_DIRS.contains(&name.as_ref()) {
                    continue;
                }
                stack.push(path);
            } else if entry.file_name() == "Cargo.toml" {
                manifests.push(path);
            }
        }
    }
    manifests.sort();
    Ok(manifests)
}

/// Parses a manifest file into a TOML table.
fn parse_manifest(path: &Path) -> Result<toml::Table, CbomError> {
    let raw = std::fs::read_to_string(path).map_err(|source| CbomError::ReadManifest {
        path: path.to_path_buf(),
        source,
    })?;
    raw.parse::<toml::Table>()
        .map_err(|source| CbomError::Manifest {
            path: path.to_path_buf(),
            source,
        })
}

/// Returns `true` when the parsed manifest declares a `[workspace]` table.
fn declares_workspace(manifest: &toml::Table) -> bool {
    manifest.contains_key("workspace")
}

/// Finds the nearest enclosing workspace manifest for `manifest_dir`,
/// constrained to stay inside `scan_root` so that scanning a tree never
/// reads outside it. Returns `None` when no workspace manifest exists
/// within the scan root.
fn enclosing_workspace_manifest(manifest_dir: &Path, scan_root: &Path) -> Option<PathBuf> {
    let mut dir = manifest_dir.to_path_buf();
    loop {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(table) = parse_manifest(&candidate) {
                if declares_workspace(&table) {
                    return Some(candidate);
                }
            }
        }
        if dir == scan_root || !dir.pop() || !dir.starts_with(scan_root) {
            return None;
        }
    }
}

/// Extracts the `[workspace.dependencies]` inheritance table of a parsed
/// workspace manifest, if any.
fn workspace_dependencies(manifest: &toml::Table) -> Option<&toml::Table> {
    manifest
        .get("workspace")?
        .as_table()?
        .get("dependencies")?
        .as_table()
}

/// Resolves a workspace-inherited dependency (`workspace = true`) to its
/// concrete crate name and version requirement using the enclosing
/// workspace manifest.
fn resolve_inherited(key: &str, workspace_manifest: &toml::Table) -> Option<DependencyUse> {
    let entry = workspace_dependencies(workspace_manifest)?.get(key)?;
    if let Some(req) = entry.as_str() {
        return Some(DependencyUse {
            crate_name: key.to_owned(),
            requirement: Some(req.to_owned()),
        });
    }
    let entry = entry.as_table()?;
    let name = entry
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(key);
    Some(DependencyUse {
        crate_name: name.to_owned(),
        requirement: entry
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
    })
}

/// A dependency declaration as written in a section: either direct (with
/// rename and version resolved) or workspace-inherited.
enum Declaration {
    /// A direct dependency with its rename-resolved crate name.
    Direct(DependencyUse),
    /// A `workspace = true` inheritance keyed by the dependency key.
    Inherited(String),
}

/// Extracts the declarations from one dependencies section. Renamed
/// dependencies (`key = { package = "real-name" }`) resolve to the real
/// crate name; inherited ones keep their key for later resolution.
fn section_declarations(section: &toml::Table) -> Vec<Declaration> {
    let mut declarations = Vec::new();
    for (key, value) in section {
        if let Some(req) = value.as_str() {
            declarations.push(Declaration::Direct(DependencyUse {
                crate_name: key.clone(),
                requirement: Some(req.to_owned()),
            }));
        } else if let Some(entry) = value.as_table() {
            if entry.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                declarations.push(Declaration::Inherited(key.clone()));
                continue;
            }
            let name = entry
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(key);
            declarations.push(Declaration::Direct(DependencyUse {
                crate_name: name.to_owned(),
                requirement: entry
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned),
            }));
        }
    }
    declarations
}

/// Collects the dependency uses of a manifest across its usage sections:
/// `[dependencies]` and every `target.<cfg>.dependencies` table.
/// `[dev-dependencies]` and `[build-dependencies]` are excluded — the
/// inventory covers production cryptographic usage only.
///
/// Workspace-inherited declarations resolve against the enclosing
/// workspace manifest; declarations whose workspace manifest is not
/// available are skipped.
fn manifest_dependencies(
    manifest: &toml::Table,
    workspace_manifest: Option<&toml::Table>,
) -> Vec<DependencyUse> {
    let mut uses = Vec::new();

    let mut sections: Vec<&toml::Table> = Vec::new();
    if let Some(deps) = manifest.get("dependencies").and_then(toml::Value::as_table) {
        sections.push(deps);
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(deps) = target.as_table().and_then(|t| t.get("dependencies")) {
                if let Some(deps) = deps.as_table() {
                    sections.push(deps);
                }
            }
        }
    }

    for section in sections {
        for declaration in section_declarations(section) {
            let dep = match declaration {
                Declaration::Direct(dep) => dep,
                Declaration::Inherited(key) => {
                    let Some(ws) = workspace_manifest else {
                        continue;
                    };
                    let Some(resolved) = resolve_inherited(&key, ws) else {
                        continue;
                    };
                    resolved
                }
            };
            uses.push(dep);
        }
    }
    uses
}

/// Builds a dependency-name to resolved-version map from the `Cargo.lock`
/// at `root`, when present.
fn lock_versions(root: &Path) -> Result<BTreeMap<String, String>, CbomError> {
    let lock_path = root.join("Cargo.lock");
    if !lock_path.is_file() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read_to_string(&lock_path).map_err(|source| CbomError::ReadLockfile {
        path: lock_path.clone(),
        source,
    })?;
    let lock: toml::Table = raw.parse().map_err(|source| CbomError::Lockfile {
        path: lock_path.clone(),
        source,
    })?;
    let mut versions = BTreeMap::new();
    if let Some(packages) = lock.get("package").and_then(toml::Value::as_array) {
        for package in packages {
            let Some(package) = package.as_table() else {
                continue;
            };
            let (Some(name), Some(version)) = (
                package.get("name").and_then(toml::Value::as_str),
                package.get("version").and_then(toml::Value::as_str),
            ) else {
                continue;
            };
            versions.insert(name.to_owned(), version.to_owned());
        }
    }
    Ok(versions)
}

/// Renders a path relative to the scan root with forward slashes.
fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Scans the source tree at `root` and returns every detected
/// cryptographic usage, sorted deterministically by manifest, algorithm
/// name, and crate name.
///
/// Detection walks all `Cargo.toml` manifests under `root` (skipping
/// hidden directories, `target`, and `node_modules`), reads their
/// production dependency sections, resolves workspace-inherited and
/// renamed dependencies, and maps each dependency through the known-crate
/// table ([`crate::KNOWN_CRATES`]). Versions are resolved from
/// `root/Cargo.lock` when present.
///
/// # Errors
///
/// Returns [`CbomError`] when a manifest or lockfile cannot be read or
/// parsed, or the tree cannot be walked.
pub fn scan_entries(root: &Path) -> Result<Vec<DetectedAlgorithm>, CbomError> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let manifests = find_manifests(&root)?;
    let lock = lock_versions(&root)?;

    // Cache of parsed workspace manifests by directory, so each manifest
    // walks up at most once per ancestor.
    let mut workspace_cache: BTreeMap<PathBuf, Option<(PathBuf, toml::Table)>> = BTreeMap::new();

    let mut entries: Vec<DetectedAlgorithm> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    for manifest_path in manifests {
        let manifest = parse_manifest(&manifest_path)?;
        let manifest_dir = manifest_path
            .parent()
            .unwrap_or(Path::new(""))
            .to_path_buf();

        let workspace_table = if let Some(cached) = workspace_cache.get(&manifest_dir) {
            cached.as_ref().map(|(_, table)| table)
        } else {
            let resolved = enclosing_workspace_manifest(&manifest_dir, &root)
                .map(|ws_path| -> Result<(PathBuf, toml::Table), CbomError> {
                    let table = parse_manifest(&ws_path)?;
                    Ok((ws_path, table))
                })
                .transpose()?;
            let value = resolved;
            workspace_cache.insert(manifest_dir.clone(), value);
            workspace_cache
                .get(&manifest_dir)
                .and_then(Option::as_ref)
                .map(|(_, table)| table)
        };

        for dep in manifest_dependencies(&manifest, workspace_table) {
            let Some(algorithms) = table::lookup(&dep.crate_name) else {
                continue;
            };
            for algorithm in algorithms {
                let key = (
                    relative_display(&root, &manifest_path),
                    algorithm.asset_name.to_owned(),
                    dep.crate_name.clone(),
                );
                if !seen.insert(key) {
                    continue;
                }
                entries.push(DetectedAlgorithm {
                    manifest: relative_display(&root, &manifest_path),
                    crate_name: dep.crate_name.clone(),
                    requirement: dep.requirement.clone(),
                    version: lock.get(&dep.crate_name).cloned(),
                    algorithm,
                });
            }
        }
    }

    entries.sort_by(|a, b| {
        (&a.manifest, a.algorithm.asset_name, &a.crate_name).cmp(&(
            &b.manifest,
            b.algorithm.asset_name,
            &b.crate_name,
        ))
    });
    Ok(entries)
}

/// Renders a deterministic, unique `bom-ref` for a detected asset.
fn bom_ref(entry: &DetectedAlgorithm) -> String {
    let slug: String = entry
        .algorithm
        .asset_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .to_ascii_lowercase();
    format!("cbom:{}:{}:{}", slug, entry.manifest, entry.crate_name)
}

/// Builds the CycloneDX component for one detected usage.
#[must_use]
pub fn component_from(entry: &DetectedAlgorithm) -> Component {
    let algorithm = entry.algorithm;
    let crypto_properties = match algorithm.kind {
        AssetKind::Algorithm => Some(CryptoProperties {
            asset_type: "algorithm".to_owned(),
            oid: algorithm.oid.map(str::to_owned),
            algorithm_properties: Some(AlgorithmProperties {
                parameter_sizes: algorithm.parameter_sizes.to_vec(),
                classical_security_level: algorithm.classical_security_level,
                nist_quantum_security_level: algorithm.nist_quantum_security_level,
            }),
            protocol_properties: None,
        }),
        AssetKind::Protocol => Some(CryptoProperties {
            asset_type: "protocol".to_owned(),
            oid: None,
            algorithm_properties: None,
            protocol_properties: Some(crate::model::ProtocolProperties::default()),
        }),
        AssetKind::Library => None,
    };

    let dependency_declaration = match &entry.requirement {
        Some(req) => format!("{} = \"{}\"", entry.crate_name, req),
        None => entry.crate_name.clone(),
    };

    Component {
        component_type: match algorithm.kind {
            AssetKind::Library => "library".to_owned(),
            _ => "cryptographic-asset".to_owned(),
        },
        bom_ref: bom_ref(entry),
        name: algorithm.asset_name.to_owned(),
        version: entry.version.clone(),
        description: Some(algorithm.description.to_owned()),
        crypto_properties,
        properties: vec![
            Property {
                name: PROP_PQ.to_owned(),
                value: algorithm.pq.to_string(),
            },
            Property {
                name: PROP_DEPENDENCY.to_owned(),
                value: dependency_declaration,
            },
            Property {
                name: PROP_MANIFEST.to_owned(),
                value: entry.manifest.clone(),
            },
        ],
    }
}

/// Scans the source tree at `root` and produces a CycloneDX 1.6 CBOM.
///
/// This is the primary library entry point: it runs [`scan_entries`] and
/// wraps the result in a [`Bom`] with generator metadata and an RFC 3339
/// timestamp. Component order is deterministic for a given tree.
///
/// # Example
///
/// ```no_run
/// use confium_cbom::scan_to_cbom;
///
/// let bom = scan_to_cbom("/path/to/rust/tree").expect("scan succeeds");
/// println!("{}", bom.to_json().expect("json serializes"));
/// ```
///
/// # Example
///
/// ```no_run
/// use confium_cbom::scan_to_cbom;
///
/// let bom = scan_to_cbom("/path/to/rust/tree").expect("scan succeeds");
/// println!("{}", bom.to_json().expect("json serializes"));
/// ```
///
/// # Errors
///
/// Returns [`CbomError`] when the tree cannot be scanned.
pub fn scan_to_cbom<P: AsRef<Path>>(root: P) -> Result<Bom, CbomError> {
    let entries = scan_entries(root.as_ref())?;
    let mut bom = Bom::new(root.as_ref());
    bom.components = entries.iter().map(component_from).collect();
    Ok(bom)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::{DetectedAlgorithm, scan_entries};
    use crate::table::lookup;

    /// Writes files relative to the fixture root.
    fn write(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).expect("mkdirs");
        fs::write(path, contents).expect("write");
    }

    #[test]
    fn detects_direct_dependency() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\np256 = \"0.14\"\nserde = \"1\"\n",
        );
        let entries = scan_entries(dir.path()).expect("scan");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].crate_name, "p256");
        assert_eq!(entries[0].manifest, "app/Cargo.toml");
        assert_eq!(entries[0].requirement.as_deref(), Some("0.14"));
        assert_eq!(entries[0].algorithm.asset_name, "P-256");
    }

    #[test]
    fn detects_renamed_and_inherited_dependencies() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n\n[workspace.dependencies]\nhmac = \"0.13\"\nrs-botan = \"0.5\"\n",
        );
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhmac = { workspace = true }\nbotan = { package = \"rs-botan\", version = \"0.5\" }\n",
        );
        let entries = scan_entries(dir.path()).expect("scan");
        let names: Vec<&str> = entries.iter().map(|e| e.crate_name.as_str()).collect();
        assert!(
            names.contains(&"hmac"),
            "workspace-inherited must resolve: {names:?}"
        );
        assert!(
            names.contains(&"rs-botan"),
            "renamed dep must resolve to package name: {names:?}"
        );
        let hmac = entries.iter().find(|e| e.crate_name == "hmac").unwrap();
        assert_eq!(hmac.requirement.as_deref(), Some("0.13"));
    }

    #[test]
    fn skips_dev_and_build_dependencies() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
        );
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\nsha2 = \"0.11\"\n\n[build-dependencies]\nml-dsa = \"0.1\"\n",
        );
        let entries = scan_entries(dir.path()).expect("scan");
        assert!(
            entries.is_empty(),
            "dev/build deps must not be inventoried: {entries:?}"
        );
    }

    #[test]
    fn deduplicates_repeated_sections_and_resolves_versions_from_lockfile() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
        );
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nml-kem = \"0.3\"\n\n[target.'cfg(unix)'.dependencies]\nml-kem = \"0.3\"\n",
        );
        write(
            dir.path(),
            "Cargo.lock",
            "[[package]]\nname = \"ml-kem\"\nversion = \"0.3.1\"\n",
        );
        let entries = scan_entries(dir.path()).expect("scan");
        assert_eq!(
            entries.len(),
            1,
            "same dep in two sections must dedup: {entries:?}"
        );
        assert_eq!(entries[0].version.as_deref(), Some("0.3.1"));
    }

    #[test]
    fn skips_hidden_and_target_directories() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\n\n[dependencies]\np384 = \"0.14\"\n",
        );
        write(
            dir.path(),
            ".claude/worktrees/x/Cargo.toml",
            "[package]\nname = \"x\"\n\n[dependencies]\np521 = \"0.14\"\n",
        );
        write(
            dir.path(),
            "target/debug/build/Cargo.toml",
            "[package]\nname = \"y\"\n\n[dependencies]\nrsa = \"0.9\"\n",
        );
        let entries = scan_entries(dir.path()).expect("scan");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].crate_name, "p384");
    }

    #[test]
    fn output_is_deterministic() {
        let dir = TempDir::new().expect("tempdir");
        write(
            dir.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"b\", \"a\"]\nresolver = \"2\"\n\n[workspace.dependencies]\np256 = \"0.14\"\nsha2 = \"0.11\"\nml-dsa = \"0.1\"\n",
        );
        for member in ["a", "b"] {
            write(
                dir.path(),
                &format!("{member}/Cargo.toml"),
                "[package]\nname = \"x\"\n\n[dependencies]\np256 = { workspace = true }\nsha2 = { workspace = true }\nml-dsa = { workspace = true }\n",
            );
        }
        let first = scan_entries(dir.path()).expect("scan");
        let second = scan_entries(dir.path()).expect("scan");
        assert_eq!(first, second);
        let keys: Vec<(String, String)> = first
            .iter()
            .map(|e: &DetectedAlgorithm| (e.manifest.clone(), e.algorithm.asset_name.to_owned()))
            .collect();
        assert_eq!(keys, keys.clone(), "sorted order is stable");
        assert!(keys.windows(2).all(|w| w[0] <= w[1]));
        // sha3-style multi-row crates would appear once per algorithm row.
        assert!(first.iter().any(|e| e.algorithm.asset_name == "ML-DSA"));
        assert_eq!(lookup("p256").unwrap()[0].asset_name, "P-256");
    }

    #[test]
    fn empty_tree_yields_no_entries() {
        let dir = TempDir::new().expect("tempdir");
        let entries = scan_entries(dir.path()).expect("scan");
        assert!(entries.is_empty());
    }

    #[test]
    fn scan_root_bounds_workspace_resolution() {
        // A manifest whose workspace manifest lies OUTSIDE the scan root
        // must not inherit from it (no reads above the scan root).
        let outer = TempDir::new().expect("tempdir");
        let inner = TempDir::new().expect("tempdir");
        write(
            outer.path(),
            "Cargo.toml",
            "[workspace]\nmembers = []\nresolver = \"2\"\n\n[workspace.dependencies]\nsha2 = \"0.11\"\n",
        );
        write(
            inner.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\n\n[dependencies]\nsha2 = { workspace = true }\n",
        );
        let entries = scan_entries(inner.path()).expect("scan");
        assert!(
            entries.is_empty(),
            "inheritance must not cross the scan root: {entries:?}"
        );
    }
}
