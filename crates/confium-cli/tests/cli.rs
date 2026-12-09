// Integration tests for the `confium` CLI sub-commands.
//
// These spawn the compiled binary (via `cargo run --quiet`) so the
// `CONFium_HOME` / `CONFium_REGISTRY_DIR` env vars take effect in the
// child process. Each test owns a fresh tempdir so there's no shared
// state.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// Run the CLI binary with the given home + (optional) registry dir,
/// returning (status, stdout, stderr).
fn run(
    home: &PathBuf,
    registry_dir: Option<&PathBuf>,
    args: &[&str],
) -> (std::process::ExitStatus, String, String) {
    let mut cmd = Command::new("cargo");
    cmd.arg("run").arg("--quiet").arg("--");
    // SAFETY: we set env vars on the child Command only, not the
    // process environment. This is sound.
    cmd.env("CONFium_HOME", home);
    if let Some(dir) = registry_dir {
        cmd.env("CONFium_REGISTRY_DIR", dir);
    }
    for a in args {
        cmd.arg(a);
    }
    let output = cmd.output().expect("failed to spawn `cargo run`");
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Materialise a minimal registry site (index.toml, per-plugin index,
/// one manifest) into `dir`. Mirrors the layout in `sites/registry/`.
fn write_registry_site(dir: &Path) {
    use std::fs;
    fs::create_dir_all(dir.join("plugins/botan/3.2.0")).unwrap();
    fs::write(
        dir.join("index.toml"),
        r#"
[[plugin]]
name = "botan"
latest = "3.2.0"
description = "Botan crypto provider plugin"
publishers = ["ribose"]
versions-url = "/plugins/botan/index.toml"
"#,
    )
    .unwrap();
    fs::write(
        dir.join("plugins/botan/index.toml"),
        r#"
name = "botan"
latest = "3.2.0"
description = "Botan crypto provider plugin"

[[version]]
version = "3.2.0"
manifest-url = "/plugins/botan/3.2.0/manifest.toml"
"#,
    )
    .unwrap();
    fs::write(
        dir.join("plugins/botan/3.2.0/manifest.toml"),
        r#"
[plugin]
name = "botan"
version = "3.2.0"
publisher = "ribose"
license = "BSD-2-Clause"
homepage = "https://botan.randombit.net"

[interfaces]
hash = 0
aead = 0

[algorithms]
hash = ["SHA-256", "SHA-512"]
aead = ["AES-256-GCM"]

[artifact]
url = "https://example.test/botan.so"
size = 0
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"#,
    )
    .unwrap();
}

#[test]
fn list_on_empty_plugin_dir_says_no_plugins() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["list"]);
    assert!(
        status.success(),
        "`confium list` should succeed on empty dir"
    );
    assert!(
        stdout.contains("no plugins installed"),
        "expected empty-state message, got: {stdout:?}"
    );
}

#[test]
fn trust_list_on_empty_store_says_no_trusted() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["trust", "list"]);
    assert!(
        status.success(),
        "`confium trust list` should succeed on empty store"
    );
    assert!(
        stdout.contains("no trusted publishers"),
        "expected empty trust-store message, got: {stdout:?}"
    );
}

#[test]
fn trust_add_then_list_shows_publisher() {
    let home = TempDir::new().unwrap();
    let home = home.path().to_path_buf();
    let (status, _, stderr) = run(
        &home,
        None,
        &["trust", "add", "ribose", "--key", "E73B0000B13F"],
    );
    assert!(
        status.success(),
        "`confium trust add` should succeed: {stderr}"
    );
    let (status, stdout, _stderr) = run(&home, None, &["trust", "list"]);
    assert!(status.success(), "`confium trust list` should succeed");
    assert!(
        stdout.contains("ribose"),
        "trusted publisher list should include ribose: {stdout:?}"
    );
}

#[test]
fn trust_remove_unknown_exits_nonzero() {
    let home = TempDir::new().unwrap();
    let (status, _stdout, stderr) = run(
        &home.path().to_path_buf(),
        None,
        &["trust", "remove", "ghost"],
    );
    assert!(
        !status.success(),
        "removing an unknown publisher should fail"
    );
    assert!(
        stderr.contains("not trusted"),
        "expected a not-trusted message, got: {stderr:?}"
    );
}

#[test]
fn remove_unknown_plugin_exits_nonzero() {
    let home = TempDir::new().unwrap();
    let (status, _stdout, stderr) = run(&home.path().to_path_buf(), None, &["remove", "ghost"]);
    assert!(!status.success(), "removing an unknown plugin should fail");
    assert!(
        stderr.contains("not installed"),
        "expected a not-installed message, got: {stderr:?}"
    );
}

#[test]
fn config_set_get_round_trip() {
    let home = TempDir::new().unwrap();
    let home = home.path().to_path_buf();
    let (status, _, stderr) = run(
        &home,
        None,
        &["config", "set", "registry.default", "https://x.test"],
    );
    assert!(status.success(), "`config set` should succeed: {stderr}");
    let (status, stdout, _stderr) = run(&home, None, &["config", "get", "registry.default"]);
    assert!(status.success(), "`config get` should succeed");
    assert!(
        stdout.contains("https://x.test"),
        "expected the value back, got: {stdout:?}"
    );
}

#[test]
fn config_get_unset_key_exits_nonzero() {
    let home = TempDir::new().unwrap();
    let (status, _stdout, stderr) = run(
        &home.path().to_path_buf(),
        None,
        &["config", "get", "registry.default"],
    );
    assert!(!status.success(), "getting an unset key should fail");
    assert!(
        stderr.contains("not set"),
        "expected a not-set message, got: {stderr:?}"
    );
}

#[test]
fn config_show_on_empty_dir_shows_placeholder() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["config", "show"]);
    assert!(status.success(), "`config show` should succeed on empty");
    assert!(
        stdout.contains("no configuration"),
        "expected empty-config placeholder, got: {stdout:?}"
    );
}

#[test]
fn search_with_registry_dir_lists_matching_plugins() {
    let registry = TempDir::new().unwrap();
    let registry = registry.path().to_path_buf();
    write_registry_site(&registry);

    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(
        &home.path().to_path_buf(),
        Some(&registry),
        &["search", "hash"],
    );
    assert!(status.success(), "`confium search hash` should succeed");
    assert!(
        stdout.contains("botan"),
        "search should list botan: {stdout:?}"
    );
}

#[test]
fn search_filters_by_algorithm() {
    let registry = TempDir::new().unwrap();
    let registry = registry.path().to_path_buf();
    write_registry_site(&registry);

    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(
        &home.path().to_path_buf(),
        Some(&registry),
        &["search", "hash", "SHA-256"],
    );
    assert!(
        status.success(),
        "`confium search hash SHA-256` should succeed"
    );
    assert!(
        stdout.contains("botan"),
        "search by algo should list botan: {stdout:?}"
    );

    // An algorithm nobody implements -> no matches.
    let (status, stdout, _stderr) = run(
        &home.path().to_path_buf(),
        Some(&registry),
        &["search", "hash", "DEFINITELY-NOT-AN-ALGO"],
    );
    assert!(status.success());
    assert!(
        stdout.contains("no plugins match"),
        "expected no-match message, got: {stdout:?}"
    );
}

#[test]
fn info_reads_from_registry_when_version_pinned() {
    let registry = TempDir::new().unwrap();
    let registry = registry.path().to_path_buf();
    write_registry_site(&registry);

    let home = TempDir::new().unwrap();
    let (status, stdout, stderr) = run(
        &home.path().to_path_buf(),
        Some(&registry),
        &["info", "botan@3.2.0"],
    );
    assert!(
        status.success(),
        "`confium info botan@3.2.0` should succeed: {stderr}"
    );
    assert!(
        stdout.contains("botan"),
        "info output should mention botan: {stdout:?}"
    );
    assert!(
        stdout.contains("3.2.0"),
        "info output should mention version: {stdout:?}"
    );
    assert!(
        stdout.contains("ribose"),
        "info output should mention publisher: {stdout:?}"
    );
}

#[test]
fn update_with_no_plugins_says_so() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["update"]);
    assert!(status.success(), "`confium update` on empty should succeed");
    assert!(
        stdout.contains("no plugins installed"),
        "expected empty message, got: {stdout:?}"
    );
}

#[test]
fn version_subcommand_still_works() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["version"]);
    assert!(status.success(), "`confium version` should succeed");
    let expected = env!("CARGO_PKG_VERSION");
    assert!(
        stdout.contains(&format!("confium {expected}")),
        "expected version line, got: {stdout:?}"
    );
}

#[test]
fn unknown_subcommand_exits_nonzero() {
    // clap rejects unknown subcommands with exit code 2 and a usage
    // error. Kept from the original scaffold test.
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--", "definitely-not-a-subcommand"])
        .output()
        .expect("failed to spawn `cargo run`");
    assert!(
        !output.status.success(),
        "unknown subcommand should fail, but exited successfully",
    );
}

// ---------------------------------------------------------------------------
// `confium ceremony` — auditable dealer ceremonies (confium-ceremony).
//
// The CLI crate is bin-only (no lib target), so these tests exercise the
// command surface through the binary, like every test above. The RSA
// fixture mirrors `confium-ceremony`'s own round-trip tests.
// ---------------------------------------------------------------------------

/// PKCS#1 RSA-2048 private key, the same fixture bytes
/// `confium-ceremony/tests/fixtures/rsa2048.pem` carries.
const RSA2048_PEM: &str = include_str!("fixtures/rsa2048.pem");

/// A valid 32-byte P-256 dealer scalar (nonzero, below the curve
/// order, like the fixed keys in `confium-ceremony`'s tests).
fn write_p256_key(dir: &Path) -> PathBuf {
    let path = dir.join("p256-key.bin");
    std::fs::write(&path, vec![0x11u8; 32]).unwrap();
    path
}

/// Read a JSON file into a `serde_json::Value`.
fn read_json(path: &Path) -> serde_json::Value {
    let bytes = std::fs::read(path).expect("artifact file exists");
    serde_json::from_slice(&bytes).expect("artifact is valid JSON")
}

#[test]
fn ceremony_schemes_lists_dealer_schemes_with_security_levels() {
    let home = TempDir::new().unwrap();
    let (status, stdout, _stderr) = run(&home.path().to_path_buf(), None, &["ceremony", "schemes"]);
    assert!(status.success(), "`ceremony schemes` should succeed");
    for scheme in [
        "CMP20-ECDSA-P256-Dealer",
        "CMP20-ECDSA-P384-Dealer",
        "Shoup-RSA2048-Dealer",
        "Shoup-RSA3072-Dealer",
        "Shoup-RSA4096-Dealer",
        "Threshold-ML-DSA-44-DEALER",
        "Threshold-ML-DSA-65-DEALER",
        "Threshold-ML-DSA-87-DEALER",
    ] {
        assert!(
            stdout.contains(scheme),
            "schemes should list {scheme}: {stdout:?}"
        );
    }
    assert!(
        stdout.contains("128-bit"),
        "security levels shown: {stdout:?}"
    );
    assert!(
        stdout.contains("Category 5"),
        "ML-DSA categories shown: {stdout:?}"
    );

    // --json form parses and covers the same set.
    let (status, stdout, _stderr) = run(
        &home.path().to_path_buf(),
        None,
        &["ceremony", "schemes", "--json"],
    );
    assert!(status.success(), "`ceremony schemes --json` should succeed");
    let entries: Vec<serde_json::Value> =
        serde_json::from_str(stdout.trim()).expect("schemes JSON array");
    assert_eq!(entries.len(), 8, "all dealer schemes listed");
    assert!(
        entries
            .iter()
            .any(|e| e["scheme"] == "CMP20-ECDSA-P256-Dealer")
    );
    assert!(entries.iter().all(|e| e["security_level"].is_string()));
}

#[test]
fn ceremony_split_verify_attest_rotate_round_trip() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let transcript = work.join("transcript.json");

    // split: transcript JSON only, share material never on stdout.
    let (status, stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(
        status.success(),
        "`ceremony split` should succeed: {stderr}"
    );
    let key_hex = "1".repeat(64); // hex of the 0x11-repeated key material
    assert!(
        !stdout.contains(&key_hex),
        "key material must never reach stdout: {stdout:?}"
    );
    let t = read_json(&transcript);
    let t_text = serde_json::to_string(&t).unwrap();
    assert!(
        !t_text.contains(&key_hex),
        "transcript must not embed the key material: {t_text:?}"
    );
    assert_eq!(t["scheme"], "CMP20-ECDSA-P256-Dealer");
    assert_eq!(t["threshold"], 2);
    assert_eq!(t["parties"].as_array().unwrap().len(), 3);
    assert_eq!(
        t["share_deliveries"].as_array().unwrap().len(),
        3,
        "one delivery per party"
    );
    let digest = t["digest"].as_str().unwrap().to_owned();
    assert_eq!(digest.len(), 64, "hash-chain head is a SHA-256 hex digest");

    // verify: exit 0 with a human summary.
    let (status, stdout, _stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--transcript",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "fresh transcript verifies");
    assert!(
        stdout.contains("transcript valid"),
        "human summary: {stdout:?}"
    );

    // verify --json: structured verdict.
    let (status, stdout, _stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--json",
            "--transcript",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "JSON verdict succeeds");
    let verdict =
        serde_json::from_str::<serde_json::Value>(stdout.trim()).expect("verdict is JSON");
    assert_eq!(verdict["valid"], true);
    assert_eq!(verdict["digest"], digest.as_str());

    // attest: destruction attestation next to the transcript.
    let attestation = work.join("attestation.json");
    let (status, stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "attest",
            "--transcript",
            transcript.to_str().unwrap(),
            "--out",
            attestation.to_str().unwrap(),
        ],
    );
    assert!(
        status.success(),
        "`ceremony attest` should succeed: {stderr}"
    );
    assert!(
        stdout.contains("hash-bound"),
        "unkeyed attestation is hash-bound: {stdout:?}"
    );
    let a = read_json(&attestation);
    assert_eq!(a["kind"], "digest");
    assert_eq!(a["transcript_digest"], digest.as_str());

    // rotate: higher threshold, chained to the old digest.
    let rotated = work.join("rotated.json");
    let (status, stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "rotate",
            "--transcript",
            transcript.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--threshold",
            "3",
            "--parties",
            "3",
            "--out",
            rotated.to_str().unwrap(),
        ],
    );
    assert!(
        status.success(),
        "`ceremony rotate` should succeed: {stderr}"
    );
    assert!(
        stdout.contains(&format!("chained from: {digest}")),
        "rotation chains to the old digest: {stdout:?}"
    );
    let t2 = read_json(&rotated);
    assert_eq!(t2["threshold"], 3);
    assert_eq!(
        t2["rotated_from"],
        digest.as_str(),
        "new transcript chains to the old digest"
    );

    // The rotated transcript verifies too.
    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--transcript",
            rotated.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "rotated transcript verifies: {stderr}");
}

#[test]
fn ceremony_split_accepts_rsa_pkcs1_pem() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = work.join("rsa2048.pem");
    std::fs::write(&key, RSA2048_PEM).unwrap();
    let transcript = work.join("transcript.json");

    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "Shoup-RSA2048-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "RSA PEM split should succeed: {stderr}");
    let t = read_json(&transcript);
    assert_eq!(t["scheme"], "Shoup-RSA2048-Dealer");
    assert!(
        t["commitments"].is_string(),
        "RSA exposes its Feldman commitment list at transcript level"
    );

    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--transcript",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "RSA transcript verifies: {stderr}");
}

#[test]
fn ceremony_verify_rejects_tampered_transcript_with_exit_code_1() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let transcript = work.join("transcript.json");

    let (status, _, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "setup split failed: {stderr}");

    // Tamper the threshold: structurally valid JSON, broken hash chain.
    let mut t = read_json(&transcript);
    t["threshold"] = serde_json::json!(3);
    let tampered = work.join("tampered.json");
    std::fs::write(&tampered, serde_json::to_string_pretty(&t).unwrap()).unwrap();

    let (status, stdout, _stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--transcript",
            tampered.to_str().unwrap(),
        ],
    );
    assert_eq!(status.code(), Some(1), "tampered transcript exits 1");
    assert!(
        stdout.contains("transcript REJECTED"),
        "human summary flags rejection: {stdout:?}"
    );

    // --json form: same exit code, structured verdict.
    let (status, stdout, _stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "verify",
            "--json",
            "--transcript",
            tampered.to_str().unwrap(),
        ],
    );
    assert_eq!(
        status.code(),
        Some(1),
        "tampered transcript exits 1 in JSON mode"
    );
    let verdict =
        serde_json::from_str::<serde_json::Value>(stdout.trim()).expect("verdict is JSON");
    assert_eq!(verdict["valid"], false);
    assert!(
        verdict["error"].as_str().unwrap().contains("mismatch"),
        "digest mismatch surfaced: {verdict}"
    );
}

#[test]
fn ceremony_split_unknown_scheme_exits_nonzero() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-SIGN",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            work.join("t.json").to_str().unwrap(),
        ],
    );
    assert!(!status.success(), "unknown scheme must fail");
    assert!(
        stderr.contains("unknown dealer scheme"),
        "expected unknown-scheme message, got: {stderr:?}"
    );
}

#[test]
fn ceremony_split_bad_key_material_maps_driver_error() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let short_key = work.join("short.bin");
    std::fs::write(&short_key, vec![0x11u8; 31]).unwrap();
    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            short_key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            work.join("t.json").to_str().unwrap(),
        ],
    );
    assert!(!status.success(), "wrong-length key material must fail");
    assert!(
        stderr.contains("key material rejected"),
        "library error surfaced verbatim, got: {stderr:?}"
    );
}

#[test]
fn ceremony_rotate_rejects_party_count_change() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let transcript = work.join("transcript.json");
    let (status, _, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "setup split failed: {stderr}");

    let (status, _stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "rotate",
            "--transcript",
            transcript.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--threshold",
            "2",
            "--parties",
            "5",
            "--out",
            work.join("rotated.json").to_str().unwrap(),
        ],
    );
    assert!(!status.success(), "roster change must fail");
    assert!(
        stderr.contains("rotation keeps the source roster"),
        "expected roster message, got: {stderr:?}"
    );
}

#[test]
fn ceremony_split_shares_dir_delivers_transcript_digest_blobs() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let shares = work.join("shares");
    let transcript = work.join("t.json");
    let (status, stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
            "--shares-dir",
            shares.to_str().unwrap(),
        ],
    );
    assert!(
        status.success(),
        "split with --shares-dir succeeds: {stderr}"
    );
    assert!(
        stdout.contains("shares delivered to"),
        "delivery summary shown: {stdout:?}"
    );

    let t = read_json(&transcript);
    let deliveries = t["share_deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 3, "one delivery per party");
    for delivery in deliveries {
        let party = delivery["party"].as_str().unwrap();
        let index = delivery["party_index"].as_u64().unwrap();
        let path = shares.join(format!("{index}-{party}.share"));
        let bytes =
            std::fs::read(&path).unwrap_or_else(|e| panic!("share file {}: {e}", path.display()));
        assert!(!bytes.is_empty(), "{} is empty", path.display());
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            delivery["share_digest"].as_str().unwrap(),
            "delivered blob must hash to the transcript's recorded digest for {party}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{} must be 0600", path.display());
        }
    }
}

#[test]
fn ceremony_rotate_shares_dir_delivers_chained_digest_blobs() {
    let home = TempDir::new().unwrap();
    let work = home.path().to_path_buf();
    let key = write_p256_key(&work);
    let transcript = work.join("transcript.json");
    let (status, _, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "split",
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--key-file",
            key.to_str().unwrap(),
            "--threshold",
            "2",
            "--parties",
            "3",
            "--out",
            transcript.to_str().unwrap(),
        ],
    );
    assert!(status.success(), "setup split failed: {stderr}");

    let shares = work.join("rotated-shares");
    let rotated = work.join("rotated.json");
    let (status, stdout, stderr) = run(
        &work,
        None,
        &[
            "ceremony",
            "rotate",
            "--transcript",
            transcript.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--scheme",
            "CMP20-ECDSA-P256-Dealer",
            "--threshold",
            "3",
            "--parties",
            "3",
            "--out",
            rotated.to_str().unwrap(),
            "--shares-dir",
            shares.to_str().unwrap(),
        ],
    );
    assert!(
        status.success(),
        "rotate with --shares-dir succeeds: {stderr}"
    );
    assert!(
        stdout.contains("shares delivered to"),
        "delivery summary shown: {stdout:?}"
    );

    let source = read_json(&transcript);
    let new = read_json(&rotated);
    assert_eq!(
        new["rotated_from"].as_str().unwrap(),
        source["digest"].as_str().unwrap(),
        "rotation must chain to the source digest"
    );
    for delivery in new["share_deliveries"].as_array().unwrap() {
        let party = delivery["party"].as_str().unwrap();
        let index = delivery["party_index"].as_u64().unwrap();
        let path = shares.join(format!("{index}-{party}.share"));
        let bytes =
            std::fs::read(&path).unwrap_or_else(|e| panic!("share file {}: {e}", path.display()));
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            delivery["share_digest"].as_str().unwrap(),
            "delivered blob must hash to the rotated transcript's recorded digest for {party}"
        );
    }
}
