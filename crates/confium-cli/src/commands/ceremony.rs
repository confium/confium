//! `confium ceremony` — auditable dealer-ceremony subcommands.
//!
//! Thin driver over `confium-ceremony`: split, verification, destruction
//! attestation, and rotation all dispatch to
//! `confium_ceremony::Ceremony`; this module handles argument parsing,
//! file I/O, key-format adaptation, and reporting.
//!
//! Hygiene: key material is read into a buffer, handed to the library,
//! and zeroized afterwards; share material never reaches stdout — the
//! transcript records share digests only, and share blobs are written
//! exclusively to `--shares-dir` files (permissions `0600` on Unix).

use std::path::Path;

use confium_ceremony::{Ceremony, DealerScheme, DealerSigner, Transcript};
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{
    CeremonyAttestArgs, CeremonyCommand, CeremonyRotateArgs, CeremonySchemesArgs,
    CeremonySplitArgs, CeremonyVerifyArgs,
};

pub fn run(cmd: CeremonyCommand) {
    let result: Result<(), String> = match cmd {
        CeremonyCommand::Version => {
            print_version();
            Ok(())
        }
        CeremonyCommand::Split(args) => split(args),
        CeremonyCommand::Verify(args) => verify(args),
        CeremonyCommand::Attest(args) => attest(args),
        CeremonyCommand::Rotate(args) => rotate(args),
        CeremonyCommand::Schemes(args) => schemes(args),
    };
    if let Err(e) = result {
        eprintln!("confium ceremony: {e}");
        std::process::exit(1);
    }
}

/// Resolve a scheme argument against the dealer registry. The canonical
/// names are the registered scheme names (see `confium ceremony
/// schemes`); unknown names list the accepted set.
fn parse_scheme(name: &str) -> Result<DealerScheme, String> {
    DealerScheme::from_name(name).ok_or_else(|| {
        let all = DealerScheme::ALL
            .iter()
            .map(|s| s.name())
            .collect::<Vec<_>>();
        format!(
            "unknown dealer scheme '{name}' (try one of: {})",
            all.join(", ")
        )
    })
}

/// Read the source key material for `scheme` and adapt the format the
/// way the dealer drivers expect:
///
/// - CMP20 scalars and ML-DSA expanded keys: raw file bytes.
/// - Shoup RSA: PKCS#1 PEM (`BEGIN RSA PRIVATE KEY`) is converted
///   CLI-side into the dealer session encoding
///   `n_len[2] | n | e_len[2] | e | d_len[4] | d`; a file already in
///   session encoding passes through unchanged.
///
/// Length and canonicality are validated by the scheme drivers, whose
/// rejection messages surface verbatim.
fn read_key_material(path: &Path, scheme: DealerScheme) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if matches!(
        scheme,
        DealerScheme::ShoupRsa2048 | DealerScheme::ShoupRsa3072 | DealerScheme::ShoupRsa4096
    ) && bytes.starts_with(b"-----BEGIN")
    {
        return rsa_pem_to_session_material(&bytes, path);
    }
    Ok(bytes)
}

/// Convert a PKCS#1 RSA private key PEM into the dealer session
/// encoding. Performed here, not in `confium-ceremony`, so the library
/// keeps consuming only the driver-level byte format.
fn rsa_pem_to_session_material(pem: &[u8], path: &Path) -> Result<Vec<u8>, String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};

    let text = std::str::from_utf8(pem)
        .map_err(|_| format!("{}: RSA key file is not valid UTF-8", path.display()))?;
    let key = rsa::PrivateKey::from_pkcs1_pem(text).map_err(|_| {
        format!(
            "{}: not a PKCS#1 RSA private key PEM (expected \
             -----BEGIN RSA PRIVATE KEY-----)",
            path.display()
        )
    })?;
    let n = key.n().to_be_bytes();
    let e = key.e().to_be_bytes();
    let d = key.d().to_be_bytes();
    let mut out = Vec::with_capacity(10 + n.len() + e.len() + d.len());
    let n_len = u16::try_from(n.len()).map_err(|_| "RSA modulus too large")?;
    let e_len = u16::try_from(e.len()).map_err(|_| "RSA exponent too large")?;
    let d_len = u32::try_from(d.len()).map_err(|_| "RSA private exponent too large")?;
    out.extend_from_slice(&n_len.to_be_bytes());
    out.extend_from_slice(&n);
    out.extend_from_slice(&e_len.to_be_bytes());
    out.extend_from_slice(&e);
    out.extend_from_slice(&d_len.to_be_bytes());
    out.extend_from_slice(&d);
    Ok(out)
}

/// Write one share blob per party into `dir`, creating it if needed,
/// named `<party-index>-<party-id>.share` — the transcript's 1-based
/// `party_index` and party id (e.g. `1-p0.share`). Blob `i` is exactly
/// the bytes whose SHA-256 digest is recorded in
/// `share_deliveries[i].share_digest`.
///
/// Files are set to `0600` on Unix via
/// `std::os::unix::fs::PermissionsExt`; on other targets the platform
/// default permissions apply (no-op note: restrict them externally).
/// Returns the written paths in roster order.
fn write_shares(
    dir: &Path,
    transcript: &Transcript,
    shares: &[Zeroizing<Vec<u8>>],
) -> Result<Vec<std::path::PathBuf>, String> {
    use std::io::Write;

    if shares.len() != transcript.share_deliveries.len() {
        return Err(format!(
            "ceremony returned {} share blobs for {} recorded deliveries",
            shares.len(),
            transcript.share_deliveries.len()
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut written = Vec::with_capacity(shares.len());
    for (pos, blob) in shares.iter().enumerate() {
        let delivery = &transcript.share_deliveries[pos];
        let path = dir.join(format!("{}-{}.share", delivery.party_index, delivery.party));
        let mut file =
            std::fs::File::create(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = file
                .metadata()
                .map_err(|e| format!("stat {}: {e}", path.display()))?
                .permissions();
            permissions.set_mode(0o600);
            file.set_permissions(permissions)
                .map_err(|e| format!("chmod {}: {e}", path.display()))?;
        }
        file.write_all(blob.as_slice())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

/// Print the delivery summary for a written shares directory: file
/// names and the transcript's recorded digests only — blob contents
/// never reach stdout.
fn print_delivered_shares(dir: &Path, paths: &[std::path::PathBuf], transcript: &Transcript) {
    println!("  shares delivered to {} (0600 on Unix):", dir.display());
    for (path, delivery) in paths.iter().zip(&transcript.share_deliveries) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_owned();
        println!("    {name} {} {}", delivery.party, delivery.share_digest);
    }
}

fn split(args: CeremonySplitArgs) -> Result<(), String> {
    let scheme = parse_scheme(&args.scheme)?;
    let mut material = read_key_material(&args.key_file, scheme)?;
    let split = Ceremony::split_with_shares(scheme, &material, args.threshold, args.parties);
    material.zeroize();
    let (transcript, shares) = split.map_err(|e| e.to_string())?;
    write_transcript(&args.out, &transcript)?;
    println!(
        "split {} {}-of-{}",
        transcript.scheme,
        transcript.threshold,
        transcript.parties.len()
    );
    println!("  ceremony id: {}", transcript.ceremony_id);
    println!("  transcript digest: {}", transcript.digest);
    println!("  transcript written to {}", args.out.display());
    if let Some(dir) = &args.shares_dir {
        let paths = write_shares(dir, &transcript, &shares)?;
        print_delivered_shares(dir, &paths, &transcript);
    } else {
        println!("  share digests recorded for:",);
        for delivery in &transcript.share_deliveries {
            println!("    {} {}", delivery.party, delivery.share_digest);
        }
    }
    // Blobs are Zeroizing: dropped here, wiping the memory.
    drop(shares);
    Ok(())
}

fn verify(args: CeremonyVerifyArgs) -> Result<(), String> {
    let transcript = read_transcript(&args.transcript)?;
    let outcome = Ceremony::verify(&transcript);
    if args.json {
        let (valid, error) = match &outcome {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };
        let verdict = serde_json::json!({
            "valid": valid,
            "ceremony_id": transcript.ceremony_id,
            "scheme": transcript.scheme,
            "threshold": transcript.threshold,
            "parties": transcript.parties.len(),
            "digest": transcript.digest,
            "rotated_from": transcript.rotated_from,
            "error": error,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&verdict).map_err(|e| format!("encode verdict: {e}"))?
        );
    } else {
        match &outcome {
            Ok(()) => println!("transcript valid"),
            Err(_) => println!("transcript REJECTED"),
        }
        println!("  ceremony id: {}", transcript.ceremony_id);
        println!("  scheme: {}", transcript.scheme);
        println!(
            "  threshold: {} of {} parties",
            transcript.threshold,
            transcript.parties.len()
        );
        println!("  digest: {}", transcript.digest);
        println!("  created: {}", transcript.created_at);
        match &transcript.rotated_from {
            Some(prev) => println!("  rotated from: {prev}"),
            None => println!("  rotated from: (none)"),
        }
        if let Err(e) = &outcome {
            println!("  reason: {e}");
        }
    }
    if outcome.is_err() {
        // Rejected transcripts exit 1 after the full verdict is shown.
        std::process::exit(1);
    }
    Ok(())
}

fn attest(args: CeremonyAttestArgs) -> Result<(), String> {
    let transcript = read_transcript(&args.transcript)?;
    let mut key_bytes = match &args.keyed_hash_key_file {
        Some(path) => {
            Some(std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?)
        }
        None => None,
    };
    // The signer zeroizes its own copy on drop; zeroize the raw file
    // buffer here as well.
    let signer = key_bytes
        .as_ref()
        .map(|key| DealerSigner::KeyedHash(key.clone()));
    let attested = Ceremony::attest_destruction(&transcript, signer.as_ref());
    if let Some(key) = key_bytes.as_mut() {
        key.zeroize();
    }
    let attestation = attested.map_err(|e| e.to_string())?;
    write_json(&args.out, &attestation)?;
    println!(
        "destruction attested ({} binding) for digest {}",
        match attestation.kind {
            confium_ceremony::AttestationKind::Digest => "hash-bound",
            confium_ceremony::AttestationKind::KeyedHash => "keyed-hash",
        },
        attestation.transcript_digest
    );
    println!("  attested at: {}", attestation.attested_at);
    println!("  attestation written to {}", args.out.display());
    Ok(())
}

fn rotate(args: CeremonyRotateArgs) -> Result<(), String> {
    let scheme = parse_scheme(&args.scheme)?;
    let transcript = read_transcript(&args.transcript)?;
    let roster = u32::try_from(transcript.parties.len())
        .map_err(|_| "source transcript roster size overflow".to_owned())?;
    if args.parties != roster {
        return Err(format!(
            "rotation keeps the source roster: transcript has {roster} parties, \
             --parties {} given",
            args.parties
        ));
    }
    let mut material = read_key_material(&args.key_file, scheme)?;
    let rotated = Ceremony::rotate_with_shares(&transcript, &mut material, scheme, args.threshold);
    // Ceremony::rotate_with_shares already zeroizes the buffer;
    // zeroize our copy of the pre-conversion bytes regardless of the
    // outcome.
    material.zeroize();
    let (new_transcript, shares) = rotated.map_err(|e| e.to_string())?;
    write_transcript(&args.out, &new_transcript)?;
    println!(
        "rotated {} {}-of-{} → {} {}-of-{}",
        transcript.scheme,
        transcript.threshold,
        transcript.parties.len(),
        new_transcript.scheme,
        new_transcript.threshold,
        new_transcript.parties.len()
    );
    println!("  ceremony id: {}", new_transcript.ceremony_id);
    println!("  transcript digest: {}", new_transcript.digest);
    println!("  chained from: {}", transcript.digest);
    println!("  transcript written to {}", args.out.display());
    if let Some(dir) = &args.shares_dir {
        let paths = write_shares(dir, &new_transcript, &shares)?;
        print_delivered_shares(dir, &paths, &new_transcript);
    }
    // Blobs are Zeroizing: dropped here, wiping the memory.
    drop(shares);
    Ok(())
}

/// Static per-scheme metadata for `ceremony schemes`: NIST security
/// strength and the source key-material format the dealer drivers
/// accept. Kept CLI-side because `confium-ceremony` does not expose it.
fn scheme_meta(scheme: DealerScheme) -> (&'static str, &'static str) {
    match scheme {
        DealerScheme::Cmp20EcdsaP256 => ("128-bit", "32-byte P-256 scalar (raw file)"),
        DealerScheme::Cmp20EcdsaP384 => ("192-bit", "48-byte P-384 scalar (raw file)"),
        DealerScheme::ShoupRsa2048 => (
            "112-bit",
            "RSA-2048 private key (PKCS#1 PEM or dealer session encoding)",
        ),
        DealerScheme::ShoupRsa3072 => (
            "128-bit",
            "RSA-3072 private key (PKCS#1 PEM or dealer session encoding)",
        ),
        DealerScheme::ShoupRsa4096 => (
            "152-bit",
            "RSA-4096 private key (PKCS#1 PEM or dealer session encoding)",
        ),
        DealerScheme::MlDsa44 => (
            "Category 2 (128-bit)",
            "expanded FIPS 204 ML-DSA-44 signing key (raw file)",
        ),
        DealerScheme::MlDsa65 => (
            "Category 3 (192-bit)",
            "expanded FIPS 204 ML-DSA-65 signing key (raw file)",
        ),
        DealerScheme::MlDsa87 => (
            "Category 5 (256-bit)",
            "expanded FIPS 204 ML-DSA-87 signing key (raw file)",
        ),
    }
}

fn schemes(args: CeremonySchemesArgs) -> Result<(), String> {
    if args.json {
        let entries: Vec<serde_json::Value> = DealerScheme::ALL
            .iter()
            .map(|scheme| {
                let (level, material) = scheme_meta(*scheme);
                serde_json::json!({
                    "scheme": scheme.name(),
                    "security_level": level,
                    "key_material": material,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| format!("encode: {e}"))?
        );
        return Ok(());
    }
    println!("supported dealer schemes:");
    for scheme in DealerScheme::ALL {
        let (level, material) = scheme_meta(scheme);
        println!("  {}", scheme.name());
        println!("    security level: {level}");
        println!("    key material:   {material}");
    }
    Ok(())
}

/// Parse a transcript JSON file into the library record.
fn read_transcript(path: &Path) -> Result<Transcript, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse transcript {}: {e}", path.display()))
}

/// Pretty-print a transcript to `path`, creating parent directories as
/// needed.
fn write_transcript(path: &Path, transcript: &Transcript) -> Result<(), String> {
    write_json(path, transcript)
}

/// Pretty-print any serializable record to `path`.
fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(value).map_err(|e| format!("encode: {e}"))?;
    json.push('\n');
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

fn print_version() {
    println!("confium-ceremony: auditable dealer ceremonies (issue #368)");
    println!("  crates:");
    println!("    confium-ceremony (https://docs.rs/confium-ceremony)");
    println!();
    println!("  docs:  https://www.confium.org/threshold/");
    println!("  specs: https://www.confium.org/specs/PRODUCTS");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Fixed canonical P-256 dealer material: a SHA-256 digest with the
    /// top nibble masked (same derivation the `confium-ceremony` tests
    /// use).
    fn p256_key(label: &[u8]) -> Vec<u8> {
        let mut key = Sha256::digest(label).to_vec();
        key[0] &= 0x0F;
        key
    }

    fn write_key(path: &Path, key: &[u8]) {
        std::fs::write(path, key).expect("write key material");
    }

    fn split_args(
        key_file: std::path::PathBuf,
        threshold: u32,
        parties: u32,
        out: std::path::PathBuf,
        shares_dir: Option<std::path::PathBuf>,
    ) -> CeremonySplitArgs {
        CeremonySplitArgs {
            scheme: "CMP20-ECDSA-P256-Dealer".to_owned(),
            key_file,
            threshold,
            parties,
            out,
            shares_dir,
        }
    }

    /// Assert every written `<index>-<party>.share` file is non-empty,
    /// hashes to the transcript's recorded digest at the same roster
    /// position, and carries 0600 permissions on Unix.
    fn assert_delivery_round_trip(shares_dir: &Path, transcript: &Transcript) {
        assert_eq!(transcript.share_deliveries.len(), transcript.parties.len());
        for delivery in &transcript.share_deliveries {
            let path =
                shares_dir.join(format!("{}-{}.share", delivery.party_index, delivery.party));
            let bytes =
                std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            assert!(!bytes.is_empty(), "{} is empty", path.display());
            assert_eq!(
                hex::encode(Sha256::digest(&bytes)),
                delivery.share_digest,
                "{} must hash to the digest recorded for {}",
                path.display(),
                delivery.party
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path)
                    .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
                    .permissions()
                    .mode();
                assert_eq!(
                    mode & 0o777,
                    0o600,
                    "{} must be 0600 on Unix",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn split_with_shares_dir_delivers_verifiable_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = p256_key(b"cli split-with-shares probe");
        let key_path = dir.path().join("key.bin");
        write_key(&key_path, &key);
        let shares_dir = dir.path().join("shares");
        let out = dir.path().join("transcript.json");

        split(split_args(
            key_path,
            2,
            3,
            out.clone(),
            Some(shares_dir.clone()),
        ))
        .expect("split with --shares-dir");

        // The written transcript must verify through the CLI path.
        verify(CeremonyVerifyArgs {
            transcript: out.clone(),
            json: false,
        })
        .expect("verify the split transcript");

        let transcript: Transcript =
            serde_json::from_slice(&std::fs::read(&out).expect("read transcript"))
                .expect("parse transcript");
        assert_delivery_round_trip(&shares_dir, &transcript);
    }

    #[test]
    fn split_without_shares_dir_writes_the_transcript_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("key.bin");
        write_key(&key_path, &p256_key(b"cli split probe"));
        let out = dir.path().join("transcript.json");

        split(split_args(key_path, 2, 3, out.clone(), None)).expect("split");

        let transcript: Transcript =
            serde_json::from_slice(&std::fs::read(&out).expect("read transcript"))
                .expect("parse transcript");
        assert!(
            dir.path()
                .read_dir()
                .expect("list")
                .filter_map(Result::ok)
                .all(
                    |entry| entry.file_name().to_string_lossy() == "transcript.json"
                        || entry.file_name().to_string_lossy() == "key.bin"
                ),
            "no share files without --shares-dir"
        );
        assert_eq!(transcript.share_deliveries.len(), 3);
    }

    #[test]
    fn rotate_with_shares_dir_delivers_verifiable_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = p256_key(b"cli rotate-with-shares probe");
        let key_path = dir.path().join("key.bin");
        write_key(&key_path, &key);
        let source_out = dir.path().join("source.json");
        split(split_args(key_path.clone(), 2, 3, source_out.clone(), None)).expect("source split");

        let rotated_shares_dir = dir.path().join("rotated-shares");
        let rotated_out = dir.path().join("rotated.json");
        rotate(CeremonyRotateArgs {
            transcript: source_out.clone(),
            key_file: key_path,
            scheme: "CMP20-ECDSA-P256-Dealer".to_owned(),
            threshold: 3,
            parties: 3,
            out: rotated_out.clone(),
            shares_dir: Some(rotated_shares_dir.clone()),
        })
        .expect("rotate with --shares-dir");

        let source: Transcript =
            serde_json::from_slice(&std::fs::read(&source_out).expect("read source transcript"))
                .expect("parse source transcript");
        let rotated: Transcript =
            serde_json::from_slice(&std::fs::read(&rotated_out).expect("read rotated transcript"))
                .expect("parse rotated transcript");
        assert_eq!(
            rotated.rotated_from.as_deref(),
            Some(source.digest.as_str()),
            "rotation must chain to the source digest"
        );
        assert_delivery_round_trip(&rotated_shares_dir, &rotated);

        // The rotated transcript must verify through the CLI path.
        verify(CeremonyVerifyArgs {
            transcript: rotated_out,
            json: false,
        })
        .expect("verify the rotated transcript");
    }

    #[test]
    fn parse_scheme_accepts_canonical_names() {
        for scheme in DealerScheme::ALL {
            assert_eq!(parse_scheme(scheme.name()).ok(), Some(scheme));
        }
    }

    #[test]
    fn parse_scheme_lists_accepted_names() {
        let err = parse_scheme("no-such-scheme").unwrap_err();
        assert!(err.contains("CMP20-ECDSA-P256-Dealer"), "{err}");
        assert!(err.contains("Threshold-ML-DSA-87-DEALER"), "{err}");
    }
}
