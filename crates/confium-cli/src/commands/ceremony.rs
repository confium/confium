//! `confium ceremony` — auditable dealer-ceremony subcommands.
//!
//! Thin driver over `confium-ceremony`: split, verification, destruction
//! attestation, and rotation all dispatch to
//! `confium_ceremony::Ceremony`; this module handles argument parsing,
//! file I/O, key-format adaptation, and reporting.
//!
//! Hygiene: key material is read into a buffer, handed to the library,
//! and zeroized afterwards; share material never reaches stdout — the
//! transcript records share digests only.

use std::path::Path;

use confium_ceremony::{Ceremony, DealerScheme, DealerSigner, Transcript};
use zeroize::Zeroize;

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

/// Reject `--shares-dir` with the precise capability boundary:
/// `confium-ceremony`'s `Ceremony::split` hashes each share blob into
/// the transcript and drops the blob, so the CLI has nothing to write.
/// Reported instead of silently skipped — a missing share file must
/// never look like a delivered one.
fn reject_shares_dir(shares_dir: &Option<std::path::PathBuf>) -> Result<(), String> {
    if shares_dir.is_none() {
        return Ok(());
    }
    Err(
        "--shares-dir is not available yet: confium-ceremony's Ceremony::split \
         hashes each share blob into the transcript (share_digest) and discards \
         the blob itself, so the CLI cannot deliver shares without a \
         confium-ceremony API change. Omit --shares-dir to write the transcript \
         only; share delivery lands with a library API that exposes the blobs."
            .into(),
    )
}

fn split(args: CeremonySplitArgs) -> Result<(), String> {
    let scheme = parse_scheme(&args.scheme)?;
    reject_shares_dir(&args.shares_dir)?;
    let mut material = read_key_material(&args.key_file, scheme)?;
    let split = Ceremony::split(scheme, &material, args.threshold, args.parties);
    material.zeroize();
    let transcript = split.map_err(|e| e.to_string())?;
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
    println!("  share digests recorded for:",);
    for delivery in &transcript.share_deliveries {
        println!("    {} {}", delivery.party, delivery.share_digest);
    }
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
    reject_shares_dir(&args.shares_dir)?;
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
    let rotated = Ceremony::rotate(&transcript, &mut material, scheme, args.threshold);
    // Ceremony::rotate already zeroizes the buffer; zeroize our copy of
    // the pre-conversion bytes regardless of the outcome.
    material.zeroize();
    let new_transcript = rotated.map_err(|e| e.to_string())?;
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

    #[test]
    fn shares_dir_is_rejected_not_silently_skipped() {
        let err = reject_shares_dir(&Some(std::path::PathBuf::from("shares"))).unwrap_err();
        assert!(err.contains("--shares-dir is not available yet"), "{err}");
        assert!(err.contains("Ceremony::split"), "{err}");
        assert!(reject_shares_dir(&None).is_ok());
    }
}
