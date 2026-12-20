//! `confium threshold` — threshold-signing umbrella subcommands.
//!
//! Wraps the threshold product surface: DKG, signing, share management.
//! The full implementation lives in `confium-tc-cmp20`, `confium-tc-gg18`,
//! `confium-tc-frost-p256`, `confium-tc-frost-ed25519`, and the coordinator.

use crate::cli::{
    ThresholdCommand, ThresholdDkgArgs, ThresholdDoctorArgs, ThresholdMigrateSharesArgs,
    ThresholdProfileKeygenArgs, ThresholdProfileSignArgs, ThresholdProfilesArgs,
    ThresholdRefreshArgs, ThresholdSignArgs, ThresholdVerifyArgs,
};
use confium_tc_ml_dsa::params::Params;
use confium_threshold::profile::{self, Capabilities, Scheme};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct ShareEnvelope {
    scheme: String,
    threshold: u32,
    party_count: u32,
    public_key: String,
    shares: Vec<String>,
}

pub fn run(cmd: ThresholdCommand) {
    let result: Result<(), String> = match cmd {
        ThresholdCommand::Version => {
            print_version();
            Ok(())
        }
        ThresholdCommand::Dkg(args) => dkg(args),
        ThresholdCommand::Sign(args) => sign(args),
        ThresholdCommand::Refresh(args) => refresh(args),
        ThresholdCommand::Recover => {
            Err("confium threshold recover: not exposed via the CLI yet. \
             Use the Rust API: confium_tc_cmp20::recovery::recover_share. \
             See https://docs.rs/confium-tc-cmp20/latest/confium_tc_cmp20/recovery/"
                .into())
        }
        ThresholdCommand::MigrateShares(args) => migrate_shares(args),
        ThresholdCommand::Profiles(args) => profiles(args),
        ThresholdCommand::Doctor(args) => doctor(args),
        ThresholdCommand::Keygen(args) => profile_keygen(args),
        ThresholdCommand::ProfileSign(args) => profile_sign(args),
        ThresholdCommand::Verify(args) => profile_verify(args),
    };
    if let Err(e) = result {
        eprintln!("confium threshold: {e}");
        std::process::exit(1);
    }
}

// Legacy 0.2.x share file shape.
#[derive(Deserialize)]
struct LegacyShare {
    x: serde_json::Number,
    y: String,
    #[serde(default)]
    public_key: Option<String>,
}

fn migrate_shares(args: ThresholdMigrateSharesArgs) -> Result<(), String> {
    let input_json = std::fs::read_to_string(&args.input)
        .map_err(|e| format!("read {}: {e}", args.input.display()))?;

    // 0.2.x share files were either a single object or an array of objects.
    // Handle both shapes.
    let legacy_shares: Vec<LegacyShare> = if input_json.trim_start().starts_with('[') {
        serde_json::from_str(&input_json).map_err(|e| format!("parse legacy array: {e}"))?
    } else {
        let single: LegacyShare =
            serde_json::from_str(&input_json).map_err(|e| format!("parse legacy object: {e}"))?;
        vec![single]
    };

    // Synthesize a public key if not provided. In a real migration you
    // would already have the joint public key from your DKG ceremony;
    // for the migration tool we preserve it if present, otherwise emit
    // a placeholder and warn.
    let public_key = legacy_shares
        .iter()
        .find_map(|s| s.public_key.clone())
        .unwrap_or_else(|| {
            eprintln!("warning: no public_key in legacy file; using placeholder. Replace with the actual joint public key.");
            "00".repeat(33)
        });

    // Encode each legacy share as a hex string of the JSON {"x":..., "y":...}.
    // The modern share envelope stores opaque blobs; the scheme crate
    // decides how to decode them. For CMP20 the underlying format is
    // scheme-specific.
    let shares: Vec<String> = legacy_shares
        .iter()
        .map(|s| {
            let x = s.x.as_u64().unwrap_or(0);
            hex::encode([
                ((x >> 56) & 0xff) as u8,
                ((x >> 48) & 0xff) as u8,
                ((x >> 40) & 0xff) as u8,
                ((x >> 32) & 0xff) as u8,
                ((x >> 24) & 0xff) as u8,
                ((x >> 16) & 0xff) as u8,
                ((x >> 8) & 0xff) as u8,
                (x & 0xff) as u8,
            ]) + &s.y
        })
        .collect();

    let envelope = ShareEnvelope {
        scheme: args.scheme.clone(),
        threshold: args.threshold,
        party_count: args.parties,
        public_key,
        shares,
    };

    let json = serde_json::to_string_pretty(&envelope).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(&args.out, json.as_bytes())
        .map_err(|e| format!("write {}: {e}", args.out.display()))?;
    eprintln!(
        "migrated {} shares → {}",
        legacy_shares.len(),
        args.out.display()
    );
    Ok(())
}

/// How a profile's scheme stands in this binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemeStatus {
    /// Every registry name resolves: the scheme crate is linked.
    Available,
    /// The scheme registers session names, but they do not resolve —
    /// its crate is not linked into this build.
    NotLinked,
    /// Function-API scheme (composite assembly, RNP verify): not a
    /// session-registry scheme; usability is a build-feature matter.
    VerifySurface,
}

fn scheme_status(scheme: Scheme) -> (SchemeStatus, Vec<&'static str>) {
    let names = scheme.registry_names();
    if names.is_empty() {
        return (SchemeStatus::VerifySurface, Vec::new());
    }
    let missing: Vec<&'static str> = names
        .iter()
        .copied()
        .filter(|name| confium_threshold::core::registry::find(name).is_none())
        .collect();
    if missing.is_empty() {
        (SchemeStatus::Available, missing)
    } else {
        (SchemeStatus::NotLinked, missing)
    }
}

fn capability_marks(caps: &Capabilities) -> String {
    let mark = |yes: bool| if yes { "yes" } else { "-" };
    format!(
        "{:>4} {:>6} {:>4} {:>6}",
        mark(caps.dkg),
        mark(caps.dealer),
        mark(caps.sign),
        mark(caps.verify)
    )
}

fn profiles(args: ThresholdProfilesArgs) -> Result<(), String> {
    if args.json {
        let rows: Vec<serde_json::Value> = profile::PROFILES
            .iter()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "family": p.family.as_str(),
                    "security_bits": p.security_bits,
                    "scheme": p.scheme.label(),
                    "capabilities": {
                        "dkg": p.capabilities.dkg,
                        "dealer": p.capabilities.dealer,
                        "sign": p.capabilities.sign,
                        "verify": p.capabilities.verify,
                    },
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| format!("serialize: {e}"))?
        );
        return Ok(());
    }

    println!(
        "{:<16} {:<10} {:>4}  {:<24} DKG DEALER SIGN VERIFY",
        "PROFILE", "FAMILY", "BITS", "SCHEME"
    );
    for p in profile::PROFILES {
        println!(
            "{:<16} {:<10} {:>4}  {:<24} {}",
            p.name,
            p.family.as_str(),
            p.security_bits,
            p.scheme.label(),
            capability_marks(&p.capabilities),
        );
    }
    Ok(())
}

fn doctor(args: ThresholdDoctorArgs) -> Result<(), String> {
    let mut registered: Vec<&'static str> = confium_threshold::core::registry::iter()
        .map(|s| s.name())
        .collect();
    registered.sort_unstable();
    registered.dedup();

    struct Row {
        name: &'static str,
        scheme: &'static str,
        status: SchemeStatus,
        missing: Vec<&'static str>,
    }
    let rows: Vec<Row> = profile::PROFILES
        .iter()
        .map(|p| {
            let (status, missing) = scheme_status(p.scheme);
            Row {
                name: p.name,
                scheme: p.scheme.label(),
                status,
                missing,
            }
        })
        .collect();

    if args.json {
        let payload = serde_json::json!({
            "registered_schemes": registered,
            "profiles": rows.iter().map(|r| {
                let status = match r.status {
                    SchemeStatus::Available => "available",
                    SchemeStatus::NotLinked => "not-linked",
                    SchemeStatus::VerifySurface => "verify-surface",
                };
                serde_json::json!({
                    "name": r.name,
                    "scheme": r.scheme,
                    "status": status,
                    "missing": r.missing,
                })
            }).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| format!("serialize: {e}"))?
        );
        return Ok(());
    }

    println!("confium threshold doctor");
    println!();
    println!(
        "Registered session schemes ({}): {}",
        registered.len(),
        registered.join(", ")
    );
    println!();
    println!("{:<16} {:<24} STATUS", "PROFILE", "SCHEME");
    for r in &rows {
        let line = match r.status {
            SchemeStatus::Available => "available".to_string(),
            SchemeStatus::NotLinked => format!(
                "not linked in this build (missing: {})",
                r.missing.join(", ")
            ),
            SchemeStatus::VerifySurface => "verify surface; not a session scheme".to_string(),
        };
        println!("{:<16} {:<24} {}", r.name, r.scheme, line);
    }
    Ok(())
}

/// Resolve the CMP20 curve parameters for a classical profile, or dispatch
/// the PQC profiles to the threshold ML-DSA drivers (fail-closed otherwise).
fn profile_backend(profile_name: &str) -> Result<ProfileBackend, String> {
    match profile_name {
        "classical-128" | "classical-192" | "classical-256" | "classical-bsi-256"
        | "classical-secp256k1" => Ok(ProfileBackend::Cmp20),
        "pqc-128" | "pqc-192" | "pqc-256" => Ok(ProfileBackend::MlDsa),
        "hybrid-128" | "hybrid-192" | "hybrid-256" => {
            let p = profile::find(profile_name).expect("profile known");
            Err(format!(
                "profile {profile_name} selects {}: use `confium ceremony split --scheme {}` for dealer shares; threshold keygen/sign over this profile is not wired into the CLI yet",
                p.scheme.label(),
                p.scheme.label()
            ))
        }
        "rnp-release" => Err(
            "profile rnp-release is the RNP OpenPGP verify surface; use `confium verify` or the OpenPGP commands"
                .into(),
        ),
        other => match profile::find(other) {
            Some(_) => Err(format!(
                "profile {other} has no CLI backend yet; supported for keygen/sign/verify: classical-128/192/256, classical-bsi-256, classical-secp256k1, pqc-128/192/256"
            )),
            None => Err(format!("unknown profile: {other}")),
        },
    }
}

enum ProfileBackend {
    Cmp20,
    MlDsa,
}

fn cmp20_curve(profile_name: &str) -> Result<(), String> {
    match profile_backend(profile_name)? {
        ProfileBackend::Cmp20 => Ok(()),
        ProfileBackend::MlDsa => {
            Err("internal dispatch error: ML-DSA profile reached the CMP20 path".into())
        }
    }
}

/// The ML-DSA parameter-set tag for a PQC profile (44, 65, or 87).
fn mldsa_profile_tag(profile_name: &str) -> Result<u8, String> {
    match profile_name {
        "pqc-128" => Ok(44),
        "pqc-192" => Ok(65),
        "pqc-256" => Ok(87),
        other => Err(format!("profile {other} is not an ML-DSA profile")),
    }
}

fn cmp20_keygen(
    profile_name: &str,
    threshold: u32,
    parties: usize,
) -> Result<confium_tc_cmp20::inprocess::KeygenOutput, String> {
    let out = match profile_name {
        "classical-128" => confium_tc_cmp20::inprocess::keygen(threshold, parties),
        "classical-192" => confium_tc_cmp20::inprocess::keygen_p384(threshold, parties),
        "classical-256" => confium_tc_cmp20::inprocess::keygen_p521(threshold, parties),
        "classical-bsi-256" => confium_tc_cmp20::inprocess::keygen_bp512(threshold, parties),
        "classical-secp256k1" => confium_tc_cmp20::inprocess::keygen_secp256k1(threshold, parties),
        _ => unreachable!("cmp20_curve checked"),
    };
    out.map_err(|e| format!("cmp20 keygen: {e}"))
}

fn cmp20_sign(
    profile_name: &str,
    shares: &[Vec<u8>],
    threshold: u32,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let out = match profile_name {
        "classical-128" => confium_tc_cmp20::inprocess::sign(shares, threshold, message),
        "classical-192" => confium_tc_cmp20::inprocess::sign_p384(shares, threshold, message),
        "classical-256" => confium_tc_cmp20::inprocess::sign_p521(shares, threshold, message),
        "classical-bsi-256" => confium_tc_cmp20::inprocess::sign_bp512(shares, threshold, message),
        "classical-secp256k1" => {
            confium_tc_cmp20::inprocess::sign_secp256k1(shares, threshold, message)
        }
        _ => unreachable!("cmp20_curve checked"),
    };
    out.map_err(|e| format!("cmp20 sign: {e}"))
}

fn write_out(out: &Option<std::path::PathBuf>, text: &str) -> Result<(), String> {
    match out {
        Some(path) => {
            std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
        }
        None => {
            println!("{text}");
            Ok(())
        }
    }
}

fn read_message_hex(hex_str: &str) -> Result<Vec<u8>, String> {
    hex::decode(hex_str.trim()).map_err(|e| format!("message hex: {e}"))
}

fn profile_keygen(args: ThresholdProfileKeygenArgs) -> Result<(), String> {
    if args.threshold == 0 || args.threshold as usize > args.parties {
        return Err(format!(
            "threshold must be in 1..={} (got {})",
            args.parties, args.threshold
        ));
    }
    let (public_key, share_hexes): (Vec<u8>, Vec<String>) = match profile_backend(&args.profile)? {
        ProfileBackend::Cmp20 => {
            let keygen = cmp20_keygen(&args.profile, args.threshold, args.parties)?;
            (
                keygen.public_key,
                keygen.shares.iter().map(hex::encode).collect(),
            )
        }
        ProfileBackend::MlDsa => {
            let key = generate_mldsa_key(args.threshold, args.parties, &args.profile)?;
            (key.public_key, key.shares.iter().map(hex::encode).collect())
        }
    };
    let envelope = ShareEnvelope {
        scheme: args.profile.clone(),
        threshold: args.threshold,
        party_count: args.parties as u32,
        public_key: hex::encode(&public_key),
        shares: share_hexes,
    };
    let json = serde_json::to_string_pretty(&envelope).map_err(|e| format!("serialize: {e}"))?;
    write_out(&args.out, &json)
}

/// Generate a fresh random ML-DSA key and dealer-share it (one-command DKG
/// for the pqc-* profiles). Returns the standard encoded public key and
/// per-party share blobs.
fn generate_mldsa_key(
    threshold: u32,
    parties: usize,
    profile: &str,
) -> Result<MlDsaKeygenOutput, String> {
    let tag = mldsa_profile_tag(profile)?;
    fn gen_inner<P: ml_dsa::MlDsaParams>(
        threshold: u32,
        parties: usize,
    ) -> Result<MlDsaKeygenOutput, String> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("randomness: {e}"))?;
        let ssk = ml_dsa::SigningKey::<P>::from_seed(&seed.into());
        #[allow(deprecated)]
        let mut expanded = ssk.expanded_key().to_expanded().to_vec();
        use ml_dsa::Keypair as _;
        let vk = ssk.verifying_key();
        let output =
            confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(&expanded, threshold, parties as u32)
                .map_err(|e| format!("ml-dsa dealer keygen: {e}"))?;
        use zeroize::Zeroize as _;
        expanded.zeroize();
        Ok(MlDsaKeygenOutput {
            public_key: vk.encode().to_vec(),
            shares: output.shares,
        })
    }
    match tag {
        44 => gen_inner::<ml_dsa::MlDsa44>(threshold, parties),
        65 => gen_inner::<ml_dsa::MlDsa65>(threshold, parties),
        87 => gen_inner::<ml_dsa::MlDsa87>(threshold, parties),
        other => Err(format!("unknown ML-DSA tag {other}")),
    }
}

struct MlDsaKeygenOutput {
    public_key: Vec<u8>,
    shares: Vec<Vec<u8>>,
}

fn profile_sign(args: ThresholdProfileSignArgs) -> Result<(), String> {
    let envelope: ShareEnvelope = serde_json::from_str(
        &std::fs::read_to_string(&args.shares)
            .map_err(|e| format!("read {}: {e}", args.shares.display()))?,
    )
    .map_err(|e| format!("parse share envelope: {e}"))?;
    if envelope.scheme != args.profile {
        return Err(format!(
            "share envelope was produced for profile {}, not {}",
            envelope.scheme, args.profile
        ));
    }
    let share_blobs: Vec<Vec<u8>> = envelope
        .shares
        .iter()
        .map(|s| hex::decode(s).map_err(|e| format!("share hex: {e}")))
        .collect::<Result<_, _>>()?;
    let message = read_message_hex(&args.message)?;
    let signature = match profile_backend(&args.profile)? {
        ProfileBackend::Cmp20 => {
            cmp20_sign(&args.profile, &share_blobs, envelope.threshold, &message)?
        }
        ProfileBackend::MlDsa => {
            mldsa_threshold_sign(&share_blobs, envelope.threshold, &message, &args.profile)?
        }
    };
    write_out(&args.out, &hex::encode(signature))
}

/// Threshold-sign through the registered ML-DSA signing scheme (the
/// five-round masked aggregation protocol), producing a standard FIPS 204
/// signature.
fn mldsa_threshold_sign(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    message: &[u8],
    profile: &str,
) -> Result<Vec<u8>, String> {
    let tag = mldsa_profile_tag(profile)?;
    fn sign_with<P: confium_tc_ml_dsa::scheme::SchemeSet>(
        share_blobs: &[Vec<u8>],
        threshold: u32,
        message: &[u8],
    ) -> Result<Vec<u8>, String> {
        confium_tc_ml_dsa::inprocess::threshold_sign::<P>(share_blobs, threshold, message)
            .map_err(|e| format!("ml-dsa threshold sign: {e}"))
    }
    match tag {
        44 => sign_with::<ml_dsa::MlDsa44>(share_blobs, threshold, message),
        65 => sign_with::<ml_dsa::MlDsa65>(share_blobs, threshold, message),
        87 => sign_with::<ml_dsa::MlDsa87>(share_blobs, threshold, message),
        other => Err(format!("unknown ML-DSA tag {other}")),
    }
}

fn profile_verify(args: ThresholdVerifyArgs) -> Result<(), String> {
    let public_key = hex::decode(&args.public_key).map_err(|e| format!("public key hex: {e}"))?;
    let message = read_message_hex(&args.message)?;
    let signature = hex::decode(&args.signature).map_err(|e| format!("signature hex: {e}"))?;
    let ok = match args.profile.as_str() {
        "classical-128" => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
                .map_err(|e| format!("public key: {e}"))?;
            let sig = p256::ecdsa::Signature::from_slice(&signature)
                .map_err(|e| format!("signature: {e}"))?;
            use p256::ecdsa::signature::Verifier as _;
            vk.verify(&message, &sig).is_ok()
        }
        "classical-192" => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
                .map_err(|e| format!("public key: {e}"))?;
            let sig = p384::ecdsa::Signature::from_slice(&signature)
                .map_err(|e| format!("signature: {e}"))?;
            use p384::ecdsa::signature::Verifier as _;
            vk.verify(&message, &sig).is_ok()
        }
        "classical-256" => {
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
                .map_err(|e| format!("public key: {e}"))?;
            let sig = p521::ecdsa::Signature::from_slice(&signature)
                .map_err(|e| format!("signature: {e}"))?;
            use p521::ecdsa::signature::Verifier as _;
            vk.verify(&message, &sig).is_ok()
        }
        "classical-bsi-256" => {
            let vk = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
                .map_err(|e| format!("public key: {e}"))?;
            let sig = confium_bp512::ecdsa::Signature::from_slice(&signature)
                .map_err(|e| format!("signature: {e}"))?;
            use confium_bp512::ecdsa::signature::Verifier as _;
            vk.verify(&message, &sig).is_ok()
        }
        "classical-secp256k1" => {
            let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
                .map_err(|e| format!("public key: {e}"))?;
            let sig = k256::ecdsa::Signature::from_slice(&signature)
                .map_err(|e| format!("signature: {e}"))?;
            use k256::ecdsa::signature::Verifier as _;
            vk.verify(&message, &sig).is_ok()
        }
        "pqc-128" | "pqc-192" | "pqc-256" => {
            mldsa_verify_signature(&public_key, &message, &signature, &args.profile)?
        }
        other => return Err(cmp20_curve(other).unwrap_err()),
    };
    println!("{}", if ok { "valid" } else { "invalid" });
    if !ok {
        std::process::exit(2);
    }
    Ok(())
}

/// Verify a standard FIPS 204 ML-DSA signature under the profile's
/// parameter set with the unmodified `ml-dsa` verifier.
fn mldsa_verify_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    profile: &str,
) -> Result<bool, String> {
    let tag = mldsa_profile_tag(profile)?;
    fn verify_with<P: ml_dsa::MlDsaParams>(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        let name = Params::of::<P>().name();
        let pk_enc: ml_dsa::EncodedVerifyingKey<P> = public_key
            .try_into()
            .map_err(|_| format!("public key does not fit {name}"))?;
        let vk = ml_dsa::VerifyingKey::<P>::decode(&pk_enc);
        let sig_enc: ml_dsa::EncodedSignature<P> = signature
            .try_into()
            .map_err(|_| format!("signature does not fit {name}"))?;
        let Some(sig) = ml_dsa::Signature::<P>::decode(&sig_enc) else {
            return Ok(false);
        };
        Ok(vk.verify_with_context(message, &[], &sig))
    }
    match tag {
        44 => verify_with::<ml_dsa::MlDsa44>(public_key, message, signature),
        65 => verify_with::<ml_dsa::MlDsa65>(public_key, message, signature),
        87 => verify_with::<ml_dsa::MlDsa87>(public_key, message, signature),
        other => Err(format!("unknown ML-DSA tag {other}")),
    }
}

fn refresh(args: ThresholdRefreshArgs) -> Result<(), String> {
    let shares_json = std::fs::read_to_string(&args.shares)
        .map_err(|e| format!("read {}: {e}", args.shares.display()))?;
    let envelope: ShareEnvelope = serde_json::from_str(&shares_json)
        .map_err(|e| format!("parse {}: {e}", args.shares.display()))?;

    if envelope.scheme.to_uppercase() != "CMP20" {
        return Err(format!(
            "refresh only supports CMP20; got scheme '{}'",
            envelope.scheme
        ));
    }

    let share_blobs: Vec<Vec<u8>> = envelope
        .shares
        .iter()
        .map(|h| hex::decode(h).map_err(|e| format!("share hex: {e}")))
        .collect::<Result<_, _>>()?;

    // Generate refresh contributions for each party.
    let contributions = confium_tc_cmp20::refresh::generate_refresh_contributions(
        envelope.threshold,
        envelope.party_count,
    );

    // Verify zero-sum invariant (sum of all contributions = 0).
    if !confium_tc_cmp20::refresh::verify_zero_sum(&contributions) {
        return Err("refresh contributions failed zero-sum verification".into());
    }

    // Apply each contribution to the corresponding share.
    let refreshed: Vec<String> = share_blobs
        .iter()
        .enumerate()
        .map(|(i, share)| {
            let updated =
                confium_tc_cmp20::refresh::apply_to_share(share, i as u32, &contributions);
            hex::encode(&updated)
        })
        .collect();

    let new_envelope = ShareEnvelope {
        scheme: envelope.scheme,
        threshold: envelope.threshold,
        party_count: envelope.party_count,
        public_key: envelope.public_key, // unchanged
        shares: refreshed,
    };
    let json =
        serde_json::to_string_pretty(&new_envelope).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(&args.out, json.as_bytes())
        .map_err(|e| format!("write {}: {e}", args.out.display()))?;
    eprintln!(
        "refreshed {} shares → {} (public key unchanged)",
        new_envelope.shares.len(),
        args.out.display()
    );
    Ok(())
}

fn dkg(args: ThresholdDkgArgs) -> Result<(), String> {
    let scheme = args.scheme.as_str();
    let (public_key, shares): (Vec<u8>, Vec<Vec<u8>>) = match scheme {
        "cmp20" => {
            let kg = confium_tc_cmp20::inprocess::keygen(args.threshold, args.parties as usize)
                .map_err(|e| e.to_string())?;
            (kg.public_key, kg.shares)
        }
        "gg18" => {
            let kg = confium_tc_gg18::inprocess::keygen(args.threshold, args.parties as usize)
                .map_err(|e| e.to_string())?;
            (kg.public_key, kg.shares)
        }
        other => return Err(format!("unknown scheme: {other} (try cmp20 or gg18)")),
    };

    let envelope = ShareEnvelope {
        scheme: scheme.to_uppercase(),
        threshold: args.threshold,
        party_count: args.parties,
        public_key: hex::encode(&public_key),
        shares: shares.iter().map(hex::encode).collect(),
    };
    let json = serde_json::to_string_pretty(&envelope).map_err(|e| format!("serialize: {e}"))?;
    match &args.out {
        Some(path) => std::fs::write(path, json.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?,
        None => println!("{json}"),
    }
    Ok(())
}

fn sign(args: ThresholdSignArgs) -> Result<(), String> {
    let shares_json = std::fs::read_to_string(&args.shares)
        .map_err(|e| format!("read {}: {e}", args.shares.display()))?;
    let envelope: ShareEnvelope = serde_json::from_str(&shares_json)
        .map_err(|e| format!("parse {}: {e}", args.shares.display()))?;

    let share_blobs: Vec<Vec<u8>> = envelope
        .shares
        .iter()
        .map(|h| hex::decode(h).map_err(|e| format!("share hex: {e}")))
        .collect::<Result<_, _>>()?;

    let message = read_message(&args.message)?;

    let sig: Vec<u8> = match envelope.scheme.to_lowercase().as_str() {
        "cmp20" => confium_tc_cmp20::inprocess::sign(&share_blobs, envelope.threshold, &message)
            .map_err(|e| e.to_string())?,
        "gg18" => confium_tc_gg18::inprocess::sign(&share_blobs, envelope.threshold, &message)
            .map_err(|e| e.to_string())?,
        other => return Err(format!("unknown scheme in envelope: {other}")),
    };

    let sig_hex = hex::encode(&sig);
    match &args.out {
        Some(path) => std::fs::write(path, sig_hex.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?,
        None => println!("{sig_hex}"),
    }
    Ok(())
}

fn read_message(spec: &str) -> Result<Vec<u8>, String> {
    if let Some(path) = spec.strip_prefix('@') {
        std::fs::read(path).map_err(|e| format!("read message {path}: {e}"))
    } else {
        Ok(spec.as_bytes().to_vec())
    }
}

fn print_version() {
    println!("confium-threshold: product umbrella");
    println!("  crates:");
    println!("    confium-tc-core     (https://docs.rs/confium-tc-core)");
    println!("    confium-coordinator (https://docs.rs/confium-coordinator)");
    println!("    confium-tc-keys     (https://docs.rs/confium-tc-keys)");
    println!("    confium-tc-cmp20    (https://docs.rs/confium-tc-cmp20)");
    println!("    confium-tc-gg18     (https://docs.rs/confium-tc-gg18)");
    println!("    confium-tc-frost-p256  (https://docs.rs/confium-tc-frost-p256)");
    println!("    confium-tc-frost-ed25519 (https://docs.rs/confium-tc-frost-ed25519)");
    println!("    confium-tc-bls      (https://docs.rs/confium-tc-bls)");
    println!("    confium-tc-elgamal-p256 (https://docs.rs/confium-tc-elgamal-p256)");
    println!("    confium-signerd     (https://docs.rs/confium-signerd)");
    println!();
    println!("  docs:    https://www.confium.org/threshold/");
    println!("  specs:   https://www.confium.org/specs/PRODUCTS");
    println!("  quickstart: https://www.confium.org/threshold/quickstart/");
}

#[cfg(test)]
mod profile_verb_tests {
    use super::*;

    fn round_trip(profile: &str) {
        let keygen = cmp20_keygen(profile, 2, 3).expect("keygen");
        let envelope = ShareEnvelope {
            scheme: profile.to_string(),
            threshold: 2,
            party_count: 3,
            public_key: hex::encode(&keygen.public_key),
            shares: keygen.shares.iter().map(hex::encode).collect(),
        };
        let message = b"profile verb round trip";
        let signature = cmp20_sign(profile, &keygen.shares[..2], 2, message).expect("sign");

        let ok = match profile {
            "classical-128" => {
                let vk =
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&keygen.public_key).expect("vk");
                let sig = p256::ecdsa::Signature::from_slice(&signature).expect("sig");
                use p256::ecdsa::signature::Verifier as _;
                vk.verify(message, &sig).is_ok()
            }
            "classical-192" => {
                let vk =
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(&keygen.public_key).expect("vk");
                let sig = p384::ecdsa::Signature::from_slice(&signature).expect("sig");
                use p384::ecdsa::signature::Verifier as _;
                vk.verify(message, &sig).is_ok()
            }
            "classical-256" => {
                let vk =
                    p521::ecdsa::VerifyingKey::from_sec1_bytes(&keygen.public_key).expect("vk");
                let sig = p521::ecdsa::Signature::from_slice(&signature).expect("sig");
                use p521::ecdsa::signature::Verifier as _;
                vk.verify(message, &sig).is_ok()
            }
            "classical-bsi-256" => {
                let vk = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(&keygen.public_key)
                    .expect("vk");
                let sig = confium_bp512::ecdsa::Signature::from_slice(&signature).expect("sig");
                use confium_bp512::ecdsa::signature::Verifier as _;
                vk.verify(message, &sig).is_ok()
            }
            "classical-secp256k1" => {
                let vk =
                    k256::ecdsa::VerifyingKey::from_sec1_bytes(&keygen.public_key).expect("vk");
                let sig = k256::ecdsa::Signature::from_slice(&signature).expect("sig");
                use k256::ecdsa::signature::Verifier as _;
                vk.verify(message, &sig).is_ok()
            }
            _ => unreachable!(),
        };
        assert!(ok, "{profile}: signature must verify");
        assert_eq!(envelope.shares.len(), 3);
    }

    #[test]
    fn classical_profiles_round_trip() {
        for profile in [
            "classical-128",
            "classical-192",
            "classical-256",
            "classical-bsi-256",
            "classical-secp256k1",
        ] {
            round_trip(profile);
        }
    }

    #[test]
    fn pqc_profiles_drive_the_mldsa_backend() {
        // pqc profiles now dispatch to the ML-DSA backend end to end.
        assert!(matches!(
            profile_backend("pqc-128"),
            Ok(ProfileBackend::MlDsa)
        ));
        assert!(matches!(
            profile_backend("pqc-192"),
            Ok(ProfileBackend::MlDsa)
        ));
        assert!(matches!(
            profile_backend("pqc-256"),
            Ok(ProfileBackend::MlDsa)
        ));
        // The CMP20 path still rejects them (no silent cross-dispatch).
        assert!(cmp20_curve("pqc-192").is_err());
        // Keygen -> sign -> verify round trip through the new backend.
        let key = generate_mldsa_key(2, 3, "pqc-256").expect("mldsa keygen");
        let message = b"pqc profile round trip";
        let signature =
            mldsa_threshold_sign(&key.shares[..2], 2, message, "pqc-256").expect("sign");
        assert_eq!(signature.len(), 4627, "ML-DSA-87 signature length");
        assert!(
            mldsa_verify_signature(&key.public_key, message, &signature, "pqc-256")
                .expect("verify"),
            "pqc-256 signature must verify"
        );
        assert!(
            !mldsa_verify_signature(&key.public_key, b"tampered", &signature, "pqc-256")
                .expect("verify"),
            "tampered message must reject"
        );
        assert!(cmp20_curve("nope").unwrap_err().contains("unknown profile"));
    }
}
