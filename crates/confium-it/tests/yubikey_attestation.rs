//! Hardware attestation as a SIGNATIF `identity`-dimension co-signature.
//!
//! Two layers:
//!
//! 1. **Offline chain verification** — the Yubico PIV attestation chain
//!    (leaf attestation certificate -> device slot-F9 certificate ->
//!    Yubico intermediates -> Yubico Attestation Root 1) parsed and
//!    verified by `confium_pki::attestation::verify_yubico_piv_attestation`,
//!    extracting firmware, serial, PIN/touch policy and form factor.
//!    The fixtures are a real YubiKey 5C NFC (firmware 5.8.0) chain.
//! 2. **SIGNATIF integration (hardware)** — the attested PIV P-256 key
//!    in slot 9C signs the artifact's co-signature input on the card
//!    (GENERAL AUTHENTICATE), recorded as an `identity`-dimension
//!    block; the trust graph delegates the attested device under the
//!    specimen root and `verify_trusted_artifact` verifies the whole
//!    artifact with `Fleet::Ed25519P256`.
//!
//! Run the offline part with:
//!
//! ```sh
//! cargo test -p confium-it --features yubikey --test yubikey_attestation
//! ```
//!
//! and the live PIV signing leg with `TEST_OPENPGP_CARD=1` plus the PIV
//! PIN in `TEST_YUBIKEY_PIV_PIN`.

#![cfg(all(feature = "yubikey", not(target_arch = "wasm32")))]

mod yubikey_common;

use confium_pki::Certificate;
use confium_pki::attestation::{
    AttestationError, PivAttestation, PivPinPolicy, PivTouchPolicy, YubiKeyFormFactor,
    verify_yubico_piv_attestation,
};
use confium_signatif::attestation::{attested_signer_ref, sign_identity_attestation};
use confium_signatif::graph::{AuthorityKind, AuthorityNode, DelegationEdge};
use confium_signatif::scope::ScopeDimensions;
use confium_signatif::testing::Fixture;
use confium_signatif::verify::{Fleet, VerifyOptions, verify_trusted_artifact};
use ed25519_dalek::Signer;
use jiff::Timestamp;
use sha2::{Digest, Sha256};

fn fixture_str(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/yubikey-piv")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn fixture_cert(name: &str) -> Certificate {
    Certificate::from_pem(&fixture_str(name))
        .unwrap_or_else(|e| panic!("parse fixture {name}: {e}"))
}

fn verified_attestation(slot_leaf: &str) -> PivAttestation {
    let leaf = fixture_cert(slot_leaf);
    let intermediates = [
        fixture_cert("device-f9.pem"),
        fixture_cert("intermediate-piv-b2-1.pem"),
        fixture_cert("intermediate-attestation-b1.pem"),
    ];
    let root = fixture_cert("root.pem");
    verify_yubico_piv_attestation(&leaf, &intermediates, &root, Timestamp::now())
        .unwrap_or_else(|e| panic!("verify {slot_leaf}: {e}"))
}

#[test]
fn verifies_yubikey_piv_attestation_chain() {
    let att = verified_attestation("slot-9c-attestation.pem");
    println!("{att:#?}");
    assert_eq!(att.firmware, "5.8.0");
    assert_eq!(att.serial, 38_531_163);
    assert_eq!(att.pin_policy, PivPinPolicy::Once);
    assert_eq!(att.touch_policy, PivTouchPolicy::Never);
    assert_eq!(att.form_factor, YubiKeyFormFactor::UsbCKeychain);
    assert!(!att.fips);
    assert!(!att.cspn);
    assert_eq!(att.key_origin, "generated-on-device");
    assert_eq!(att.chain_length, 5, "leaf + f9 + 2 intermediates + root");

    // The attested key equals the exported slot-9c public key (SEC1
    // uncompressed point from the SPKI PUBLIC KEY PEM).
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::pkcs8::DecodePublicKey;
    let public = p256::PublicKey::from_public_key_pem(&fixture_str("slot-9c-public.pem"))
        .expect("slot-9c SPKI public key");
    let point = public.to_sec1_point(false);
    assert_eq!(att.attested_public_key.as_slice(), point.as_bytes());
    assert!(att.attests_public_key(point.as_bytes()));
    assert!(!att.attests_public_key(&[0u8; 65]));

    // Slot 9A was generated with touch policy "always" and is a
    // different key.
    let att_9a = verified_attestation("slot-9a-attestation.pem");
    assert_eq!(att_9a.pin_policy, PivPinPolicy::Once);
    assert_eq!(att_9a.touch_policy, PivTouchPolicy::Always);
    assert_ne!(att_9a.attested_public_key, att.attested_public_key);
}

#[test]
fn rejects_invalid_attestation_chains() {
    let leaf = fixture_cert("slot-9c-attestation.pem");
    let f9 = fixture_cert("device-f9.pem");
    let piv_b2 = fixture_cert("intermediate-piv-b2-1.pem");
    let att_b1 = fixture_cert("intermediate-attestation-b1.pem");
    let root = fixture_cert("root.pem");
    let now = Timestamp::now();
    let chain = |extra: bool| {
        if extra {
            vec![f9.clone(), piv_b2.clone(), att_b1.clone()]
        } else {
            vec![piv_b2.clone(), f9.clone(), att_b1.clone()]
        }
    };

    // A different anchor (the pre-2025 Yubico PIV root) does not match.
    let legacy_root = fixture_cert("legacy-piv-root.pem");
    let err = verify_yubico_piv_attestation(&leaf, &chain(true), &legacy_root, now).unwrap_err();
    assert!(
        matches!(
            err,
            AttestationError::ChainLink(_) | AttestationError::BadSignature(_)
        ),
        "legacy root must be rejected, got {err:?}"
    );

    // Out-of-order intermediates break the chain links.
    let err = verify_yubico_piv_attestation(&leaf, &chain(false), &root, now).unwrap_err();
    assert!(
        matches!(err, AttestationError::ChainLink(_)),
        "reordered chain must be a link error, got {err:?}"
    );

    // Flipping a byte in the leaf signature fails verification.
    let mut der = leaf.to_der();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    let tampered = Certificate::from_der(&der).expect("tampered DER still parses");
    let err = verify_yubico_piv_attestation(&tampered, &chain(true), &root, now).unwrap_err();
    assert!(
        matches!(err, AttestationError::BadSignature(_)),
        "tampered leaf must fail signature verification, got {err:?}"
    );

    // Before the chain's validity window.
    let earlier: Timestamp = "2020-01-01T00:00:00Z".parse().expect("timestamp");
    let err = verify_yubico_piv_attestation(&leaf, &chain(true), &root, earlier).unwrap_err();
    assert!(
        matches!(err, AttestationError::NotWithinValidity(_)),
        "pre-validity check must fail, got {err:?}"
    );
}

/// Minimal PIV APDU client: SELECT PIV, VERIFY PIN, GENERAL
/// AUTHENTICATE (ECC P-256, slot 9C) signing a 32-byte digest.
struct PivSigner {
    card: pcsc::Card,
}

impl PivSigner {
    fn open() -> Result<Self, String> {
        let ctx = pcsc::Context::establish(pcsc::Scope::User)
            .map_err(|e| format!("PC/SC context: {e}"))?;
        let readers = ctx
            .list_readers_owned()
            .map_err(|e| format!("PC/SC list readers: {e}"))?;
        let mut last = String::from("no PC/SC readers");
        for reader in &readers {
            match ctx.connect(reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
                Ok(card) => {
                    let signer = Self { card };
                    match signer.select_piv() {
                        Ok(()) => return Ok(signer),
                        Err(e) => {
                            last = format!("reader {}: {e}", reader.to_string_lossy());
                        }
                    }
                }
                Err(e) => last = format!("connect {}: {e}", reader.to_string_lossy()),
            }
        }
        Err(last)
    }

    fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = [0u8; 2048];
        let resp = self
            .card
            .transmit(apdu, &mut buf)
            .map_err(|e| format!("APDU transmit: {e}"))?;
        if resp.len() < 2 {
            return Err("short APDU response".into());
        }
        let (body, sw) = resp.split_at(resp.len() - 2);
        if sw != [0x90, 0x00] {
            return Err(format!("APDU status {:02X}{:02X}", sw[0], sw[1]));
        }
        Ok(body.to_vec())
    }

    fn select_piv(&self) -> Result<(), String> {
        let aid: [u8; 11] = [
            0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
        ];
        let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, aid.len() as u8];
        apdu.extend_from_slice(&aid);
        self.transmit(&apdu).map(|_| ())
    }

    fn verify_pin(&self, pin: &str) -> Result<(), String> {
        if pin.len() > 8 {
            return Err("PIV PIN longer than 8 bytes".into());
        }
        let mut padded = pin.as_bytes().to_vec();
        padded.resize(8, 0xFF);
        let mut apdu = vec![0x00, 0x20, 0x00, 0x80, 0x08];
        apdu.extend_from_slice(&padded);
        self.transmit(&apdu).map(|_| ())
    }

    /// Sign a 32-byte digest with the slot-9C P-256 key (GENERAL
    /// AUTHENTICATE, algorithm ID 0x11). Returns the DER-encoded ECDSA
    /// signature from the card's dynamic authentication template.
    fn sign_digest(&self, digest: &[u8]) -> Result<Vec<u8>, String> {
        if digest.len() != 32 {
            return Err("P-256 digest must be 32 bytes".into());
        }
        let mut template = vec![0x7C, 0x00, 0x82, 0x00, 0x81, 0x20];
        template.extend_from_slice(digest);
        let inner_len = template.len() - 2;
        template[1] = inner_len as u8;
        let mut apdu = vec![0x00, 0x87, 0x11, 0x9C, template.len() as u8];
        apdu.extend_from_slice(&template);
        let body = self.transmit(&apdu)?;
        // Response: 7C L (82 L2 <DER signature>)
        if body.len() < 4 || body[0] != 0x7C || body[2] != 0x82 {
            return Err(format!("unexpected PIV response: {body:02x?}"));
        }
        let sig_len = usize::from(body[3]);
        let start = 4;
        let end = start + sig_len;
        if body.len() < end || usize::from(body[1]) > body.len() - 2 {
            return Err("truncated PIV response".into());
        }
        Ok(body[start..end].to_vec())
    }
}

fn piv_pin() -> Option<String> {
    std::env::var("TEST_YUBIKEY_PIV_PIN")
        .ok()
        .filter(|p| !p.is_empty())
}

#[test]
fn hardware_attestation_becomes_signatif_identity_cosignature() {
    if !yubikey_common::hardware_enabled() {
        eprintln!("skipping yubikey_attestation: set TEST_OPENPGP_CARD=1 with a YubiKey attached");
        return;
    }
    let Some(pin) = piv_pin() else {
        eprintln!("skipping yubikey_attestation: set TEST_YUBIKEY_PIV_PIN to run the PIV leg");
        return;
    };

    let att = verified_attestation("slot-9c-attestation.pem");
    let piv = match PivSigner::open() {
        Ok(piv) => piv,
        Err(e) => {
            eprintln!("skipping yubikey_attestation: no PIV card ({e})");
            return;
        }
    };
    piv.verify_pin(&pin).expect("PIV PIN verification");

    // Start from the valid specimen, then register the attested device
    // key in the trust graph as an end authority delegated by the root.
    let mut fixture = Fixture::valid();
    let signer_ref = attested_signer_ref(&att);
    let device = AuthorityNode {
        id: signer_ref.clone(),
        kind: AuthorityKind::EndCertificate,
        public_key: att.attested_public_key.clone(),
        quorum: None,
        scope: ScopeDimensions::unconstrained(),
    };
    fixture.graph.add_node(device.clone());
    fixture
        .graph
        .add_delegation(DelegationEdge {
            parent: "root".into(),
            child: signer_ref.clone(),
            signature: fixture
                .root_secret
                .sign(&device.binding_bytes().expect("binding bytes"))
                .to_bytes()
                .to_vec(),
        })
        .expect("delegate to attested device");

    // Identity-dimension co-signature signed on the card by the
    // attested PIV P-256 key (digest = SHA-256 of the cosign input).
    sign_identity_attestation(
        &mut fixture.artifact,
        &att,
        "ECDSA-P256",
        "yubico-piv-attestation-root-1",
        &|input| {
            let digest = Sha256::digest(input);
            piv.sign_digest(&digest)
                .expect("PIV on-card ECDSA signature")
        },
        &fixture.registry,
    )
    .expect("identity cosignature");

    let block = fixture
        .artifact
        .co_signatures
        .iter()
        .find(|b| b.dimension.as_str() == "identity")
        .expect("identity-dimension block");
    println!("identity block signer_cert_ref: {}", block.signer_cert_ref);
    assert_eq!(block.algorithm, "ECDSA-P256");
    assert_eq!(block.signer_pubkey, att.attested_public_key);
    assert_eq!(block.signer_cert_ref, signer_ref);
    assert!(block.signer_cert_ref.contains("serial=38531163"));
    assert!(block.signer_cert_ref.contains("firmware=5.8.0"));
    assert!(
        block
            .signer_cert_ref
            .contains("key-origin=generated-on-device")
    );
    assert_eq!(block.chain_ref, "yubico-piv-attestation-root-1");

    // Full pipeline verification: the fleet handles both the specimen's
    // Ed25519 blocks and the hardware-attested ECDSA-P256 block.
    let options = VerifyOptions {
        fleet: Fleet::Ed25519P256,
        transparency_included: true,
        time_anchored: true,
        time_attested_at: Some(Timestamp::now().to_string()),
        accepted_labels: vec!["verified".to_string()],
        ..VerifyOptions::default()
    };
    let verdict = verify_trusted_artifact(
        &fixture.artifact,
        &fixture.bundle,
        &fixture.graph,
        &fixture.registry,
        &options,
    )
    .expect("verdict");
    println!(
        "verdict label={} coverage={:?}",
        verdict.label, verdict.coverage
    );
    assert!(verdict.accept, "verdict: {verdict:?}");
    assert_eq!(verdict.label, "verified");
    assert!(
        verdict
            .coverage
            .dimensions_verified
            .iter()
            .any(|d| d == "identity"),
        "identity dimension must be in the coverage report: {:?}",
        verdict.coverage.dimensions_verified
    );
    assert!(
        verdict
            .coverage
            .dimensions_verified
            .iter()
            .any(|d| d == "data")
    );
}
