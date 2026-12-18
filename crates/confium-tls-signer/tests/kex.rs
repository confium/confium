//! The ML-KEM hybrid key exchange layer: group codepoints and sizing
//! against draft-ietf-tls-ecdhe-mlkem-05 §4/§7, share framing round
//! trips, handshake agreement for both flows, the §4.3 shared-secret
//! concatenation verified against the component crates directly, ML-KEM
//! implicit-rejection determinism, the X25519 all-zero abort, the
//! deterministic seeded entry point, and the negative-length handling
//! the draft obliges.

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, MlKem512, MlKem768, MlKem1024, Seed};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use confium_tls_signer::kex::{
    self, ClientKeyExchange, KemGroup, KemShare, KexError, ML_KEM_512, ML_KEM_768, ML_KEM_1024,
    SECP256R1_ML_KEM_768, SECP384R1_ML_KEM_1024, ShareSide, SupportedKemGroup, X25519_ML_KEM_768,
    server_encapsulate, supported_kx_groups,
};
use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, ProtocolVersion};

/// The adapter static per group.
fn adapter(group: KemGroup) -> &'static SupportedKemGroup {
    match group {
        KemGroup::X25519MlKem768 => &X25519_ML_KEM_768,
        KemGroup::SecP256r1MlKem768 => &SECP256R1_ML_KEM_768,
        KemGroup::SecP384r1MlKem1024 => &SECP384R1_ML_KEM_1024,
        KemGroup::MlKem1024 => &ML_KEM_1024,
        KemGroup::MlKem768 => &ML_KEM_768,
        KemGroup::MlKem512 => &ML_KEM_512,
        _ => unreachable!("no adapter for {group:?}"),
    }
}

/// The classical scalar length the group's curve uses.
fn classical_scalar_len(group: KemGroup) -> usize {
    match group {
        KemGroup::X25519MlKem768 | KemGroup::SecP256r1MlKem768 => 32,
        KemGroup::SecP384r1MlKem1024 => 48,
        KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => 0,
        _ => unreachable!("classical_scalar_len for {group:?}"),
    }
}

/// The ML-KEM encapsulation key of a `(d, z)` seed, via the `ml-kem`
/// crate directly.
fn ml_kem_ek_of_seed(group: KemGroup, seed: &[u8; 64]) -> Vec<u8> {
    let seed = Seed::try_from(&seed[..]).expect("seed length");
    match group {
        KemGroup::X25519MlKem768 | KemGroup::SecP256r1MlKem768 | KemGroup::MlKem768 => {
            DecapsulationKey::<MlKem768>::from_seed(seed)
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        }
        KemGroup::SecP384r1MlKem1024 | KemGroup::MlKem1024 => {
            DecapsulationKey::<MlKem1024>::from_seed(seed)
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        }
        KemGroup::MlKem512 => DecapsulationKey::<MlKem512>::from_seed(seed)
            .encapsulation_key()
            .to_bytes()
            .to_vec(),
        _ => unreachable!("ml_kem_ek_of_seed for {group:?}"),
    }
}

/// The ML-KEM shared secret of a `(d, z)` seed and a ciphertext, via
/// the `ml-kem` crate directly (implicit rejection).
fn ml_kem_ss_of(group: KemGroup, seed: &[u8; 64], ct: &[u8]) -> Vec<u8> {
    let seed = Seed::try_from(&seed[..]).expect("seed length");
    match group {
        KemGroup::X25519MlKem768 | KemGroup::SecP256r1MlKem768 | KemGroup::MlKem768 => {
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
            let ct = Ciphertext::<MlKem768>::try_from(ct).expect("ct length");
            dk.decapsulate(&ct).as_slice().to_vec()
        }
        KemGroup::SecP384r1MlKem1024 | KemGroup::MlKem1024 => {
            let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
            let ct = Ciphertext::<MlKem1024>::try_from(ct).expect("ct length");
            dk.decapsulate(&ct).as_slice().to_vec()
        }
        KemGroup::MlKem512 => {
            let dk = DecapsulationKey::<MlKem512>::from_seed(seed);
            let ct = Ciphertext::<MlKem512>::try_from(ct).expect("ct length");
            dk.decapsulate(&ct).as_slice().to_vec()
        }
        _ => unreachable!("ml_kem_ss_of for {group:?}"),
    }
}

/// The classical public share of a scalar, via the curve crates
/// directly (X25519 u-coordinate / uncompressed SEC1).
fn classical_pub_of_scalar(group: KemGroup, scalar: &[u8]) -> Vec<u8> {
    match group {
        KemGroup::X25519MlKem768 => {
            let secret = X25519StaticSecret::from(<[u8; 32]>::try_from(scalar).expect("len"));
            X25519PublicKey::from(&secret).as_bytes().to_vec()
        }
        KemGroup::SecP256r1MlKem768 => p256::SecretKey::from_slice(scalar)
            .expect("scalar")
            .public_key()
            .to_sec1_bytes()
            .into(),
        KemGroup::SecP384r1MlKem1024 => p384::SecretKey::from_slice(scalar)
            .expect("scalar")
            .public_key()
            .to_sec1_bytes()
            .into(),
        KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => Vec::new(),
        _ => unreachable!("classical_pub_of_scalar for {group:?}"),
    }
}

/// The classical shared secret of a scalar and a wire-encoded peer
/// share, via the curve crates directly (x-coordinate per RFC 8446
/// §7.4.2; the raw u-coordinate for X25519).
fn classical_ss_of(group: KemGroup, scalar: &[u8], peer: &[u8]) -> Vec<u8> {
    match group {
        KemGroup::X25519MlKem768 => {
            let secret = X25519StaticSecret::from(<[u8; 32]>::try_from(scalar).expect("len"));
            let peer_key = X25519PublicKey::from(<[u8; 32]>::try_from(peer).expect("len"));
            secret.diffie_hellman(&peer_key).as_bytes().to_vec()
        }
        KemGroup::SecP256r1MlKem768 => {
            let secret = p256::SecretKey::from_slice(scalar).expect("scalar");
            let peer_key = p256::PublicKey::from_sec1_bytes(peer).expect("peer");
            secret.diffie_hellman(&peer_key).raw_secret_bytes().to_vec()
        }
        KemGroup::SecP384r1MlKem1024 => {
            let secret = p384::SecretKey::from_slice(scalar).expect("scalar");
            let peer_key = p384::PublicKey::from_sec1_bytes(peer).expect("peer");
            secret.diffie_hellman(&peer_key).raw_secret_bytes().to_vec()
        }
        KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => Vec::new(),
        _ => unreachable!("classical_ss_of for {group:?}"),
    }
}

/// IANA codepoints and rustls names per draft-ietf-tls-ecdhe-mlkem-05 §7.
#[test]
fn group_codepoints_match_the_draft() {
    for group in KemGroup::ALL {
        assert_eq!(
            KemGroup::from_iana_value(group.iana_value()),
            Some(*group),
            "{group:?}: round trip"
        );
    }
    // §7.1: decimal 4588 = 0x11EC (not 0x4588 — that range is a
    // decimal/hex mix-up and is unregistered).
    assert_eq!(KemGroup::X25519MlKem768.iana_value(), 0x11ec);
    assert_eq!(KemGroup::SecP256r1MlKem768.iana_value(), 0x11eb);
    assert_eq!(KemGroup::SecP384r1MlKem1024.iana_value(), 0x11ed);
    // §7.4: the pre-standard Kyber codepoints are obsoleted.
    assert_eq!(KemGroup::from_iana_value(0x6399), None);
    assert_eq!(KemGroup::from_iana_value(0x4588), None);
    // draft-ietf-tls-mlkem §4.1: the pure ML-KEM named groups.
    assert_eq!(KemGroup::MlKem512.iana_value(), 0x0200);
    assert_eq!(KemGroup::MlKem768.iana_value(), 0x0201);
    assert_eq!(KemGroup::MlKem1024.iana_value(), 0x0202);
    assert_eq!(KemGroup::from_iana_value(0x0201), Some(KemGroup::MlKem768));
    assert_eq!(KemGroup::MlKem512.named_group(), NamedGroup::MLKEM512);
    assert_eq!(KemGroup::MlKem768.named_group(), NamedGroup::MLKEM768);
    assert_eq!(KemGroup::MlKem1024.named_group(), NamedGroup::MLKEM1024);
    assert!(!KemGroup::MlKem768.is_hybrid());
    assert!(KemGroup::X25519MlKem768.is_hybrid());

    // rustls carries the two registered names natively; the P-384
    // group predates the enum and maps to Unknown(0x11ed).
    assert_eq!(
        KemGroup::X25519MlKem768.named_group(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        KemGroup::SecP256r1MlKem768.named_group(),
        NamedGroup::secp256r1MLKEM768
    );
    assert_eq!(
        KemGroup::SecP384r1MlKem1024.named_group(),
        NamedGroup::Unknown(0x11ed)
    );
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11ec);
    assert_eq!(u16::from(NamedGroup::secp256r1MLKEM768), 0x11eb);
}

/// Share and shared-secret lengths per draft §4.1/§4.2/§4.3 (client
/// 1216/1249/1665, server 1120/1153/1665, secret 64/64/80) and the
/// component splits.
#[test]
fn share_lengths_match_the_draft() {
    let cases = [
        (KemGroup::X25519MlKem768, 1216, 1120, 1184, 1088, 32, 64),
        (KemGroup::SecP256r1MlKem768, 1249, 1153, 1184, 1088, 65, 64),
        (KemGroup::SecP384r1MlKem1024, 1665, 1665, 1568, 1568, 97, 80),
        (KemGroup::MlKem512, 800, 768, 800, 768, 0, 32),
        (KemGroup::MlKem768, 1184, 1088, 1184, 1088, 0, 32),
        (KemGroup::MlKem1024, 1568, 1568, 1568, 1568, 0, 32),
    ];
    for (group, client, server, pq_ek, pq_ct, classical, ss) in cases {
        assert_eq!(group.client_share_len(), client, "{group:?}: client");
        assert_eq!(group.server_share_len(), server, "{group:?}: server");
        assert_eq!(group.pq_len(ShareSide::Client), pq_ek, "{group:?}: pq ek");
        assert_eq!(group.pq_len(ShareSide::Server), pq_ct, "{group:?}: pq ct");
        assert_eq!(group.classical_len(), classical, "{group:?}: classical");
        assert_eq!(
            group.shared_secret_len(),
            ss,
            "{group:?}: §4.3 shared-secret length"
        );
    }
}

/// Wire framing round trips per group and side: parse exposes the
/// two components, and re-framing them is an involution.
#[test]
fn share_framing_round_trips_per_group() {
    for group in KemGroup::ALL {
        for side in [ShareSide::Client, ShareSide::Server] {
            let wire = vec![0xa5_u8; group.share_len(side)];
            let parsed = KemShare::parse(*group, side, &wire).expect("parse");
            assert_eq!(parsed.ml_kem().len(), group.pq_len(side));
            assert_eq!(parsed.classical().len(), group.classical_len());
            let rewire =
                KemShare::from_components(*group, side, parsed.ml_kem(), parsed.classical())
                    .expect("reframe")
                    .to_wire();
            assert_eq!(rewire, wire, "{group:?} {side:?}: wire round trip");
        }
    }
    // from_components rejects a component of the wrong length.
    let group = KemGroup::X25519MlKem768;
    let err = KemShare::from_components(group, ShareSide::Client, &[0xa5; 1183], &[0xa5; 32])
        .expect_err("short ML-KEM component");
    assert!(matches!(err, KexError::InvalidShareLength { .. }));
    let err = KemShare::from_components(group, ShareSide::Server, &[0xa5; 1088], &[0xa5; 31])
        .expect_err("short classical component");
    assert!(matches!(err, KexError::InvalidShareLength { .. }));
}

/// Full agreement per group through both flows (library level and
/// rustls adapter level).
#[test]
fn handshake_agrees_per_group() {
    for group in KemGroup::ALL {
        // Library-level flows.
        let client = ClientKeyExchange::new(*group);
        assert_eq!(client.pub_key().len(), group.client_share_len());
        let server = server_encapsulate(*group, client.pub_key()).expect("server encaps");
        assert_eq!(server.share.len(), group.server_share_len());
        assert_eq!(server.shared_secret.len(), group.shared_secret_len());
        let ss_client = client.complete(&server.share).expect("client complete");
        assert_eq!(ss_client, server.shared_secret, "{group:?}: agreement");

        // rustls adapter level: server start_and_complete vs client
        // start/complete.
        let entry = adapter(*group);
        let client_kx = entry.start().expect("adapter start");
        assert_eq!(client_kx.group(), group.named_group());
        assert_eq!(client_kx.pub_key().len(), group.client_share_len());
        let completed = entry
            .start_and_complete(client_kx.pub_key())
            .expect("adapter start_and_complete");
        assert_eq!(completed.group, group.named_group());
        assert_eq!(completed.pub_key.len(), group.server_share_len());
        assert_eq!(
            completed.secret.secret_bytes().len(),
            group.shared_secret_len()
        );
        let ss2 = client_kx
            .complete(&completed.pub_key)
            .expect("adapter complete");
        assert_eq!(
            ss2.secret_bytes(),
            completed.secret.secret_bytes(),
            "{group:?}: adapter agreement"
        );
    }
}

/// The handshake secret is exactly the §4.3 concatenation of the two
/// component secrets, in the per-group order: recomputed here from
/// the same component inputs with the `ml-kem` and curve crates
/// directly.
#[test]
fn shared_secret_is_the_draft_concatenation() {
    let ml_seed = [0x37_u8; 64];
    for group in KemGroup::ALL {
        let scalar = vec![0x5a_u8; classical_scalar_len(*group)];
        let client = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("client");
        let server = server_encapsulate(*group, client.pub_key()).expect("server");

        // The component secrets, recomputed independently.
        let parsed = KemShare::parse(*group, ShareSide::Server, &server.share).expect("parse");
        let ml_kem_ss = ml_kem_ss_of(*group, &ml_seed, parsed.ml_kem());
        let classical_ss = classical_ss_of(*group, &scalar, parsed.classical());

        // §4.3: ML-KEM-first for X25519MLKEM768, classical-first for
        // the P-curve groups.
        let expected = match group {
            KemGroup::X25519MlKem768 => [ml_kem_ss.as_slice(), classical_ss.as_slice()].concat(),
            KemGroup::SecP256r1MlKem768 | KemGroup::SecP384r1MlKem1024 => {
                [classical_ss.as_slice(), ml_kem_ss.as_slice()].concat()
            }
            // Pure ML-KEM (draft-ietf-tls-mlkem §4.3): the ML-KEM shared
            // secret is the handshake secret.
            KemGroup::MlKem512 | KemGroup::MlKem768 | KemGroup::MlKem1024 => ml_kem_ss.clone(),
            _ => unreachable!("no shared-secret layout for {group:?}"),
        };
        let ss = client.complete(&server.share).expect("complete");
        assert_eq!(*ss, expected, "{group:?}: secret is the §4.3 concatenation");
        assert_eq!(
            expected, *server.shared_secret,
            "{group:?}: server side too"
        );
    }
}

/// Every share length one byte off in either direction — plus the
/// empty and the wrong-side encodings — is rejected with the exact
/// expected/found pair, per the draft's abort obligations.
#[test]
fn invalid_share_lengths_are_rejected() {
    for group in KemGroup::ALL {
        for side in [ShareSide::Client, ShareSide::Server] {
            let expected = group.share_len(side);
            for found in [0_usize, expected - 1, expected + 1] {
                let wire = vec![0x00_u8; found];
                let err = KemShare::parse(*group, side, &wire)
                    .expect_err("wrong-length share must reject");
                assert!(
                    matches!(err, KexError::InvalidShareLength {
                        group: g,
                        side: s,
                        expected: e,
                        found: f
                    } if g == *group && s == side && e == expected && f == found),
                    "{group:?} {side:?}: exact error for length {found}: {err:?}"
                );
            }
        }
        // The two sides have different lengths (except P-384, whose
        // ek and ct coincide): a share of the wrong side does not
        // parse. For P-384 the lengths coincide, so the framing
        // cannot detect the swap and the check does not apply.
        if group.client_share_len() != group.server_share_len() {
            let client_wire = vec![0x00_u8; group.client_share_len()];
            let err = KemShare::parse(*group, ShareSide::Server, &client_wire).expect_err("swap");
            assert!(matches!(err, KexError::InvalidShareLength { .. }));
        }
    }
    // And the flows surface the same rejection.
    let err = server_encapsulate(KemGroup::X25519MlKem768, &[0x00; 1215])
        .expect_err("short client share");
    assert!(matches!(
        err,
        KexError::InvalidShareLength {
            found: 1215,
            expected: 1216,
            ..
        }
    ));
    let client = ClientKeyExchange::new(KemGroup::X25519MlKem768);
    let err = client
        .complete(&[0x00; 1119])
        .expect_err("short server share");
    assert!(matches!(
        err,
        KexError::InvalidShareLength {
            found: 1119,
            expected: 1120,
            ..
        }
    ));
}

/// The seeded entry point is deterministic per component: identical
/// component secrets produce identical shares, the ML-KEM component
/// is the seed's encapsulation key, the classical component is
/// scalar·G, and the seeded client completes a live exchange.
#[test]
fn seeded_client_is_deterministic_per_component() {
    let ml_seed = [0x11_u8; 64];
    for group in KemGroup::ALL {
        let scalar = vec![0x22_u8; classical_scalar_len(*group)];
        let c1 = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("c1");
        let c2 = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("c2");
        assert_eq!(
            c1.pub_key(),
            c2.pub_key(),
            "{group:?}: seeded shares identical"
        );

        // The ML-KEM component is the seed's encapsulation key.
        let parsed = KemShare::parse(*group, ShareSide::Client, c1.pub_key()).expect("parse");
        assert_eq!(
            parsed.ml_kem(),
            ml_kem_ek_of_seed(*group, &ml_seed).as_slice(),
            "{group:?}: ML-KEM component is the seed's ek"
        );
        // The classical component is scalar·G in the wire encoding.
        assert_eq!(
            parsed.classical(),
            classical_pub_of_scalar(*group, &scalar).as_slice(),
            "{group:?}: classical component is scalar·G"
        );

        // And the seeded client completes a live server encapsulation.
        let server = server_encapsulate(*group, c1.pub_key()).expect("server");
        let ss = c1.complete(&server.share).expect("complete");
        assert_eq!(*ss, *server.shared_secret, "{group:?}: seeded agreement");
    }
}

/// Wrong-size or rejected component secrets carry typed errors.
#[test]
fn seeded_entry_rejects_bad_secrets() {
    let ml_seed = [0x33_u8; 64];
    for group in KemGroup::ALL {
        // A wrong-size ML-KEM seed.
        for found in [0_usize, 63, 65] {
            let err = ClientKeyExchange::from_seed(*group, &vec![0x00; found], &[0x22; 48])
                .expect_err("wrong-size seed");
            assert!(
                matches!(err, KexError::InvalidSeedLength { expected: 64, found: f } if f == found),
                "{group:?}: seed length {found}: {err:?}"
            );
        }
        if group.is_hybrid() {
            // A wrong-size classical scalar.
            let wrong = classical_scalar_len(*group) - 1;
            let err = ClientKeyExchange::from_seed(*group, &ml_seed, &vec![0x22; wrong])
                .expect_err("wrong-size scalar");
            assert!(
                matches!(err, KexError::InvalidClassicalSecret { group: g } if g == *group),
                "{group:?}: {err:?}"
            );
        } else {
            // Pure ML-KEM groups take an empty classical secret and
            // reject anything else.
            ClientKeyExchange::from_seed(*group, &ml_seed, &[]).expect("empty classical secret");
            let err = ClientKeyExchange::from_seed(*group, &ml_seed, &[0x22; 32])
                .expect_err("non-empty classical secret");
            assert!(
                matches!(err, KexError::InvalidClassicalSecret { group: g } if g == *group),
                "{group:?}: {err:?}"
            );
        }
    }
    // A zero P-curve scalar is outside the scalar field.
    let err = ClientKeyExchange::from_seed(KemGroup::SecP256r1MlKem768, &ml_seed, &[0x00; 32])
        .expect_err("zero scalar");
    assert!(matches!(
        err,
        KexError::InvalidClassicalSecret {
            group: KemGroup::SecP256r1MlKem768
        }
    ));
}

/// Tampering the ML-KEM ciphertext never errors: FIPS 203 implicit
/// rejection yields a pseudorandom secret different from the honest
/// one, and identical component secrets complete the same tampered
/// share to the same pseudorandom secret (both peers agree on the
/// rejection value).
#[test]
fn tampered_ciphertext_rejects_implicitly_and_deterministically() {
    let ml_seed = [0x41_u8; 64];
    for group in KemGroup::ALL {
        let scalar = vec![0x63_u8; classical_scalar_len(*group)];
        let client1 = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("client1");
        let server = server_encapsulate(*group, client1.pub_key()).expect("server");
        let honest = client1.complete(&server.share).expect("honest complete");
        assert_eq!(*honest, *server.shared_secret);

        // Tamper only the ML-KEM ciphertext region; the classical
        // component stays intact.
        let parsed = KemShare::parse(*group, ShareSide::Server, &server.share).expect("parse");
        let mut ct = parsed.ml_kem().to_vec();
        ct[0] ^= 0x01;
        let tampered =
            KemShare::from_components(*group, ShareSide::Server, &ct, parsed.classical())
                .expect("frame")
                .to_wire();

        // Implicit rejection: no error, a different secret.
        let client2 = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("client2");
        let rejected = client2.complete(&tampered).expect("implicit rejection");
        assert_ne!(
            *rejected, *honest,
            "{group:?}: tampered ct must not yield the honest secret"
        );
        assert_eq!(rejected.len(), group.shared_secret_len());

        // Deterministic: an identical client completes the same
        // tampered share to the same pseudorandom secret.
        let client3 = ClientKeyExchange::from_seed(*group, &ml_seed, &scalar).expect("client3");
        let rejected2 = client3.complete(&tampered).expect("rejection replay");
        assert_eq!(
            *rejected, *rejected2,
            "{group:?}: implicit rejection is deterministic"
        );
    }
}

/// An all-zero X25519 component aborts on both sides with
/// `DegenerateX25519Share` (draft §4.3 via RFC 8446 §7.4.2: the
/// shared secret is all-zero, `illegal_parameter`).
#[test]
fn x25519_all_zero_share_aborts_on_both_sides() {
    let group = KemGroup::X25519MlKem768;
    let ml_seed = [0x44_u8; 64];
    let scalar = [0x45_u8; 32];

    // Client side: the server share's X25519 component all-zero.
    let client = ClientKeyExchange::from_seed(group, &ml_seed, &scalar).expect("client");
    let server = server_encapsulate(group, client.pub_key()).expect("server");
    let parsed = KemShare::parse(group, ShareSide::Server, &server.share).expect("parse");
    let zeroed = KemShare::from_components(group, ShareSide::Server, parsed.ml_kem(), &[0u8; 32])
        .expect("frame")
        .to_wire();
    let err = client
        .complete(&zeroed)
        .expect_err("all-zero X25519 aborts");
    assert!(
        matches!(
            err,
            KexError::DegenerateX25519Share {
                group: KemGroup::X25519MlKem768
            }
        ),
        "{err:?}"
    );

    // Server side: the client share's X25519 component all-zero.
    let client2 = ClientKeyExchange::from_seed(group, &ml_seed, &scalar).expect("client2");
    let parsed = KemShare::parse(group, ShareSide::Client, client2.pub_key()).expect("parse");
    let zeroed_client =
        KemShare::from_components(group, ShareSide::Client, parsed.ml_kem(), &[0u8; 32])
            .expect("frame")
            .to_wire();
    let err = server_encapsulate(group, &zeroed_client)
        .expect_err("all-zero X25519 aborts on the server side too");
    assert!(
        matches!(err, KexError::DegenerateX25519Share { .. }),
        "{err:?}"
    );
}

/// The rustls surface: the group list, the TLS-1.3-only version
/// policy, and peer-share failures as `InvalidKeyShare`.
#[test]
fn adapter_surface() {
    let groups = supported_kx_groups();
    assert_eq!(groups.len(), KemGroup::ALL.len());
    for (entry, group) in groups.iter().zip(KemGroup::ALL) {
        assert_eq!(entry.name(), group.named_group());
        assert!(entry.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!entry.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(!entry.usable_for_version(ProtocolVersion::DTLSv1_2));
    }

    // A malformed server share is the peer's fault.
    let client_kx = X25519_ML_KEM_768.start().expect("start");
    let err = match client_kx.complete(&[0x00; 1119]) {
        Ok(_) => panic!("short server share accepted"),
        Err(e) => e,
    };
    assert!(
        matches!(
            err,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
        ),
        "short share maps to InvalidKeyShare: {err:?}"
    );

    // A malformed client share on the server side likewise.
    let err = match SECP256R1_ML_KEM_768.start_and_complete(&[0x00; 1248]) {
        Ok(_) => panic!("short client share accepted"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
    ));

    // X25519's all-zero abort surfaces as InvalidKeyShare too.
    let client_kx = X25519_ML_KEM_768.start().expect("start");
    let server = server_encapsulate(KemGroup::X25519MlKem768, client_kx.pub_key()).expect("server");
    let parsed =
        KemShare::parse(KemGroup::X25519MlKem768, ShareSide::Server, &server.share).expect("parse");
    let zeroed = KemShare::from_components(
        KemGroup::X25519MlKem768,
        ShareSide::Server,
        parsed.ml_kem(),
        &[0u8; 32],
    )
    .expect("frame")
    .to_wire();
    let err = match client_kx.complete(&zeroed) {
        Ok(_) => panic!("all-zero X25519 accepted"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
    ));
}

/// The `kex::` namespace is usable flat.
#[test]
fn kex_module_is_reachable() {
    assert_eq!(
        kex::X25519_ML_KEM_768.name(),
        KemGroup::X25519MlKem768.named_group()
    );
    assert_eq!(KemGroup::ALL.len(), 6);
}
