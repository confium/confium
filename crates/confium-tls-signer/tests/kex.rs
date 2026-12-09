//! The ML-KEM hybrid key exchange layer: group codepoints and sizing
//! against draft-ietf-tls-ecdhe-mlkem-05 §4/§7, share framing round
//! trips, handshake agreement for both flows, shared-secret equality
//! with `confium-hybrid-kem`'s CFRG draft test vectors, and the
//! negative-length handling the draft obliges.

use confium_hybrid_kem::{MlKem768P256, MlKem768X25519, MlKem1024P384};
use confium_tls_signer::kex::{
    self, ClientKeyExchange, HybridGroup, HybridShare, KexError, SECP256R1_ML_KEM_768,
    SECP384R1_ML_KEM_1024, ShareSide, SupportedHybridGroup, X25519_ML_KEM_768, server_encapsulate,
    supported_kx_groups,
};
use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, ProtocolVersion};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The adapter static per group.
fn adapter(group: HybridGroup) -> &'static SupportedHybridGroup {
    match group {
        HybridGroup::X25519MlKem768 => &X25519_ML_KEM_768,
        HybridGroup::SecP256r1MlKem768 => &SECP256R1_ML_KEM_768,
        HybridGroup::SecP384r1MlKem1024 => &SECP384R1_ML_KEM_1024,
    }
}

/// IANA codepoints and rustls names per draft-ietf-tls-ecdhe-mlkem-05 §7.
#[test]
fn group_codepoints_match_the_draft() {
    for group in HybridGroup::ALL {
        assert_eq!(
            HybridGroup::from_iana_value(group.iana_value()),
            Some(*group),
            "{group:?}: round trip"
        );
    }
    // §7.1: decimal 4588 = 0x11EC (not 0x4588 — that range is a
    // decimal/hex mix-up and is unregistered).
    assert_eq!(HybridGroup::X25519MlKem768.iana_value(), 0x11ec);
    assert_eq!(HybridGroup::SecP256r1MlKem768.iana_value(), 0x11eb);
    assert_eq!(HybridGroup::SecP384r1MlKem1024.iana_value(), 0x11ed);
    // §7.4: the pre-standard Kyber codepoints are obsoleted.
    assert_eq!(HybridGroup::from_iana_value(0x6399), None);
    assert_eq!(HybridGroup::from_iana_value(0x4588), None);
    assert_eq!(HybridGroup::from_iana_value(0x0201), None);

    // rustls carries the two registered names natively; the P-384
    // group predates the enum and maps to Unknown(0x11ed).
    assert_eq!(
        HybridGroup::X25519MlKem768.named_group(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        HybridGroup::SecP256r1MlKem768.named_group(),
        NamedGroup::secp256r1MLKEM768
    );
    assert_eq!(
        HybridGroup::SecP384r1MlKem1024.named_group(),
        NamedGroup::Unknown(0x11ed)
    );
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11ec);
    assert_eq!(u16::from(NamedGroup::secp256r1MLKEM768), 0x11eb);
}

/// Share lengths per draft §4.1/§4.2 (client 1216/1249/1665, server
/// 1120/1153/1665) and the component splits, consistent with the
/// hybrid-KEM instance constants the sizing derives from.
#[test]
fn share_lengths_match_the_draft() {
    let cases = [
        (HybridGroup::X25519MlKem768, 1216, 1120, 1184, 1088, 32),
        (HybridGroup::SecP256r1MlKem768, 1249, 1153, 1184, 1088, 65),
        (HybridGroup::SecP384r1MlKem1024, 1665, 1665, 1568, 1568, 97),
    ];
    for (group, client, server, pq_ek, pq_ct, classical) in cases {
        assert_eq!(group.client_share_len(), client, "{group:?}: client");
        assert_eq!(group.server_share_len(), server, "{group:?}: server");
        assert_eq!(group.pq_len(ShareSide::Client), pq_ek, "{group:?}: pq ek");
        assert_eq!(group.pq_len(ShareSide::Server), pq_ct, "{group:?}: pq ct");
        assert_eq!(group.classical_len(), classical, "{group:?}: classical");
        assert_eq!(group.shared_secret_len(), 32, "{group:?}: ss");
    }
    assert_eq!(
        HybridGroup::X25519MlKem768.client_share_len(),
        MlKem768X25519::NEK_SIZE
    );
    assert_eq!(
        HybridGroup::X25519MlKem768.server_share_len(),
        MlKem768X25519::NCT_SIZE
    );
    assert_eq!(
        HybridGroup::SecP256r1MlKem768.client_share_len(),
        MlKem768P256::NEK_SIZE
    );
    assert_eq!(
        HybridGroup::SecP256r1MlKem768.server_share_len(),
        MlKem768P256::NCT_SIZE
    );
    assert_eq!(
        HybridGroup::SecP384r1MlKem1024.client_share_len(),
        MlKem1024P384::NEK_SIZE
    );
    assert_eq!(
        HybridGroup::SecP384r1MlKem1024.server_share_len(),
        MlKem1024P384::NCT_SIZE
    );
}

/// Wire framing round trips per group and side, both directions
/// (combiner layout to TLS layout and back).
#[test]
fn share_framing_round_trips_per_group() {
    for group in HybridGroup::ALL {
        for side in [ShareSide::Client, ShareSide::Server] {
            let wire = vec![0xa5_u8; group.share_len(side)];
            let parsed = HybridShare::parse(*group, side, &wire).expect("parse");
            assert_eq!(parsed.ml_kem().len(), group.pq_len(side));
            assert_eq!(parsed.classical().len(), group.classical_len());
            // The combiner layout is always (PQ, T), whatever the
            // wire order is.
            let cg = parsed.to_cg_encoding();
            assert_eq!(&cg[..group.pq_len(side)], parsed.ml_kem());
            assert_eq!(&cg[group.pq_len(side)..], parsed.classical());
            // And the framing is an involution through both layouts.
            let rewire = HybridShare::from_cg_encoding(*group, side, &cg)
                .expect("reframe")
                .to_wire();
            assert_eq!(rewire, wire, "{group:?} {side:?}: wire round trip");
        }
    }
}

/// Full agreement per group through both flows (library level and
/// rustls adapter level).
#[test]
fn handshake_agrees_per_group() {
    for group in HybridGroup::ALL {
        // Library-level flows.
        let client = ClientKeyExchange::new(*group).expect("client start");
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

/// One CFRG draft test vector (deterministic keygen + encapsulation),
/// verbatim from the draft repository's test-vectors.json (vector 0
/// of each suite).
struct Vector {
    group: HybridGroup,
    seed: String,
    randomness: String,
    shared_secret: String,
}

impl Vector {
    /// Vector 0 of the suite: the all-zero seed, the 0x64-repeated
    /// encapsulation randomness of the suite's NRANDOM length, and
    /// the draft's shared secret.
    fn vector_0(group: HybridGroup, nrandom: usize, shared_secret: &str) -> Self {
        Self {
            group,
            seed: "00".repeat(32),
            randomness: "64".repeat(nrandom),
            shared_secret: shared_secret.to_owned(),
        }
    }
}

/// The layer's derivation is byte-for-byte `confium-hybrid-kem`'s:
/// draft vectors of draft-irtf-cfrg-concrete-hybrid-kems driven
/// through the TLS framing.
#[test]
fn shared_secret_matches_the_cfrg_draft_vectors() {
    let vectors = [
        // §MLKEM768-X25519 vector 0 (NRANDOM 64).
        Vector::vector_0(
            HybridGroup::X25519MlKem768,
            64,
            "e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a",
        ),
        // §MLKEM768-P256 vector 0 (NRANDOM 160).
        Vector::vector_0(
            HybridGroup::SecP256r1MlKem768,
            160,
            "9bd018e869bb01b63fb8f5da374a73d347ea14cb2bc570b13d0908e2288ec456",
        ),
        // §MLKEM1024-P384 vector 0 (NRANDOM 80).
        Vector::vector_0(
            HybridGroup::SecP384r1MlKem1024,
            80,
            "8c028c6ea72a1c59408e2b15dd8fed8008517e861cd2329b159bda1919ea656c",
        ),
    ];
    for v in &vectors {
        match v.group {
            HybridGroup::X25519MlKem768 => run_vector::<MlKem768X25519>(v),
            HybridGroup::SecP256r1MlKem768 => run_vector::<MlKem768P256>(v),
            HybridGroup::SecP384r1MlKem1024 => run_vector::<MlKem1024P384>(v),
        }
    }
}

/// Drive one draft vector through the TLS framing: the framed client
/// share must reassemble to the draft encapsulation key, and the
/// framed server share must decapsulate to the draft shared secret.
fn run_vector<I: HybridInstance>(v: &Vector) {
    let seed = hex(&v.seed);
    let randomness = hex(&v.randomness);
    let expected_ss = hex(&v.shared_secret);
    let (dk, ek) = I::derive_key_pair(&seed).expect("derive_key_pair");

    // The framed client share carries exactly the draft key.
    let client_wire = HybridShare::from_cg_encoding(v.group, ShareSide::Client, &ek)
        .expect("frame ek")
        .to_wire();
    assert_eq!(client_wire.len(), v.group.client_share_len());
    let reframed = HybridShare::parse(v.group, ShareSide::Client, &client_wire)
        .expect("parse client share")
        .to_cg_encoding();
    assert_eq!(reframed, ek, "{:?}: client share is the draft key", v.group);

    // The draft shared secret comes out of the layer's derivation.
    let (ss, ct) = I::encapsulate_derand(&ek, &randomness).expect("encapsulate_derand");
    assert_eq!(ss, expected_ss, "{:?}: draft shared secret", v.group);

    // The framed server share carries exactly the draft ciphertext
    // and decapsulates to the draft shared secret.
    let server_wire = HybridShare::from_cg_encoding(v.group, ShareSide::Server, &ct)
        .expect("frame ct")
        .to_wire();
    assert_eq!(server_wire.len(), v.group.server_share_len());
    let ct_back = HybridShare::parse(v.group, ShareSide::Server, &server_wire)
        .expect("parse server share")
        .to_cg_encoding();
    assert_eq!(ct_back, ct, "{:?}: server share is the draft ct", v.group);
    let recovered = I::decapsulate(&dk, &ct_back).expect("decapsulate");
    assert_eq!(recovered, expected_ss, "{:?}: decapsulated", v.group);

    // And a client exchange seeded with the draft seed completes a
    // fresh (freshly randomized) server encapsulation with pairwise
    // agreement — the seeded-entry contract.
    let client = ClientKeyExchange::from_seed(v.group, &seed).expect("client from seed");
    let server = server_encapsulate(v.group, &client_wire).expect("server encaps");
    let ss_client = client.complete(&server.share).expect("client complete");
    assert_eq!(
        *ss_client, *server.shared_secret,
        "{:?}: seeded agreement",
        v.group
    );
}

/// The instance surface the vector tests need.
trait HybridInstance {
    /// CG `DeriveKeyPair`.
    fn derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error>;
    /// CG `EncapsDerand`.
    fn encapsulate_derand(
        ek: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error>;
    /// CG `Decaps`.
    fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, confium_hybrid_kem::Error>;
}

impl HybridInstance for MlKem768X25519 {
    fn derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::derive_key_pair(seed)
    }
    fn encapsulate_derand(
        ek: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::encapsulate_derand(ek, randomness)
    }
    fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, confium_hybrid_kem::Error> {
        Self::decapsulate(dk, ct)
    }
}

impl HybridInstance for MlKem768P256 {
    fn derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::derive_key_pair(seed)
    }
    fn encapsulate_derand(
        ek: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::encapsulate_derand(ek, randomness)
    }
    fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, confium_hybrid_kem::Error> {
        Self::decapsulate(dk, ct)
    }
}

impl HybridInstance for MlKem1024P384 {
    fn derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::derive_key_pair(seed)
    }
    fn encapsulate_derand(
        ek: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), confium_hybrid_kem::Error> {
        Self::encapsulate_derand(ek, randomness)
    }
    fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, confium_hybrid_kem::Error> {
        Self::decapsulate(dk, ct)
    }
}

/// Every share length one byte off in either direction — plus the
/// empty and the wrong-side encodings — is rejected with the exact
/// expected/found pair, per the draft's abort obligations.
#[test]
fn invalid_share_lengths_are_rejected() {
    for group in HybridGroup::ALL {
        for side in [ShareSide::Client, ShareSide::Server] {
            let expected = group.share_len(side);
            for found in [0_usize, expected - 1, expected + 1] {
                let wire = vec![0x00_u8; found];
                let err = HybridShare::parse(*group, side, &wire)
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
                let err = HybridShare::from_cg_encoding(*group, side, &wire)
                    .expect_err("wrong-length combiner bytes must reject");
                assert!(matches!(err, KexError::InvalidShareLength { .. }));
            }
        }
        // The two sides have different lengths (except P-384, whose
        // ek and ct coincide): a share of the wrong side does not
        // parse. For P-384 the lengths coincide, so the framing
        // cannot detect the swap and the check does not apply.
        if group.client_share_len() != group.server_share_len() {
            let client_wire = vec![0x00_u8; group.client_share_len()];
            let err =
                HybridShare::parse(*group, ShareSide::Server, &client_wire).expect_err("swap");
            assert!(matches!(err, KexError::InvalidShareLength { .. }));
        }
    }
    // And the flows surface the same rejection.
    let err = server_encapsulate(HybridGroup::X25519MlKem768, &[0x00; 1215])
        .expect_err("short client share");
    assert!(matches!(
        err,
        KexError::InvalidShareLength {
            found: 1215,
            expected: 1216,
            ..
        }
    ));
    let client = ClientKeyExchange::new(HybridGroup::X25519MlKem768).expect("client");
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

/// The rustls surface: the group list, the TLS-1.3-only version
/// policy, and peer-share failures as `InvalidKeyShare`.
#[test]
fn adapter_surface() {
    let groups = supported_kx_groups();
    assert_eq!(groups.len(), HybridGroup::ALL.len());
    for (entry, group) in groups.iter().zip(HybridGroup::ALL) {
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
}

/// The seeded client path reproduces the instance's key generation
/// exactly (the threshold-entry contract).
#[test]
fn seeded_client_matches_derive_key_pair() {
    for group in HybridGroup::ALL {
        let seed = hex("0101010101010101010101010101010101010101010101010101010101010101");
        let (_, ek) = match group {
            HybridGroup::X25519MlKem768 => MlKem768X25519::derive_key_pair(&seed),
            HybridGroup::SecP256r1MlKem768 => MlKem768P256::derive_key_pair(&seed),
            HybridGroup::SecP384r1MlKem1024 => MlKem1024P384::derive_key_pair(&seed),
        }
        .expect("instance keygen");
        let client = ClientKeyExchange::from_seed(*group, &seed).expect("from_seed");
        assert_eq!(client.pub_key().len(), group.client_share_len());
        let framed = HybridShare::from_cg_encoding(*group, ShareSide::Client, &ek)
            .expect("frame")
            .to_wire();
        assert_eq!(
            client.pub_key(),
            framed.as_slice(),
            "{group:?}: seeded share matches"
        );
    }
}

/// The `kex::` namespace is usable flat.
#[test]
fn kex_module_is_reachable() {
    assert_eq!(
        kex::X25519_ML_KEM_768.name(),
        HybridGroup::X25519MlKem768.named_group()
    );
    assert_eq!(HybridGroup::ALL.len(), 3);
}
