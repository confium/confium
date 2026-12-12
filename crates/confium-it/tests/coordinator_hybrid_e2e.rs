//! Full coordinator ceremony over the hybrid transport: the same
//! signer flow as `coordinator_noise_e2e`, but the coordinator and
//! the signer session run over `hybrid://` — Noise_XX authentication
//! with a post-quantum ML-KEM-768 outer confidentiality layer
//! (issue #389 interop criterion).

use confium_coordinator::coordinator::client::SignerClient;
use confium_coordinator::coordinator::net_server::CoordinatorServer;
use confium_net_noise::keys::NoiseIdentity;
use confium_tc_ml_kem::ParameterSet;
use confium_tc_ml_kem::kem::{encapsulation_key_from_seed, keygen};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().port()
}

#[test]
fn register_and_create_session_over_hybrid() {
    let port = free_port();
    let server_key = NoiseIdentity::generate();
    let signer_key = NoiseIdentity::generate();
    let kp = keygen(ParameterSet::MlKem768).expect("ml-kem keygen");
    let pkek = encapsulation_key_from_seed(ParameterSet::MlKem768, &kp.decapsulation_seed)
        .expect("ek from seed");

    let server_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pqseed={}",
        server_key.to_hex(),
        to_hex(&kp.decapsulation_seed),
    );
    let server = CoordinatorServer::new(&server_url);
    server
        .start_url(&format!(
            "hybrid://127.0.0.1:{port}?key={}&pqseed={}",
            server_key.to_hex(),
            to_hex(&kp.decapsulation_seed),
        ))
        .expect("hybrid listen");

    // The client pins the responder's ML-KEM encapsulation key instead
    // of carrying the decapsulation seed.
    let client_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pkek={}",
        signer_key.to_hex(),
        to_hex(&pkek),
    );
    let mut signer = SignerClient::connect_url(&client_url).expect("hybrid connect");
    signer
        .register("signer-hybrid-1", "quorum-a")
        .expect("register");

    let session = signer
        .create_session("quorum-a", "CMP20", b"attestation payload", 2, 3)
        .expect("create session");
    assert!(!session.is_empty());

    // The signer key material is exercised through the client's own
    // TOFU path; assert it is well-formed so the test would catch a
    // provisioning regression.
    assert_eq!(signer_key.public().len(), 32);
    assert_eq!(pkek.len(), ParameterSet::MlKem768.encapsulation_key_size());
}

#[test]
fn coordinator_ceremony_runs_over_every_cfrg_hybrid_combiner() {
    for (idx, combiner) in confium_net_noise::combiner::all().into_iter().enumerate() {
        let port = free_port();
        let server_key = NoiseIdentity::generate();
        let signer_key = NoiseIdentity::generate();
        let seed = vec![0x40 + idx as u8; combiner.seed_size()];
        let pkek = combiner.derive_encapsulation_key(&seed).expect("derive ek");

        let server_url = format!(
            "hybrid://127.0.0.1:{port}?key={}&pqseed={}&combiner={}",
            server_key.to_hex(),
            to_hex(&seed),
            combiner.id(),
        );
        let server = CoordinatorServer::new(&server_url);
        server.start_url(&server_url).expect("hybrid listen");

        let client_url = format!(
            "hybrid://127.0.0.1:{port}?key={}&pkek={}&combiner={}",
            signer_key.to_hex(),
            to_hex(&pkek),
            combiner.id(),
        );
        let mut signer = SignerClient::connect_url(&client_url)
            .unwrap_or_else(|e| panic!("connect failed for combiner {}: {e}", combiner.id()));
        signer
            .register(&format!("signer-{}", combiner.id()), "quorum-cfrg")
            .expect("register");
        let session = signer
            .create_session("quorum-cfrg", "CMP20", b"cfrg combiner payload", 2, 3)
            .expect("create session");
        assert!(!session.is_empty(), "empty session for {}", combiner.id());
    }
}

#[test]
fn coordinator_rejects_mismatched_hybrid_combiner() {
    let port = free_port();
    let server_key = NoiseIdentity::generate();
    let signer_key = NoiseIdentity::generate();
    let srv_c = confium_net_noise::combiner::find("xwing").expect("xwing");
    let cli_c = confium_net_noise::combiner::find("mlkem1024-p384").expect("p384");
    let srv_seed = vec![0x71u8; srv_c.seed_size()];
    let cli_seed = vec![0x72u8; cli_c.seed_size()];
    let cli_pkek = cli_c.derive_encapsulation_key(&cli_seed).expect("ek");

    let server_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pqseed={}&combiner=xwing",
        server_key.to_hex(),
        to_hex(&srv_seed),
    );
    let server = CoordinatorServer::new(&server_url);
    server.start_url(&server_url).expect("hybrid listen");

    let client_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pkek={}&combiner=mlkem1024-p384",
        signer_key.to_hex(),
        to_hex(&cli_pkek),
    );
    assert!(
        SignerClient::connect_url(&client_url).is_err(),
        "mismatched combiner must fail closed"
    );
}
