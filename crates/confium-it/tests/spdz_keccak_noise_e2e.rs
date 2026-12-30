//! End-to-end SPDZ Keccak-f[1600] permutation session over the Noise_XX
//! transport (#664).
//!
//! Runs the registry-registered `SPDZ-KECCAK-MPC` scheme with two
//! `Session`s (one per thread) whose round payloads are carried over a real
//! loopback `noise://` connection: 24 Keccak-round opening exchanges (25
//! masked `chi` operands per round), the batch MAC-check contribution round
//! and the verification round. The reconstructed output state must equal a
//! plain `keccak::f1600` permutation of the shared input state.

use std::net::TcpListener;
use std::thread;

use confium_net::Transport;
use confium_net_noise as _;
use confium_tc::boolean_mpc::spdz::AuthLane;
use confium_tc::boolean_mpc::spdz::{share_lanes_trusted, trusted_preprocessing};
use confium_tc::boolean_mpc::spdz_keccak::{KECCAK_LANES, KECCAK_TRIPLES};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_keccak::{
    SCHEME_NAME, SESSION_ROUNDS, decode_state_share, encode_party_blob,
};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

fn run_party(idx: usize, peer_idx: usize, blob: Vec<u8>, conn: &mut dyn Transport) -> Vec<u8> {
    let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
    let mut sess = Session::create(&SessionParams {
        scheme: SCHEME_NAME.to_string(),
        parties,
        threshold: 2,
        this_party_idx: idx,
        local_share: Some(Share::new(SCHEME_NAME, blob)),
        message: None,
    })
    .expect("create session");
    let peer_id = format!("p{peer_idx}");
    let mut incoming: Vec<Message> = Vec::new();
    let mut buf = vec![0u8; 1 << 12];
    for round in 1..=SESSION_ROUNDS {
        let res = sess.round_step(&incoming).expect("round");
        if res.complete {
            break;
        }
        assert_eq!(res.outgoing.len(), 1, "one broadcast per round");
        conn.send(&res.outgoing[0].payload).expect("send");
        let n = conn.recv(&mut buf).expect("recv");
        incoming = vec![Message::broadcast(
            peer_id.clone(),
            u8::try_from(round).expect("round fits u8"),
            buf[..n].to_vec(),
        )];
    }
    assert!(sess.is_complete(), "session completes");
    sess.result().expect("result")
}

#[test]
fn spdz_keccak_session_over_noise_transport_matches_plain_keccak() {
    // Deterministic non-zero state; the expected output is the plain
    // Keccak-f[1600] permutation of the same state.
    let mut plain = [0u64; KECCAK_LANES];
    for (idx, lane) in plain.iter_mut().enumerate() {
        *lane = 0x0123_4567_89ab_cdefu64
            .wrapping_mul(idx as u64 + 1)
            .rotate_left((idx % 63) as u32);
    }
    let mut expected = plain;
    keccak::Keccak::new().with_f1600(|f| f(&mut expected));

    let pre = trusted_preprocessing(2, KECCAK_TRIPLES).expect("preprocessing");
    let lanes = share_lanes_trusted(pre.alpha, 2, &plain).expect("state shares");
    let blobs: Vec<Vec<u8>> = (0..2)
        .map(|p| {
            let mut state = [AuthLane::default(); KECCAK_LANES];
            for (idx, lane) in state.iter_mut().enumerate() {
                *lane = lanes[p][idx];
            }
            encode_party_blob(&state, &pre.triples[p], pre.alpha_shares[p]).expect("blob")
        })
        .collect();

    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");
    let blob1 = blobs[1].clone();
    let server = thread::spawn(move || {
        let mut conn = listener.accept().expect("accept");
        run_party(1, 0, blob1, conn.as_mut())
    });
    let mut conn = confium_net::connect(&url).expect("noise connect");
    let r0 = run_party(0, 1, blobs[0].clone(), conn.as_mut());
    let r1 = server.join().expect("server thread");

    let s0 = decode_state_share(&r0).expect("state share 0");
    let s1 = decode_state_share(&r1).expect("state share 1");
    for idx in 0..KECCAK_LANES {
        assert_eq!(
            s0[idx].val ^ s1[idx].val,
            expected[idx],
            "lane {idx} matches plain Keccak-f[1600]"
        );
    }
}
