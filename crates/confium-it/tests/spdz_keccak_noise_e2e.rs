//! End-to-end SPDZ Keccak-f[1600] / SHAKE256 sessions over the Noise_XX
//! transport (#664).
//!
//! Runs the registry-registered `SPDZ-KECCAK-MPC` scheme with two
//! `Session`s (one per thread) whose round payloads are carried over a real
//! loopback `noise://` connection: 24 Keccak-round opening exchanges (25
//! masked `chi` operands per round), optionally the authenticated output
//! opening round, the batch MAC-check contribution round and the
//! verification round.
//!
//! - `spdz_keccak_session_over_noise_transport_matches_plain_keccak`: the
//!   reconstructed output state equals a plain `keccak::f1600` permutation
//!   of the shared input state.
//! - `spdz_shake256_single_block_over_noise_transport_matches_shake_crate`:
//!   one SHAKE256 absorb block (public prefix ‖ XOR-shared secret ‖ public
//!   suffix), 16-byte squeeze opened through the MAC-checked output-lane
//!   path, equals the `shake` crate digest.

use std::net::TcpListener;
use std::thread;

use confium_net::Transport;
use confium_net_noise as _;
use confium_tc::boolean_mpc::spdz::{
    AuthLane, share_lanes_trusted, share_owned_lane_trusted, trusted_preprocessing,
};
use confium_tc::boolean_mpc::spdz_keccak::{KECCAK_LANES, KECCAK_TRIPLES};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_keccak::{
    OPEN_SESSION_ROUNDS, SCHEME_NAME, SESSION_ROUNDS, decode_result, encode_party_blob,
};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

fn run_party(
    idx: usize,
    peer_idx: usize,
    blob: Vec<u8>,
    message: Option<Vec<u8>>,
    rounds: usize,
    conn: &mut dyn Transport,
) -> Vec<u8> {
    let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
    let mut sess = Session::create(&SessionParams {
        scheme: SCHEME_NAME.to_string(),
        parties,
        threshold: 2,
        this_party_idx: idx,
        local_share: Some(Share::new(SCHEME_NAME, blob)),
        message,
    })
    .expect("create session");
    let peer_id = format!("p{peer_idx}");
    let mut incoming: Vec<Message> = Vec::new();
    let mut buf = vec![0u8; 1 << 12];
    for round in 1..=rounds {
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

/// Run the two parties over a loopback noise connection.
fn run_over_noise(
    blobs: [Vec<u8>; 2],
    message: Option<Vec<u8>>,
    rounds: usize,
) -> (Vec<u8>, Vec<u8>) {
    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");
    let [blob0, blob1] = blobs;
    let msg1 = message.clone();
    let server = thread::spawn(move || {
        let mut conn = listener.accept().expect("accept");
        run_party(1, 0, blob1, msg1, rounds, conn.as_mut())
    });
    let mut conn = confium_net::connect(&url).expect("noise connect");
    let r0 = run_party(0, 1, blob0, message, rounds, conn.as_mut());
    let r1 = server.join().expect("server thread");
    (r0, r1)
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
    let blobs: [Vec<u8>; 2] = [0, 1].map(|p| {
        let mut state = [AuthLane::default(); KECCAK_LANES];
        for (idx, lane) in state.iter_mut().enumerate() {
            *lane = lanes[p][idx];
        }
        encode_party_blob(&state, &pre.triples[p], pre.alpha_shares[p]).expect("blob")
    });

    let (r0, r1) = run_over_noise(blobs, None, SESSION_ROUNDS);
    let (s0, opened0) = decode_result(&r0).expect("result 0");
    let (s1, opened1) = decode_result(&r1).expect("result 1");
    assert!(opened0.is_empty() && opened1.is_empty());
    for idx in 0..KECCAK_LANES {
        assert_eq!(
            s0[idx].val ^ s1[idx].val,
            expected[idx],
            "lane {idx} matches plain Keccak-f[1600]"
        );
    }
}

#[test]
fn spdz_shake256_single_block_over_noise_transport_matches_shake_crate() {
    // SHAKE256(public prefix ‖ XOR-shared secret ‖ public suffix), single
    // absorb block (rate 136 bytes), 16-byte squeezed digest opened.
    let prefix = b"confium-shake256";
    let secret: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let suffix = b"suffix!!";
    let mut secret_share0 = vec![0u8; secret.len()];
    getrandom::fill(&mut secret_share0).expect("rng");
    let secret_share1: Vec<u8> = secret
        .iter()
        .zip(&secret_share0)
        .map(|(s, r)| s ^ r)
        .collect();
    let shares = [secret_share0, secret_share1];

    // Expected digest from the reference shake crate.
    let mut xof = shake::Shake256::default();
    xof.update(prefix);
    xof.update(&secret);
    xof.update(suffix);
    let mut expected = [0u8; 16];
    xof.finalize_xof().read(&mut expected);

    // Build the absorbed initial state shares (17 rate lanes, Pad10*1 with
    // the SHAKE domain separator 0x1f).
    const RATE_WORDS: usize = 17;
    let head = prefix.len() + secret.len();
    let data_len = head + suffix.len();
    assert!(data_len < RATE_WORDS * 8);
    let pre = trusted_preprocessing(2, KECCAK_TRIPLES).expect("preprocessing");
    let mut pub_words = [0u64; RATE_WORDS];
    for (j, slot) in pub_words.iter_mut().enumerate() {
        let pos = j * 8;
        let mut bytes = [0u8; 8];
        for (k, b) in bytes.iter_mut().enumerate() {
            let abs = pos + k;
            if abs < prefix.len() {
                *b = prefix[abs];
            } else if abs >= head && abs < data_len {
                *b = suffix[abs - head];
            }
        }
        let mut word = u64::from_le_bytes(bytes);
        if data_len >= pos && data_len < pos + 8 {
            word ^= 0x1fu64 << ((data_len - pos) * 8);
        }
        let last = RATE_WORDS * 8 - 1;
        if last >= pos && last < pos + 8 {
            word ^= 0x80u64 << ((last - pos) * 8);
        }
        *slot = word;
    }
    let mut state_shares = [[AuthLane::default(); KECCAK_LANES]; 2];
    for (q, state) in state_shares.iter_mut().enumerate() {
        for (slot, &word) in state.iter_mut().zip(&pub_words) {
            if word == 0 {
                continue;
            }
            let mut macs = [0u64; 64];
            for (bit, mac) in macs.iter_mut().enumerate() {
                if (word >> bit) & 1 == 1 {
                    *mac = pre.alpha_shares[q];
                }
            }
            *slot = slot.xor(&AuthLane {
                val: if q == 0 { word } else { 0 },
                macs,
            });
        }
    }
    // Each party's secret share words enter as owner-authenticated lanes.
    let base_word = prefix.len() / 8;
    for (owner, share) in shares.iter().enumerate() {
        for (k, chunk) in share.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(*chunk);
            let owned = share_owned_lane_trusted(pre.alpha, 2, owner, word).expect("owned lane");
            let idx = base_word + k;
            for (q, state) in state_shares.iter_mut().enumerate() {
                state[idx] = state[idx].xor(&owned[q]);
            }
        }
    }
    let blobs: [Vec<u8>; 2] = [0, 1].map(|p| {
        encode_party_blob(&state_shares[p], &pre.triples[p], pre.alpha_shares[p]).expect("blob")
    });

    let (r0, r1) = run_over_noise(blobs, Some(vec![2]), OPEN_SESSION_ROUNDS);
    let (_, opened0) = decode_result(&r0).expect("result 0");
    let (_, opened1) = decode_result(&r1).expect("result 1");
    assert_eq!(opened0, opened1, "opened squeeze is public");
    assert_eq!(opened0.len(), 2);
    let mut digest = [0u8; 16];
    digest[..8].copy_from_slice(&opened0[0].to_le_bytes());
    digest[8..].copy_from_slice(&opened0[1].to_le_bytes());
    assert_eq!(digest, expected, "opened SHAKE256 digest matches");
}
