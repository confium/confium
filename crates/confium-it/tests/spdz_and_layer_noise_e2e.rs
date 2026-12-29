//! End-to-end SPDZ AND-layer session over the Noise_XX transport (#663/#664).
//!
//! Runs the registry-registered `SPDZ-AND-2PC` scheme with two `Session`s
//! (one per thread) whose round payloads are carried over a real loopback
//! `noise://` connection: round 1 sends the masked authenticated lanes
//! `(d_p, e_p)`, round 2 sends the Fiat–Shamir MAC-check contributions, and
//! round 3 verifies the degree-1 MAC relation and completes.

use std::net::TcpListener;
use std::thread;

use confium_net::Transport;
use confium_net_noise as _;
use confium_tc::boolean_mpc::ot::lane_triples_two_party;
use confium_tc::boolean_mpc::spdz::{AuthLane, gf2_64_inv, gf2_64_mul};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_and_layer::{SCHEME_NAME, encode_party_blob};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

fn share_word(word: u64, val_shares: [u64; 2], alpha_shares: [u64; 2]) -> [AuthLane; 2] {
    assert_eq!(val_shares[0] ^ val_shares[1], word);
    let inv3 = gf2_64_inv(3);
    let alpha =
        gf2_64_mul(gf2_64_mul(2, inv3), alpha_shares[0]) ^ gf2_64_mul(inv3, alpha_shares[1]);
    let mut out = [AuthLane::default(); 2];
    for p in 0..2 {
        out[p].val = val_shares[p];
    }
    let mut slope = word.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234;
    for bit in 0..64 {
        let gamma = alpha & 0u64.wrapping_sub((word >> bit) & 1);
        for (p, lane) in out.iter_mut().enumerate() {
            lane.macs[bit] = gamma ^ gf2_64_mul(slope, p as u64 + 1);
        }
        slope = slope.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1;
    }
    out
}

fn run_party(idx: usize, peer_id: &str, blob: Vec<u8>, conn: &mut dyn Transport) -> (u64, Vec<u8>) {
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
    let mut incoming: Vec<Message> = Vec::new();
    for r in 0..3u8 {
        let res = sess.round_step(&incoming).expect("round");
        if r < 2 {
            assert_eq!(res.outgoing.len(), 1);
            conn.send(&res.outgoing[0].payload).expect("send");
            let mut buf = vec![0u8; 1 << 16];
            let n = conn.recv(&mut buf).expect("recv");
            incoming = vec![Message::directed(
                peer_id.to_string(),
                format!("p{idx}"),
                r + 1,
                buf[..n].to_vec(),
            )];
        } else {
            assert!(sess.is_complete());
        }
    }
    let result = sess.result().expect("result");
    let val = u64::from_le_bytes(result[..8].try_into().expect("8B"));
    (val, result)
}

#[test]
fn spdz_and_layer_session_over_noise_transport() {
    let (party_triples, alpha_shares) = lane_triples_two_party(1).expect("triples");
    let x_word = 0x0123_4567_89ab_cdefu64;
    let y_word = 0xf0f0_f0f0_f0f0_f0f0u64;
    let x0 = 0x1111_2222_3333_4444u64;
    let [xa, xb] = share_word(x_word, [x0, x_word ^ x0], alpha_shares);
    let y0 = 0xaaaa_bbbb_cccc_ddddu64;
    let [ya, yb] = share_word(y_word, [y0, y_word ^ y0], alpha_shares);
    let t = &party_triples;
    let blobs = [
        encode_party_blob(
            &xa,
            &ya,
            &t[0][0].a,
            &t[0][0].b,
            &t[0][0].c,
            alpha_shares[0],
        ),
        encode_party_blob(
            &xb,
            &yb,
            &t[1][0].a,
            &t[1][0].b,
            &t[1][0].c,
            alpha_shares[1],
        ),
    ];

    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");
    let blob1 = blobs[1].clone();
    let server = thread::spawn(move || {
        let mut conn = listener.accept().expect("accept");
        run_party(1, "p0", blob1, conn.as_mut())
    });
    let mut conn = confium_net::connect(&url).expect("noise connect");
    let (z0, r0) = run_party(0, "p1", blobs[0].clone(), conn.as_mut());
    let (z1, r1) = server.join().expect("server thread");

    assert_eq!(z0 ^ z1, x_word & y_word, "output shares reconstruct x & y");
    assert_eq!(r0.len(), 520);
    assert_eq!(r1.len(), 520);
    // Output MAC shares: degree-1 polynomial with constant alpha * z.
    let inv3 = gf2_64_inv(3);
    let alpha =
        gf2_64_mul(gf2_64_mul(2, inv3), alpha_shares[0]) ^ gf2_64_mul(inv3, alpha_shares[1]);
    let z = z0 ^ z1;
    for bit in 0..64 {
        let gamma = alpha & 0u64.wrapping_sub((z >> bit) & 1);
        let m0 = u64::from_le_bytes(r0[8 + bit * 8..16 + bit * 8].try_into().expect("8B"));
        let m1 = u64::from_le_bytes(r1[8 + bit * 8..16 + bit * 8].try_into().expect("8B"));
        let slope = m0 ^ gamma;
        assert_eq!(
            gamma ^ gf2_64_mul(slope, 2),
            m1,
            "output MAC polynomial at bit {bit}"
        );
    }
}
