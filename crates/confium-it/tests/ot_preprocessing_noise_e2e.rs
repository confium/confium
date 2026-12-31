//! End-to-end two-party OT preprocessing over the Noise_XX transport (#766).
//!
//! Two parties run [`TwoPartyOtParty`] state machines in separate threads
//! over a real loopback `noise://` connection: every IKNP/base-OT round
//! message (`IkmpMsg1`..`IkmpMsg4`, carrying the Chou–Orlandi base-OT
//! payloads) and every owned-input value opening is encoded with
//! [`encode_two_party_ot_round`] and carried by `confium-net-noise`.
//!
//! - `two_party_ot_preprocessing_over_noise_transport` drives triples,
//!   daBits and both owners' Boolean/`Z_q` inputs over loopback Noise and
//!   checks the same MAC invariants as the in-process
//!   `TwoPartyOtPreprocessor` tests, then feeds the transported triples into
//!   an in-process `SpdzContext::from_preprocessed_two_party` online AND
//!   gate and `ZqContext` MAC check.
//! - `spdz_keccak_session_with_noise_transported_ot_triples` (ignored heavy)
//!   generates one permutation's 600 authenticated triples and the 25 state
//!   lanes over Noise, then runs the `SPDZ-KECCAK-MPC` session rounds over
//!   the same Noise connection and compares the reconstructed state against
//!   plain `keccak::f1600`.

use std::net::TcpListener;
use std::thread;

use confium_net::Transport;
use confium_net_noise as _;
use confium_tc::boolean_mpc::ot::AuthDaBitShare;
use confium_tc::boolean_mpc::ot_error::{OtError, Result as OtResult};
use confium_tc::boolean_mpc::ot_transport::{
    OtRoundChannel, TwoPartyOtParty, decode_two_party_ot_round, encode_two_party_ot_round,
};
use confium_tc::boolean_mpc::spdz::{
    AuthLane, AuthLaneBeaverShare, SpdzContext, gf2_64_inv, gf2_64_mul,
};
use confium_tc::boolean_mpc::spdz_keccak::{KECCAK_LANES, KECCAK_TRIPLES};
use confium_tc::boolean_mpc::zq_spdz::{
    ZqAuth, ZqContext, add_mod as zq_add, mul_mod as zq_mul, sub_mod as zq_sub,
};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_keccak::{
    SCHEME_NAME, SESSION_ROUNDS, decode_result, encode_party_blob,
};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;

const Q: u32 = 8_380_417;

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

/// `confium-net-noise` connection adapted to the OT round-message channel.
struct NoiseChannel {
    conn: Box<dyn Transport>,
    buf: Vec<u8>,
}

impl NoiseChannel {
    fn new(conn: Box<dyn Transport>) -> Self {
        Self {
            conn,
            buf: vec![0u8; 8 * 1024 * 1024],
        }
    }
}

impl OtRoundChannel for NoiseChannel {
    fn send(&mut self, message: &[u8]) -> OtResult<()> {
        self.conn
            .send(message)
            .map_err(|e| OtError::Transport(e.to_string()))
    }

    fn recv(&mut self) -> OtResult<Vec<u8>> {
        let n = self
            .conn
            .recv(&mut self.buf)
            .map_err(|e| OtError::Transport(e.to_string()))?;
        Ok(self.buf[..n].to_vec())
    }
}

fn boolean_alpha_from_shares(shares: [u64; 2]) -> u64 {
    let inv3 = gf2_64_inv(3);
    gf2_64_mul(gf2_64_mul(2, inv3), shares[0]) ^ gf2_64_mul(inv3, shares[1])
}

fn zq_alpha_from_shares(shares: [u32; 2], q: u32) -> u32 {
    zq_sub(zq_add(shares[0], shares[0], q), shares[1], q)
}

/// Everything one party learns from its own state machine.
struct PartyView {
    delta: u64,
    zq_delta: u32,
    boolean_alpha: u64,
    zq_alpha: u32,
    triples: Vec<AuthLaneBeaverShare>,
    dabits: Vec<AuthDaBitShare>,
    owned_lanes: Vec<Vec<AuthLane>>,
    owned_zq: Vec<Vec<ZqAuth>>,
}

#[allow(clippy::too_many_arguments)]
fn run_preprocessing_party(
    role: usize,
    channel: &mut NoiseChannel,
    triple_words: usize,
    dabit_count: usize,
    words: &[u64],
    zq_values: &[u32],
) -> PartyView {
    let mut party = TwoPartyOtParty::new(role, Q).expect("party state");
    let triples = party.triples(triple_words, channel).expect("triples");
    let dabits = party.dabits(dabit_count, channel).expect("dabits");
    let mut owned_lanes = Vec::new();
    for owner in 0..2usize {
        owned_lanes.push(
            party
                .authenticate_owned_lanes(owner, words, channel)
                .expect("owned lanes"),
        );
    }
    let mut owned_zq = Vec::new();
    for owner in 0..2usize {
        owned_zq.push(
            party
                .authenticate_owned_zq(owner, zq_values, channel)
                .expect("owned zq"),
        );
    }
    PartyView {
        delta: party.delta_share(),
        zq_delta: party.zq_delta_share(),
        boolean_alpha: party.boolean_alpha_share(),
        zq_alpha: party.zq_alpha_share(),
        triples,
        dabits,
        owned_lanes,
        owned_zq,
    }
}

fn check_views(p0: &PartyView, p1: &PartyView, words: &[u64], zq_values: &[u32]) {
    let alpha_b = boolean_alpha_from_shares([p0.boolean_alpha, p1.boolean_alpha]);
    let alpha_q = zq_alpha_from_shares([p0.zq_alpha, p1.zq_alpha], Q);
    // The degree-1 shares reconstruct the combined OT-derived MAC keys.
    assert_eq!(alpha_b, p0.delta ^ p1.delta);
    assert_eq!(alpha_q, zq_add(p0.zq_delta, p1.zq_delta, Q));

    for (w, (a, b)) in p0.triples.iter().zip(p1.triples.iter()).enumerate() {
        let (a, b) = (*a, *b);
        let av = a.a.val ^ b.a.val;
        let bv = a.b.val ^ b.b.val;
        let cv = a.c.val ^ b.c.val;
        assert_eq!(cv, av & bv, "triple {w} value shares");
        for bit in 0..64 {
            for (val, m0, m1) in [
                (av, a.a.macs[bit], b.a.macs[bit]),
                (bv, a.b.macs[bit], b.b.macs[bit]),
                (cv, a.c.macs[bit], b.c.macs[bit]),
            ] {
                let rhs = if (val >> bit) & 1 == 1 {
                    gf2_64_mul(3, alpha_b)
                } else {
                    0
                };
                assert_eq!(
                    gf2_64_mul(2, m0) ^ m1,
                    rhs,
                    "triple {w} MAC bit {bit} (noise transport)"
                );
            }
        }
    }

    for (j, (a, b)) in p0.dabits.iter().zip(p1.dabits.iter()).enumerate() {
        let (a, b) = (*a, *b);
        let d_bool = a.boolean.bit ^ b.boolean.bit;
        let d_arith = zq_add(a.arith.val, b.arith.val, Q);
        assert_eq!(d_arith, u32::from(d_bool), "daBit {j} domain mismatch");
        let two_m0 = zq_add(a.arith.mac, a.arith.mac, Q);
        assert_eq!(
            zq_sub(two_m0, b.arith.mac, Q),
            if d_bool { alpha_q } else { 0 },
            "daBit {j} Z_q MAC invariant"
        );
        let lhs_b = gf2_64_mul(2, a.boolean.mac) ^ b.boolean.mac;
        assert_eq!(
            lhs_b,
            if d_bool { gf2_64_mul(3, alpha_b) } else { 0 },
            "daBit {j} Boolean MAC invariant"
        );
    }

    for owner in 0..2usize {
        for (k, &word) in words.iter().enumerate() {
            let lane0 = p0.owned_lanes[owner][k];
            let lane1 = p1.owned_lanes[owner][k];
            assert_eq!(
                lane0.val ^ lane1.val,
                word,
                "owned lane {k} value (owner {owner}, noise transport)"
            );
            for bit in 0..64 {
                let rhs = if (word >> bit) & 1 == 1 {
                    gf2_64_mul(3, alpha_b)
                } else {
                    0
                };
                assert_eq!(
                    gf2_64_mul(2, lane0.macs[bit]) ^ lane1.macs[bit],
                    rhs,
                    "owned lane {k} MAC bit {bit} (owner {owner})"
                );
            }
        }
        for (k, &value) in zq_values.iter().enumerate() {
            let z0 = p0.owned_zq[owner][k];
            let z1 = p1.owned_zq[owner][k];
            assert_eq!(
                zq_add(z0.val, z1.val, Q),
                value,
                "owned Z_q value {k} (owner {owner}, noise transport)"
            );
            let two_m0 = zq_add(z0.mac, z0.mac, Q);
            assert_eq!(
                zq_sub(two_m0, z1.mac, Q),
                zq_mul(alpha_q, value, Q),
                "owned Z_q MAC {k} (owner {owner})"
            );
        }
    }
}

#[test]
fn two_party_ot_preprocessing_over_noise_transport() {
    let started = std::time::Instant::now();
    let words = [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64, 0];
    let zq_values = [0u32, 1, 7_654_321, Q - 1];

    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");

    // Server = party 1; client (main thread) = party 0.
    let server = thread::spawn(move || {
        let conn = listener.accept().expect("noise accept");
        let mut channel = NoiseChannel::new(conn);
        run_preprocessing_party(1, &mut channel, 2, 24, &words, &zq_values)
    });
    let mut channel = NoiseChannel::new(confium_net::connect(&url).expect("noise connect"));
    let p0 = run_preprocessing_party(0, &mut channel, 2, 24, &words, &zq_values);
    let p1 = server.join().expect("server thread");

    check_views(&p0, &p1, &words, &zq_values);

    // The noise-transported triples and alpha shares feed the in-process
    // streaming consumer surfaces (SpdzContext / ZqContext) and pass their
    // online MAC checks.
    let mut ctx = SpdzContext::from_preprocessed_two_party(
        [p0.boolean_alpha, p1.boolean_alpha],
        [p0.triples.clone(), p1.triples.clone()],
    )
    .expect("spdz context");
    let xs = [0x0123_4567_89ab_cdefu64, 0x1111_2222_3333_4444u64];
    let ys = [0xf0f0_f0f0_f0f0_f0f0u64, 0x0f0f_0f0f_0f0f_0f0fu64];
    for round in 0..2 {
        let xa = ctx.authenticate_lanes(&xs).expect("auth x");
        let ya = ctx.authenticate_lanes(&ys).expect("auth y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
        let lane: Vec<AuthLane> = (0..2).map(|p| za[p][round]).collect();
        let opened = ctx.open_and_record(&lane);
        assert_eq!(opened, xs[round] & ys[round]);
    }
    ctx.verify_mac_batch()
        .expect("transported triple MAC check");

    let mut zq =
        ZqContext::from_preprocessed_two_party([p0.zq_alpha, p1.zq_alpha], Q).expect("zq context");
    for (a, b) in p0.dabits.iter().zip(p1.dabits.iter()) {
        assert_eq!(
            zq.open_and_record(&[a.arith, b.arith]),
            u32::from(a.boolean.bit ^ b.boolean.bit)
        );
    }
    zq.verify_mac_batch().expect("transported daBit MAC check");

    // Round-trip a value-open message through the binary codec.
    let msg = confium_tc::boolean_mpc::ot_transport::TwoPartyOtMessage::OpenZqMask(vec![1, 2]);
    let encoded = encode_two_party_ot_round(&msg).expect("encode");
    assert_eq!(decode_two_party_ot_round(&encoded).expect("decode"), msg);
    eprintln!(
        "two_party_ot_preprocessing_over_noise_transport: 2 triples, 24 daBits, \
         owned lanes/zq in {:.2} s",
        started.elapsed().as_secs_f64()
    );
}

/// Run one party's `SPDZ-KECCAK-MPC` session over the same Noise connection
/// once its OT preprocessing has been exchanged.
fn run_session_party(
    idx: usize,
    peer: usize,
    channel: &mut NoiseChannel,
    triples: Vec<AuthLaneBeaverShare>,
    state_lanes: Vec<AuthLane>,
    alpha_share: u64,
) -> (Vec<u64>, u64) {
    let state: [AuthLane; KECCAK_LANES] = state_lanes
        .try_into()
        .expect("25 authenticated state lanes");
    assert_eq!(triples.len(), KECCAK_TRIPLES);
    let blob = encode_party_blob(&state, &triples, alpha_share).expect("party blob");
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
    let peer_id = format!("p{peer}");
    let mut incoming: Vec<Message> = Vec::new();
    let mut buf = vec![0u8; 1 << 12];
    for round in 1..=SESSION_ROUNDS {
        let res = sess.round_step(&incoming).expect("round");
        if res.complete {
            break;
        }
        assert_eq!(res.outgoing.len(), 1, "one broadcast per round");
        channel
            .conn
            .send(&res.outgoing[0].payload)
            .expect("session send");
        let n = channel.conn.recv(&mut buf).expect("session recv");
        incoming = vec![Message::broadcast(
            peer_id.clone(),
            u8::try_from(round).expect("round fits u8"),
            buf[..n].to_vec(),
        )];
    }
    assert!(sess.is_complete(), "session completes");
    let bytes = sess.result().expect("result");
    let (state_share, opened) = decode_result(&bytes).expect("decode result");
    assert!(opened.is_empty(), "no output lanes are opened");
    let words: Vec<u64> = state_share.iter().map(|l| l.val).collect();
    (words, alpha_share)
}

fn run_keccak_party(
    idx: usize,
    peer: usize,
    channel: &mut NoiseChannel,
    plain_state: &[u64; KECCAK_LANES],
) -> (Vec<u64>, u64) {
    let mut party = TwoPartyOtParty::new(idx, Q).expect("party state");
    let triples = party.triples(KECCAK_TRIPLES, channel).expect("triples");
    // Party 0 owns the public input state; both parties authenticate it
    // through OT into consistent authenticated `AuthLane` shares.
    let state_lanes = party
        .authenticate_owned_lanes(0, plain_state, channel)
        .expect("owned state lanes");
    let alpha_share = party.boolean_alpha_share();
    run_session_party(idx, peer, channel, triples, state_lanes, alpha_share)
}

#[test]
#[ignore = "heavy: 600 OT triples (~460k IKNP OTs) + one SPDZ-KECCAK-MPC session over loopback Noise; run with --release --ignored"]
fn spdz_keccak_session_with_noise_transported_ot_triples() {
    let started = std::time::Instant::now();
    let mut plain = [0u64; KECCAK_LANES];
    for (idx, lane) in plain.iter_mut().enumerate() {
        *lane = 0x0123_4567_89ab_cdefu64
            .wrapping_mul(idx as u64 + 1)
            .rotate_left((idx % 63) as u32);
    }
    let mut expected = plain;
    keccak::Keccak::new().with_f1600(|f| f(&mut expected));

    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");
    let plain_server = plain;
    let server = thread::spawn(move || {
        let conn = listener.accept().expect("noise accept");
        let mut channel = NoiseChannel::new(conn);
        run_keccak_party(1, 0, &mut channel, &plain_server)
    });
    let mut channel = NoiseChannel::new(confium_net::connect(&url).expect("noise connect"));
    let (s0, _) = run_keccak_party(0, 1, &mut channel, &plain);
    let (s1, _) = server.join().expect("server thread");
    for idx in 0..KECCAK_LANES {
        assert_eq!(
            s0[idx] ^ s1[idx],
            expected[idx],
            "lane {idx} matches plain Keccak-f[1600]"
        );
    }
    eprintln!(
        "spdz_keccak_session_with_noise_transported_ot_triples: 600 OT triples + \
         25 owned state lanes + one session in {:.2} s",
        started.elapsed().as_secs_f64()
    );
}
