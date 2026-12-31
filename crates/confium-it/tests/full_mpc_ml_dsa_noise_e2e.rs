//! End-to-end full-MPC threshold ML-DSA signing over the Noise_XX transport
//! (#742).
//!
//! Runs the registry-registered `Full-MPC-ML-DSA-44` scheme with three
//! framework `Session`s (one per party thread) whose round payloads are
//! carried over a full-mesh loopback `noise://` connection: one broadcast
//! payload per party per round (AND-gate batches, opening batches and
//! batch MAC-check contributions), rejection-sampled across attempts with
//! fresh preprocessing each time. The signature is verified with the
//! unmodified `ml_dsa` verifier.
//!
//! Heavy: one ML-DSA-44 attempt is ~16.6k framework rounds over the network;
//! run with `cargo test -p confium-it --release -- --ignored full_mpc_ml_dsa_noise`.

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use confium_net::{Listener, Transport};
use confium_net_noise as _;
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use confium_tc_ml_dsa::mpc;
use confium_tc_ml_dsa::params::Params as MlDsaParamsCfg;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};

const N: usize = 3;

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

fn connect_mesh(
    idx: usize,
    ports: &[u16],
    listener: &mut dyn Listener,
    buf: &mut [u8],
) -> Vec<Option<Box<dyn Transport>>> {
    let mut conns: Vec<Option<Box<dyn Transport>>> = (0..N).map(|_| None).collect();
    // Connect to every lower-indexed peer (the handshake byte identifies us).
    for (peer, port) in ports.iter().enumerate().take(idx) {
        let url = format!("noise://127.0.0.1:{port}");
        let mut conn = confium_net::connect(&url).expect("noise connect");
        conn.send(&[u8::try_from(idx).expect("idx fits u8")])
            .expect("handshake send");
        conns[peer] = Some(conn);
    }
    // Accept from every higher-indexed peer and read its handshake byte.
    for _ in 0..(N - 1 - idx) {
        let mut conn = listener.accept().expect("noise accept");
        let n = conn.recv(&mut buf[..8]).expect("handshake recv");
        assert_eq!(n, 1, "handshake is one byte");
        let peer = buf[0] as usize;
        assert!(peer > idx && peer < N, "unexpected peer index {peer}");
        assert!(conns[peer].is_none(), "duplicate peer {peer}");
        conns[peer] = Some(conn);
    }
    for (peer, conn) in conns.iter().enumerate() {
        if peer != idx && conn.is_none() {
            panic!("party {idx}: missing connection to peer {peer}");
        }
    }
    conns
}

#[allow(clippy::too_many_arguments)]
fn run_party(
    idx: usize,
    ports: Vec<u16>,
    mut listener: Box<dyn Listener>,
    blob_rx: Receiver<Vec<u8>>,
    result_tx: Sender<(usize, Result<Vec<u8>, String>)>,
    scheme: String,
    msg: Vec<u8>,
) {
    let ids: Vec<String> = (0..N).map(|i| format!("p{i}")).collect();
    let mut buf = vec![0u8; 8 * 1024 * 1024];
    let mut conns = connect_mesh(idx, &ports, listener.as_mut(), &mut buf);
    let parties = PartyList::from_parties(ids.iter().map(|id| Party::inproc(id.clone())).collect());

    loop {
        let Ok(blob) = blob_rx.recv() else {
            return;
        };
        let outcome = (|| -> Result<Vec<u8>, String> {
            let mut sess = Session::create(&SessionParams {
                scheme: scheme.clone(),
                parties: parties.clone(),
                threshold: u32::try_from(N).expect("party count fits u32"),
                this_party_idx: idx,
                local_share: Some(Share::new(&scheme, blob)),
                message: Some(msg.clone()),
            })
            .map_err(|e| format!("session create: {e:?}"))?;
            let mut incoming: Vec<Message> = Vec::new();
            let mut step: u32 = 0;
            loop {
                if sess.is_complete() {
                    break;
                }
                let res = sess
                    .round_step(&incoming)
                    .map_err(|e| format!("round {step}: {e:?}"))?;
                if res.complete {
                    break;
                }
                assert_eq!(res.outgoing.len(), 1, "one broadcast per round");
                for m in &res.outgoing {
                    for (peer, conn) in conns.iter_mut().enumerate() {
                        if peer != idx {
                            conn.as_mut()
                                .expect("peer connection")
                                .send(&m.payload)
                                .map_err(|e| format!("round {step} send: {e:?}"))?;
                        }
                    }
                }
                let mut next = Vec::with_capacity(N - 1);
                for (peer, conn) in conns.iter_mut().enumerate() {
                    if peer == idx {
                        continue;
                    }
                    let n = conn
                        .as_mut()
                        .expect("peer connection")
                        .recv(&mut buf)
                        .map_err(|e| format!("round {step} recv: {e:?}"))?;
                    next.push(Message::broadcast(
                        ids[peer].clone(),
                        u8::try_from(step & 0xFF).expect("byte"),
                        buf[..n].to_vec(),
                    ));
                }
                incoming = next;
                step = step.wrapping_add(1);
            }
            sess.result().map_err(|e| format!("result: {e:?}"))
        })();
        match outcome {
            Ok(res) if res.first() == Some(&mpc::STATUS_ACCEPTED) => {
                let _ = result_tx.send((idx, Ok(res[1..].to_vec())));
                return;
            }
            Ok(res) if res.first() == Some(&mpc::STATUS_REJECTED) => {
                // Empty payload = rejected attempt; all parties retry.
                let _ = result_tx.send((idx, Ok(Vec::new())));
            }
            Ok(_) => {
                let _ = result_tx.send((idx, Err("unexpected session result status".into())));
                return;
            }
            Err(e) => {
                let _ = result_tx.send((idx, Err(e)));
                return;
            }
        }
    }
}

#[test]
#[ignore = "heavy: full-MPC ML-DSA-44 over loopback Noise (~16.6k rounds per attempt, rejection-sampled)"]
fn full_mpc_ml_dsa_signing_over_noise_transport() {
    let msg = b"full-MPC ML-DSA over Noise_XX".to_vec();
    let ssk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&[9u8; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let dealt = confium_tc_ml_dsa::inprocess::dealer_keygen::<MlDsa44>(&expanded, 2, 3)
        .expect("dealer keygen");
    let key_blobs: Vec<&[u8]> = dealt.shares.iter().map(Vec::as_slice).collect();
    let keys = Arc::new(mpc::MpcKeyShare::from_share_blobs::<MlDsa44>(&key_blobs).expect("keys"));
    let scheme = mpc::network::scheme_name(&MlDsaParamsCfg::of::<MlDsa44>())
        .expect("registered network scheme")
        .to_string();

    let mut ports: Vec<u16> = Vec::with_capacity(N);
    while ports.len() < N {
        let p = free_port();
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    let listeners: Vec<Box<dyn Listener>> = ports
        .iter()
        .map(|p| confium_net::listen(&format!("noise://127.0.0.1:{p}")).expect("noise listen"))
        .collect();

    let (result_tx, result_rx) = channel::<(usize, Result<Vec<u8>, String>)>();
    let mut blob_txs = Vec::with_capacity(N);
    let mut handles = Vec::with_capacity(N);
    for (idx, listener) in listeners.into_iter().enumerate() {
        let (tx, rx) = channel::<Vec<u8>>();
        blob_txs.push(tx);
        let result_tx = result_tx.clone();
        let ports = ports.clone();
        let scheme = scheme.clone();
        let msg = msg.clone();
        handles.push(thread::spawn(move || {
            run_party(idx, ports, listener, rx, result_tx, scheme, msg)
        }));
    }
    drop(result_tx);

    let mut signature: Option<Vec<u8>> = None;
    for _attempt in 0..16 {
        let party_blobs = mpc::preprocess_attempt::<MlDsa44>(&keys[..]).expect("preprocess");
        assert_eq!(party_blobs.len(), N);
        for (idx, blob) in party_blobs.into_iter().enumerate() {
            blob_txs[idx].send(blob).expect("send party blob");
        }
        let mut outcomes = Vec::with_capacity(N);
        for _ in 0..N {
            let (idx, res) = result_rx.recv().expect("party result");
            match res {
                Ok(payload) => outcomes.push((idx, payload)),
                Err(e) => panic!("party {idx} failed: {e}"),
            }
        }
        let first = outcomes[0].1.clone();
        assert!(
            outcomes.iter().all(|(_, o)| *o == first),
            "parties disagree on the attempt outcome"
        );
        if !first.is_empty() {
            signature = Some(first);
            break;
        }
    }
    let sig = signature.expect("no accepted attempt within 16 tries");

    let enc_vk =
        EncodedVerifyingKey::<MlDsa44>::try_from(dealt.public_key.as_slice()).expect("vk bytes");
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<MlDsa44>::try_from(sig.as_slice()).expect("sig bytes");
    let parsed = Signature::<MlDsa44>::decode(&enc_sig).expect("decode sig");
    assert!(
        vk.verify_with_context(&msg, &[], &parsed),
        "unmodified ml_dsa verifier must accept the Noise-transported signature"
    );

    drop(blob_txs);
    for h in handles {
        h.join().expect("party thread panicked");
    }
}
