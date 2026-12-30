//! End-to-end IKNP OT extension over the Noise_XX transport (#663).
//!
//! Runs the four IKNP rounds between two threads over a real loopback
//! `noise://` connection: the receiver (base-OT sender) sends `IKNP` round 1,
//! the sender (base-OT receiver) answers with round 2, and so on. Every
//! message is serialized with JSON so the same exchange can be carried by
//! any transport.

use std::net::TcpListener;
use std::thread;

use confium_net::Transport;
// Link the Noise transport crate so its `noise://` scheme registers.
use confium_net_noise as _;
use confium_tc::boolean_mpc::ot::{
    IkmpMsg1, IkmpMsg2, IkmpMsg3, IkmpMsg4, IkmpReceiver, IkmpSender,
};

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    probe.local_addr().expect("local addr").port()
}

fn send_json(conn: &mut dyn Transport, bytes: &[u8]) {
    conn.send(bytes).expect("send");
}

fn recv_bytes(conn: &mut dyn Transport) -> Vec<u8> {
    let mut buf = vec![0u8; 4 << 20];
    let n = conn.recv(&mut buf).expect("recv");
    buf[..n].to_vec()
}

#[test]
fn iknp_extension_over_noise_transport() {
    // The IKNP consistency check needs at least KAPPA extended OTs.
    let n_ots = 128usize;
    let l_bytes = 8usize;
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..n_ots)
        .map(|j| {
            let x0: Vec<u8> = (0..l_bytes).map(|i| (j * 11 + i) as u8).collect();
            let x1: Vec<u8> = (0..l_bytes).map(|i| (j * 31 + i + 5) as u8).collect();
            (x0, x1)
        })
        .collect();
    let sender_pairs = pairs.clone();

    let url = format!("noise://127.0.0.1:{}", free_port());
    let mut listener = confium_net::listen(&url).expect("noise listen");

    // Server = OT-extension receiver (base-OT sender), sends round 1.
    let server = thread::spawn(move || {
        let (mut receiver, msg1) = IkmpReceiver::start(n_ots, l_bytes).expect("receiver start");
        let mut conn = listener.accept().expect("accept");
        send_json(
            conn.as_mut(),
            &serde_json::to_vec(&msg1).expect("serialize"),
        );

        let msg2: IkmpMsg2 =
            serde_json::from_slice(&recv_bytes(conn.as_mut())).expect("deserialize");
        let msg3 = receiver.handle_msg2(&msg2).expect("handle msg2");
        send_json(
            conn.as_mut(),
            &serde_json::to_vec(&msg3).expect("serialize"),
        );

        let msg4: IkmpMsg4 =
            serde_json::from_slice(&recv_bytes(conn.as_mut())).expect("deserialize");
        let messages = receiver.decrypt(&msg4).expect("decrypt");
        (receiver, messages)
    });

    // Client = OT-extension sender (base-OT receiver), sends rounds 2 and 4.
    let mut conn = confium_net::connect(&url).expect("noise connect");
    let msg1: IkmpMsg1 = serde_json::from_slice(&recv_bytes(conn.as_mut())).expect("deserialize");
    let (mut sender, msg2) = IkmpSender::start(n_ots, l_bytes, &msg1).expect("sender start");
    send_json(
        conn.as_mut(),
        &serde_json::to_vec(&msg2).expect("serialize"),
    );

    let msg3: IkmpMsg3 = serde_json::from_slice(&recv_bytes(conn.as_mut())).expect("deserialize");
    sender.handle_msg3(&msg3).expect("handle msg3");
    let msg4 = sender.mask(&sender_pairs).expect("mask");
    send_json(
        conn.as_mut(),
        &serde_json::to_vec(&msg4).expect("serialize"),
    );

    let (receiver, messages) = server.join().expect("server thread");
    for j in 0..n_ots {
        let want = if receiver.choices()[j] {
            &pairs[j].1
        } else {
            &pairs[j].0
        };
        assert_eq!(&messages[j], want, "OT {j} over Noise transport");
    }
}
