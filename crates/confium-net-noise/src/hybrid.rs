//! `hybrid://` transport — Noise_XX authentication with a post-quantum
//! outer confidentiality layer (issues #389, #482).
//!
//! The session runs the same Noise_XX handshake as `noise://` (X25519
//! authentication, peer pinning), then performs an in-band hybrid KEM
//! exchange over the authenticated channel using the selected
//! [`crate::combiner::TransportCombiner`] (`combiner=` URL parameter,
//! defaulting to `mlkem768` for wire compatibility). The initiator
//! encapsulates a fresh secret to the responder's encapsulation key
//! (`pkek=`), the responder decapsulates with its configured seed
//! (`pqseed=`) and proves possession by AES-256-GCM sealing a known
//! confirmation string. Every application frame is then sealed under a
//! direction-separated outer key before entering the Noise state
//! machine, so breaking the classical key exchange alone does not
//! expose traffic ("harvest now, decrypt later" resistance).
//!
//! URL parameters (in addition to the `noise://` `key=`/`pinned=`):
//!
//! - `combiner=<id>` (optional, default `mlkem768`) — selects the
//!   registered [`crate::combiner::TransportCombiner`] profile:
//!   `mlkem768`, `mlkem768-x25519` (alias `xwing`), `mlkem768-p256`,
//!   `mlkem1024-p384`, or `mlkem1024-p521`. Unknown names fail URL
//!   parsing; initiator/responder mismatches fail closed on frame 1.
//! - `pkek=<hex>` (initiator) — responder encapsulation key for the
//!   selected combiner. Required.
//! - `pqseed=<hex>` (responder) — responder decapsulation seed for the
//!   selected combiner (64 B for `mlkem768`, 32 B for CFRG CG profiles).
//!   Required.
//!
//! Wire (post-handshake, over the Noise channel):
//!
//! ```text
//! initiator -> responder: [combiner.wire_tag()] || KEM ciphertext
//! responder -> initiator: AES-256-GCM("confium-hybrid-confirm-v1")
//! ```
//!
//! Outer keys are derived by [`crate::combiner::TransportCombiner::derive_outer_key`]
//! with increasing counter nonces (`4 zero bytes || 8-byte BE counter`).
//! Implicit rejection means a wrong responder seed surfaces as a failed
//! confirmation open during the handshake, never as silently garbled traffic.

use std::net::TcpStream;

use aes_gcm::Aes256Gcm;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead as _;
use aes_gcm::aead::KeyInit as _;
use confium_net::Listener;
use confium_net::Result;
use confium_net::Transport;
use confium_net::error::ClosedSnafu;
use confium_net::error::IoSnafu;
use confium_net::error::MalformedUrlSnafu;
use snafu::IntoError as _;
use snafu::ResultExt as _;
use snow::TransportState;
use url::Url;

use crate::combiner::{self, TransportCombiner};
use crate::keys::NoiseIdentity;
use crate::transport::NoiseParams;
use crate::transport::handshake;
use crate::transport::parse_url;
use crate::transport::read_frame;
use crate::transport::write_frame;

/// Plaintext the responder seals to prove it decapsulated correctly.
const CONFIRM_PLAINTEXT: &[u8] = b"confium-hybrid-confirm-v1";

/// Maximum application payload per frame, matching the noise transport.
const MAX_FRAME_LEN: u32 = 8 * 1024 * 1024;

fn io_err(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// Hybrid PQ parameters parsed from a `hybrid://` URL.
///
/// Stores the canonical combiner ID (`&'static str`) rather than a trait object
/// so `HybridListener` preserves its `UnwindSafe` and `RefUnwindSafe` auto-traits.
#[derive(Clone)]
pub(crate) struct HybridParams {
    /// Common Noise fields (address, local key, pinning).
    pub noise: NoiseParams,
    /// Canonical ID of a registered [`TransportCombiner`] (`combiner=`, default `mlkem768`).
    pub combiner_id: &'static str,
    /// Responder encapsulation key (`pkek=`, initiator side).
    pub pkek: Option<Vec<u8>>,
    /// Responder decapsulation seed (`pqseed=`, responder side).
    pub pqseed: Option<Vec<u8>>,
}

impl HybridParams {
    pub(crate) fn combiner(&self) -> &'static dyn TransportCombiner {
        combiner::find(self.combiner_id).unwrap_or_else(combiner::default_combiner)
    }
}

pub(crate) fn parse_hybrid_url(url: &Url) -> Result<HybridParams> {
    let noise = parse_url(url)?;
    let mut combiner_id = combiner::default_combiner().id();
    let mut pkek = None;
    let mut pqseed = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "combiner" => {
                combiner_id = combiner::find(&v)
                    .ok_or_else(|| {
                        MalformedUrlSnafu {
                            scheme: "hybrid",
                            url: url.as_str(),
                            reason: "unknown combiner=; expected mlkem768, mlkem768-x25519 (xwing), mlkem768-p256, mlkem1024-p384, or mlkem1024-p521",
                        }
                        .build()
                    })?
                    .id();
            }
            "pkek" => {
                pkek = Some(crate::keys::unhex(&v).map_err(|_| {
                    MalformedUrlSnafu {
                        scheme: "hybrid",
                        url: url.as_str(),
                        reason: "pkek= must be hex (responder encapsulation key)",
                    }
                    .build()
                })?);
            }
            "pqseed" => {
                pqseed = Some(crate::keys::unhex(&v).map_err(|_| {
                    MalformedUrlSnafu {
                        scheme: "hybrid",
                        url: url.as_str(),
                        reason: "pqseed= must be hex (responder decapsulation seed)",
                    }
                    .build()
                })?);
            }
            _ => {}
        }
    }
    Ok(HybridParams {
        noise,
        combiner_id,
        pkek,
        pqseed,
    })
}

type SessionNonce = <Aes256Gcm as aes_gcm::aead::AeadCore>::NonceSize;

fn counter_nonce(counter: u64) -> aes_gcm::Nonce<SessionNonce> {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::try_from(&bytes[..]).expect("12-byte nonce")
}

fn noise_write(noise: &mut TransportState, msg: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; msg.len() + 128];
    let n = noise
        .write_message(msg, &mut buf)
        .map_err(|e| IoSnafu.into_error(io_err(format!("noise write: {e}"))))?;
    Ok(buf[..n].to_vec())
}

fn noise_read(noise: &mut TransportState, frame: &[u8]) -> Result<Vec<u8>> {
    let mut plain = vec![0u8; frame.len()];
    let n = noise
        .read_message(frame, &mut plain)
        .map_err(|e| IoSnafu.into_error(io_err(format!("noise decrypt failed: {e}"))))?;
    plain.truncate(n);
    Ok(plain)
}

/// Derive the (send, recv) outer ciphers for this side of the session.
///
/// `responder_static` is the responder's Noise static public key — the
/// same bytes on both sides (the initiator learns it from the
/// handshake; the responder knows its own) — so both sides derive
/// identical keys. Direction `0x00` is initiator→responder.
fn outer_ciphers(
    combiner: &dyn TransportCombiner,
    pq_ss: &[u8],
    responder_static: &[u8; 32],
    initiator: bool,
) -> Result<(Aes256Gcm, Aes256Gcm)> {
    let (send_dir, recv_dir) = if initiator {
        (0x00u8, 0x01u8)
    } else {
        (0x01u8, 0x00u8)
    };
    let send =
        Aes256Gcm::new_from_slice(&combiner.derive_outer_key(pq_ss, responder_static, send_dir))
            .map_err(|e| IoSnafu.into_error(io_err(format!("hybrid cipher: {e}"))))?;
    let recv =
        Aes256Gcm::new_from_slice(&combiner.derive_outer_key(pq_ss, responder_static, recv_dir))
            .map_err(|e| IoSnafu.into_error(io_err(format!("hybrid cipher: {e}"))))?;
    Ok((send, recv))
}

/// An established hybrid session: Noise_XX inside, ML-KEM-derived
/// AES-256-GCM outside, preserving the one-send-one-recv contract.
pub struct HybridTransport {
    noise: TransportState,
    stream: TcpStream,
    send_cipher: Aes256Gcm,
    recv_cipher: Aes256Gcm,
    send_counter: u64,
    recv_counter: u64,
    remote: [u8; 32],
}

impl HybridTransport {
    /// SHA-256 fingerprint of the authenticated remote Noise static key.
    pub fn remote_fingerprint(&self) -> [u8; 32] {
        crate::keys::fingerprint_of(&self.remote)
    }

    pub(crate) fn connect(params: &HybridParams) -> Result<Self> {
        let combiner = params.combiner();
        let pkek = params.pkek.as_ref().ok_or_else(|| {
            IoSnafu.into_error(io_err(format!(
                "hybrid:// connect requires pkek= (responder {} encapsulation key)",
                combiner.id()
            )))
        })?;
        if pkek.len() != combiner.encapsulation_key_size() {
            return Err(IoSnafu.into_error(io_err(format!(
                "pkek= for combiner {} must be {} bytes, got {}",
                combiner.id(),
                combiner.encapsulation_key_size(),
                pkek.len()
            ))));
        }
        let noise_params = NoiseParams {
            addr: params.noise.addr,
            local_key: params.noise.local_key.clone(),
            pinned: params.noise.pinned,
        };
        let identity = noise_params
            .local_key
            .clone()
            .unwrap_or_else(NoiseIdentity::generate);
        let mut stream = TcpStream::connect(noise_params.addr).context(IoSnafu)?;
        let (mut noise, remote) = {
            let mut bounded = confium_net::deadline::DeadlineStream::new(
                &mut stream,
                std::time::Duration::from_secs(10),
            )
            .context(IoSnafu)?;
            handshake(&mut bounded, &identity, true, noise_params.pinned).context(IoSnafu)?
        };

        // Encapsulate to the responder's pinned key over the Noise
        // channel.
        let (kem_ct, pq_ss) = combiner.encapsulate(pkek).map_err(|e| {
            IoSnafu.into_error(io_err(format!("{} encapsulate: {e}", combiner.id())))
        })?;
        let mut msg = Vec::with_capacity(1 + kem_ct.len());
        msg.push(combiner.wire_tag());
        msg.extend_from_slice(&kem_ct);
        let frame = noise_write(&mut noise, &msg)?;
        write_frame(&mut stream, &frame).context(IoSnafu)?;

        // `remote` is the responder's static key here.
        let (send_cipher, recv_cipher) = outer_ciphers(combiner, &pq_ss, &remote, true)?;

        // The responder's confirmation is its counter-0 message under
        // k_s2c: opening it proves the responder holds the seed.
        let confirm_frame = read_frame(&mut stream, 4096)
            .context(IoSnafu)?
            .ok_or(ClosedSnafu.build())?;
        let confirm = noise_read(&mut noise, &confirm_frame)?;
        recv_cipher
            .decrypt(&counter_nonce(0), confirm.as_slice())
            .map_err(|_| {
                IoSnafu.into_error(io_err(
                    "hybrid confirmation failed (wrong responder seed or combiner mismatch?)"
                        .into(),
                ))
            })?;

        Ok(Self {
            noise,
            stream,
            send_cipher,
            recv_cipher,
            send_counter: 0,
            recv_counter: 1,
            remote,
        })
    }

    pub(crate) fn accept(stream: TcpStream, params: &HybridParams) -> Result<Self> {
        let combiner = params.combiner();
        let seed = params.pqseed.as_ref().ok_or_else(|| {
            IoSnafu.into_error(io_err(format!(
                "hybrid:// listen requires pqseed= ({} decapsulation seed)",
                combiner.id()
            )))
        })?;
        if seed.len() != combiner.seed_size() {
            return Err(IoSnafu.into_error(io_err(format!(
                "pqseed= for combiner {} must be {} bytes, got {}",
                combiner.id(),
                combiner.seed_size(),
                seed.len()
            ))));
        }
        let noise_params = NoiseParams {
            addr: params.noise.addr,
            local_key: params.noise.local_key.clone(),
            pinned: params.noise.pinned,
        };
        let identity = noise_params
            .local_key
            .clone()
            .unwrap_or_else(NoiseIdentity::generate);
        let mut stream = stream;
        let (mut noise, remote) =
            handshake(&mut stream, &identity, false, noise_params.pinned).context(IoSnafu)?;

        let pq_frame = read_frame(&mut stream, 4096)
            .context(IoSnafu)?
            .ok_or(ClosedSnafu.build())?;
        let plain = noise_read(&mut noise, &pq_frame)?;
        if plain.is_empty() || plain[0] != combiner.wire_tag() {
            return Err(IoSnafu.into_error(io_err(format!(
                "hybrid combiner mismatch: expected {} (tag 0x{:02x}), got {:?}",
                combiner.id(),
                combiner.wire_tag(),
                plain.first()
            ))));
        }
        if plain.len() != 1 + combiner.ciphertext_size() {
            return Err(
                IoSnafu.into_error(io_err("malformed hybrid PQ encapsulation frame".into()))
            );
        }
        let pq_ss = combiner.decapsulate(seed, &plain[1..]).map_err(|e| {
            IoSnafu.into_error(io_err(format!("{} decapsulate: {e}", combiner.id())))
        })?;
        // The binding value must match the initiator's view: the
        // responder's own static key, not the peer's.
        let (send_cipher, recv_cipher) = outer_ciphers(combiner, &pq_ss, identity.public(), false)?;

        // Counter-0 message under k_s2c: prove possession of the seed.
        let confirmation = send_cipher
            .encrypt(&counter_nonce(0), CONFIRM_PLAINTEXT)
            .map_err(|_| IoSnafu.into_error(io_err("hybrid confirm seal".into())))?;
        let frame = noise_write(&mut noise, &confirmation)?;
        write_frame(&mut stream, &frame).context(IoSnafu)?;

        Ok(Self {
            noise,
            stream,
            send_cipher,
            recv_cipher,
            send_counter: 1,
            recv_counter: 0,
            remote,
        })
    }

    fn send_chunk(&mut self, data: &[u8]) -> Result<()> {
        let sealed = self
            .send_cipher
            .encrypt(&counter_nonce(self.send_counter), data)
            .map_err(|_| IoSnafu.into_error(io_err("hybrid seal".into())))?;
        self.send_counter += 1;
        let frame = noise_write(&mut self.noise, &sealed)?;
        write_frame(&mut self.stream, &frame).context(IoSnafu)
    }

    fn recv_chunk(&mut self) -> Result<Vec<u8>> {
        let frame = read_frame(&mut self.stream, MAX_FRAME_LEN + 4096)
            .context(IoSnafu)?
            .ok_or(ClosedSnafu.build())?;
        let sealed = noise_read(&mut self.noise, &frame)?;
        let opened = self
            .recv_cipher
            .decrypt(&counter_nonce(self.recv_counter), sealed.as_slice())
            .map_err(|_| IoSnafu.into_error(io_err("hybrid outer AEAD open failed".into())))?;
        self.recv_counter += 1;
        Ok(opened)
    }
}

impl Transport for HybridTransport {
    fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_FRAME_LEN as usize {
            return Err(IoSnafu.into_error(io_err("payload exceeds frame maximum".into())));
        }
        // Same flag/chunk contract as the noise transport, applied to
        // the payload before the outer seal.
        const MAX_CHUNK: usize = 60_000;
        if data.is_empty() {
            return self.send_chunk(&[0x01]);
        }
        let mut chunks = data.chunks(MAX_CHUNK).peekable();
        while let Some(chunk) = chunks.next() {
            let final_chunk = chunks.peek().is_none();
            let mut framed = Vec::with_capacity(chunk.len() + 1);
            framed.push(if final_chunk { 0x01 } else { 0x00 });
            framed.extend_from_slice(chunk);
            self.send_chunk(&framed)?;
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut message = Vec::new();
        loop {
            let chunk = self.recv_chunk()?;
            if chunk.is_empty() {
                return Err(ClosedSnafu.build());
            }
            let (flag, body) = chunk.split_first().expect("chunk has flag byte");
            message.extend_from_slice(body);
            if *flag == 0x01 {
                break;
            }
        }
        let n = message.len().min(buf.len());
        buf[..n].copy_from_slice(&message[..n]);
        Ok(n)
    }

    fn close(&mut self) -> Result<()> {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    }
}

/// Accepts inbound hybrid sessions on a TCP socket.
pub struct HybridListener {
    inner: std::net::TcpListener,
    params: HybridParams,
}

impl HybridListener {
    pub(crate) fn new(params: HybridParams) -> Result<Self> {
        let inner = std::net::TcpListener::bind(params.noise.addr).context(IoSnafu)?;
        Ok(Self { inner, params })
    }

    /// The bound local address (useful when binding port 0 in tests).
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    /// The encapsulation key peers must pin as `pkek=`.
    ///
    /// Deterministically derived from the configured seed using the
    /// listener's selected combiner, so operator provisioning only ever
    /// distributes the seed.
    pub fn encapsulation_key(&self) -> Result<Vec<u8>> {
        let seed = self.params.pqseed.as_ref().ok_or_else(|| {
            IoSnafu.into_error(io_err(
                "hybrid:// listener requires pqseed= to derive pkek".into(),
            ))
        })?;
        self.params
            .combiner()
            .derive_encapsulation_key(seed)
            .map_err(|e| IoSnafu.into_error(io_err(format!("hybrid ek: {e}"))))
    }

    /// Canonical identifier of the combiner profile selected for this listener.
    #[must_use]
    pub fn combiner_id(&self) -> &'static str {
        self.params.combiner_id
    }
}

impl Listener for HybridListener {
    fn accept(&mut self) -> Result<Box<dyn Transport>> {
        let (stream, _) = self.inner.accept().context(IoSnafu)?;
        Ok(Box::new(HybridTransport::accept(stream, &self.params)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use confium_tc_ml_kem::ParameterSet;
    use confium_tc_ml_kem::kem::keygen;
    use url::Url;

    const HYBRID_KEM: ParameterSet = ParameterSet::MlKem768;

    struct TestPeer {
        seed: Vec<u8>,
        pkek: Vec<u8>,
        key_hex: String,
    }

    fn peer() -> TestPeer {
        let kp = keygen(HYBRID_KEM).expect("keygen");
        TestPeer {
            seed: kp.decapsulation_seed,
            pkek: kp.encapsulation_key,
            key_hex: NoiseIdentity::generate().to_hex(),
        }
    }

    fn peer_for(c: &dyn TransportCombiner, seed_byte: u8) -> TestPeer {
        let seed = vec![seed_byte; c.seed_size()];
        let pkek = c.derive_encapsulation_key(&seed).expect("derive ek");
        TestPeer {
            seed,
            pkek,
            key_hex: NoiseIdentity::generate().to_hex(),
        }
    }

    fn listener_url(p: &TestPeer) -> Url {
        Url::parse(&format!(
            "hybrid://127.0.0.1:0?key={}&pqseed={}",
            p.key_hex,
            crate::keys::hex(&p.seed)
        ))
        .expect("url")
    }

    fn client_url(p: &TestPeer, addr: std::net::SocketAddr) -> Url {
        Url::parse(&format!(
            "hybrid://{addr}?key={}&pkek={}",
            NoiseIdentity::generate().to_hex(),
            crate::keys::hex(&p.pkek)
        ))
        .expect("url")
    }

    #[test]
    fn round_trip_and_registry_discovery() {
        registry_serves_hybrid_scheme();
        let p = peer();
        let mut listener =
            HybridListener::new(parse_hybrid_url(&listener_url(&p)).expect("params"))
                .expect("listen");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || {
            let mut t = listener.accept().expect("accept");
            let mut buf = [0u8; 64];
            let n = t.recv(&mut buf).expect("recv");
            assert_eq!(&buf[..n], b"pq-hello");
            t.send(b"pq-ack").expect("send");
        });

        let mut client =
            HybridTransport::connect(&parse_hybrid_url(&client_url(&p, addr)).expect("params"))
                .expect("connect");
        client.send(b"pq-hello").expect("send");
        let mut buf = [0u8; 64];
        let n = client.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"pq-ack");
        assert_eq!(client.remote_fingerprint(), client.remote_fingerprint());
        server.join().expect("server thread");
    }

    #[test]
    fn oversized_and_multi_chunk_payloads_preserve_framing() {
        let p = peer();
        let mut listener =
            HybridListener::new(parse_hybrid_url(&listener_url(&p)).expect("params"))
                .expect("listen");
        let addr = listener.local_addr().expect("addr");

        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let server = std::thread::spawn(move || {
            let mut t = listener.accept().expect("accept");
            // Transport contract: one send is one recv payload, so the
            // buffer must hold the whole 200 KB message.
            let mut buf = vec![0u8; expected.len() + 1];
            let n = t.recv(&mut buf).expect("recv");
            assert_eq!(n, expected.len());
            assert_eq!(&buf[..n], &expected[..]);
        });

        let mut client =
            HybridTransport::connect(&parse_hybrid_url(&client_url(&p, addr)).expect("params"))
                .expect("connect");
        client.send(&payload).expect("send big payload");
        server.join().expect("server thread");
    }

    #[test]
    fn wrong_responder_seed_fails_handshake() {
        let p = peer();
        let other = peer();
        let mut listener =
            HybridListener::new(parse_hybrid_url(&listener_url(&other)).expect("params"))
                .expect("listen");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || {
            // The responder aborts during the PQ exchange; the error
            // is expected and dropped.
            let _ = listener.accept();
        });

        // Client pins the pkek of `p` but the listener was seeded with
        // `other`'s seed: confirmation open must fail.
        let client_url = Url::parse(&format!(
            "hybrid://{addr}?key={}&pkek={}",
            NoiseIdentity::generate().to_hex(),
            crate::keys::hex(&p.pkek)
        ))
        .expect("url");
        let result = HybridTransport::connect(&parse_hybrid_url(&client_url).expect("params"));
        assert!(result.is_err(), "connect must fail on seed/pkek mismatch");
        let _ = server.join();
    }

    #[test]
    fn missing_pq_params_rejected() {
        let key_hex = NoiseIdentity::generate().to_hex();
        let no_pkek = parse_hybrid_url(
            &Url::parse(&format!("hybrid://127.0.0.1:1?key={key_hex}")).expect("url"),
        )
        .expect("params parse");
        assert!(HybridTransport::connect(&no_pkek).is_err());

        let no_seed = parse_hybrid_url(
            &Url::parse(&format!("hybrid://127.0.0.1:0?key={key_hex}")).expect("url"),
        )
        .expect("params parse");
        assert!(HybridListener::new(no_seed.clone()).is_ok());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let client =
            std::net::TcpStream::connect(probe.local_addr().expect("addr")).expect("probe connect");
        let (stream, _) = probe.accept().expect("probe accept");
        let _ = client;
        assert!(HybridTransport::accept(stream, &no_seed).is_err());
    }

    #[test]
    fn wrong_pkek_length_rejected_before_connect() {
        let url = Url::parse(&format!(
            "hybrid://127.0.0.1:1?key={}&pkek={}",
            NoiseIdentity::generate().to_hex(),
            crate::keys::hex(&[0u8; 32])
        ))
        .expect("url");
        let params = parse_hybrid_url(&url).expect("params parse");
        assert!(HybridTransport::connect(&params).is_err());
    }

    #[test]
    fn listener_encapsulation_key_matches_seed() {
        let p = peer();
        let listener = HybridListener::new(parse_hybrid_url(&listener_url(&p)).expect("params"))
            .expect("listen");
        let ek = listener.encapsulation_key().expect("ek");
        assert_eq!(ek.len(), HYBRID_KEM.encapsulation_key_size());
        assert_eq!(ek, p.pkek);
        assert_eq!(listener.combiner_id(), "mlkem768");
    }

    #[test]
    fn round_trip_every_registered_combiner_profile() {
        for (idx, c) in combiner::all().into_iter().enumerate() {
            let p = peer_for(c, 0x30 + idx as u8);
            let l_url = Url::parse(&format!(
                "hybrid://127.0.0.1:0?key={}&pqseed={}&combiner={}",
                p.key_hex,
                crate::keys::hex(&p.seed),
                c.id(),
            ))
            .expect("listener url");
            let mut listener =
                HybridListener::new(parse_hybrid_url(&l_url).expect("params")).expect("listen");
            assert_eq!(listener.combiner_id(), c.id());
            assert_eq!(listener.encapsulation_key().expect("ek"), p.pkek);
            let addr = listener.local_addr().expect("addr");

            let expected_msg = format!("hello-{}", c.id());
            let expected_ack = format!("ack-{}", c.id());
            let expected_msg_srv = expected_msg.clone();
            let expected_ack_srv = expected_ack.clone();

            let server = std::thread::spawn(move || {
                let mut t = listener.accept().expect("accept");
                let mut buf = [0u8; 128];
                let n = t.recv(&mut buf).expect("recv");
                assert_eq!(&buf[..n], expected_msg_srv.as_bytes());
                t.send(expected_ack_srv.as_bytes()).expect("send");
            });

            let c_url = Url::parse(&format!(
                "hybrid://{addr}?key={}&pkek={}&combiner={}",
                NoiseIdentity::generate().to_hex(),
                crate::keys::hex(&p.pkek),
                c.id(),
            ))
            .expect("client url");
            let mut client = HybridTransport::connect(&parse_hybrid_url(&c_url).expect("params"))
                .expect("connect");
            client.send(expected_msg.as_bytes()).expect("send");
            let mut buf = [0u8; 128];
            let n = client.recv(&mut buf).expect("recv");
            assert_eq!(&buf[..n], expected_ack.as_bytes());
            server.join().expect("server thread");
        }
    }

    #[test]
    fn xwing_alias_interoperates_with_mlkem768_x25519() {
        let c = combiner::find("mlkem768-x25519").expect("x25519");
        let p = peer_for(c, 0x55);
        let l_url = Url::parse(&format!(
            "hybrid://127.0.0.1:0?key={}&pqseed={}&combiner=mlkem768-x25519",
            p.key_hex,
            crate::keys::hex(&p.seed),
        ))
        .expect("url");
        let mut listener =
            HybridListener::new(parse_hybrid_url(&l_url).expect("params")).expect("listen");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || {
            let mut t = listener.accept().expect("accept");
            let mut buf = [0u8; 32];
            let n = t.recv(&mut buf).expect("recv");
            assert_eq!(&buf[..n], b"xwing-ok");
        });

        let c_url = Url::parse(&format!(
            "hybrid://{addr}?key={}&pkek={}&combiner=xwing",
            NoiseIdentity::generate().to_hex(),
            crate::keys::hex(&p.pkek),
        ))
        .expect("url");
        let mut client =
            HybridTransport::connect(&parse_hybrid_url(&c_url).expect("params")).expect("connect");
        client.send(b"xwing-ok").expect("send");
        server.join().expect("server thread");
    }

    #[test]
    fn combiner_mismatch_fails_closed() {
        let srv_c = combiner::find("mlkem768-x25519").expect("x25519");
        let cli_c = combiner::find("mlkem768-p256").expect("p256");
        let srv_p = peer_for(srv_c, 0x11);
        let cli_p = peer_for(cli_c, 0x22);

        let l_url = Url::parse(&format!(
            "hybrid://127.0.0.1:0?key={}&pqseed={}&combiner={}",
            srv_p.key_hex,
            crate::keys::hex(&srv_p.seed),
            srv_c.id(),
        ))
        .expect("url");
        let mut listener =
            HybridListener::new(parse_hybrid_url(&l_url).expect("params")).expect("listen");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || listener.accept().is_err());

        let c_url = Url::parse(&format!(
            "hybrid://{addr}?key={}&pkek={}&combiner={}",
            NoiseIdentity::generate().to_hex(),
            crate::keys::hex(&cli_p.pkek),
            cli_c.id(),
        ))
        .expect("url");
        let client_res = HybridTransport::connect(&parse_hybrid_url(&c_url).expect("params"));
        assert!(client_res.is_err(), "client must fail on combiner mismatch");
        assert!(
            server.join().expect("server thread"),
            "server must reject mismatched combiner tag"
        );
    }

    #[test]
    fn unknown_combiner_rejected_at_url_parse() {
        let key_hex = NoiseIdentity::generate().to_hex();
        let url = Url::parse(&format!(
            "hybrid://127.0.0.1:1?key={key_hex}&combiner=does-not-exist"
        ))
        .expect("url");
        assert!(parse_hybrid_url(&url).is_err());
    }

    #[test]
    fn hybrid_listener_preserves_unwind_safe_auto_traits() {
        fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        assert_unwind_safe::<HybridListener>();
    }

    /// The registry must resolve `hybrid://` to this kind.
    fn registry_serves_hybrid_scheme() {
        let found = confium_net::registry::find("hybrid").expect("hybrid scheme registered");
        assert_eq!(found.schemes(), ["hybrid"]);
        assert!(
            confium_net::registry::find("noise").is_some(),
            "noise still registered"
        );
    }
}
