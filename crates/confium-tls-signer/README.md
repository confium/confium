# confium-tls-signer

TLS 1.3 signature callback satisfying via Confium threshold, plus the
ML-KEM hybrid key exchange groups of
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05)
as pluggable [rustls](https://crates.io/crates/rustls) key exchange.

## Hybrid key exchange

The `kex` module implements the draft's three IANA-registered groups —
X25519MLKEM768 (`0x11EC`), SecP256r1MLKEM768 (`0x11EB`), and
SecP384r1MLKEM1024 (`0x11ED`) — with share framing per the draft and
the shared-secret combiner of
[draft-irtf-cfrg-concrete-hybrid-kems](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems)
(via `confium-hybrid-kem`; see the `kex` module documentation for the
documented divergence from the draft's concatenation derivation):

```rust
let mut provider = rustls::crypto::ring::default_provider();
provider.kx_groups = confium_tls_signer::kex::supported_kx_groups().to_vec();
```

## Installation

```sh
cargo add confium-tls-signer
```

## Documentation

Full API documentation: https://docs.rs/confium-tls-signer

## License

BSD-2-Clause
