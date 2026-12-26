# confium-tls-signer

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tls_signer` (feature `adapters`); this crate's API is not a stable surface.

TLS 1.3 signature callback satisfying via Confium threshold, plus the
ML-KEM hybrid key exchange groups of
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05)
as pluggable [rustls](https://crates.io/crates/rustls) key exchange.

## Hybrid key exchange

The `kex` module implements the draft's three IANA-registered groups —
X25519MLKEM768 (`0x11EC`), SecP256r1MLKEM768 (`0x11EB`), and
SecP384r1MLKEM1024 (`0x11ED`) — with share framing (§4.1/§4.2) and
shared-secret derivation (§4.3: the per-group concatenation of the
ML-KEM and classical component secrets, 64/64/80 bytes, with RFC 8446
§7.4.2 semantics including X25519's all-zero check) exactly as the
draft fixes. The component cryptography runs directly on the
`ml-kem`, `x25519-dalek`, `p256` and `p384` crates:

```rust
let mut provider = rustls::crypto::ring::default_provider();
provider.kx_groups = confium_tls_signer::kex::supported_kx_groups().to_vec();
```

## ML-DSA signature schemes

The `sig` module (feature `ml-dsa-sig`) implements the TLS signature
schemes the ML-DSA draft registers — `mldsa44` (`0x0904`), `mldsa65`
(`0x0905`), `mldsa87` (`0x0906`) — as pluggable rustls signing keys:
`SigningKey`/`Signer` adapters over the `ml-dsa` crate, standard FIPS
204 wire encodings (signatures 2420/3309/4627 bytes, deterministic),
and RFC 9881 SubjectPublicKeyInfo generation:

```rust
let scheme = confium_tls_signer::sig::MlDsaScheme::from_iana_value(0x0905).unwrap();
let key = confium_tls_signer::sig::ErasedSigningKey::generate(scheme);
rustls::sign::CertifiedKey {
    cert: chain,
    key: std::sync::Arc::new(key),
    ocsp: None,
};
```

## Installation

```sh
cargo add confium-tls-signer
```

## Documentation

Full API documentation: https://docs.rs/confium-tls-signer

## License

BSD-2-Clause
