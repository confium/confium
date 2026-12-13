# confium-store-openpgp-card

OpenPGP card backend (YubiKey, Nitrokey) for Confium store

The optional `rnp-backend` feature implements the card as a
passphrase-protected [rnp-rs](https://github.com/rnpgp/rnp-rs)
keystore (librnp built from source, vendored). With the `rnp-pqc`
feature the vendored librnp 0.19 is built with `ENABLE_PQC=ON` and
`generate_keypair` accepts the RFC 9980 (OpenPGP PQC) algorithm names
— the six ML-KEM composites, the six ML-DSA composites, and the
standalone SLH-DSA variants — as version 6 (RFC 9580) keys. Unknown
algorithm names fail closed.

## Installation

```sh
cargo add confium-store-openpgp-card
```

## Documentation

Full API documentation: https://docs.rs/confium-store-openpgp-card

## License

BSD-2-Clause
