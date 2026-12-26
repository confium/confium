# confium-store-openpgp-card

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::store_openpgp_card` (feature `store-openpgp-card`); this crate's API is not a stable surface.

OpenPGP card backend (YubiKey, Nitrokey) for Confium store

The optional `pcsc-backend` feature adds `PcscOpenpgpCardBackend`, a
live smartcard backend that speaks the OpenPGP card v3.x specification
to a physical card (YubiKey OpenPGP applet, Nitrokey, Gnuk) through the
system PC/SC stack (`openpgp-card` + `card-backend-pcsc`). It reads the
card application identifier and raw slot public keys, verifies PW1/PW3,
signs digests and decrypts on-card (ECDH shared secret for Curve25519),
generates on-card keypairs with real OpenPGP v4 fingerprints, and
performs a card-level factory reset. Private-key upload
(`import_keypair`) is not supported: it needs an OpenPGP certificate
builder, so generate the key on the card instead.

Hardware tests are gated on environment variables (a physical card is
required):

```sh
TEST_OPENPGP_CARD=1 TEST_OPENPGP_PIN=123456 \
  cargo test -p confium-store-openpgp-card --features pcsc-backend \
  --test pcsc_integration -- --nocapture
```

On macOS, GnuPG's `scdaemon` holds the card exclusively while running;
stop it with `gpgconf --kill scdaemon` before the tests (it respawns on
demand).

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
