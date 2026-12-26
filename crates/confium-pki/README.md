# confium-pki

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::pki` (feature `pki`); this crate's API is not a stable surface.

X.509 cert, scoped delegation, CMS, and XMLDSig for Confium

## Hardware attestation

The `attestation` module verifies Yubico PIV attestation chains
(`verify_yubico_piv_attestation`): the X.509 chain up to the Yubico
Attestation Root (issuer/subject names, validity, CA constraints and
path length, RSA PKCS#1 v1.5 signatures), plus extraction of the
Yubico device extensions — firmware version, serial number, PIN/touch
policy, form factor, FIPS/CSPN status, key provenance
(`generated-on-device`), the attested public key, and the
attestation-certificate fingerprint.

## Installation

```sh
cargo add confium-pki
```

## Documentation

Full API documentation: https://docs.rs/confium-pki

## License

BSD-2-Clause
