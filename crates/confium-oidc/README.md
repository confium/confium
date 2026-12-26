# confium-oidc

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::oidc` (feature `keyless`); this crate's API is not a stable surface.

OIDC token verifier for Confium's keyless threshold mode (Mode 4)

## Post-quantum roadmap

Verified tokens are classical JOSE (RS256 over JWS). JOSE PQC is not
standardized yet — `draft-ietf-jose-pqc-kem` is KEM-only and the
ML-DSA JOSE `alg` identifiers are still drafts — so this crate does
not invent a JOSE ML-DSA mapping. ML-DSA-backed identities will arrive
via JOSE standardization; today the post-quantum signing side is
handled by the threshold quorum (enable `confium-keyless`'s `ml-dsa`
feature for threshold ML-DSA-65/87 signing). See the crate docs for
the full design note.

## Installation

```toml
confium-oidc = { version = "0.4", features = ["full"] }
```

## Documentation

- [Rust API docs](https://docs.rs/confium-oidc)
- [Confium documentation](https://www.confium.org/)
- [Specifications](https://www.confium.org/specs/PRODUCTS)

## License

BSD-2-Clause. See [LICENSE](https://github.com/confium/confium/blob/main/LICENSE).
