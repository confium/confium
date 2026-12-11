# confium-conformance

The executable contract between Confium's engine and its bindings
(issue #452): one versioned fixture corpus that the Rust core, Ruby
(magnus), Python (PyO3), WASM, and Node bindings must all replay.

## Why

The bindings parity document describes intent; this corpus enforces it.
Each fixture file freezes a threshold ceremony's output — public key,
message, signature, and the verdict a standards-conformant verifier
must return (accept the original; reject tampered or truncated
variants). Verification is deterministic, so the corpus never rots.

## Layout

```
fixtures/<scheme>.json    one file per scheme (schema v1, see src/lib.rs)
src/lib.rs                fixture model + loader ($CONFIUM_CONFORMANCE_DIR)
src/bin/generate.rs       reproducible generator (fixed seeds; golden sigs)
tests/corpus.rs           the Rust runner (standard verifiers)
```

Regenerate with:

```sh
cargo run -p confium-conformance --bin generate-conformance-fixtures
```

## Consumer contract

A binding's runner reads every `*.json` under
`$CONFIUM_CONFORMANCE_DIR` (defaults to the in-repo `fixtures/`),
dispatches on `scheme` to its native verifier, and asserts
`verified == verdict` for every case — naming `scheme`/`case` on
failure. Adding a fixture is a one-file PR that every binding's CI
replays with no binding-side code change.

## Scope

Signature verification vectors for the production schemes (CMP20
P-256/P-384/P-521, threshold ML-DSA-44/65/87). Envelope round-trips,
error-code assertions, and the remaining scheme families extend the
corpus additively under schema v1.
