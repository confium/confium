# confium-verify-pqc

Verify-only support for the NIST on-ramp Round 3 post-quantum
signature candidates (issue #419). On 2026-05-14 NIST advanced nine
candidates to Round 3: FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA,
SQIsign, and UOV.

Confium's verifier promise: accept *standard artifacts* from these
schemes even though Confium does not sign with them. This crate is
that promise — there is no signing path here, by design.

## Coverage

| Candidate | Parameter sets | Backend | Feature |
|-----------|---------------|---------|---------|
| SQIsign | `SQIsign_p324_3` (cat 1), `SQIsign_p500_27` (cat 3), `SQIsign_p664_17` (cat 5) | Vendored official reference C (`sqisign-sys`), verify-only build | `sqisign` |
| MAYO | MAYO-1, MAYO-2 (cat 1), MAYO-3 (cat 3), MAYO-5 (cat 5) | Vendored official reference C (`mayo-sys`) | `mayo` |
| FAEST | FAEST-128s/f, -192s/f, -256s/f, FAEST-EM-128s/f, -192s/f, -256s/f | Pure-Rust [`faest`](https://crates.io/crates/faest) 0.3 (FAEST team) | `faest` |

The `onramp` feature enables all three. The remaining Round 3
candidates (HAWK, MQOM, QR-UOV, SDitH, SNOVA, UOV) have no maintained
Rust implementations on crates.io as of 2026-12 and are not covered;
the unmaintained `sqisign` (2022) and `mayo` (2023) crates were
deliberately avoided.

## Usage

```rust
use confium_verify_pqc::verify_nist_round3;

let ok = verify_nist_round3("SQIsign_p324_3", &pk, &msg, &sig);
```

`true` iff the signature verifies. Unknown algorithms and
wrong-length artifacts are also `false`; use the typed per-scheme
APIs (`confium_verify_pqc::{sqisign, mayo, faest}`) to distinguish
failure modes.

## OIDs

NIST CSOR has not assigned algorithm OIDs to any on-ramp Round 3
candidate as of 2026-12-10. Algorithm identifiers here are the
upstream `CRYPTO_ALGNAME` strings from the submission reference code.

## Unsafe code

This crate carries `#![forbid(unsafe_code)]`. All `unsafe` is
confined to the dedicated `-sys` crates (`sqisign-sys`, `mayo-sys`)
that vendor the upstream reference C with documented safety
invariants; the FAEST path is pure Rust end to end.

## Tests

`cargo test -p confium-verify-pqc` runs known-answer tests built from
the first KATs of each scheme's official NIST submission `PQCsignKAT`
files (`tests/vectors/`), including tampered-signature, tampered-key,
tampered-message, and truncated-signature rejection cases.
