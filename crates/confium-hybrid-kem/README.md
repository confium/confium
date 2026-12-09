# confium-hybrid-kem

PQ/T **hybrid KEM combiners** for Confium — concrete instantiations of
the CFRG hybrid KEM frameworks, threshold-capable.

Implements the **CG framework** (C2PRI combiner with a nominal group)
of
[draft-irtf-cfrg-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/)
§CG Framework, instantiated per
[draft-irtf-cfrg-concrete-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/)
§Concrete Hybrid KEM Instances. The combiner is the draft's, exactly:

```text
ss_H = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
```

with the instance's registered `label` from the draft's IANA
"Hybrid KEM Labels" table — no ad-hoc concatenation. Key generation is
the framework's shared-seed derivation (`SHAKE256(seed)` → `seed_PQ` /
`seed_T`), the hybrid ciphertext is `concat(ct_PQ, ct_T)` and the
encapsulation key `concat(ek_PQ, ek_T)` in (PQ, T) order, with
P-curve elements in **uncompressed SEC1** as the draft specifies. The
three draft instances are verified against the draft's official
[vectors](https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems)
in `tests/draft_vectors.rs`.

## Instances

| Type | Components | Label | Draft section | Feature |
|------|------------|-------|---------------|---------|
| `MlKem768X25519` | ML-KEM-768 + Curve25519 | `\.//^\` | §MLKEM768-X25519 (identical to X-Wing) | `x25519` |
| `MlKem768P256` | ML-KEM-768 + P-256 | `MLKEM768-P256` | §MLKEM768-P256 | `p256` |
| `MlKem1024P384` | ML-KEM-1024 + P-384 | `MLKEM1024-P384` | §MLKEM1024-P384 | `p384` |
| `MlKem1024P521` | ML-KEM-1024 + P-521 | `MLKEM1024-P521` | Confium extension | `p521` |

All features are enabled by default. The ML-KEM components run on the
RustCrypto `ml-kem` crate (FIPS 203 byte encodings); the traditional
one-shot DH of X25519/P-256/P-384 is routed through
[`confium-tc-ecdh`](https://docs.rs/confium-tc-ecdh)'s
`inprocess::dh` (validated peers, byte-identical to the plain
libraries).

### P-521: a documented extension

The concrete draft defines no P-521 instance. `MlKem1024P521` follows
its P-384 construction pattern with the draft's CG combiner and two
**documented deviations**:

1. **Scalar derivation.** The draft's `RandomScalar` walks the seed in
   `Nscalar`-byte chunks, rejecting candidates ≥ the group order. For
   P-521 a 66-byte candidate is ≥ the 521-bit order ~99.2% of the
   time, so a seed-budgeted walk is impractical. Instead each 66-byte
   chunk has its seven unused high bits masked off (uniform over
   `[0, 2^521)`) before the canonical check; rejection drops to
   ~2^-258 per chunk and `Nseed = 132` makes derivation failure
   cryptographically unreachable. This is the standard P-521
   implementation practice (mask, then reject).
2. **No threshold support (yet).** `confium-tc-ecdh` does not carry
   P-521 (see its gap table), so the traditional one-shot DH runs on
   the `p521` crate directly and the threshold methods return
   `Error::ThresholdUnsupportedGroup`.

The label `MLKEM1024-P521` follows the draft's naming convention and is
**not** registered in the draft's IANA table.

### Curve25519: stricter than the draft

The draft's Curve25519 `Exp` computes `X25519` on any 32-byte input.
This crate routes X25519 through `confium-tc-ecdh`, which **rejects
low-order peer elements** up front — an explicit rejection on public
data, which the framework draft explicitly endorses as safe
(§Nominal Groups). For standard inputs the output is identical to the
draft construction (the draft test vectors for MLKEM768-X25519 pass
verbatim).

## Single-holder API (per draft §CG Framework)

```rust
use confium_hybrid_kem::MlKem768X25519;

let (dk, ek) = MlKem768X25519::generate_key_pair()?;          // 32-byte seed, 1216-byte ek
let (ss, ct) = MlKem768X25519::encapsulate(&ek)?;             // 32-byte ss, 1120-byte ct
let back = MlKem768X25519::decapsulate(&dk, &ct)?;            // == ss
```

`encapsulate_derand` (deterministic encapsulation, framework
Appendix A) exposes `EncapsDerand` for test vectors.

## Threshold variants

Every instance exposes T-of-N threshold ceremonies. The two component
decapsulation keys are **dealer-shared separately**: `seed_PQ` through
[`confium-tc-ml-kem`](https://docs.rs/confium-tc-ml-kem)'s dealer
ceremony and `dk_T` through `confium-tc-ecdh`'s, both derived from the
draft's single shared seed, so the published encapsulation key is
byte-identical to the single-holder key.

```rust
let dealt = MlKem768X25519::threshold_derive_key_pair(&seed, 2, 3)?;
assert_eq!(dealt.encapsulation_key, ek);

// Encapsulation: PQ side needs no ceremony; the traditional side can
// demonstrate T-of-N agreement on the ephemeral scalar.
let enc = MlKem768X25519::threshold_encapsulate(&ek, 2, 3)?;
assert_eq!(enc.shared_secret, single_ss);          // byte-identical

// Decapsulation: any T-of-N subset of both share sets.
let ss = MlKem768X25519::threshold_decapsulate(&ecdh_subset, &mlkem_subset, 2, &ct)?;
```

**Trust model (control-grade on both components).** The dealer sees
the full seed and must be trusted; below-threshold coalitions cannot
decapsulate; a decapsulation combiner transiently holds the
reconstructed component keys — the P-curve ECDH component is T-of-N
*computation* (partial points only, Feldman commitments), while the
Montgomery ECDH and ML-KEM components are T-of-N *control* (scalar /
seed reconstruction in memory, hash / SHAKE commitments). See the
component crates' READMEs and SECURITY.md for the authoritative
boundaries. Threshold encapsulation is a demonstration that the
ephemeral scalar can be quorum-controlled; plain encapsulation is
public-key-only and needs no ceremony.

## Failure semantics

ML-KEM decapsulation implements FIPS 203 implicit rejection: a
corrupted PQ ciphertext yields a pseudorandom 32-byte secret on **both
the single-holder and threshold paths — byte-identically** (the tests
assert this). A corrupted traditional element is rejected explicitly
(public data only). Use the shared secret with an authenticated cipher.

## Installation

```sh
cargo add confium-hybrid-kem
```

## License

BSD-2-Clause
