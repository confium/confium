# confium-ceremony

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::ceremony` (feature `ceremony`); this crate's API is not a stable surface.

Auditable dealer ceremonies for Confium threshold schemes
(issue #368).

One library path for every dealer-based scheme in the workspace:
split an existing key, record a verifiable transcript, produce a
destruction attestation, and rotate a committee onto another scheme
or threshold. A `confium` CLI subcommand over this library is planned
as a follow-up.

## Schemes

| Canonical name | Family | Source key material |
|---|---|---|
| `CMP20-ECDSA-P256-Dealer` | CMP20 threshold ECDSA | 32-byte P-256 scalar |
| `CMP20-ECDSA-P384-Dealer` | CMP20 threshold ECDSA | 48-byte P-384 scalar |
| `Shoup-RSA2048-Dealer` (also `-3072`, `-4096`) | Shoup threshold RSA | `n_len\|n\|e_len\|e\|d_len\|d` (dealer session encoding) |
| `Threshold-ML-DSA-44/65/87-DEALER` | Threshold ML-DSA (FIPS 204) | expanded signing key (`rho \| K \| tr \| s1 \| s2 \| t0`) |

## What the transcript binds

`Ceremony::split` records a `Transcript` whose SHA-256 hash chain
covers the ceremony id, the canonical scheme name, the threshold, the
party roster, the unchanged joint public key, the scheme-published
public commitments (RSA Feldman list, ML-DSA commitment digest and
per-party commitments), a SHA-256 digest of the exact share blob
delivered to each party, the ceremony timestamp, and — for rotations —
the digest of the transcript rotated from.

The transcript contains **no secret material**: shares appear only as
digests, so transcripts are safe to archive, publish, and audit
later. Operators can prove what was shared, to whom, and that the
public key did not change.

## Trust model

- **Transcripts**: verification re-derives the hash chain and
  re-checks the scheme name against the in-process scheme registry of
  the linked binary. A verified transcript proves internal
  consistency, not dealer honesty.
- **Destruction attestations without a dealer key** are **hash-bound,
  not signature-bound**: SHA-256 over the attestation input. The
  record provably refers to one transcript digest at one time, but
  nothing ties it to the dealer — anyone can mint an identical-looking
  attestation. Treat it as bookkeeping evidence.
- **Keyed attestations** (`DealerSigner::KeyedHash`) bind with
  HMAC-SHA256 under a dealer-held symmetric key. Only key holders can
  produce and verify them; possession of the key stands in for the
  dealer's identity. This is MAC trust, not public verifiability.
- Neither binding is a public-key signature. The workspace has no
  in-process transcript signing facility (`confium-publish` shells out
  to GnuPG), so a future signing facility can be added behind
  `DealerSigner`.
- **Rotation** (`Ceremony::rotate`) re-splits the source key material
  — held only in memory and zeroized after the ceremony, success or
  failure — and chains the new transcript to the old digest via
  `rotated_from`.

## Example

```rust
use confium_ceremony::{Ceremony, DealerScheme};

let transcript =
    Ceremony::split(DealerScheme::Cmp20EcdsaP256, &[0x11u8; 32], 2, 3)
        .expect("dealer split");
Ceremony::verify(&transcript).expect("transcript verifies");

let attestation =
    Ceremony::attest_destruction(&transcript, None).expect("attest");
Ceremony::verify_attestation(&transcript, &attestation, None)
    .expect("attestation verifies");

let mut source = [0x11u8; 32];
let rotated =
    Ceremony::rotate(&transcript, &mut source, DealerScheme::Cmp20EcdsaP256, 3)
        .expect("rotate");
assert_eq!(
    rotated.rotated_from.as_deref(),
    Some(transcript.digest.as_str())
);
assert!(source.iter().all(|&b| b == 0));
```

## License

BSD-2-Clause
