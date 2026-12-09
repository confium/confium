# confium-cli

Command-line interface for the Confium threshold cryptography framework

## Installation

```sh
cargo add confium-cli
```

## Documentation

Full API documentation: https://docs.rs/confium-cli

## Dealer ceremonies

`confium ceremony` drives the auditable dealer ceremonies implemented
by `confium-ceremony` (issue #368):

```sh
# 1. Split the release key 2-of-3 and record the transcript.
confium ceremony split \
  --scheme CMP20-ECDSA-P256-Dealer \
  --key-file release-key.bin \
  --threshold 2 --parties 3 \
  --out transcript.json

# 2. Auditors re-derive the hash chain at any time (exit 0/1).
confium ceremony verify --transcript transcript.json
confium ceremony verify --transcript transcript.json --json

# 3. After destroying the key material, record the attestation.
confium ceremony attest --transcript transcript.json --out attestation.json

# 4. Later: rotate onto a higher threshold; the new transcript chains
#    to the old digest via rotated_from.
confium ceremony rotate \
  --transcript transcript.json \
  --key-file release-key.bin \
  --scheme CMP20-ECDSA-P256-Dealer \
  --threshold 3 --parties 3 \
  --out transcript-v2.json

# Supported schemes, security levels, key formats.
confium ceremony schemes
```

Transcripts contain no secret material — shares appear only as SHA-256
digests — so they are safe to archive and publish. Key files hold live
key material: keep them at mode 0600 and destroy them after the split;
`ceremony rotate` zeroizes its in-memory key buffer after the run, and
share files (when delivered) are written 0600.

### Key-file formats

`--key-file` must carry the scheme's source key material in the format
its dealer driver accepts (see `confium ceremony schemes`):

| Scheme | Key file format |
|---|---|
| `CMP20-ECDSA-P256-Dealer` | 32-byte P-256 scalar (raw bytes) |
| `CMP20-ECDSA-P384-Dealer` | 48-byte P-384 scalar (raw bytes) |
| `Shoup-RSA2048/-3072/-4096-Dealer` | PKCS#1 PEM (`BEGIN RSA PRIVATE KEY`) or the dealer session encoding `n_len[2] \| n \| e_len[2] \| e \| d_len[4] \| d` |
| `Threshold-ML-DSA-44/65/87-DEALER` | expanded FIPS 204 signing key (`rho \| K \| tr \| s1 \| s2 \| t0`, raw bytes) |

ML-DSA expanded keys can be produced from a seed with the `ml-dsa`
crate (`SigningKey::from_seed(...).expanded_key().to_expanded()`).

### Share delivery

`split --shares-dir` / `rotate --shares-dir` are **not functional
yet**: `confium-ceremony`'s `Ceremony::split` hashes each share blob
into the transcript (`share_digest`) and discards the blob, so the CLI
has no blobs to write. Supplying the flag fails with that explanation
instead of silently delivering nothing; share delivery lands when the
library exposes the blobs (tracked as the follow-up to issue #368).

## License

BSD-2-Clause
