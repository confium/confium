# confium-store-tpm

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::store_tpm` (feature `store-tpm`); this crate's API is not a stable surface.

TPM 2.0 sealed storage backend for Confium, built on
[`tss-esapi`](https://docs.rs/tss-esapi) behind the `tpm` feature.

## Installation

```sh
cargo add confium-store-tpm
```

## Features

- Private keys are sealed under a TPM parent key (`TPM2_Create`) and
  stored as TPM-bound blobs; reads load and unseal them on the TPM
  (`TPM2_Load` / `TPM2_Unseal`).
- Public keys and their detached signatures are stored alongside them
  (public keys are not secret).
- `enumerate` lists one compartment's entries.

The `tpm` feature links the native TSS2 libraries (`tss2-esys`,
`tss2-mu`, `tss2-tctildr`). Without it (the default, and the only mode
available where TSS2 is absent), every storage operation returns
`NotImplemented`.

## Options

| key | meaning | default |
|-----|---------|---------|
| `tpm_device` | device path, or a TCTI string (`swtpm:host=...,port=...`) | auto-detect |
| `hierarchy` | `owner` / `platform` / `endorsement` | `owner` |
| `parent_handle` | persistent parent key handle (hex, e.g. `0x81000001`) | transient primary |
| `parent_password` | authorisation value for the parent key | empty |
| `seal_dir` | directory holding sealed blob files | `~/.local/share/confium/store-tpm/` |

## Testing against swtpm (Linux)

```sh
sudo apt-get install -y libtss2-dev swtpm pkg-config
mkdir -p /tmp/swtpm-state
swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm-state \
  --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
  --flags not-need-init,startup-clear --daemon
CFM_TPM_TEST=1 CFM_TPM_TCTI="swtpm:host=127.0.0.1,port=2321" \
  cargo test -p confium-store-tpm --features tpm -- --test-threads=1
```

The hardware tests are skipped unless `CFM_TPM_TEST` is set. See
[SECURITY.md](SECURITY.md) for the trust boundary.

## Documentation

Full API documentation: https://docs.rs/confium-store-tpm

## License

BSD-2-Clause
