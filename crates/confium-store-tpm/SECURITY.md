# Security notes — `confium-store-tpm`

## Trust boundary

With the `tpm` feature enabled, the backend seals private keys under a
TPM 2.0 parent key and stores the resulting opaque blobs in the
configured `seal_dir` directory:

- **Privacy and integrity of private keys come from the TPM.** The
  directory contains sealed ciphertext only. A sealed blob is bound to
  the TPM and parent key that created it; loading it under another TPM,
  another parent key, or after tampering fails inside the TPM
  (`TPM2_Load` / `TPM2_Unseal` reject it).
- **Public keys and signatures are stored unsealed** in the `public`
  compartment. They are public material by design; the detached
  signature is stored verbatim.
- **Parent key selection.** If `parent_handle` is set, the policy is
  that persistent parent key (and its `parent_password`, if any). If
  absent, a fresh transient RSA-2048 primary storage key is created
  under the configured hierarchy. A hierarchy primary is deterministic
  for the hierarchy's seed, so blobs remain readable across reopenings
  on the same TPM until the hierarchy is cleared or re-seeded
  (`TPM2_Clear`), but they are not portable to another TPM. Production
  deployments should provision a persistent parent handle.
- **Unsealed private keys are returned to the caller** as the same
  opaque `Box<Vec<u8>>` handle used by the filesystem backend, and are
  materialized in process memory while in use. Release and zeroize them
  per the `confium-store` contract.
- **No TPM signing path is provided.** The backend seals and unseals
  key bytes; it does not perform `TPM2_Sign` on resident keys.

## Platform and environment requirements

- The `tpm` feature requires the native TSS2 libraries (on Linux:
  `tpm2-tss` / `libtss2-dev`) and a reachable TPM device or TCTI
  endpoint. Builds without the feature do not link TSS2 and return
  `NotImplemented` for every operation.
- `tpm_device` may be a device path or a TCTI string (`swtpm:...`,
  `mssim:...`, `device:...`, `tabrmd...`). With none configured, the
  backend honours `TPM2TOOLS_TCTI`, `TCTI`, or `TEST_TCTI`, then
  `/dev/tpm0`.
- The software-TPM (`swtpm`) integration tests are skipped unless
  `CFM_TPM_TEST=1` is set; CI runs them on Linux.
- Filesystem writes are atomic per file (temp file + rename) but there
  is no cross-process locking: concurrent writers to the same key
  follow last-writer-wins. `seal_dir` permissions follow the process
  umask; restrict it to the owner.
- Sealed data size is bounded by the TPM's `TPM2B_SENSITIVE_DATA`
  limit; larger inputs fail at seal time rather than being truncated.
