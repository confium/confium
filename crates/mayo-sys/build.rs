//! Build script for `mayo-sys`.
//!
//! Compiles the vendored MAYO-C NIST Round 3 (on-ramp) reference
//! implementation (`upstream/`) in the upstream *dynamic parameters*
//! configuration (`MAYO_BUILD_TYPE=ref`, which implies
//! `-DENABLE_PARAMS_DYNAMIC`): one parameter-set-independent core
//! (`mayo_verify`, `MAYO_1`..`MAYO_5` parameter objects) serving all
//! four MAYO parameter sets from a single archive — exactly the
//! upstream-supported single-binary multi-variant layout. The
//! per-variant NIST API shims (`src/mayo_N/api.c`) are deliberately
//! not compiled: their `crypto_sign_verify` symbols would collide
//! across variants; the FFI calls the core `mayo_verify` directly.
//!
//! Compilation units, include paths, and defines mirror the upstream
//! CMake `ref` build at the vendored revision (extracted from its
//! `compile_commands.json`); keep this file in sync when
//! re-vendoring. The AES-NI / AES-NEON accelerated paths are not
//! enabled; the portable C AES implementation is used.

/// Symbols this crate's vendored tree shares with the vendored
/// SQIsign tree (`sqisign-sys`) — both derive their SHAKE/SHA3 and
/// AES support code from the same PQClean lineage, down to identical
/// object file names (`fips202.c`, `aes_c.c`,
/// `randombytes_ctrdrbg.c`) whose layouts have diverged upstream.
/// Linking both `-sys` crates into one binary would otherwise let the
/// linker pick one crate's object for the other, silently mixing
/// incompatible hash/DRBG state layouts (a real crash, observed).
///
/// Every compilation unit in this crate renames each of these
/// identifiers to `cfm_mayo_<name>` via `-D`, so the two archives
/// have disjoint symbol sets by construction. When re-vendoring,
/// recompute the intersection (`nm -gU` over both crates' archives)
/// and extend this list — see the crate README.
const SHARED_SYMBOLS: &[&str] = &[
    "AES256_CTR_DRBG_Update",
    "AES_128_CTR",
    "AES_256_ECB",
    "DRBG_ctx",
    "aes128_ctr",
    "aes128_ctr_keyexp",
    "aes128_ctx_release",
    "aes128_ecb",
    "aes128_ecb_keyexp",
    "aes192_ctr",
    "aes192_ctr_keyexp",
    "aes192_ctx_release",
    "aes192_ecb",
    "aes192_ecb_keyexp",
    "aes256_ctr",
    "aes256_ctr_keyexp",
    "aes256_ctx_release",
    "aes256_ecb",
    "aes256_ecb_keyexp",
    "sha3_256",
    "sha3_256_inc_absorb",
    "sha3_256_inc_ctx_clone",
    "sha3_256_inc_ctx_release",
    "sha3_256_inc_finalize",
    "sha3_256_inc_init",
    "sha3_384",
    "sha3_384_inc_absorb",
    "sha3_384_inc_ctx_clone",
    "sha3_384_inc_ctx_release",
    "sha3_384_inc_finalize",
    "sha3_384_inc_init",
    "sha3_512",
    "sha3_512_inc_absorb",
    "sha3_512_inc_ctx_clone",
    "sha3_512_inc_ctx_release",
    "sha3_512_inc_finalize",
    "sha3_512_inc_init",
    "shake128",
    "shake128_absorb",
    "shake128_ctx_clone",
    "shake128_ctx_release",
    "shake128_inc_absorb",
    "shake128_inc_ctx_clone",
    "shake128_inc_ctx_release",
    "shake128_inc_finalize",
    "shake128_inc_init",
    "shake128_inc_squeeze",
    "shake128_squeezeblocks",
    "shake256",
    "shake256_absorb",
    "shake256_ctx_clone",
    "shake256_ctx_release",
    "shake256_inc_absorb",
    "shake256_inc_ctx_clone",
    "shake256_inc_ctx_release",
    "shake256_inc_finalize",
    "shake256_inc_init",
    "shake256_inc_squeeze",
    "shake256_squeezeblocks",
];

fn main() {
    let manifest =
        std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let upstream = manifest.join("upstream");

    println!("cargo:rerun-if-changed=upstream/include");
    println!("cargo:rerun-if-changed=upstream/src");
    println!("cargo:rerun-if-changed=build.rs");

    let mut build = cc::Build::new();
    // Upstream builds C99 (GNU dialect under GCC/Clang).
    build.std("gnu99");
    // Vendored reference code: silence upstream compiler noise (the
    // verify-only build leaves some sign-path helpers unused).
    build.warnings(false);
    build.flag("-fvisibility=hidden");
    build.flag("-funroll-loops");
    // NDEBUG when compiling in optimized mode, mirroring the upstream
    // Release configuration (asserts compiled out).
    if std::env::var("OPT_LEVEL").as_deref() != Ok("0") {
        build.define("NDEBUG", None);
    }
    // Upstream ref build: dynamic parameter objects plus
    // `pqmayo_*`-style namespacing of the public API.
    build.define("ENABLE_PARAMS_DYNAMIC", None);
    build.define("MAYO_BUILD_TYPE_REF", None);
    // Namespace the symbols shared with `sqisign-sys` (see
    // `SHARED_SYMBOLS`).
    for symbol in SHARED_SYMBOLS {
        let renamed = format!("cfm_mayo_{symbol}");
        build.define(symbol, renamed.as_str());
    }

    for include in ["include", "src", "src/common", "src/generic"] {
        build.include(upstream.join(include));
    }

    for file in [
        "src/mayo.c",
        "src/params.c",
        "src/arithmetic.c",
        // Common support: SHAKE, AES-CTR PRF (sign path links it),
        // portable AES core, and the KAT DRBG `randombytes`.
        "src/common/aes_c.c",
        "src/common/aes128ctr.c",
        "src/common/fips202.c",
        "src/common/mem.c",
        "src/common/randombytes_ctrdrbg.c",
    ] {
        build.file(upstream.join(file));
    }

    build.compile("mayo");
}
