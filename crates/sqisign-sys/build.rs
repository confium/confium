//! Build script for `sqisign-sys`.
//!
//! Compiles the vendored SQIsign NIST Round 3 reference implementation
//! (`upstream/`) into static libraries carrying all three parameter
//! sets. Two conventions make multi-variant linking safe:
//!
//! 1. Per-variant sources are compiled once per parameter set with
//!    `-DSQISIGN_VARIANT=<v> -DSQISIGN_BUILD_TYPE_REF`, which
//!    namespaces every exported symbol as
//!    `sqisign_<variant>_ref_<name>` (see
//!    `upstream/include/sqisign_namespace.h`) — no cross-variant
//!    symbol collisions.
//! 2. The parameter-independent "generic" sources
//!    (`src/common/generic`, `src/common/ref`) are compiled exactly
//!    once *without* `SQISIGN_VARIANT`, so their `gen_`-namespaced
//!    symbols exist once and are shared by all variants.
//!
//! The compilation units, include paths, and defines mirror the
//! upstream CMake `ref` build (`SQISIGN_BUILD_TYPE=ref`) with sign
//! disabled: `ENABLE_SIGN` is *not* defined, so the keygen/signature
//! objects are gated out and the build is verify-only by
//! construction. The layout was extracted from the upstream
//! `compile_commands.json` at the vendored revision; keep this file
//! in sync when re-vendoring.
//!
//! Each distinct include-set is compiled into its own archive because
//! `cc` applies include paths to every unit in a `Build`; the archives
//! are linked together into the same Rust binary.

use std::path::PathBuf;

/// The three SQIsign parameter sets shipped in the NIST Round 3
/// (on-ramp) submission, as `-DSQISIGN_VARIANT` values.
const VARIANTS: &[&str] = &["p324_3", "p500_27", "p664_17"];

/// Symbols this crate's vendored tree shares with the vendored
/// MAYO-C tree (`mayo-sys`) — both derive their SHAKE/SHA3 and AES
/// support code from the same PQClean lineage, down to identical
/// object file names (`fips202.c`, `aes_c.c`,
/// `randombytes_ctrdrbg.c`) whose layouts have diverged upstream.
/// Linking both `-sys` crates into one binary would otherwise let the
/// linker pick one crate's object for the other, silently mixing
/// incompatible hash/DRBG state layouts (a real crash, observed).
///
/// Every compilation unit in this crate renames each of these
/// identifiers to `cfm_sqisign_<name>` via `-D`, so the two archives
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

const SYMBOL_PREFIX: &str = "cfm_sqisign_";

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let upstream = manifest.join("upstream");

    // Re-run when the vendored C tree changes.
    println!("cargo:rerun-if-changed=upstream/include");
    println!("cargo:rerun-if-changed=upstream/src");
    println!("cargo:rerun-if-changed=build.rs");

    // Generic, parameter-independent objects: compiled once, shared
    // by every parameter set (symbols namespaced `gen_*`).
    let mut build = cc_build(None);
    for include in [
        "include",
        "src/common/generic/include",
        "src/common/ref/include",
    ] {
        build.include(upstream.join(include));
    }
    for file in [
        "src/common/generic/fips202.c",
        "src/common/generic/mem.c",
        "src/common/generic/prng.c",
        "src/common/generic/randombytes_system.c",
        "src/common/generic/tools.c",
        "src/common/ref/aes_c.c",
        "src/common/ref/randombytes_ctrdrbg.c",
    ] {
        build.file(upstream.join(file));
    }
    build.compile("sqisign_gen");

    // Per-parameter-set objects. Each group lists the sources and the
    // include paths CMake uses for them at the vendored revision;
    // `{v}` is substituted with the parameter-set name.
    let groups: &[(&[&str], &[&str])] = &[
        (
            &[
                "src/ec/ref/lvlx/basis.c",
                "src/ec/ref/lvlx/biextension.c",
                "src/ec/ref/lvlx/ec.c",
                "src/ec/ref/lvlx/isog.c",
                "src/ec/ref/lvlx/normalize.c",
            ],
            &[
                "include",
                "src/common/generic/include",
                "src/ec/ref/include",
                "src/gf/ref/include",
                "src/gf/ref/{v}/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
            ],
        ),
        (
            &[
                "src/gf/ref/lvlx/fp.c",
                "src/gf/ref/lvlx/fp2.c",
                "src/gf/ref/{v}/fp_{v}.c",
            ],
            &[
                "include",
                "src/common/generic/include",
                "src/gf/ref/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
            ],
        ),
        (
            &[
                "src/hd/ref/lvlx/gluing.c",
                "src/hd/ref/lvlx/hd.c",
                "src/hd/ref/lvlx/splitting.c",
                "src/hd/ref/lvlx/theta_isogenies.c",
                "src/hd/ref/lvlx/theta_structure.c",
            ],
            &[
                "include",
                "src/common/generic/include",
                "src/ec/ref/include",
                "src/gf/ref/include",
                "src/gf/ref/{v}/include",
                "src/hd/ref/include",
                "src/precomp/ref/{v}/include",
            ],
        ),
        (
            &["src/mp/ref/lvlx/modqx.c", "src/mp/ref/lvlx/mp.c"],
            &[
                "include",
                "src/common/generic/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
            ],
        ),
        (
            &[
                "src/precomp/ref/{v}/e0_basis.c",
                "src/precomp/ref/{v}/ec_params.c",
            ],
            &[
                "include",
                "src/common/generic/include",
                "src/ec/ref/include",
                "src/ec/ref/{v}/include",
                "src/gf/ref/include",
                "src/gf/ref/{v}/include",
                "src/hd/ref/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
                // Not compiled (sign gated), but headers from it are
                // included by the precomputation tables.
                "src/quaternion/ref/include",
            ],
        ),
        (
            &["src/sqisign.c"],
            &[
                "include",
                "src/common/generic",
                "src/common/generic/include",
                "src/ec/ref/include",
                "src/gf/ref/include",
                "src/gf/ref/{v}/include",
                "src/hd/ref/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
                "src/verification/ref/include",
            ],
        ),
        (
            &[
                "src/verification/ref/lvlx/common.c",
                "src/verification/ref/lvlx/encode_public.c",
                "src/verification/ref/lvlx/verify.c",
            ],
            &[
                "include",
                "src/common/generic/include",
                "src/ec/ref/include",
                "src/gf/ref/include",
                "src/gf/ref/{v}/include",
                "src/hd/ref/include",
                "src/mp/ref/include",
                "src/precomp/ref/{v}/include",
                "src/verification/ref/include",
            ],
        ),
    ];

    for variant in VARIANTS {
        let mut build = cc_build(Some(variant));
        for (files, includes) in groups {
            for file in *files {
                let file = file.replace("{v}", variant);
                for include in *includes {
                    build.include(upstream.join(include.replace("{v}", variant)));
                }
                build.file(upstream.join(file));
            }
        }
        build.compile(&format!("sqisign_{variant}"));
    }
}

/// Returns a `cc::Build` carrying the shared configuration of the
/// upstream CMake `ref` build: C11, strict aliasing disabled, hidden
/// visibility, release-assert semantics matching the upstream Release
/// configuration, and the platform/architecture defines the upstream
/// `target.cmake` derives from `CMAKE_SYSTEM_PROCESSOR`.
fn cc_build(variant: Option<&str>) -> cc::Build {
    let mut build = cc::Build::new();
    build.std("c11");
    // Vendored reference code: silence upstream compiler noise (the
    // verify-only build leaves some sign-path helpers unused).
    build.warnings(false);
    build.flag("-fno-strict-aliasing");
    build.flag("-fvisibility=hidden");
    build.flag("-funroll-loops");
    // NDEBUG when compiling in optimized mode, mirroring the upstream
    // Release configuration (asserts compiled out).
    if std::env::var("OPT_LEVEL").as_deref() != Ok("0") {
        build.define("NDEBUG", None);
    }

    // Upstream target.cmake architecture defines.
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH");
    match arch.as_str() {
        "x86_64" => {
            build.define("TARGET_AMD64", None);
        }
        "aarch64" => {
            build.define("TARGET_ARM64", None);
        }
        "arm" => {
            build.define("TARGET_ARM", None);
        }
        "x86" => {
            build.define("TARGET_X86", None);
        }
        "s390x" => {
            build.define("TARGET_S390X", None);
            build.define("TARGET_BIG_ENDIAN", None);
        }
        _ => {
            build.define("TARGET_OTHER", None);
        }
    }

    // Upstream selects the GF radix (32- or 64-bit limbs) from the
    // architecture, falling back to 32-bit when the target lacks
    // 128-bit arithmetic. 64-bit GCC/Clang targets provide
    // `__uint128_t`; MSVC does not. Use the *target* pointer width
    // (`CARGO_CFG_*`), not the build host's.
    let pointer_width =
        std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").expect("CARGO_CFG_TARGET_POINTER_WIDTH");
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if pointer_width == "64" && target_env != "msvc" {
        build.define("RADIX_64", None);
        build.define("HAVE_UINT128", None);
    } else {
        build.define("RADIX_32", None);
    }

    // Upstream sets this unconditionally for the ref build.
    build.define("SQISIGN_TEST_REPS", "10");
    // Verify-only: SQISIGN_BUILD_TYPE_REF selects the reference
    // implementation; SQISIGN_GF_IMPL_REF selects the reference
    // finite-field arithmetic. `ENABLE_SIGN` is deliberately NOT
    // defined, which gates the keygen/signature objects out upstream.
    build.define("SQISIGN_BUILD_TYPE_REF", None);
    build.define("SQISIGN_GF_IMPL_REF", None);
    if let Some(variant) = variant {
        build.define("SQISIGN_VARIANT", variant);
    }
    // Namespace the symbols shared with `mayo-sys` (see
    // `SHARED_SYMBOLS`).
    for symbol in SHARED_SYMBOLS {
        let renamed = format!("{SYMBOL_PREFIX}{symbol}");
        build.define(symbol, renamed.as_str());
    }
    build
}
