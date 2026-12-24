//! Build script for `sdith-sys`.
//!
//! Compiles the vendored SDitH NIST Round 3 (on-ramp) reference C
//! implementation (`upstream/`, Apache-2.0) in its portable
//! reference-only configuration: every parameter set shares one core,
//! verification dispatches on the exported `signature_parameters`
//! object, and `ONLY_REF_IMPLEMENTATION` selects the readable C
//! implementations instead of the x86 AVX2 paths.
//!
//! Compilation units and include paths mirror the upstream CMake
//! `USE_REFERENCE_CODE_ONLY=ON` build at the vendored revision; keep
//! this file in sync when re-vendoring.

fn main() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let upstream = manifest.join("upstream");

    println!("cargo:rerun-if-changed=upstream/src");
    println!("cargo:rerun-if-changed=upstream/lib/sha3");
    println!("cargo:rerun-if-changed=upstream/lib/aes");

    let mut build = cc::Build::new();
    build.warnings(false);
    build.define("ONLY_REF_IMPLEMENTATION", None);
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        build.define("NDEBUG", None);
    }

    for include in ["src", "lib/sha3", "lib/sha3/opt64", "lib/aes"] {
        build.include(upstream.join(include));
    }

    for file in [
        "src/commons.c",
        "src/sdith_prng.c",
        "src/gf256.c",
        "src/gf192.c",
        "src/matrix_vector_products_f2.c",
        "src/matrix_transpose_f2.c",
        "src/ggm.c",
        "src/vole_expansion.c",
        "src/piop_circuit.c",
        "src/gf128.c",
        "src/rsd.c",
        "src/ct_utils.c",
        "src/sdith_signature.c",
        "src/sdith_signature_parameters.c",
        "src/vole_to_piop.c",
        "src/vole_parameters.c",
        "lib/sha3/KeccakHash.c",
        "lib/sha3/KeccakSponge.c",
        "lib/sha3/KeccakSpongetimes4.c",
        "lib/sha3/KeccakHashtimes4.c",
        "lib/sha3/opt64/KeccakP-1600-opt64.c",
        "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
        "lib/aes/rijndael256.c",
        "lib/aes/aes_ansi_littleendian_ref.c",
        "lib/aes/aes128_ctrle_special_ref.c",
        "lib/aes/rijndael256_ctrle_special_ref.c",
    ] {
        build.file(upstream.join(file));
    }

    build.compile("sdith");
}
