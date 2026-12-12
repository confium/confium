//! ACVP SLH-DSA vectors (FIPS 205): keyGen, sigGen, and sigVer across
//! all twelve parameter sets extracted into `tests/fixtures/`. sigGen
//! covers every pure group the ACVP sample defines — external
//! (context) and internal interfaces, deterministic and randomized
//! (`additionalRandomness` drives `opt_rand`) — and every executed
//! case must match its vector.

use serde_json::Value;
use slh_dsa::{
    Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f, Shake128s,
    Shake192f, Shake192s, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey,
};

fn load(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture present"))
        .expect("fixture json")
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().expect("hex field")).expect("fixture hex")
}

fn hx_opt(v: &Value, key: &str) -> Option<Vec<u8>> {
    v.get(key)
        .and_then(Value::as_str)
        .map(|s| hex::decode(s).expect("fixture hex"))
}

fn groups(file: &str) -> Vec<Value> {
    load(file)["groups"].as_array().expect("groups").clone()
}

macro_rules! for_set {
    ($set:expr => $body:expr) => {
        match $set {
            "SLH-DSA-SHA2-128s" => {
                type P = Sha2_128s;
                $body
            }
            "SLH-DSA-SHA2-128f" => {
                type P = Sha2_128f;
                $body
            }
            "SLH-DSA-SHA2-192s" => {
                type P = Sha2_192s;
                $body
            }
            "SLH-DSA-SHA2-192f" => {
                type P = Sha2_192f;
                $body
            }
            "SLH-DSA-SHA2-256s" => {
                type P = Sha2_256s;
                $body
            }
            "SLH-DSA-SHA2-256f" => {
                type P = Sha2_256f;
                $body
            }
            "SLH-DSA-SHAKE-128s" => {
                type P = Shake128s;
                $body
            }
            "SLH-DSA-SHAKE-128f" => {
                type P = Shake128f;
                $body
            }
            "SLH-DSA-SHAKE-192s" => {
                type P = Shake192s;
                $body
            }
            "SLH-DSA-SHAKE-192f" => {
                type P = Shake192f;
                $body
            }
            "SLH-DSA-SHAKE-256s" => {
                type P = Shake256s;
                $body
            }
            "SLH-DSA-SHAKE-256f" => {
                type P = Shake256f;
                $body
            }
            other => panic!("unknown parameter set {other}"),
        }
    };
}

#[test]
fn key_gen_matches_expected_sk_and_pk_for_all_twelve_sets() {
    let mut checked = 0usize;
    for group in groups("slh-dsa-keyGen") {
        let set = group["parameterSet"].as_str().expect("set");
        for case in group["tests"].as_array().expect("tests") {
            let sk_seed = hx(&case["prompt"], "skSeed");
            let sk_prf = hx(&case["prompt"], "skPrf");
            let pk_seed = hx(&case["prompt"], "pkSeed");
            for_set!(set => {
                let sk = SigningKey::<P>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
                let sk_bytes = sk.to_vec();
                assert_eq!(sk_bytes, hx(&case["expected"], "sk"), "{set} sk");
                // The ACVP pk (PK.seed || PK.root) is the trailing 2n
                // bytes of the serialized private key.
                let n = sk_bytes.len() / 4;
                assert_eq!(&sk_bytes[2 * n..], &hx(&case["expected"], "pk")[..], "{set} pk");
            });
            checked += 1;
        }
    }
    assert_eq!(checked, 24, "keyGen case count (2 per set, twelve sets)");
}

fn run_sig_gen_for_set(target_set: &str) {
    let mut executed = 0usize;
    for group in groups("slh-dsa-sigGen") {
        let set = group["parameterSet"].as_str().expect("set");
        if set != target_set {
            continue;
        }
        let iface = group["signatureInterface"]
            .as_str()
            .expect("interface")
            .to_owned();
        for case in group["tests"].as_array().expect("tests") {
            let sk_bytes = hx(&case["prompt"], "sk");
            let msg = hx(&case["prompt"], "message");
            let ctx = hx_opt(&case["prompt"], "context").unwrap_or_default();
            let opt_rand = hx_opt(&case["prompt"], "additionalRandomness");
            let sig_bytes = for_set!(set => {
                let sk = SigningKey::<P>::try_from(sk_bytes.as_slice()).expect("sk decode");
                let sig = if iface == "external" {
                    sk.try_sign_with_context(&msg, &ctx, opt_rand.as_deref())
                        .expect("external sign")
                } else {
                    sk.slh_sign_internal(&[&msg], opt_rand.as_deref())
                };
                sig.to_vec()
            });
            assert_eq!(
                sig_bytes,
                hx(&case["expected"], "signature"),
                "{set}/{iface} sigGen tcId {}",
                case["prompt"]["tcId"]
            );
            executed += 1;
        }
    }
    assert_eq!(executed, 4, "{target_set} pure sigGen group count");
}

macro_rules! sig_gen_test {
    ($fn_name:ident, $set:literal) => {
        #[test]
        fn $fn_name() {
            run_sig_gen_for_set($set);
        }
    };
}

sig_gen_test!(sig_gen_sha2_128s, "SLH-DSA-SHA2-128s");
sig_gen_test!(sig_gen_sha2_128f, "SLH-DSA-SHA2-128f");
sig_gen_test!(sig_gen_sha2_192s, "SLH-DSA-SHA2-192s");
sig_gen_test!(sig_gen_sha2_192f, "SLH-DSA-SHA2-192f");
sig_gen_test!(sig_gen_sha2_256s, "SLH-DSA-SHA2-256s");
sig_gen_test!(sig_gen_sha2_256f, "SLH-DSA-SHA2-256f");
sig_gen_test!(sig_gen_shake_128s, "SLH-DSA-SHAKE-128s");
sig_gen_test!(sig_gen_shake_128f, "SLH-DSA-SHAKE-128f");
sig_gen_test!(sig_gen_shake_192s, "SLH-DSA-SHAKE-192s");
sig_gen_test!(sig_gen_shake_192f, "SLH-DSA-SHAKE-192f");
sig_gen_test!(sig_gen_shake_256s, "SLH-DSA-SHAKE-256s");
sig_gen_test!(sig_gen_shake_256f, "SLH-DSA-SHAKE-256f");

#[test]
fn sig_gen_fixture_covers_all_48_pure_groups() {
    let total: usize = groups("slh-dsa-sigGen")
        .iter()
        .map(|g| g["tests"].as_array().expect("tests").len())
        .sum();
    assert_eq!(total, 48, "sigGen case count across all twelve sets");
}

#[test]
fn sig_ver_all_cases_all_sets() {
    let mut executed = 0usize;
    for group in groups("slh-dsa-sigVer") {
        let set = group["parameterSet"].as_str().expect("set").to_owned();
        let iface = group["signatureInterface"]
            .as_str()
            .expect("interface")
            .to_owned();
        for case in group["tests"].as_array().expect("tests") {
            let expect_pass = case["expected"]["testPassed"]
                .as_bool()
                .expect("testPassed");
            let pk = hx(&case["prompt"], "pk");
            let msg = hx(&case["prompt"], "message");
            let ctx = hx_opt(&case["prompt"], "context").unwrap_or_default();
            let sig_bytes = hx(&case["prompt"], "signature");
            // Failure cases may carry truncated or malformed encodings;
            // an undecodable input is simply not a valid signature
            // (verdict false).
            let verdict = for_set!(set.as_str() => {
                (|| -> Option<bool> {
                    let vk = VerifyingKey::<P>::try_from(pk.as_slice()).ok()?;
                    let sig = Signature::<P>::try_from(sig_bytes.as_slice()).ok()?;
                    let ok = if iface == "external" {
                        vk.try_verify_with_context(&msg, &ctx, &sig).is_ok()
                    } else {
                        vk.slh_verify_internal(&[&msg], &sig).is_ok()
                    };
                    Some(ok)
                })()
                .unwrap_or(false)
            });
            assert_eq!(
                verdict, expect_pass,
                "{set}/{iface} sigVer tcId {}",
                case["prompt"]["tcId"]
            );
            executed += 1;
        }
    }
    assert_eq!(executed, 48, "sigVer case count (pass + fail per group)");
}
