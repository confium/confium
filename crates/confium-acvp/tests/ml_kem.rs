//! ACVP ML-KEM vectors (FIPS 203): keyGen from the (d, z) seed, and
//! encapDecap (deterministic encapsulation with the ACVP randomness m,
//! plus decapsulation), driving the same `ml-kem` crate confium's
//! threshold schemes use. Provenance: tests/fixtures/manifest.json and
//! extract-fixtures.py.

use ml_kem::{
    B32, Decapsulate as _, DecapsulationKey, EncapsulationKey, KeyExport as _, MlKem512, MlKem768,
    MlKem1024, Seed,
};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture present"))
        .expect("fixture json")
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().expect("hex field")).expect("fixture hex")
}

fn groups(file: &str) -> Vec<Value> {
    load(file)["groups"].as_array().expect("groups").clone()
}

#[test]
#[allow(deprecated)] // ACVP's `dk` field is the expanded form; to_expanded_bytes is the crate's
// only path to it (the crate deprecates the whole trait, not this use).
fn key_gen_all_sets() {
    let mut checked = 0usize;
    for group in groups("ml-kem-keyGen") {
        let set = group["parameterSet"].as_str().expect("set").to_owned();
        for case in group["tests"].as_array().expect("tests") {
            // ACVP prompt order is (z, d); the FIPS 203 seed is d || z.
            let z = hx(&case["prompt"], "z");
            let d = hx(&case["prompt"], "d");
            let mut seed_vec = d.clone();
            seed_vec.extend_from_slice(&z);
            let seed: Seed = seed_vec.as_slice().try_into().expect("seed len");
            match set.as_str() {
                "ML-KEM-512" => {
                    let dk = DecapsulationKey::<MlKem512>::from_seed(seed);
                    let ek = dk.encapsulation_key();
                    let ek_arr: [u8; 800] = ek.to_bytes().into();
                    #[allow(deprecated)]
                    let exp_dk = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&dk);
                    assert_eq!(ek_arr.to_vec(), hx(&case["expected"], "ek"), "{set} ek");
                    assert_eq!(exp_dk.as_slice(), hx(&case["expected"], "dk"), "{set} dk");
                }
                "ML-KEM-768" => {
                    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
                    let ek = dk.encapsulation_key();
                    let ek_arr: [u8; 1184] = ek.to_bytes().into();
                    #[allow(deprecated)]
                    let exp_dk = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&dk);
                    assert_eq!(ek_arr.to_vec(), hx(&case["expected"], "ek"), "{set} ek");
                    assert_eq!(exp_dk.as_slice(), hx(&case["expected"], "dk"), "{set} dk");
                }
                "ML-KEM-1024" => {
                    let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
                    let ek = dk.encapsulation_key();
                    let ek_arr: [u8; 1568] = ek.to_bytes().into();
                    #[allow(deprecated)]
                    let exp_dk = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&dk);
                    assert_eq!(ek_arr.to_vec(), hx(&case["expected"], "ek"), "{set} ek");
                    assert_eq!(exp_dk.as_slice(), hx(&case["expected"], "dk"), "{set} dk");
                }
                other => panic!("unknown set {other}"),
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 6, "keyGen case count");
}

#[test]
fn encap_decap_all_sets() {
    let mut executed = 0usize;
    for group in groups("ml-kem-encapDecap") {
        let set = group["parameterSet"].as_str().expect("set").to_owned();
        let function = group["function"].as_str().expect("function").to_owned();
        for case in group["tests"].as_array().expect("tests") {
            match (set.as_str(), function.as_str()) {
                ("ML-KEM-512", "encapsulation") => {
                    let ek_arr: [u8; 800] = hx(&case["prompt"], "ek").try_into().expect("ek len");
                    let ek = EncapsulationKey::<MlKem512>::new(&ek_arr.into()).expect("ek valid");
                    let m: B32 = hx(&case["prompt"], "m").try_into().expect("m len");
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.as_slice(), hx(&case["expected"], "c"), "512 ct");
                    assert_eq!(k.as_slice(), hx(&case["expected"], "k"), "512 k");
                }
                ("ML-KEM-768", "encapsulation") => {
                    let ek_arr: [u8; 1184] = hx(&case["prompt"], "ek").try_into().expect("ek len");
                    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr.into()).expect("ek valid");
                    let m: B32 = hx(&case["prompt"], "m").try_into().expect("m len");
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.as_slice(), hx(&case["expected"], "c"), "768 ct");
                    assert_eq!(k.as_slice(), hx(&case["expected"], "k"), "768 k");
                }
                ("ML-KEM-1024", "encapsulation") => {
                    let ek_arr: [u8; 1568] = hx(&case["prompt"], "ek").try_into().expect("ek len");
                    let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr.into()).expect("ek valid");
                    let m: B32 = hx(&case["prompt"], "m").try_into().expect("m len");
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.as_slice(), hx(&case["expected"], "c"), "1024 ct");
                    assert_eq!(k.as_slice(), hx(&case["expected"], "k"), "1024 k");
                }
                ("ML-KEM-512", "decapsulation") => {
                    let exp: ml_kem::ExpandedDecapsulationKey<MlKem512> = hx(&case["prompt"], "dk")
                        .as_slice()
                        .try_into()
                        .expect("dk len");
                    #[allow(deprecated)]
                    let dk = DecapsulationKey::<MlKem512>::from_expanded(&exp).expect("dk valid");
                    let ct: ml_kem::Ciphertext<MlKem512> = hx(&case["prompt"], "c")
                        .as_slice()
                        .try_into()
                        .expect("ct len");
                    assert_eq!(
                        dk.decapsulate(&ct).as_slice(),
                        hx(&case["expected"], "k"),
                        "512 k"
                    );
                }
                ("ML-KEM-768", "decapsulation") => {
                    let exp: ml_kem::ExpandedDecapsulationKey<MlKem768> = hx(&case["prompt"], "dk")
                        .as_slice()
                        .try_into()
                        .expect("dk len");
                    #[allow(deprecated)]
                    let dk = DecapsulationKey::<MlKem768>::from_expanded(&exp).expect("dk valid");
                    let ct: ml_kem::Ciphertext<MlKem768> = hx(&case["prompt"], "c")
                        .as_slice()
                        .try_into()
                        .expect("ct len");
                    assert_eq!(
                        dk.decapsulate(&ct).as_slice(),
                        hx(&case["expected"], "k"),
                        "768 k"
                    );
                }
                ("ML-KEM-1024", "decapsulation") => {
                    let exp: ml_kem::ExpandedDecapsulationKey<MlKem1024> =
                        hx(&case["prompt"], "dk")
                            .as_slice()
                            .try_into()
                            .expect("dk len");
                    #[allow(deprecated)]
                    let dk = DecapsulationKey::<MlKem1024>::from_expanded(&exp).expect("dk valid");
                    let ct: ml_kem::Ciphertext<MlKem1024> = hx(&case["prompt"], "c")
                        .as_slice()
                        .try_into()
                        .expect("ct len");
                    assert_eq!(
                        dk.decapsulate(&ct).as_slice(),
                        hx(&case["expected"], "k"),
                        "1024 k"
                    );
                }
                other => panic!("unknown group {other:?}"),
            }
            executed += 1;
        }
    }
    assert!(executed >= 12, "encapDecap case count: {executed}");
}
