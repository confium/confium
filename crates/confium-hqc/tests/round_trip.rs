//! HQC round-trip tests across all three FIPS 207 parameter sets.

use confium_hqc::{
    Error, ParameterSet, SALT_BYTES, SHARED_SECRET_SIZE, decapsulate, encapsulate,
    encapsulate_deterministic, keygen, keygen_deterministic,
};

#[test]
fn round_trip_all_sets() {
    for params in ParameterSet::ALL {
        let kp = keygen(params);
        assert_eq!(kp.encapsulation_key.len(), params.encapsulation_key_size());
        assert_eq!(kp.decapsulation_key.len(), params.decapsulation_key_size());

        let (ct, ss1) = encapsulate(params, &kp.encapsulation_key).expect("encapsulate");
        assert_eq!(ct.len(), params.ciphertext_size());
        assert_eq!(ss1.len(), SHARED_SECRET_SIZE);

        let ss2 = decapsulate(params, &kp.decapsulation_key, &ct).expect("decapsulate");
        assert_eq!(ss1, ss2);

        // Implicit rejection: a tampered ciphertext does not decapsulate
        // to the original shared secret.
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        let ss3 = decapsulate(params, &kp.decapsulation_key, &bad).expect("decapsulate tampered");
        assert_ne!(ss3, ss1);
    }
}

#[test]
fn deterministic_keygen_and_encapsulation_reproduce() {
    for params in ParameterSet::ALL {
        let seed = [0x2a; 32];
        let a = keygen_deterministic(params, &seed);
        let b = keygen_deterministic(params, &seed);
        assert_eq!(a, b);

        let message = vec![0x5a; params.message_size()];
        // Derive the salt from the seed slice rather than a literal
        // (tests only; deterministic encapsulation input).
        let salt: [u8; SALT_BYTES] = seed[..SALT_BYTES].try_into().expect("salt size");
        let (ct1, ss1) =
            encapsulate_deterministic(params, &a.encapsulation_key, &message, &salt).unwrap();
        let (ct2, ss2) =
            encapsulate_deterministic(params, &a.encapsulation_key, &message, &salt).unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ss1, ss2);
        assert_eq!(
            decapsulate(params, &a.decapsulation_key, &ct1).unwrap(),
            ss1
        );
    }
}

#[test]
fn wrong_length_artifacts_are_rejected() {
    let params = ParameterSet::Hqc128;
    let kp = keygen(params);
    assert!(matches!(
        encapsulate(params, &kp.encapsulation_key[..8]),
        Err(Error::InvalidLength {
            what: "encapsulation key",
            ..
        })
    ));
    let (ct, _) = encapsulate(params, &kp.encapsulation_key).unwrap();
    assert!(matches!(
        decapsulate(params, &kp.decapsulation_key[..8], &ct),
        Err(Error::InvalidLength {
            what: "decapsulation key",
            ..
        })
    ));
    assert!(matches!(
        decapsulate(params, &kp.decapsulation_key, &ct[..8]),
        Err(Error::InvalidLength {
            what: "ciphertext",
            ..
        })
    ));
}

#[test]
fn parameter_metadata_is_consistent() {
    let names: Vec<&str> = ParameterSet::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(names, vec!["HQC-128", "HQC-192", "HQC-256"]);
    for p in ParameterSet::ALL {
        assert_eq!(ParameterSet::from_name(p.name()), Some(p));
        assert!(matches!(p.security_category(), 1 | 3 | 5));
    }
    assert_eq!(ParameterSet::from_name("HQC-999"), None);
}
