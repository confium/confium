//! Independent verification of the combiner: the hybrid shared secret
//! must equal `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`
//! computed from the component primitives *outside* this crate's
//! group/combiner/instance code — the `ml-kem` crate directly for the
//! PQ side, and the plain curve libraries (`x25519-dalek`, the curve
//! crates' own arithmetic) for the traditional side.

use confium_hybrid_kem::{MlKem768P256, MlKem768X25519, MlKem1024P384, MlKem1024P521};
use sha3::{Digest, Sha3_256};

/// The reference combiner, built in this test file.
fn reference_combiner(
    ss_pq: &[u8],
    ss_t: &[u8],
    ct_t: &[u8],
    ek_t: &[u8],
    label: &[u8],
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(ss_pq);
    input.extend_from_slice(ss_t);
    input.extend_from_slice(ct_t);
    input.extend_from_slice(ek_t);
    input.extend_from_slice(label);
    Sha3_256::digest(&input).to_vec()
}

/// The ephemeral scalar seed for the tests: the draft vectors use
/// `0x64`-repeated randomness; any bytes are valid `EncapsDerand`
/// input, and `0x64`-repeated chunks are canonical on every curve.
const EPHEMERAL_SEED: u8 = 0x64;

#[cfg(feature = "x25519")]
#[test]
fn x25519_combiner_matches_the_independent_implementation() {
    use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

    let seed = [0x5au8; 32];
    let (dk, ek) = MlKem768X25519::derive_key_pair(&seed).expect("keygen");
    let randomness = [EPHEMERAL_SEED; MlKem768X25519::NRANDOM_SIZE];

    // Component split of the hybrid encapsulation key.
    let ek_pq = &ek[..1184];
    let ek_t = &ek[1184..];
    assert_eq!(ek_t.len(), 32);

    // PQ side: EncapsDerand via the ml-kem crate directly.
    let (ss_pq, ct_pq) = ml_kem_derand_768(ek_pq, &randomness[..32]);
    // Traditional side: X25519 with the ephemeral seed (clamped by the
    // library, exactly as the draft's Exp defines for Curve25519).
    let sk_e: [u8; 32] = randomness[32..].try_into().expect("32");
    let ct_t = x25519(sk_e, X25519_BASEPOINT_BYTES);
    let ss_t = x25519(sk_e, ek_t.try_into().expect("32"));

    // The hybrid output.
    let (ss, ct) =
        MlKem768X25519::encapsulate_derand(&ek, &randomness).expect("encapsulate_derand");
    assert_eq!(ct[..1088].to_vec(), ct_pq);
    assert_eq!(&ct[1088..], &ct_t);
    assert_eq!(
        ss,
        reference_combiner(&ss_pq, &ss_t, &ct_t, ek_t, MlKem768X25519::LABEL)
    );

    // Decapsulation re-derives the same components from the seed.
    let back = MlKem768X25519::decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(back, ss);
}

#[cfg(feature = "p256")]
#[test]
fn p256_combiner_matches_the_independent_implementation() {
    use elliptic_curve::point::AffineCoordinates as _;
    use elliptic_curve::sec1::{FromSec1Point as _, ToSec1Point as _};
    use p256::elliptic_curve::{Group as _, PrimeField as _};
    use p256::{AffinePoint, ProjectivePoint, Scalar};

    let seed = [0xa5u8; 32];
    let (dk, ek) = MlKem768P256::derive_key_pair(&seed).expect("keygen");
    let randomness = [EPHEMERAL_SEED; MlKem768P256::NRANDOM_SIZE];

    let ek_pq = &ek[..1184];
    let ek_t = &ek[1184..];
    assert_eq!(ek_t.len(), 65);
    assert_eq!(ek_t[0], 0x04, "uncompressed SEC1");

    let (ss_pq, ct_pq) = ml_kem_derand_768(ek_pq, &randomness[..32]);

    // The draft RandomScalar: the first canonical Nscalar-byte chunk
    // of the seed.
    let sk_e =
        Scalar::from_repr(p256::FieldBytes::try_from(&randomness[32..64]).expect("32 bytes"))
            .unwrap();
    // ct_T = [sk_E]·g, uncompressed SEC1.
    let ct_t_point: AffinePoint = (ProjectivePoint::generator() * sk_e).into();
    let ct_t = ct_t_point.to_sec1_point(false);
    // ss_T = the X coordinate of [sk_E]·ek_T.
    let ek_t_point = AffinePoint::from_sec1_bytes(ek_t).expect("peer");
    let shared: AffinePoint = (ProjectivePoint::from(ek_t_point) * sk_e).into();
    let ss_t = shared.x();

    let (ss, ct) = MlKem768P256::encapsulate_derand(&ek, &randomness).expect("encapsulate_derand");
    assert_eq!(ct[..1088].to_vec(), ct_pq);
    assert_eq!(&ct[1088..], ct_t.as_bytes());
    assert_eq!(
        ss,
        reference_combiner(
            &ss_pq,
            ss_t.as_slice(),
            ct_t.as_bytes(),
            ek_t,
            MlKem768P256::LABEL
        )
    );

    let back = MlKem768P256::decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(back, ss);
}

#[cfg(feature = "p384")]
#[test]
fn p384_combiner_matches_the_independent_implementation() {
    use elliptic_curve::point::AffineCoordinates as _;
    use elliptic_curve::sec1::{FromSec1Point as _, ToSec1Point as _};
    use p384::elliptic_curve::{Group as _, PrimeField as _};
    use p384::{AffinePoint, ProjectivePoint, Scalar};

    let seed = [0xc3u8; 32];
    let (dk, ek) = MlKem1024P384::derive_key_pair(&seed).expect("keygen");
    let randomness = [EPHEMERAL_SEED; MlKem1024P384::NRANDOM_SIZE];

    let ek_pq = &ek[..1568];
    let ek_t = &ek[1568..];
    assert_eq!(ek_t.len(), 97);
    assert_eq!(ek_t[0], 0x04);

    let (ss_pq, ct_pq) = ml_kem_derand_1024(ek_pq, &randomness[..32]);
    let sk_e =
        Scalar::from_repr(p384::FieldBytes::try_from(&randomness[32..80]).expect("48 bytes"))
            .unwrap();
    let ct_t_point: AffinePoint = (ProjectivePoint::generator() * sk_e).into();
    let ct_t = ct_t_point.to_sec1_point(false);
    let ek_t_point = AffinePoint::from_sec1_bytes(ek_t).expect("peer");
    let shared: AffinePoint = (ProjectivePoint::from(ek_t_point) * sk_e).into();
    let ss_t = shared.x();

    let (ss, ct) = MlKem1024P384::encapsulate_derand(&ek, &randomness).expect("encapsulate_derand");
    assert_eq!(ct[..1568].to_vec(), ct_pq);
    assert_eq!(&ct[1568..], ct_t.as_bytes());
    assert_eq!(
        ss,
        reference_combiner(
            &ss_pq,
            ss_t.as_slice(),
            ct_t.as_bytes(),
            ek_t,
            MlKem1024P384::LABEL
        )
    );

    let back = MlKem1024P384::decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(back, ss);
}

#[cfg(feature = "p521")]
#[test]
fn p521_combiner_matches_the_independent_implementation() {
    use elliptic_curve::point::AffineCoordinates as _;
    use elliptic_curve::sec1::{FromSec1Point as _, ToSec1Point as _};
    use p521::elliptic_curve::{Group as _, PrimeField as _};
    use p521::{AffinePoint, ProjectivePoint, Scalar};

    let seed = [0x77u8; 32];
    let (dk, ek) = MlKem1024P521::derive_key_pair(&seed).expect("keygen");
    let randomness = [EPHEMERAL_SEED; MlKem1024P521::NRANDOM_SIZE];

    let ek_pq = &ek[..1568];
    let ek_t = &ek[1568..];
    assert_eq!(ek_t.len(), 133);
    assert_eq!(ek_t[0], 0x04);

    let (ss_pq, ct_pq) = ml_kem_derand_1024(ek_pq, &randomness[..32]);
    // The masked candidate: clear the seven unused high bits, exactly
    // as the crate's P-521 RandomScalar documents.
    let mut chunk = randomness[32..98].to_vec();
    chunk[0] &= 0x01;
    let sk_e =
        Scalar::from_repr(p521::FieldBytes::try_from(&chunk[..]).expect("66 bytes")).unwrap();
    let ct_t_point: AffinePoint = (ProjectivePoint::generator() * sk_e).into();
    let ct_t = ct_t_point.to_sec1_point(false);
    let ek_t_point = AffinePoint::from_sec1_bytes(ek_t).expect("peer");
    let shared: AffinePoint = (ProjectivePoint::from(ek_t_point) * sk_e).into();
    let ss_t = shared.x();

    let (ss, ct) = MlKem1024P521::encapsulate_derand(&ek, &randomness).expect("encapsulate_derand");
    assert_eq!(ct[..1568].to_vec(), ct_pq);
    assert_eq!(&ct[1568..], ct_t.as_bytes());
    assert_eq!(
        ss,
        reference_combiner(
            &ss_pq,
            ss_t.as_slice(),
            ct_t.as_bytes(),
            ek_t,
            MlKem1024P521::LABEL
        )
    );

    let back = MlKem1024P521::decapsulate(&dk, &ct).expect("decapsulate");
    assert_eq!(back, ss);
}

/// ML-KEM-768 `EncapsDerand` through the `ml-kem` crate, outside the
/// crate's pq module.
#[cfg(feature = "x25519")]
fn ml_kem_derand_768(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use ml_kem::{B32, EncapsulationKey, MlKem768};
    let encoded = <ml_kem::Key<EncapsulationKey<MlKem768>>>::try_from(ek).expect("ek");
    let key = EncapsulationKey::<MlKem768>::new(&encoded).expect("valid ek");
    let m = B32::try_from(m).expect("m");
    let (ct, ss) = key.encapsulate_deterministic(&m);
    (ss.as_slice().to_vec(), ct.as_slice().to_vec())
}

/// ML-KEM-1024 `EncapsDerand` through the `ml-kem` crate, outside the
/// crate's pq module.
#[cfg(any(feature = "p384", feature = "p521"))]
fn ml_kem_derand_1024(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use ml_kem::{B32, EncapsulationKey, MlKem1024};
    let encoded = <ml_kem::Key<EncapsulationKey<MlKem1024>>>::try_from(ek).expect("ek");
    let key = EncapsulationKey::<MlKem1024>::new(&encoded).expect("valid ek");
    let m = B32::try_from(m).expect("m");
    let (ct, ss) = key.encapsulate_deterministic(&m);
    (ss.as_slice().to_vec(), ct.as_slice().to_vec())
}
