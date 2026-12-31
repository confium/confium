//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::bp384` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]

//! brainpoolP384r1 (RFC 5639) prime-order elliptic curve.
//!
//! A pure-Rust implementation of the 384-bit Brainpool curve on the
//! RustCrypto `elliptic-curve` stack, filling the remaining Brainpool
//! curve gap (confium#768) alongside [`confium-bp512`]. Together they
//! back the composite signature schemes of
//! draft-ietf-openpgp-nist-bp-comp-05: `ML-DSA-65+ECDSA-brainpoolP384r1`
//! (algorithm ID 43) uses this curve, `ML-DSA-87+ECDSA-brainpoolP512r1`
//! (ID 44) uses the 512-bit sibling.
//!
//! Field and scalar arithmetic use the generic Montgomery backend
//! (`primefield`); point arithmetic is `primeorder`'s generic
//! prime-order implementation. The curve is therefore the same
//! generation as `confium-bp512` and interoperates with the RustCrypto
//! `ecdsa` crate unchanged.
//!
//! # Parameters
//!
//! All constants are RFC 5639 §3.6 ("Domain Parameters for 384-Bit
//! Curves, Curve-ID: brainpoolP384r1").
//!
//! [`confium-bp512`]: https://docs.rs/confium-bp512

pub mod arithmetic;
pub mod bp384r1;

#[cfg(feature = "ecdsa")]
pub use crate::bp384r1::ecdsa;

pub use crate::bp384r1::BrainpoolP384r1;
#[cfg(feature = "arithmetic")]
pub use crate::bp384r1::Scalar;

pub use elliptic_curve::{self, bigint::U384};

/// Byte representation of a base/scalar field element of the curve.
pub type FieldBytes = elliptic_curve::array::Array<u8, elliptic_curve::consts::U48>;

/// Curve order (RFC 5639 §3.6, `q`).
const ORDER_HEX: &str = "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565";

#[cfg(feature = "arithmetic")]
const ORDER: elliptic_curve::bigint::Odd<U384> =
    elliptic_curve::bigint::Odd::<U384>::from_be_hex(ORDER_HEX);

/// brainpoolP384r1 secret key.
pub type SecretKey = elliptic_curve::SecretKey<BrainpoolP384r1>;

/// brainpoolP384r1 SEC1 encoded point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<BrainpoolP384r1>;

#[cfg(feature = "pkcs8")]
pub use elliptic_curve::pkcs8;

#[cfg(all(test, feature = "arithmetic"))]
mod tests {
    use crate::U384;
    use crate::arithmetic::FieldElement;
    use crate::bp384r1::BrainpoolP384r1;
    use crate::bp384r1::{AffinePoint, ProjectivePoint, Scalar};
    use elliptic_curve::Curve;
    use elliptic_curve::Group;
    use elliptic_curve::PrimeField;
    use elliptic_curve::ops::Reduce;
    use elliptic_curve::point::AffineCoordinates;
    use elliptic_curve::scalar::IsHigh;
    use elliptic_curve::sec1::{FromSec1Point, ToSec1Point};

    /// Reference values computed with an independent pure-Python
    /// affine implementation over the RFC 5639 §3.6 parameters
    /// (cross-checked against OpenSSL's `brainpoolP384r1` group).
    const K_G: [(&str, &str, &str); 6] = [
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
            "2282BC382A2F4DFCB95C3495D7B4FD590AD520B3EB6BE4D6EC2F80C4E0F70DF87C4BA74A09B553EBB427B58DF9D59FCA",
            "0EDDA83773AC68735768D14A24F37A57CE9BEDBC170921CE4D89DD051728FC3EB4B4EA69AB64FC288F1B29502B6E1D30",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
            "7B63205BF00DDAE73B17452B6A27EBF53DF581348C6949F83EE1B6FCC7463BBE3C11EF6596A3B8897D7CC85B3035F11F",
            "761D3A4A5F8093775521A326BC02BAAF7B2EB481EAD16A5C7B2BD39462363E0373C0EDAEA3B8F59381D7129D48772EB3",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005",
            "0D3EC4DFCE2647725100DABEA7B5F59F465848A4B4FBB6080AC96DDF237F84F4FBC1247651C2770D2CEBAB9FD2412DFB",
            "20168AC65E9BB101EBAA167FA90635F939F00D1D90ED0C6D97495C4579BB950CE059C219DFBBC32B3F9B162E47634690",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007",
            "6460F955EFDCBF3BF7393081DDF04A64747781BC8956C1E5FF47BE522F7F758244AE054E91E8AA160C76DC7302BCF181",
            "7A30D2AF9219E43D33BE0B515A36F3C95C17B17DCAD568EF85F51EAE54657C72ED3CA9972DD90DA5FC54207824DB4187",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000DEADBEEF",
            "26637004BB79F311AAC200062F4692DA8CCDECD0FDDB9287EB19B6E30295EEC3C3D42C7A0FAB6F58881D7F585735FE39",
            "25A88DA9EEED1D922A361902DD96CFA7655F03B5275139B12F5896C01AA6C053F6763FC812E7DE52FE663A93663FB637",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000123456789ABCDEF",
            "4E7436699EB1782BFED8AC0485D6A34E82E832AFA582AEE3F99A8F984214AE1411B93954C6D6634F4C84EF3DBA62B262",
            "38FE2F7F2F0F2D3FC0B1A798455807B0C4FC1B4ED7BCC15F4E566C64A22DC3E1B9074D8260305812AB7607183AE402CC",
        ),
    ];

    #[test]
    fn scalar_multiplication_matches_independent_vectors() {
        let g = ProjectivePoint::GENERATOR;
        for (k_hex, x_hex, y_hex) in K_G {
            let k = <Scalar as Reduce<U384>>::reduce(&U384::from_be_hex(k_hex));
            let point = (g * k).to_affine();
            assert_eq!(hex::encode(point.x()), x_hex.to_lowercase(), "k={k_hex}");
            assert_eq!(hex::encode(point.y()), y_hex.to_lowercase(), "k={k_hex}");
        }
    }

    #[test]
    fn order_times_generator_is_identity() {
        let n = <Scalar as Reduce<U384>>::reduce(BrainpoolP384r1::ORDER.as_ref());
        assert!(bool::from((ProjectivePoint::GENERATOR * n).is_identity()));
    }

    #[test]
    fn generator_lies_on_curve_equation() {
        // y^2 == x^3 + A*x + B (mod p), with A/B straight from RFC 5639 §3.6.
        let g = ProjectivePoint::GENERATOR.to_affine();
        let x = FieldElement::from_repr(g.x()).expect("x in field");
        let y = FieldElement::from_repr(g.y()).expect("y in field");
        let a = FieldElement::from_hex_vartime(
            "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
        );
        let b = FieldElement::from_hex_vartime(
            "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
        );
        let lhs = y.square();
        let rhs = x.square() * x + a * x + b;
        assert_eq!(lhs.to_repr(), rhs.to_repr());
    }

    #[test]
    fn uncompressed_point_encoding_is_97_bytes() {
        let g = ProjectivePoint::GENERATOR.to_affine();
        let encoded = g.to_sec1_point(false);
        assert_eq!(encoded.len(), 97);
        let decoded = AffinePoint::from_sec1_point(&encoded).expect("valid uncompressed SEC1");
        assert_eq!(decoded, g);
    }

    #[test]
    fn scalar_invert_and_is_high() {
        let k = <Scalar as Reduce<U384>>::reduce(&U384::from_be_hex(
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000DEADBEEF",
        ));
        let inv = k.invert().expect("nonzero invertible");
        assert_eq!((k * inv).to_repr(), Scalar::ONE.to_repr());
        assert!(!bool::from(k.is_high()));
    }

    #[cfg(feature = "ecdsa")]
    #[test]
    fn ecdsa_sign_verify_round_trip() {
        use ecdsa_core::signature::Signer;
        use ecdsa_core::signature::Verifier;
        use elliptic_curve::NonZeroScalar;

        // Fixed nonzero scalar: deterministic test, no RNG dependency.
        let nz = NonZeroScalar::<BrainpoolP384r1>::new(<Scalar as Reduce<U384>>::reduce(
            &U384::from_be_hex("0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000FEEDFACE"),
        ))
        .expect("nonzero");
        let signing = ecdsa_core::SigningKey::<BrainpoolP384r1>::from(nz);
        let vk = signing.verifying_key();
        let msg = b"brainpoolP384r1 ecdsa round trip";
        let sig: ecdsa_core::Signature<BrainpoolP384r1> = signing.sign(msg);
        vk.verify(msg, &sig).expect("verify");
        assert!(vk.verify(b"tampered", &sig).is_err());

        // DER round-trip: the composite layer carries DER-encoded signatures.
        let der = sig.to_der();
        let parsed =
            ecdsa_core::Signature::<BrainpoolP384r1>::from_der(der.as_bytes()).expect("valid DER");
        assert_eq!(parsed, sig);
    }
}

#[cfg(all(test, feature = "pkcs8"))]
mod pkcs8_tests {
    use crate::BrainpoolP384r1;
    use crate::pkcs8::{AssociatedOid, ObjectIdentifier};

    #[test]
    fn oid_is_rfc5639_brainpool_p384r1() {
        assert_eq!(
            BrainpoolP384r1::OID,
            ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11")
        );
    }
}
