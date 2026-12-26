//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::bp512` (feature `threshold`); this crate's API is not a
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

//! brainpoolP512r1 (RFC 5639) prime-order elliptic curve.
//!
//! A pure-Rust implementation of the 512-bit Brainpool curve on the
//! RustCrypto `elliptic-curve` stack, filling the curve gap tracked as
//! confium#461: the security-level matrix had P-256/P-384/P-521 but no
//! Brainpool curve, which BSI TR-03111 ecosystems require.
//!
//! Field and scalar arithmetic use the generic Montgomery backend
//! (`primefield`); point arithmetic is `primeorder`'s generic
//! prime-order implementation. The curve is therefore the same
//! generation as the `bp256`/`bp384` upstream crates (bigint backend)
//! and interoperates with the RustCrypto `ecdsa` crate unchanged.
//!
//! # Parameters
//!
//! All constants are RFC 5639 §3.7 ("Domain Parameters for 512-Bit
//! Curves, Curve-ID: brainpoolP512r1").

pub mod arithmetic;
pub mod bp512r1;

#[cfg(feature = "ecdsa")]
pub use crate::bp512r1::ecdsa;

pub use crate::bp512r1::BrainpoolP512r1;
#[cfg(feature = "arithmetic")]
pub use crate::bp512r1::Scalar;

pub use elliptic_curve::{self, bigint::U512};

/// Byte representation of a base/scalar field element of the curve.
pub type FieldBytes = elliptic_curve::array::Array<u8, elliptic_curve::consts::U64>;

/// Curve order (RFC 5639 §3.7, `q`).
const ORDER_HEX: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069";

#[cfg(feature = "arithmetic")]
const ORDER: elliptic_curve::bigint::Odd<U512> =
    elliptic_curve::bigint::Odd::<U512>::from_be_hex(ORDER_HEX);

/// brainpoolP512r1 secret key.
pub type SecretKey = elliptic_curve::SecretKey<BrainpoolP512r1>;

/// brainpoolP512r1 SEC1 encoded point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<BrainpoolP512r1>;

#[cfg(feature = "pkcs8")]
pub use elliptic_curve::pkcs8;

#[cfg(all(test, feature = "arithmetic"))]
mod tests {
    use crate::U512;
    use crate::arithmetic::FieldElement;
    use crate::bp512r1::BrainpoolP512r1;
    use crate::bp512r1::{AffinePoint, ProjectivePoint, Scalar};
    use elliptic_curve::Curve;
    use elliptic_curve::Group;
    use elliptic_curve::PrimeField;
    use elliptic_curve::ops::Reduce;
    use elliptic_curve::point::AffineCoordinates;
    use elliptic_curve::scalar::IsHigh;
    use elliptic_curve::sec1::{FromSec1Point, ToSec1Point};

    /// Reference values computed with an independent pure-Python
    /// affine implementation over the RFC 5639 §3.7 parameters.
    const K_G: [(&str, &str, &str); 6] = [
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
            "9F4945F680EDF9800A63285758F399B3D18D8141B8A18064A30D3035F4CB6581957877F3A8F0F72597116E702915A4F4F698F404089A4CC5080447DEF02F4850",
            "6D6B4B188B699C5649826B716292F29D149CE1238D3F1E0F5A2C366B03E5D1B2FDF99BB1709C700FA5C3B602B0960CBF63A42E4181FD929CE269AD21BE592E71",
        ),
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
            "08DD87E12B0A4CC436CDD42543F20AFE907C80EF3BC2459309C09CEFD830151BC1F6FB975CEECADE4780AE53E1853D62F56E34ABFA9AC7205D4ABF882CCB8D94",
            "026EF5C6E1DAB71D756FF0067376FA7543D903B4A6334C4BBA0B382E1716D843ACDAB8EB772327B3FEBFCB69C0F37C5F8CCE5BC75D8DE6495CDEAFBA05B02C37",
        ),
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005",
            "8672838ED83A55B9E3C9BC8C2BF177810A4ABF8DD044A3C1AE0FF1C9461693D2AADC73E8D9472BB0C393C273727CF25D17BC4F43D413540B500D6F7D9D9AAA5C",
            "151D93C1DE2ED9EE52B7A5643C936C09EA9D3A0A7A668F1EE1B69903A8863D2FA5A88C91F28D09EBFA11D3CC5B06C0DFDB58BB174DCC0C7762F8A1C2B51F7F35",
        ),
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007",
            "74A4BBC7D1A22EA7783B62C3EF7F473C3BCB810DFD2826B540CE49B6A78FC1958EE59581616F83F9C1DF5CCD7685CF85B55B556C926F2A3DBECEDB316E1D30FA",
            "73D3C07BA1BF290817495D11B106AE2BB7A2E873CE087973E68C55AF183E3430007DBC9E60FD30AFE9A929AEAD052089DBB183A1FFF72BDA1B031A2415C8761E",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000deadbeef",
            "021411BEB43D013DEDF72FE5003AD09225DDD922CD39695767124D4BA70D3FAA6CF132BD40B1CDBB429FCAB4BF455F96CD4B9C1101BE8E9720BC7CB323669D82",
            "89BF06CBBCEC51796C41F121AF09BF0372F7A091FC51B8DFF51811863B22902C4E36E68B38DA9128B6741E7B098AB55BF0C78CA77A02FB72A7494BF8ABFADC33",
        ),
        (
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000123456789abcdef",
            "A8B455F2E7A9CFF8A4C41531A341472D29FB85705172AC388FFF83FCC4E6683E03C57656551E606E5402DC82B393ADBED1DD4FDB5A82BF4DD254ADE6CB75B337",
            "0E90ECFDC58E8D6525108F78223FF4E2ED1A37A6EBC62856554087254D5E6950C6BB4AA3382ED5B781BA1DC0660B9E40AA3D7A631E16527F2717ECF9A51F2A72",
        ),
    ];

    #[test]
    fn scalar_multiplication_matches_independent_vectors() {
        let g = ProjectivePoint::GENERATOR;
        for (k_hex, x_hex, y_hex) in K_G {
            let k = <Scalar as Reduce<U512>>::reduce(&U512::from_be_hex(k_hex));
            let point = (g * k).to_affine();
            assert_eq!(hex::encode(point.x()), x_hex.to_lowercase(), "k={k_hex}");
            assert_eq!(hex::encode(point.y()), y_hex.to_lowercase(), "k={k_hex}");
        }
    }

    #[test]
    fn order_times_generator_is_identity() {
        let n = <Scalar as Reduce<U512>>::reduce(BrainpoolP512r1::ORDER.as_ref());
        assert!(bool::from((ProjectivePoint::GENERATOR * n).is_identity()));
    }

    #[test]
    fn generator_lies_on_curve_equation() {
        // y^2 == x^3 + A*x + B (mod p), with A/B straight from RFC 5639 §3.7.
        let g = ProjectivePoint::GENERATOR.to_affine();
        let x = FieldElement::from_repr(g.x()).expect("x in field");
        let y = FieldElement::from_repr(g.y()).expect("y in field");
        let a = FieldElement::from_hex_vartime(
            "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
        );
        let b = FieldElement::from_hex_vartime(
            "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
        );
        let lhs = y.square();
        let rhs = x.square() * x + a * x + b;
        assert_eq!(lhs.to_repr(), rhs.to_repr());
    }

    #[test]
    fn uncompressed_point_encoding_is_129_bytes() {
        let g = ProjectivePoint::GENERATOR.to_affine();
        let encoded = g.to_sec1_point(false);
        assert_eq!(encoded.len(), 129);
        let decoded = AffinePoint::from_sec1_point(&encoded).expect("valid uncompressed SEC1");
        assert_eq!(decoded, g);
    }

    #[test]
    fn scalar_invert_and_is_high() {
        let k = <Scalar as Reduce<U512>>::reduce(&U512::from_be_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000deadbeef",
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
        let nz = NonZeroScalar::<BrainpoolP512r1>::new(<Scalar as Reduce<U512>>::reduce(
            &U512::from_be_hex("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000feedface"),
        ))
        .expect("nonzero");
        let signing = ecdsa_core::SigningKey::<BrainpoolP512r1>::from(nz);
        let vk = signing.verifying_key();
        let msg = b"brainpoolP512r1 ecdsa round trip";
        let sig: ecdsa_core::Signature<BrainpoolP512r1> = signing.sign(msg);
        vk.verify(msg, &sig).expect("verify");
        assert!(vk.verify(b"tampered", &sig).is_err());
    }
}
