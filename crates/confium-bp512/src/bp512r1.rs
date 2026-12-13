//! brainpoolP512r1 elliptic curve: verifiably pseudo-random variant (RFC 5639).

#[cfg(feature = "ecdsa")]
pub mod ecdsa;

#[cfg(feature = "arithmetic")]
mod arithmetic;

#[cfg(feature = "arithmetic")]
pub use self::arithmetic::{AffinePoint, NonZeroScalar, ProjectivePoint, ScalarValue};
#[cfg(feature = "arithmetic")]
pub use crate::arithmetic::Scalar;

use crate::ORDER;
use elliptic_curve::array::typenum::U64;

/// brainpoolP512r1 elliptic curve: verifiably pseudo-random variant
/// (RFC 5639 §3.7).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct BrainpoolP512r1;

impl elliptic_curve::Curve for BrainpoolP512r1 {
    /// 64-byte serialized field elements.
    type FieldBytesSize = U64;

    /// 512-bit field modulus.
    type Uint = crate::U512;

    /// Curve order.
    const ORDER: elliptic_curve::bigint::Odd<crate::U512> = ORDER;
}

impl elliptic_curve::PrimeCurve for BrainpoolP512r1 {}

impl elliptic_curve::point::PointCompression for BrainpoolP512r1 {
    const COMPRESS_POINTS: bool = false;
}

#[cfg(feature = "pkcs8")]
impl crate::pkcs8::AssociatedOid for BrainpoolP512r1 {
    const OID: crate::pkcs8::ObjectIdentifier =
        crate::pkcs8::ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");
}

/// brainpoolP512r1 SEC1 encoded point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<BrainpoolP512r1>;

/// brainpoolP512r1 field element serialized as bytes.
pub type FieldBytes = elliptic_curve::FieldBytes<BrainpoolP512r1>;

/// brainpoolP512r1 secret key.
pub type SecretKey = elliptic_curve::SecretKey<BrainpoolP512r1>;

#[cfg(not(feature = "arithmetic"))]
impl elliptic_curve::sec1::ValidatePublicKey for BrainpoolP512r1 {}
