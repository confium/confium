//! brainpoolP384r1 curve arithmetic implementation.

use super::BrainpoolP384r1;
use crate::arithmetic::{FieldElement, Scalar};
use elliptic_curve::CurveArithmetic;
use elliptic_curve::PrimeCurveArithmetic;
use elliptic_curve::hazmat::FieldArithmetic;
use primeorder::PrimeCurveParams;
use primeorder::mul_backend;
use primeorder::point_arithmetic;

/// Elliptic curve point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<BrainpoolP384r1>;

/// Elliptic curve point in projective coordinates.
pub type ProjectivePoint = primeorder::ProjectivePoint<BrainpoolP384r1>;

/// Primitive scalar type.
pub type ScalarValue = elliptic_curve::ScalarValue<BrainpoolP384r1>;

/// Non-zero scalar field element.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<BrainpoolP384r1>;

impl CurveArithmetic for BrainpoolP384r1 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for BrainpoolP384r1 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for BrainpoolP384r1 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for BrainpoolP384r1 {
    type PointArithmetic = point_arithmetic::EquationAIsGeneric;
    type Backend = mul_backend::VariableOnly;

    const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
        "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
    );
    const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
        "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
    );
    const GENERATOR: (FieldElement, FieldElement) = (
        FieldElement::from_hex_vartime(
            "1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
        ),
        FieldElement::from_hex_vartime(
            "8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
        ),
    );
}
