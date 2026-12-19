//! CMP20 scheme registration.
//!
//! Logical operations are exposed as separate scheme names so the
//! framework's single-name/single-kind `TcScheme` trait can route each:
//!
//! | Name                        | Kind        | Produces                              |
//! |----------------------------|-------------|---------------------------------------|
//! | `CMP20-ECDSA-P256`          | `Dkg`       | per-party share + joint P-256 key     |
//! | `CMP20-ECDSA-P256-SIGN`     | `Signature` | 64-byte `(r, s)` P-256 signature      |
//! | `CMP20-ECDSA-P256-Dealer`   | `Dkg`       | shares of an existing P-256 scalar    |
//! | `CMP20-ECDSA-P384`          | `Dkg`       | per-party share + joint P-384 key     |
//! | `CMP20-ECDSA-P384-SIGN`     | `Signature` | 96-byte `(r, s)` P-384 signature      |
//! | `CMP20-ECDSA-P384-Dealer`   | `Dkg`       | shares of an existing P-384 scalar    |
//! | `CMP20-ECDSA-P521`          | `Dkg`       | per-party share + joint P-521 key     |
//! | `CMP20-ECDSA-P521-SIGN`     | `Signature` | 132-byte `(r, s)` P-521 signature     |
//! | `CMP20-ECDSA-P521-Dealer`   | `Dkg`       | shares of an existing P-521 scalar    |

use confium_tc::Result;
use confium_tc::registry::{SessionImpl, TcScheme, TcSchemeKind};
use confium_tc::session::SessionParams;

use crate::dealer::DealerDkg;
use crate::keygen::Cmp20Dkg;
use crate::sign::Cmp20Sign;

/// CMP20 DKG scheme over P-256 (registered as `CMP20-ECDSA-P256`).
pub struct Cmp20EcdsaP256;

impl TcScheme for Cmp20EcdsaP256 {
    fn name(&self) -> &'static str {
        crate::DKG_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Dkg::<p256::NistP256>::build_session(params)
    }
}

/// CMP20 signing scheme over P-256 (registered as
/// `CMP20-ECDSA-P256-SIGN`).
pub struct Cmp20EcdsaP256Sign;

impl TcScheme for Cmp20EcdsaP256Sign {
    fn name(&self) -> &'static str {
        crate::SIGN_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Signature
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Sign::<p256::NistP256>::build_session(params)
    }
}

/// CMP20 dealer scheme over P-256 (registered as
/// `CMP20-ECDSA-P256-Dealer`).
pub struct Cmp20DealerP256;

impl TcScheme for Cmp20DealerP256 {
    fn name(&self) -> &'static str {
        crate::DEALER_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        DealerDkg::<p256::NistP256>::build_session(params)
    }
}

/// CMP20 DKG scheme over P-384 (registered as `CMP20-ECDSA-P384`).
pub struct Cmp20EcdsaP384;

impl TcScheme for Cmp20EcdsaP384 {
    fn name(&self) -> &'static str {
        crate::P384_DKG_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Dkg::<p384::NistP384>::build_session(params)
    }
}

/// CMP20 signing scheme over P-384 (registered as
/// `CMP20-ECDSA-P384-SIGN`).
pub struct Cmp20EcdsaP384Sign;

impl TcScheme for Cmp20EcdsaP384Sign {
    fn name(&self) -> &'static str {
        crate::P384_SIGN_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Signature
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Sign::<p384::NistP384>::build_session(params)
    }
}

/// CMP20 dealer scheme over P-384 (registered as
/// `CMP20-ECDSA-P384-Dealer`).
pub struct Cmp20DealerP384;

impl TcScheme for Cmp20DealerP384 {
    fn name(&self) -> &'static str {
        crate::P384_DEALER_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        DealerDkg::<p384::NistP384>::build_session(params)
    }
}

/// CMP20 DKG scheme over P-521 (registered as `CMP20-ECDSA-P521`).
pub struct Cmp20EcdsaP521;

impl TcScheme for Cmp20EcdsaP521 {
    fn name(&self) -> &'static str {
        crate::P521_DKG_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Dkg::<p521::NistP521>::build_session(params)
    }
}

/// CMP20 signing scheme over P-521 (registered as
/// `CMP20-ECDSA-P521-SIGN`).
pub struct Cmp20EcdsaP521Sign;

impl TcScheme for Cmp20EcdsaP521Sign {
    fn name(&self) -> &'static str {
        crate::P521_SIGN_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Signature
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Sign::<p521::NistP521>::build_session(params)
    }
}

/// CMP20 dealer scheme over P-521 (registered as
/// `CMP20-ECDSA-P521-Dealer`).
pub struct Cmp20DealerP521;

impl TcScheme for Cmp20DealerP521 {
    fn name(&self) -> &'static str {
        crate::P521_DEALER_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        DealerDkg::<p521::NistP521>::build_session(params)
    }
}

confium_tc::register_tc_scheme!(Cmp20EcdsaP256);
confium_tc::register_tc_scheme!(Cmp20EcdsaP256Sign);
confium_tc::register_tc_scheme!(Cmp20DealerP256);
confium_tc::register_tc_scheme!(Cmp20EcdsaP384);
confium_tc::register_tc_scheme!(Cmp20EcdsaP384Sign);
confium_tc::register_tc_scheme!(Cmp20DealerP384);
confium_tc::register_tc_scheme!(Cmp20EcdsaP521);
confium_tc::register_tc_scheme!(Cmp20EcdsaP521Sign);
confium_tc::register_tc_scheme!(Cmp20DealerP521);
confium_tc::register_tc_scheme!(Cmp20EcdsaBp512);
confium_tc::register_tc_scheme!(Cmp20EcdsaBp512Sign);
confium_tc::register_tc_scheme!(Cmp20DealerBp512);
confium_tc::register_tc_scheme!(Cmp20EcdsaSecp256k1);
confium_tc::register_tc_scheme!(Cmp20EcdsaSecp256k1Sign);
confium_tc::register_tc_scheme!(Cmp20DealerSecp256k1);

/// CMP20 DKG scheme over brainpoolP512r1 (registered as
/// `CMP20-ECDSA-BP512`).
pub struct Cmp20EcdsaBp512;

impl TcScheme for Cmp20EcdsaBp512 {
    fn name(&self) -> &'static str {
        crate::BP512_DKG_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Dkg::<confium_bp512::BrainpoolP512r1>::build_session(params)
    }
}

/// CMP20 signing scheme over brainpoolP512r1 (registered as
/// `CMP20-ECDSA-BP512-SIGN`).
pub struct Cmp20EcdsaBp512Sign;

impl TcScheme for Cmp20EcdsaBp512Sign {
    fn name(&self) -> &'static str {
        crate::BP512_SIGN_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Signature
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Sign::<confium_bp512::BrainpoolP512r1>::build_session(params)
    }
}

/// CMP20 dealer scheme over brainpoolP512r1 (registered as
/// `CMP20-ECDSA-BP512-Dealer`).
pub struct Cmp20DealerBp512;

impl TcScheme for Cmp20DealerBp512 {
    fn name(&self) -> &'static str {
        crate::BP512_DEALER_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        DealerDkg::<confium_bp512::BrainpoolP512r1>::build_session(params)
    }
}

/// CMP20 DKG scheme over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1`).
pub struct Cmp20EcdsaSecp256k1;

impl TcScheme for Cmp20EcdsaSecp256k1 {
    fn name(&self) -> &'static str {
        crate::SECP256K1_DKG_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Dkg::<k256::Secp256k1>::build_session(params)
    }
}

/// CMP20 signing scheme over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1-SIGN`).
pub struct Cmp20EcdsaSecp256k1Sign;

impl TcScheme for Cmp20EcdsaSecp256k1Sign {
    fn name(&self) -> &'static str {
        crate::SECP256K1_SIGN_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Signature
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        Cmp20Sign::<k256::Secp256k1>::build_session(params)
    }
}

/// CMP20 dealer scheme over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1-Dealer`).
pub struct Cmp20DealerSecp256k1;

impl TcScheme for Cmp20DealerSecp256k1 {
    fn name(&self) -> &'static str {
        crate::SECP256K1_DEALER_SCHEME_NAME
    }
    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Dkg
    }
    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        DealerDkg::<k256::Secp256k1>::build_session(params)
    }
}
