//! ML-KEM hybrid key exchange for TLS 1.3
//! ([draft-ietf-tls-ecdhe-mlkem-05](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05)),
//! as pluggable rustls key exchange groups.
//!
//! The layer covers the three hybrid groups the draft registers in the
//! IANA "Supported Groups" registry (§7), with the component
//! cryptography running directly on the `ml-kem`, `x25519-dalek`,
//! `p256` and `p384` crates:
//!
//! | TLS group | IANA value | Components | Client share | Server share | Shared secret |
//! |-----------|------------|------------|--------------|--------------|---------------|
//! | [`HybridGroup::X25519MlKem768`] | `0x11EC` | ML-KEM-768 + X25519 | 1216 B | 1120 B | 64 B |
//! | [`HybridGroup::SecP256r1MlKem768`] | `0x11EB` | ML-KEM-768 + P-256 | 1249 B | 1153 B | 64 B |
//! | [`HybridGroup::SecP384r1MlKem1024`] | `0x11ED` | ML-KEM-1024 + P-384 | 1665 B | 1665 B | 80 B |
//!
//! Note the decimal/hex trap: the draft publishes X25519MLKEM768 as
//! decimal "4588", i.e. **0x11EC** — the pre-standard Kyber codepoints
//! (X25519Kyber768Draft00 = 0x6399) are obsoleted by the draft (§7.4).
//!
//! # Key share framing (draft §4.1/§4.2)
//!
//! Each share is the concatenation of the ML-KEM component
//! (encapsulation key on the client side, ciphertext on the server
//! side) and the classical component (X25519 u-coordinate, or the
//! uncompressed SEC1 point for the P-curves), **in the per-group order
//! the draft fixes** — ML-KEM first for X25519MLKEM768, the classical
//! share first for the two P-curve groups. [`HybridShare`] validates
//! the framing and exposes the two components.
//!
//! # Shared-secret derivation (draft §4.3)
//!
//! Both peers derive the handshake shared secret by concatenating the
//! two component secrets in the per-group order the draft fixes:
//!
//! - X25519MLKEM768: `ML-KEM ss (32) || X25519 ss (32)` = 64 bytes;
//! - SecP256r1MLKEM768: `P-256 ss (32) || ML-KEM ss (32)` = 64 bytes;
//! - SecP384r1MLKEM1024: `P-384 ss (48) || ML-KEM ss (32)` = 80 bytes.
//!
//! The classical secret is the x-coordinate of the Diffie-Hellman
//! result (the raw u-coordinate for X25519), per RFC 8446 §7.4.2, and
//! both sides MUST apply RFC 8446 §7.4.2 semantics including the
//! all-zero check for X25519, aborting with `illegal_parameter`
//! ([`KexError::DegenerateX25519Share`]). The ML-KEM secret is the
//! FIPS 203 decapsulated shared key with **implicit rejection**: a
//! tampered ciphertext yields a deterministic pseudorandom secret on
//! both peers (never an error); the TLS 1.3 key schedule then binds
//! the concatenation to the handshake transcript. The result feeds
//! the TLS 1.3 key schedule directly — no intermediate combiner KEM
//! sits in the TLS path.
//!
//! # rustls integration
//!
//! rustls 0.23 exposes custom key exchange through
//! [`rustls::crypto::SupportedKxGroup`] +
//! [`rustls::crypto::CryptoProvider::kx_groups`]
//! (since 0.23.31; `NamedGroup` carries `X25519MLKEM768` and
//! `secp256r1MLKEM768` natively, and `NamedGroup::Unknown` carries
//! SecP384r1MLKEM1024). Plug the groups in as
//!
//! ```
//! let mut provider = rustls::crypto::ring::default_provider();
//! provider.kx_groups = confium_tls_signer::kex::supported_kx_groups().to_vec();
//! ```
//!
//! The groups are TLS 1.3-only ([`rustls::crypto::SupportedKxGroup::usable_for_version`]
//! rejects every other version: the hybrid groups have no TLS 1.2
//! meaning). The ML-KEM1024-P521 instance has no IANA codepoint (the
//! draft registers no P-521 hybrid), so it is intentionally absent
//! from this layer.
//!
//! # Layout
//!
//! - [`HybridGroup`] — the three negotiated groups and their
//!   registry/sizing metadata.
//! - [`HybridShare`] / [`ShareSide`] — the per-group share framing.
//! - [`ClientKeyExchange`] / [`ServerEncapsulation`] /
//!   [`server_encapsulate`] — the two handshake flows.
//! - [`supported_kx_groups`] and the per-group statics — the rustls
//!   [`rustls::crypto::SupportedKxGroup`] adapters.

use rustls::NamedGroup;

mod adapter;
mod flow;
mod share;

pub use crate::kex::adapter::{
    SECP256R1_ML_KEM_768, SECP384R1_ML_KEM_1024, SupportedHybridGroup, X25519_ML_KEM_768,
    supported_kx_groups,
};
pub use crate::kex::flow::{ClientKeyExchange, ServerEncapsulation, server_encapsulate};
pub use crate::kex::share::{HybridShare, ShareSide};

/// The KEX half's typed failure modes.
#[derive(Debug, thiserror::Error)]
pub enum KexError {
    /// A key share does not have the length the negotiated group and
    /// side require (draft-ietf-tls-ecdhe-mlkem §4.1/§4.2). The
    /// handshake MUST abort such a key exchange.
    #[error("invalid {side:?} key share for {group:?}: expected {expected} bytes, found {found}")]
    InvalidShareLength {
        /// The negotiated group.
        group: HybridGroup,
        /// Which side's share was rejected.
        side: ShareSide,
        /// The share length the group and side require.
        expected: usize,
        /// The supplied share length.
        found: usize,
    },

    /// The peer's ML-KEM component was rejected after framing
    /// succeeded: a ciphertext of a wrong shape (client side) or an
    /// encapsulation key the standard decoder rejects (server side).
    /// The draft obliges the receiving peer to reject such a share.
    #[error("rejected {side:?} ML-KEM component for {group:?}")]
    InvalidMlKemComponent {
        /// The negotiated group.
        group: HybridGroup,
        /// Which side's share was rejected.
        side: ShareSide,
    },

    /// The peer's classical share was rejected: not a valid element of
    /// the group's curve in the wire encoding (draft §4.3 obliges the
    /// receiving peer to abort with `illegal_parameter`).
    #[error("rejected {side:?} classical component for {group:?}")]
    InvalidClassicalComponent {
        /// The negotiated group.
        group: HybridGroup,
        /// Which side's share was rejected.
        side: ShareSide,
    },

    /// X25519 produced the all-zero shared secret: the peer share is
    /// degenerate (a low-order point). Both sides MUST abort with
    /// `illegal_parameter` (draft §4.3 via RFC 8446 §7.4.2).
    #[error("degenerate X25519 share for {group:?}: all-zero shared secret")]
    DegenerateX25519Share {
        /// The negotiated group.
        group: HybridGroup,
    },

    /// A caller-supplied ML-KEM seed does not have the 64-byte
    /// `(d, z)` length FIPS 203 §7.1 requires
    /// ([`ClientKeyExchange::from_seed`]).
    #[error("invalid ML-KEM seed: expected {expected} bytes, found {found}")]
    InvalidSeedLength {
        /// The seed length FIPS 203 requires (64).
        expected: usize,
        /// The supplied seed length.
        found: usize,
    },

    /// A caller-supplied classical secret was rejected: a wrong
    /// length for the group's scalar encoding, or a scalar the curve
    /// rejects (zero, or outside the scalar field)
    /// ([`ClientKeyExchange::from_seed`]).
    #[error("invalid classical secret for {group:?}")]
    InvalidClassicalSecret {
        /// The negotiated group.
        group: HybridGroup,
    },
}

/// A draft-ietf-tls-ecdhe-mlkem hybrid negotiated group.
///
/// Each variant pairs the draft's IANA-registered codepoint (§7) with
/// its component parameter sets. Sizes are the draft's §4.1/§4.2 share
/// lengths and the §4.3 shared-secret length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridGroup {
    /// X25519MLKEM768 (`0x11EC`) — ML-KEM-768 + X25519, the group
    /// deployed at scale in TLS 1.3.
    X25519MlKem768,
    /// SecP256r1MLKEM768 (`0x11EB`) — ML-KEM-768 + P-256.
    SecP256r1MlKem768,
    /// SecP384r1MLKEM1024 (`0x11ED`) — ML-KEM-1024 + P-384.
    SecP384r1MlKem1024,
}

impl HybridGroup {
    /// All groups this layer implements, in draft preference order
    /// (X25519MLKEM768 first, the draft's deployed-at-scale pick).
    pub const ALL: &'static [HybridGroup] = &[
        HybridGroup::X25519MlKem768,
        HybridGroup::SecP256r1MlKem768,
        HybridGroup::SecP384r1MlKem1024,
    ];

    /// The group's IANA "Supported Groups" codepoint (draft §7).
    pub const fn iana_value(self) -> u16 {
        match self {
            Self::X25519MlKem768 => 0x11ec,
            Self::SecP256r1MlKem768 => 0x11eb,
            Self::SecP384r1MlKem1024 => 0x11ed,
        }
    }

    /// The group for an IANA codepoint, if this layer implements it.
    /// The obsoleted pre-standard Kyber codepoints (e.g. 0x6399) and
    /// the unrelated 0x45xx range map to `None`.
    pub const fn from_iana_value(value: u16) -> Option<Self> {
        match value {
            0x11ec => Some(Self::X25519MlKem768),
            0x11eb => Some(Self::SecP256r1MlKem768),
            0x11ed => Some(Self::SecP384r1MlKem1024),
            _ => None,
        }
    }

    /// The rustls name: the native enum variants where rustls 0.23
    /// carries them, [`NamedGroup::Unknown`] for SecP384r1MLKEM1024
    /// (rustls's enum predates that registration).
    pub const fn named_group(self) -> NamedGroup {
        match self {
            Self::X25519MlKem768 => NamedGroup::X25519MLKEM768,
            Self::SecP256r1MlKem768 => NamedGroup::secp256r1MLKEM768,
            Self::SecP384r1MlKem1024 => NamedGroup::Unknown(0x11ed),
        }
    }

    /// The shared-secret length this layer derives: the draft §4.3
    /// concatenation of the two component secrets (64/64/80 bytes).
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 => 64,
            Self::SecP384r1MlKem1024 => 80,
        }
    }

    /// The client share length (draft §4.1): the ML-KEM encapsulation
    /// key plus the classical share, in the group's wire order.
    pub const fn client_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 1216,
            Self::SecP256r1MlKem768 => 1249,
            Self::SecP384r1MlKem1024 => 1665,
        }
    }

    /// The server share length (draft §4.2): the ML-KEM ciphertext
    /// plus the classical share, in the group's wire order.
    pub const fn server_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 1120,
            Self::SecP256r1MlKem768 => 1153,
            Self::SecP384r1MlKem1024 => 1665,
        }
    }

    /// The share length the side requires.
    pub const fn share_len(self, side: ShareSide) -> usize {
        match side {
            ShareSide::Client => self.client_share_len(),
            ShareSide::Server => self.server_share_len(),
        }
    }

    /// The ML-KEM component length on this side (encapsulation key on
    /// the client side, ciphertext on the server side): the share
    /// length minus the classical component.
    pub const fn pq_len(self, side: ShareSide) -> usize {
        self.share_len(side) - self.classical_len()
    }

    /// The classical component length: the X25519 u-coordinate (32
    /// bytes) or the uncompressed SEC1 point (65/97 bytes).
    pub const fn classical_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 32,
            Self::SecP256r1MlKem768 => 65,
            Self::SecP384r1MlKem1024 => 97,
        }
    }

    /// Whether the ML-KEM component comes first on the wire. Only
    /// X25519MLKEM768 is ML-KEM-first; the draft notes (§4.1) the
    /// group name does not follow draft-ietf-tls-hybrid-design's
    /// naming convention precisely because the share order is
    /// reversed relative to it.
    pub(crate) const fn pq_first(self) -> bool {
        match self {
            Self::X25519MlKem768 => true,
            Self::SecP256r1MlKem768 | Self::SecP384r1MlKem1024 => false,
        }
    }
}
