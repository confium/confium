//! ML-KEM hybrid key exchange for TLS 1.3
//! ([draft-ietf-tls-ecdhe-mlkem-05](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05)),
//! as pluggable rustls key exchange groups.
//!
//! The layer covers the three hybrid groups the draft registers in the
//! IANA "Supported Groups" registry (§7), each backed by the matching
//! `confium-hybrid-kem` instance (the CG framework of
//! draft-irtf-cfrg-concrete-hybrid-kems):
//!
//! | TLS group | IANA value | Instance | Client share | Server share |
//! |-----------|------------|----------|--------------|--------------|
//! | [`HybridGroup::X25519MlKem768`] | `0x11EC` | [`MlKem768X25519`](confium_hybrid_kem::MlKem768X25519) | 1216 B | 1120 B |
//! | [`HybridGroup::SecP256r1MlKem768`] | `0x11EB` | [`MlKem768P256`](confium_hybrid_kem::MlKem768P256) | 1249 B | 1153 B |
//! | [`HybridGroup::SecP384r1MlKem1024`] | `0x11ED` | [`MlKem1024P384`](confium_hybrid_kem::MlKem1024P384) | 1665 B | 1665 B |
//!
//! Note the decimal/hex trap: the draft publishes X25519MLKEM768 as
//! decimal "4588", i.e. **0x11EC** — the pre-standard Kyber codepoints
//! (X25519Kyber768Draft00 = 0x6399) are obsoleted by the draft (§7.4).
//!
//! # Key share framing
//!
//! The wire framing follows the draft exactly (§4.1 client share,
//! §4.2 server share): each share is the concatenation of the ML-KEM
//! component (encapsulation key on the client side, ciphertext on the
//! server side) and the classical component (X25519 u-coordinate, or
//! the uncompressed SEC1 point for the P-curves), **in the per-group
//! order the draft fixes** — ML-KEM first for X25519MLKEM768, the
//! classical share first for the two P-curve groups. Component
//! encodings are byte-compatible with `confium-hybrid-kem`'s draft
//! encodings, so [`HybridShare`] only ever reorders the two
//! components between the TLS layout and the combiner's (PQ, T)
//! layout.
//!
//! # Shared-secret derivation (deliberate divergence)
//!
//! The shared secret this layer derives is `confium-hybrid-kem`'s
//! combiner output — the C2PRI combiner of
//! draft-irtf-cfrg-concrete-hybrid-kems,
//!
//! ```text
//! ss_H = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
//! ```
//!
//! a fixed 32-byte secret verified against the CFRG draft's official
//! test vectors. This differs from draft-ietf-tls-ecdhe-mlkem §4.3,
//! which feeds the plain concatenation `ss_A || ss_B` (64/64/80 bytes,
//! per-group order) to the TLS 1.3 key schedule. The two derivations
//! are not wire-compatible: a stock X25519MLKEM768 peer computes a
//! different secret from the same shares. The combiner is chosen
//! because it binds the two components at the KEM level, independent
//! of the TLS transcript — the draft itself warns (§6) that its
//! concatenation construction "relies crucially on the TLS 1.3 message
//! transcript" and "one cannot assume a similar hybridisation is
//! secure in other protocols", which matters for Confium's
//! non-TLS reuse of the same ceremonies. Spec-conformant
//! concatenation derivation is a possible future mode; it is not
//! exposed here.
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
//!   [`server_encapsulate`] — the two handshake flows, delegating to
//!   `confium-hybrid-kem`.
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

    /// The underlying hybrid KEM rejected an input after framing
    /// succeeded (a component of the wrong shape, a rejected group
    /// element, a failed randomness source, or a degenerate seed).
    #[error("hybrid KEM failure: {0}")]
    Hybrid(#[from] confium_hybrid_kem::Error),
}

/// A draft-ietf-tls-ecdhe-mlkem hybrid negotiated group.
///
/// Each variant pairs the draft's IANA-registered codepoint (§7) with
/// the `confium-hybrid-kem` instance that carries the component
/// cryptography. Sizes are the draft's §4.1/§4.2 share lengths; the
/// ML-KEM and classical component encodings coincide with the
/// instance's draft encodings, so only the concatenation order differs
/// between the TLS wire layout and the combiner layout (see
/// [`HybridShare`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridGroup {
    /// X25519MLKEM768 (`0x11EC`) — ML-KEM-768 + X25519, the group
    /// deployed at scale in TLS 1.3. Backed by
    /// [`MlKem768X25519`](confium_hybrid_kem::MlKem768X25519).
    X25519MlKem768,
    /// SecP256r1MLKEM768 (`0x11EB`) — ML-KEM-768 + P-256. Backed by
    /// [`MlKem768P256`](confium_hybrid_kem::MlKem768P256).
    SecP256r1MlKem768,
    /// SecP384r1MLKEM1024 (`0x11ED`) — ML-KEM-1024 + P-384. Backed by
    /// [`MlKem1024P384`](confium_hybrid_kem::MlKem1024P384).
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

    /// The shared-secret length this layer derives: always 32 bytes
    /// (the CG combiner's SHA3-256 output; see the module docs for the
    /// divergence from the draft's §4.3 concatenation lengths).
    pub const fn shared_secret_len(self) -> usize {
        confium_hybrid_kem::SHARED_SECRET_SIZE
    }

    /// The client share length (draft §4.1).
    pub const fn client_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::NEK_SIZE,
            Self::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::NEK_SIZE,
            Self::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::NEK_SIZE,
        }
    }

    /// The server share length (draft §4.2).
    pub const fn server_share_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => confium_hybrid_kem::MlKem768X25519::NCT_SIZE,
            Self::SecP256r1MlKem768 => confium_hybrid_kem::MlKem768P256::NCT_SIZE,
            Self::SecP384r1MlKem1024 => confium_hybrid_kem::MlKem1024P384::NCT_SIZE,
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
