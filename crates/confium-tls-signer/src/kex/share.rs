//! The TLS wire framing of hybrid key shares
//! (draft-ietf-tls-ecdhe-mlkem §4.1/§4.2).
//!
//! A share is the fixed-length concatenation of an ML-KEM component
//! (encapsulation key on the client side, ciphertext on the server
//! side) and a classical component (X25519 u-coordinate or
//! uncompressed SEC1 point), in the per-group order the draft fixes.
//! [`HybridShare`] validates the framing and exposes the two
//! components; [`HybridShare::to_cg_encoding`] reassembles them in
//! the (PQ, T) order the `confium-hybrid-kem` combiner consumes, and
//! [`HybridShare::from_cg_encoding`] is its inverse for emitting
//! shares the combiner produced.

use crate::kex::{HybridGroup, KexError};

/// Which side of the handshake a share belongs to. The two sides
/// carry different ML-KEM components (encapsulation key vs
/// ciphertext) and hence different lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareSide {
    /// The client's share (ML-KEM encapsulation key + classical
    /// public share), sent in the `ClientHello` key_share entry.
    Client,
    /// The server's share (classical public share + ML-KEM
    /// ciphertext), sent in the `ServerHello` key_share entry.
    Server,
}

/// A length-validated hybrid key share, split into its ML-KEM and
/// classical components.
///
/// The component slices are views into the input buffer; the
/// per-group wire order (ML-KEM first or classical first) is a
/// framing detail of the negotiated group and is handled here, not by
/// callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridShare<'a> {
    /// The negotiated group this share is framed for.
    pub group: HybridGroup,
    /// The side this share belongs to.
    pub side: ShareSide,
    /// The ML-KEM component (encapsulation key on the client side,
    /// ciphertext on the server side).
    ml_kem: &'a [u8],
    /// The classical component (X25519 u-coordinate or uncompressed
    /// SEC1 point).
    classical: &'a [u8],
}

impl<'a> HybridShare<'a> {
    /// Parse and length-validate a wire-encoded share. The share
    /// length must be exactly the group-and-side requirement
    /// (draft §4.1/§4.2); any other length is rejected — the draft
    /// obliges both peers to abort the key exchange.
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidShareLength`] when the wire encoding does
    /// not have the exact length the group and side require.
    pub fn parse(group: HybridGroup, side: ShareSide, wire: &'a [u8]) -> Result<Self, KexError> {
        let expected = group.share_len(side);
        if wire.len() != expected {
            return Err(KexError::InvalidShareLength {
                group,
                side,
                expected,
                found: wire.len(),
            });
        }
        let (ml_kem, classical) = if group.pq_first() {
            wire.split_at(group.pq_len(side))
        } else {
            let (classical, ml_kem) = wire.split_at(group.classical_len());
            (ml_kem, classical)
        };
        Ok(Self {
            group,
            side,
            ml_kem,
            classical,
        })
    }

    /// Frame a share the combiner produced: `cg` is the hybrid
    /// encapsulation key (client side) or hybrid ciphertext (server
    /// side) in `confium-hybrid-kem`'s (PQ, T) layout, and the result
    /// views it split for [`HybridShare::to_wire`].
    ///
    /// # Errors
    ///
    /// [`KexError::InvalidShareLength`] when `cg` does not have the
    /// exact length the group and side require.
    pub fn from_cg_encoding(
        group: HybridGroup,
        side: ShareSide,
        cg: &'a [u8],
    ) -> Result<Self, KexError> {
        let expected = group.share_len(side);
        if cg.len() != expected {
            return Err(KexError::InvalidShareLength {
                group,
                side,
                expected,
                found: cg.len(),
            });
        }
        let (ml_kem, classical) = cg.split_at(group.pq_len(side));
        Ok(Self {
            group,
            side,
            ml_kem,
            classical,
        })
    }

    /// The ML-KEM component.
    pub fn ml_kem(&self) -> &'a [u8] {
        self.ml_kem
    }

    /// The classical component.
    pub fn classical(&self) -> &'a [u8] {
        self.classical
    }

    /// The TLS wire encoding, in the per-group order the draft fixes.
    pub fn to_wire(&self) -> Vec<u8> {
        if self.group.pq_first() {
            [self.ml_kem, self.classical].concat()
        } else {
            [self.classical, self.ml_kem].concat()
        }
    }

    /// The combiner layout: the components concatenated in the
    /// (PQ, T) order `confium-hybrid-kem`'s encapsulation key and
    /// ciphertext use, regardless of the wire order.
    pub fn to_cg_encoding(&self) -> Vec<u8> {
        [self.ml_kem, self.classical].concat()
    }
}
