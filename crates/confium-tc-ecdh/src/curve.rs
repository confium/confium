//! The four supported groups and their wire constants.
//!
//! Each variant is gated behind its feature (`x25519`, `x448`, `p256`,
//! `p384`; all enabled by default). Every curve carries its RFC 7748 /
//! SEC1 wire sizes, its share-blob tag, and the registered scheme names.

/// Byte length of every share-blob binding digest and commitment-list
/// digest (32 bytes on every curve; see [`crate::dealer`] for how the
/// per-curve hash functions are chosen).
pub const DIGEST_LEN: usize = 32;

/// The groups this crate implements threshold ECDH over.
///
/// The set is open: new curves (most recently brainpoolP512r1) are
/// appended, so the enum is `#[non_exhaustive]` — match it with a
/// wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// X25519 (Curve25519, RFC 7748) — feature `x25519`.
    #[cfg(feature = "x25519")]
    X25519,
    /// X448 (Curve448, RFC 7748) — feature `x448`.
    #[cfg(feature = "x448")]
    X448,
    /// NIST P-256 (secp256r1) — feature `p256`.
    #[cfg(feature = "p256")]
    P256,
    /// NIST P-384 (secp384r1) — feature `p384`.
    #[cfg(feature = "p384")]
    P384,
    /// brainpoolP512r1 (RFC 5639) — feature `bp512`.
    #[cfg(feature = "bp512")]
    Bp512,
    /// NIST P-521 (secp521r1) — feature `p521`. Appended last so the
    /// earlier variants keep their implicit discriminants.
    #[cfg(feature = "p521")]
    P521,
}

impl Curve {
    /// Every curve enabled by the active feature set, in tag order.
    #[must_use]
    #[allow(clippy::vec_init_then_push)] // the pushes are cfg-gated
    pub fn all() -> Vec<Curve> {
        let mut all = Vec::new();
        #[cfg(feature = "x25519")]
        all.push(Curve::X25519);
        #[cfg(feature = "x448")]
        all.push(Curve::X448);
        #[cfg(feature = "p256")]
        all.push(Curve::P256);
        #[cfg(feature = "p384")]
        all.push(Curve::P384);
        #[cfg(feature = "p521")]
        all.push(Curve::P521);
        #[cfg(feature = "bp512")]
        all.push(Curve::Bp512);
        all
    }

    /// Share-blob tag carried in every blob and commitment digest.
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => 1,
            #[cfg(feature = "x448")]
            Curve::X448 => 2,
            #[cfg(feature = "p256")]
            Curve::P256 => 3,
            #[cfg(feature = "p384")]
            Curve::P384 => 4,
            #[cfg(feature = "p521")]
            Curve::P521 => 6,
            #[cfg(feature = "bp512")]
            Curve::Bp512 => 5,
        }
    }

    /// Resolve a share-blob tag to a curve.
    #[must_use]
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            #[cfg(feature = "x25519")]
            1 => Some(Curve::X25519),
            #[cfg(feature = "x448")]
            2 => Some(Curve::X448),
            #[cfg(feature = "p256")]
            3 => Some(Curve::P256),
            #[cfg(feature = "p384")]
            4 => Some(Curve::P384),
            #[cfg(feature = "p521")]
            6 => Some(Curve::P521),
            #[cfg(feature = "bp512")]
            5 => Some(Curve::Bp512),
            _ => None,
        }
    }

    /// Display name (`"X25519"`, `"X448"`, `"P-256"`, `"P-384"`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => "X25519",
            #[cfg(feature = "x448")]
            Curve::X448 => "X448",
            #[cfg(feature = "p256")]
            Curve::P256 => "P-256",
            #[cfg(feature = "p384")]
            Curve::P384 => "P-384",
            #[cfg(feature = "p521")]
            Curve::P521 => "P-521",
            #[cfg(feature = "bp512")]
            Curve::Bp512 => "brainpoolP512r1",
        }
    }

    /// Private-key (scalar) encoding length: 32 bytes for X25519 and
    /// P-256, 56 for X448, 48 for P-384.
    #[must_use]
    pub fn scalar_len(self) -> usize {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => 32,
            #[cfg(feature = "x448")]
            Curve::X448 => 56,
            #[cfg(feature = "p256")]
            Curve::P256 => 32,
            #[cfg(feature = "p384")]
            Curve::P384 => 48,
            #[cfg(feature = "p521")]
            Curve::P521 => 66,
            #[cfg(feature = "bp512")]
            Curve::Bp512 => 64,
        }
    }

    /// Peer public-key length in the canonical encoding: the 32/56-byte
    /// Montgomery u-coordinate, or the compressed SEC1 point (33 / 49
    /// bytes) for the P-curves. Session input also accepts the
    /// uncompressed SEC1 form for the P-curves.
    #[must_use]
    pub fn public_len(self) -> usize {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => 32,
            #[cfg(feature = "x448")]
            Curve::X448 => 56,
            #[cfg(feature = "p256")]
            Curve::P256 => 33,
            #[cfg(feature = "p384")]
            Curve::P384 => 49,
            #[cfg(feature = "p521")]
            Curve::P521 => 67,
            #[cfg(feature = "bp512")]
            Curve::Bp512 => 65,
        }
    }

    /// Shared-secret length: the full u-coordinate (32 / 56) for the
    /// Montgomery curves, the x-coordinate (32 / 48) for the P-curves.
    #[must_use]
    pub fn shared_secret_len(self) -> usize {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => 32,
            #[cfg(feature = "x448")]
            Curve::X448 => 56,
            #[cfg(feature = "p256")]
            Curve::P256 => 32,
            #[cfg(feature = "p384")]
            Curve::P384 => 48,
            #[cfg(feature = "p521")]
            Curve::P521 => 66,
            #[cfg(feature = "bp512")]
            Curve::Bp512 => 64,
        }
    }

    /// Canonical threshold-agreement scheme name
    /// (`Threshold-ECDH-<curve>`).
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => "Threshold-ECDH-X25519",
            #[cfg(feature = "x448")]
            Curve::X448 => "Threshold-ECDH-X448",
            #[cfg(feature = "p256")]
            Curve::P256 => "Threshold-ECDH-P256",
            #[cfg(feature = "p384")]
            Curve::P384 => "Threshold-ECDH-P384",
            #[cfg(feature = "p521")]
            Curve::P521 => "Threshold-ECDH-P521",
            #[cfg(feature = "bp512")]
            Curve::Bp512 => "Threshold-ECDH-BP512",
        }
    }

    /// Canonical dealer-ceremony scheme name
    /// (`Threshold-ECDH-<curve>-DEALER` — the `-DEALER` suffix matches
    /// the registry convention used by `Threshold-ML-KEM-*-DEALER`).
    #[must_use]
    pub fn dealer_scheme_name(self) -> &'static str {
        match self {
            #[cfg(feature = "x25519")]
            Curve::X25519 => "Threshold-ECDH-X25519-DEALER",
            #[cfg(feature = "x448")]
            Curve::X448 => "Threshold-ECDH-X448-DEALER",
            #[cfg(feature = "p256")]
            Curve::P256 => "Threshold-ECDH-P256-DEALER",
            #[cfg(feature = "p384")]
            Curve::P384 => "Threshold-ECDH-P384-DEALER",
            #[cfg(feature = "p521")]
            Curve::P521 => "Threshold-ECDH-P521-DEALER",
            #[cfg(feature = "bp512")]
            Curve::Bp512 => "Threshold-ECDH-BP512-DEALER",
        }
    }

    /// Resolve a registered scheme name (either form) to its curve.
    #[must_use]
    pub fn from_scheme_name(name: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|&c| c.scheme_name() == name || c.dealer_scheme_name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_round_trip_and_are_unique() {
        let all = Curve::all();
        let mut tags = Vec::new();
        for c in &all {
            tags.push(c.tag());
            assert_eq!(Curve::from_tag(c.tag()), Some(*c));
            assert_eq!(Curve::from_tag(c.tag()).unwrap().name(), c.name());
        }
        tags.sort_unstable();
        let unique = tags.windows(2).all(|w| w[0] != w[1]);
        assert!(unique, "tags must be unique, got {tags:?}");
    }

    #[test]
    fn scheme_names_are_consistent() {
        for c in Curve::all() {
            assert_eq!(
                c.dealer_scheme_name(),
                format!("{}-DEALER", c.scheme_name())
            );
            assert_eq!(Curve::from_scheme_name(c.scheme_name()), Some(c));
            assert_eq!(Curve::from_scheme_name(c.dealer_scheme_name()), Some(c));
        }
        assert_eq!(Curve::from_scheme_name("no-such-scheme"), None);
        assert_eq!(Curve::from_tag(255), None);
    }

    #[test]
    fn wire_sizes_match_the_rfcs() {
        for c in Curve::all() {
            assert_eq!(c.scalar_len(), c.shared_secret_len());
            match c {
                #[cfg(feature = "x25519")]
                Curve::X25519 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (32, 32));
                }
                #[cfg(feature = "x448")]
                Curve::X448 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (56, 56));
                }
                #[cfg(feature = "p256")]
                Curve::P256 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (32, 33));
                }
                #[cfg(feature = "p384")]
                Curve::P384 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (48, 49));
                }
                #[cfg(feature = "p521")]
                Curve::P521 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (66, 67));
                }
                #[cfg(feature = "bp512")]
                Curve::Bp512 => {
                    assert_eq!((c.scalar_len(), c.public_len()), (64, 65));
                }
            }
        }
    }
}
