//! Opaque handle to a party's portion of a distributed secret.
//!
//! In a threshold scheme the secret key is never reconstructed in one
//! place; instead each party holds a [`Share`]. After a DKG run each
//! party obtains a fresh [`Share`] plus the shared public key. For
//! signing sessions a pre-existing [`Share`] is loaded as input.
//!
//! The framework treats share bytes as opaque — the encoding is defined
//! by the scheme plugin. [`Share`] carries the scheme name so a share
//! can only be fed back into a session of the same scheme.

use snafu::ensure;

use crate::Result;
use crate::error;

/// Allocation-free failure of the share framing prefix parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemePrefixError {
    Truncated { needed: usize, have: usize },
    InvalidScheme,
}

/// Allocation-free bounds check of the `(scheme_len: u32 BE | scheme_utf8)`
/// framing prefix. Returns `(scheme_start, scheme_end)`.
fn parse_scheme_bounds(data: &[u8]) -> core::result::Result<(usize, usize), SchemePrefixError> {
    if data.len() < 4 {
        return Err(SchemePrefixError::Truncated {
            needed: 4,
            have: data.len(),
        });
    }
    let scheme_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let Some(scheme_end) = 4usize.checked_add(scheme_len) else {
        return Err(SchemePrefixError::Truncated {
            needed: scheme_len.saturating_add(4),
            have: data.len(),
        });
    };
    if data.len() < scheme_end {
        return Err(SchemePrefixError::Truncated {
            needed: scheme_end,
            have: data.len(),
        });
    }
    Ok((4, scheme_end))
}

/// Parse the pure `(scheme_len: u32 BE | scheme_utf8)` framing prefix.
///
/// Returns the validated scheme name slice and the byte offset where the
/// payload begins. The bounds arithmetic lives in [`parse_scheme_bounds`]
/// so it can be model-checked directly with Kani.
fn parse_scheme_prefix(data: &[u8]) -> core::result::Result<(&str, usize), SchemePrefixError> {
    let (start, end) = parse_scheme_bounds(data)?;
    let scheme =
        std::str::from_utf8(&data[start..end]).map_err(|_| SchemePrefixError::InvalidScheme)?;
    Ok((scheme, end))
}

/// A party's share of a distributed secret.
///
/// `scheme` ties the share to the scheme that produced it (e.g.
/// `"FROST-ed25519"`). `bytes` is the scheme-specific encoding of the
/// share; the framework never inspects or reinterprets it.
///
/// The secret `bytes` field is zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    scheme: String,
    bytes: Vec<u8>,
}

impl Drop for Share {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}

impl Share {
    /// Build a share from its scheme name and scheme-specific bytes.
    pub fn new(scheme: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Share {
            scheme: scheme.into(),
            bytes: bytes.into(),
        }
    }

    /// Name of the scheme that produced this share.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Raw scheme-specific share bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Clone the share payload bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Length of the share payload in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the share payload is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Reject a share whose scheme doesn't match the session's scheme.
    /// Used by [`crate::session::Session::create`] when a pre-existing
    /// share is supplied as input.
    pub fn assert_scheme(&self, expected: &str) -> Result<()> {
        ensure!(
            self.scheme == expected,
            error::ShareSchemeMismatchSnafu {
                expected,
                actual: self.scheme.as_str(),
            }
        );
        Ok(())
    }

    /// Serialize into the `(scheme_len: u32 BE | scheme_utf8 | bytes)`
    /// framing used by [`Share::from_bytes`]. The scheme name is the
    /// canonical identifier; `bytes` is the scheme-specific payload.
    /// This is the only (de)serialization the framework needs — share
    /// persistence goes through [`crate::store`] using this encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let scheme_bytes = self.scheme.as_bytes();
        let mut out = Vec::with_capacity(4 + scheme_bytes.len() + self.bytes.len());
        out.extend_from_slice(&(scheme_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(scheme_bytes);
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parse the framing produced by [`Share::to_bytes`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let (scheme, scheme_end) = match parse_scheme_prefix(data) {
            Ok(parsed) => parsed,
            Err(SchemePrefixError::Truncated { needed, have }) => {
                return Err(error::ShareTruncatedSnafu { needed, have }.build());
            }
            Err(SchemePrefixError::InvalidScheme) => {
                return Err(error::ShareInvalidSchemeSnafu {}.build());
            }
        };
        let bytes = data[scheme_end..].to_vec();
        Ok(Share {
            scheme: scheme.to_string(),
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_round_trip() {
        let original = Share::new("FROST-ed25519", vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let encoded = original.to_bytes();
        let decoded = Share::from_bytes(&encoded).expect("decode succeeds");
        assert_eq!(original, decoded);
    }

    #[test]
    fn share_round_trip_preserves_scheme_name() {
        let original = Share::new("GG18-ECDSA-P256", vec![1, 2, 3, 4, 5]);
        let encoded = original.to_bytes();
        let decoded = Share::from_bytes(&encoded).expect("decode succeeds");
        assert_eq!(decoded.scheme(), "GG18-ECDSA-P256");
        assert_eq!(decoded.bytes(), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn share_round_trip_empty_bytes() {
        let original = Share::new("test-scheme", Vec::new());
        let encoded = original.to_bytes();
        let decoded = Share::from_bytes(&encoded).expect("decode succeeds");
        assert_eq!(original, decoded);
        assert!(decoded.is_empty());
    }

    #[test]
    fn share_from_bytes_rejects_truncated_header() {
        let err = Share::from_bytes(&[1, 2]).unwrap_err();
        assert!(matches!(err, error::Error::ShareTruncated { .. }));
    }

    #[test]
    fn share_from_bytes_rejects_truncated_scheme() {
        // scheme_len = 10 but only 2 bytes follow
        let data = [0, 0, 0, 10, b'a', b'b'];
        let err = Share::from_bytes(&data).unwrap_err();
        assert!(matches!(err, error::Error::ShareTruncated { .. }));
    }

    #[test]
    fn share_assert_scheme_accepts_match() {
        let share = Share::new("FROST-ed25519", vec![1]);
        share.assert_scheme("FROST-ed25519").expect("match is ok");
    }

    #[test]
    fn share_assert_scheme_rejects_mismatch() {
        let share = Share::new("FROST-ed25519", vec![1]);
        let err = share.assert_scheme("GG18-ECDSA-P256").unwrap_err();
        assert!(matches!(err, error::Error::ShareSchemeMismatch { .. }));
    }

    #[test]
    fn share_into_bytes_consumes_payload() {
        let share = Share::new("s", vec![9, 9, 9]);
        let bytes = share.into_bytes();
        assert_eq!(bytes, vec![9, 9, 9]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{SchemePrefixError, parse_scheme_bounds};

    /// `parse_scheme_bounds` is bounded and exact: on success the scheme
    /// field starts at 4, ends at `4 + declared_len`, and never exceeds
    /// the input; on truncation the reported `have` equals the input
    /// length and `needed` exceeds it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn share_scheme_bounds_are_bounded_and_exact() {
        let data: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        let input = &data[..len];
        match parse_scheme_bounds(input) {
            Ok((start, end)) => {
                let declared =
                    u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
                assert_eq!(start, 4);
                assert_eq!(end, 4 + declared);
                assert!(end <= len);
            }
            Err(SchemePrefixError::Truncated { needed, have }) => {
                assert_eq!(have, len);
                assert!(needed > have);
            }
            Err(SchemePrefixError::InvalidScheme) => {
                assert!(false, "bounds helper cannot return InvalidScheme");
            }
        }
    }
}
