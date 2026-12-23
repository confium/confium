//! Dealer-based sharing of an existing expanded ML-DSA key.
//!
//! The dealer holds an expanded FIPS 204 signing key (`rho ‖ K ‖ tr ‖
//! s1 ‖ s2 ‖ t0`) and distributes coefficient-wise Shamir shares of
//! s1, s2, and t0 across N parties against a threshold T:
//!
//! - every coefficient of every polynomial is shared with an
//!   independent degree-(T−1) polynomial over Z_q, evaluated at the
//!   1-based party indices x = 1..=N;
//! - the aggregate public key `t = A·s1 + s2` is **unchanged**: the
//!   dealer recomputes it and embeds the standard ML-DSA encoded key in
//!   every share blob, so signatures produced by any T participants
//!   verify with an unmodified verifier;
//! - each share blob carries a self-commitment (SHAKE256 over the
//!   party's full material) and the dealer publishes the per-party
//!   commitment list plus its digest, so tampering with a blob after
//!   distribution is detected when the party parses it;
//! - the dealer zeroizes the parsed secret vectors once the shares are
//!   produced (see [`SECURITY`](crate::SECURITY) for the air-gapped
//!   dealer assumption).
//!
//! Share coefficients are uniform in Z_q (Shamir over a prime field),
//! so share blobs pack them at `bitlen(q−1)` bits — a different, wider
//! encoding than the η-range packing inside the expanded key.

use ml_dsa::MlDsaParams;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::encode::{decode_eta, decode_t0, pack_bits, unpack_bits};
use crate::error::{Error, Result};
use crate::hash::{shake256_32, shake256_parts};
use crate::lagrange::shamir_share;
use crate::params::Params;
use crate::poly::{N, Poly, Q, ntt, ntt_inverse, poly_add, poly_pointwise, power2round};
use crate::sampling::expand_a;

/// Magic marker at the start of every share blob: `"CMDSA"`.
pub const SHARE_MAGIC: [u8; 5] = *b"CMDSA";

/// Share blob format version.
pub const SHARE_VERSION: u8 = 1;

/// Domain-separation prefix for per-party share commitments.
const DOMAIN_COMMIT: &[u8] = b"confium-tc-ml-dsa/share-commit/v1";

/// Domain-separation prefix for the commitment-list digest.
pub(crate) const DOMAIN_DIGEST: &[u8] = b"confium-tc-ml-dsa/commitment-digest/v1";

/// Byte offset of the fixed share-blob header (everything before the
/// public key).
pub(crate) const HEADER_LEN: usize = 77;

/// A parsed, validated share blob: one party's Shamir shares of s1, s2
/// and t0 plus the shared public material.
///
/// Dropping this value zeroizes the secret coefficient vectors.
pub struct PartyShare {
    pub(crate) params: Params,
    pub(crate) threshold: u32,
    pub(crate) party_count: u32,
    pub(crate) party_index: u16,
    pub(crate) public_key: Vec<u8>,
    pub(crate) commitment: [u8; 32],
    pub(crate) commitment_digest: [u8; 32],
    pub(crate) s1: Vec<Poly>,
    pub(crate) s2: Vec<Poly>,
    pub(crate) t0: Vec<Poly>,
}

impl PartyShare {
    /// The 1-based party (share) index — the Shamir x-coordinate.
    #[must_use]
    pub fn party_index(&self) -> u16 {
        self.party_index
    }

    /// Threshold this share was produced under.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Party count this share was produced for.
    #[must_use]
    pub fn party_count(&self) -> u32 {
        self.party_count
    }

    /// The standard ML-DSA encoded public key embedded in the blob.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// This party's commitment value as published by the dealer.
    #[must_use]
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// The dealer's digest over the full commitment list.
    #[must_use]
    pub fn commitment_digest(&self) -> &[u8; 32] {
        &self.commitment_digest
    }
}

impl Drop for PartyShare {
    fn drop(&mut self) {
        self.s1.zeroize();
        self.s2.zeroize();
        self.t0.zeroize();
    }
}

/// Output of a dealer ceremony.
#[derive(Debug, Clone)]
pub struct DealerOutput {
    /// Standard ML-DSA encoded public key (32 + k·320 bytes). Identical
    /// to the original key's public key.
    pub public_key: Vec<u8>,
    /// One share blob per party, index `i` carrying x-coordinate `i+1`.
    pub shares: Vec<Vec<u8>>,
    /// Per-party commitments (32 bytes each), in party order.
    pub commitments: Vec<[u8; 32]>,
    /// Digest over the commitment list; equal in every share blob.
    pub commitment_digest: [u8; 32],
}

/// A secret-holding parsed view of the expanded signing key. Zeroized
/// on drop.
struct SecretCoefficients {
    rho: [u8; 32],
    s1: Vec<Poly>,
    s2: Vec<Poly>,
    t0: Vec<Poly>,
}

impl Drop for SecretCoefficients {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.t0.zeroize();
    }
}

fn parse_expanded_key(params: &Params, bytes: &[u8]) -> Result<SecretCoefficients> {
    if bytes.len() != params.expanded_key_bytes {
        return Err(Error::InvalidKeyLength {
            expected: params.expanded_key_bytes,
            found: bytes.len(),
        });
    }
    let mut off = 32 + 32 + 64; // rho ‖ K ‖ tr (K and tr are not needed)
    let s1_len = params.expanded_s1_bytes();
    let s2_len = params.expanded_s2_bytes();
    let t0_len = params.expanded_t0_bytes();

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&bytes[..32]);

    let s1 = decode_eta(params, params.l, &bytes[off..off + s1_len])?;
    off += s1_len;
    let s2 = decode_eta(params, params.k, &bytes[off..off + s2_len])?;
    off += s2_len;
    let t0 = decode_t0(params, params.k, &bytes[off..off + t0_len])?;

    Ok(SecretCoefficients { rho, s1, s2, t0 })
}

/// Reconstruct the aggregate public key from the secret vectors:
/// `t = A·s1 + s2`, encoded as `rho ‖ t1Encode(t1)` — the standard
/// ML-DSA encoded key, byte-identical to the original key's.
fn derive_public_key(params: &Params, rho: &[u8; 32], s1: &[Poly], s2: &[Poly]) -> Vec<u8> {
    let a_hat = expand_a(rho, params.k, params.l);
    let s1_hat: Vec<Poly> = s1.iter().map(ntt).collect();
    let mut t: Vec<Poly> = Vec::with_capacity(params.k);
    for row in &a_hat {
        let mut acc = [0u32; N];
        for (cell, s1_hat_poly) in row.iter().zip(&s1_hat) {
            acc = poly_add(&acc, &poly_pointwise(cell, s1_hat_poly));
        }
        t.push(ntt_inverse(&acc));
    }
    for (t_poly, s2_poly) in t.iter_mut().zip(s2) {
        *t_poly = poly_add(t_poly, s2_poly);
    }
    let mut t1s = Vec::with_capacity(params.k);
    for t_poly in &t {
        let (t1, _t0) = power2round(t_poly);
        t1s.push(t1);
    }
    let mut pk = Vec::with_capacity(params.public_key_bytes);
    pk.extend_from_slice(rho);
    pk.extend(crate::encode::encode_t1(params, &t1s));
    pk
}

/// OS-seeded random source for Shamir coefficients.
pub(crate) struct RandomCoefficients {
    buf: [u8; 4],
}

impl RandomCoefficients {
    pub(crate) fn new() -> Result<Self> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
        Ok(RandomCoefficients { buf })
    }

    pub(crate) fn next_coefficient(&mut self) -> Result<u32> {
        getrandom::fill(&mut self.buf).map_err(|e| Error::Randomness(e.to_string()))?;
        Ok(u32::from_le_bytes(self.buf) % Q)
    }
}

/// Share one vector of polynomials coefficient-wise across the parties:
/// `shares[party][poly]` holds party `party`'s polynomials.
pub(crate) fn share_vector(
    polys: &[Poly],
    threshold: u32,
    party_count: u32,
    rng: &mut RandomCoefficients,
) -> Result<Vec<Vec<Poly>>> {
    let parties = usize::try_from(party_count).expect("party count fits usize");
    let mut out: Vec<Vec<Poly>> = (0..parties).map(|_| vec![[0u32; N]; polys.len()]).collect();
    let degree = usize::try_from(threshold - 1).expect("threshold fits usize");
    for (poly_index, poly) in polys.iter().enumerate() {
        for (coeff_index, &coeff) in poly.iter().enumerate() {
            let mut randoms = Vec::with_capacity(degree);
            for _ in 0..degree {
                randoms.push(rng.next_coefficient()?);
            }
            let shares = shamir_share(coeff, threshold, party_count, &randoms);
            for (party, &share) in shares.iter().enumerate() {
                out[party][poly_index][coeff_index] = share;
            }
        }
    }
    Ok(out)
}

/// Pack one party's share vector for the wire (uniform field elements).
pub(crate) fn encode_share_vector(params: &Params, polys: &[Poly]) -> Vec<u8> {
    let flat: Vec<u32> = polys.iter().flat_map(|p| p.iter().copied()).collect();
    pack_bits(params.share_bits, &flat)
}

/// Unpack one party's share vector from the wire.
fn decode_share_vector(params: &Params, polys: usize, bytes: &[u8]) -> Result<Vec<Poly>> {
    let values = unpack_bits(bytes, params.share_bits, polys * N, Q - 1)?;
    let mut out = Vec::with_capacity(polys);
    for chunk in values.chunks(N) {
        let mut p = [0u32; N];
        p.copy_from_slice(chunk);
        out.push(p);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)] // each argument is a distinct wire field
pub(crate) fn commitment_for(
    tag: u8,
    threshold: u32,
    party_count: u32,
    x: u16,
    public_key: &[u8],
    s1_bytes: &[u8],
    s2_bytes: &[u8],
    t0_bytes: &[u8],
) -> [u8; 32] {
    shake256_32(&[
        DOMAIN_COMMIT,
        &[tag],
        &threshold.to_be_bytes(),
        &party_count.to_be_bytes(),
        &x.to_be_bytes(),
        public_key,
        s1_bytes,
        s2_bytes,
        t0_bytes,
    ])
}

/// Produce Shamir shares of an existing expanded ML-DSA key.
///
/// `expanded_signing_key` is the expanded FIPS 204 key bytes
/// (`ExpandedSigningKey::to_expanded()` layout:
/// `rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0`). The caller is responsible for
/// zeroizing its own copy; the dealer zeroizes every parsed secret once
/// the shares are produced.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size key,
/// [`Error::RosterConfig`] for an invalid threshold, and
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn dealer_share<P: MlDsaParams>(
    expanded_signing_key: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    let params = Params::of::<P>();
    if threshold == 0 {
        return Err(Error::RosterConfig("threshold must be at least 1"));
    }
    if threshold > party_count {
        return Err(Error::RosterConfig("threshold exceeds party count"));
    }
    if party_count > u32::from(u16::MAX) {
        return Err(Error::RosterConfig("party count exceeds 65535"));
    }
    let mut secrets = parse_expanded_key(&params, expanded_signing_key)?;

    let public_key = derive_public_key(&params, &secrets.rho, &secrets.s1, &secrets.s2);

    let mut rng = RandomCoefficients::new()?;
    let s1_shares = share_vector(&secrets.s1, threshold, party_count, &mut rng)?;
    let s2_shares = share_vector(&secrets.s2, threshold, party_count, &mut rng)?;
    let t0_shares = share_vector(&secrets.t0, threshold, party_count, &mut rng)?;

    // Zeroize the parsed key material now that the shares exist — the
    // dealer's copy of the expanded key does not outlive this function
    // (and `SecretCoefficients` zeroizes again on drop).
    secrets.rho.zeroize();
    for poly in secrets
        .s1
        .iter_mut()
        .chain(secrets.s2.iter_mut())
        .chain(secrets.t0.iter_mut())
    {
        poly.zeroize();
    }

    let mut commitments = Vec::with_capacity(usize::try_from(party_count).expect("fits usize"));
    let mut blobs = Vec::with_capacity(usize::try_from(party_count).expect("fits usize"));
    for (party, shares) in s1_shares.iter().enumerate() {
        let x = u16::try_from(party + 1).expect("party index fits a u16");
        let s1_bytes = encode_share_vector(&params, shares);
        let s2_bytes = encode_share_vector(&params, &s2_shares[party]);
        let t0_bytes = encode_share_vector(&params, &t0_shares[party]);

        let commitment = commitment_for(
            params.tag,
            threshold,
            party_count,
            x,
            &public_key,
            &s1_bytes,
            &s2_bytes,
            &t0_bytes,
        );
        commitments.push(commitment);

        let mut blob = Vec::with_capacity(
            HEADER_LEN + public_key.len() + s1_bytes.len() + s2_bytes.len() + t0_bytes.len(),
        );
        blob.extend_from_slice(&SHARE_MAGIC);
        blob.push(SHARE_VERSION);
        blob.push(params.tag);
        blob.extend_from_slice(
            &u16::try_from(threshold)
                .expect("threshold fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(
            &u16::try_from(party_count)
                .expect("count fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(&x.to_be_bytes());
        blob.extend_from_slice(&commitment);
        blob.extend_from_slice(&[0u8; 32]); // digest patched after the loop
        blob.extend_from_slice(&public_key);
        blob.extend_from_slice(&s1_bytes);
        blob.extend_from_slice(&s2_bytes);
        blob.extend_from_slice(&t0_bytes);
        blobs.push(blob);
    }

    // Zeroize the in-memory share vectors now that the encoded blobs
    // exist.
    for shares in s1_shares.into_iter().chain(s2_shares).chain(t0_shares) {
        let mut polys = shares;
        polys.zeroize();
    }

    let digest = shake256_parts(DOMAIN_DIGEST, &commitments);
    let digest_offset = HEADER_LEN - 32;
    for blob in &mut blobs {
        blob[digest_offset..digest_offset + 32].copy_from_slice(&digest);
    }

    Ok(DealerOutput {
        public_key,
        shares: blobs,
        commitments,
        commitment_digest: digest,
    })
}

/// Parse and validate a share blob: magic, version, parameter tag,
/// bounds, lengths, and the self-commitment.
///
/// # Errors
///
/// See [`Error`]: malformed structure, wrong parameter set, or a
/// commitment mismatch (tampered blob).
pub fn parse_share<P: MlDsaParams>(bytes: &[u8]) -> Result<PartyShare> {
    let params = Params::of::<P>();
    if bytes.len() < HEADER_LEN {
        return Err(Error::MalformedShare("blob shorter than the header"));
    }
    if bytes[..5] != SHARE_MAGIC {
        return Err(Error::MalformedShare("bad magic"));
    }
    if bytes[5] != SHARE_VERSION {
        return Err(Error::MalformedShare("unsupported blob version"));
    }
    let tag = bytes[6];
    if tag != params.tag {
        return Err(Error::ShareParameterMismatch {
            found: tag,
            expected: params.tag,
        });
    }
    let threshold = u32::from(u16::from_be_bytes([bytes[7], bytes[8]]));
    let party_count = u32::from(u16::from_be_bytes([bytes[9], bytes[10]]));
    let party_index = u16::from_be_bytes([bytes[11], bytes[12]]);
    if threshold == 0 || threshold > party_count {
        return Err(Error::MalformedShare("threshold out of range"));
    }
    if party_count == 0 {
        return Err(Error::MalformedShare("party count must be positive"));
    }
    if party_index == 0 || u32::from(party_index) > party_count {
        return Err(Error::MalformedShare("party index out of range"));
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&bytes[13..45]);
    let mut commitment_digest = [0u8; 32];
    commitment_digest.copy_from_slice(&bytes[45..77]);

    let pk_len = params.public_key_bytes;
    let body_start = HEADER_LEN;
    let s1_len = params.share_s1_bytes();
    let s2_len = params.share_s2_bytes();
    let t0_len = params.share_t0_bytes();
    let expected = body_start + pk_len + s1_len + s2_len + t0_len;
    if bytes.len() != expected {
        return Err(Error::MalformedShare(
            "blob length does not match parameter set",
        ));
    }

    let public_key = bytes[body_start..body_start + pk_len].to_vec();
    let s1_bytes = &bytes[body_start + pk_len..body_start + pk_len + s1_len];
    let s2_bytes = &bytes[body_start + pk_len + s1_len..body_start + pk_len + s1_len + s2_len];
    let t0_bytes = &bytes[body_start + pk_len + s1_len + s2_len..expected];

    let recomputed = commitment_for(
        params.tag,
        threshold,
        party_count,
        party_index,
        &public_key,
        s1_bytes,
        s2_bytes,
        t0_bytes,
    );
    if !bool::from(recomputed.ct_eq(&commitment)) {
        return Err(Error::ShareCommitmentMismatch);
    }

    let s1 = decode_share_vector(&params, params.l, s1_bytes)?;
    let s2 = decode_share_vector(&params, params.k, s2_bytes)?;
    let t0 = decode_share_vector(&params, params.k, t0_bytes)?;

    Ok(PartyShare {
        params,
        threshold,
        party_count,
        party_index,
        public_key,
        commitment,
        commitment_digest,
        s1,
        s2,
        t0,
    })
}

/// Extract the standard ML-DSA public key bytes from a share blob,
/// validating the blob structure and self-commitment on the way.
///
/// # Errors
///
/// [`Error::MalformedShare`] / [`Error::ShareCommitmentMismatch`] for a
/// corrupted blob.
pub fn share_public_key<P: MlDsaParams>(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut share = parse_share::<P>(bytes)?;
    let public_key = std::mem::take(&mut share.public_key);
    Ok(public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::decode_eta;
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, SigningKey};

    fn expanded_key_for<P: MlDsaParams>(seed_byte: u8) -> (Vec<u8>, Vec<u8>) {
        use ml_dsa::signature::Keypair as _;
        #[allow(deprecated)]
        {
            let ssk = SigningKey::<P>::from_seed(&[seed_byte; 32].into());
            let esk = ssk.expanded_key();
            let pk = ssk.verifying_key().encode().to_vec();
            let sk_bytes = esk.to_expanded().to_vec();
            (sk_bytes, pk)
        }
    }

    fn dealer_round_trip_for<P: MlDsaParams>() {
        let (sk_bytes, pk) = expanded_key_for::<P>(0x42);
        let out = dealer_share::<P>(&sk_bytes, 3, 5).expect("dealer share");
        assert_eq!(out.public_key, pk, "aggregate public key unchanged");
        assert_eq!(out.shares.len(), 5);
        assert_eq!(out.commitments.len(), 5);

        for (i, blob) in out.shares.iter().enumerate() {
            let parsed = parse_share::<P>(blob).expect("parse share");
            assert_eq!(parsed.party_index(), (i + 1) as u16);
            assert_eq!(parsed.threshold(), 3);
            assert_eq!(parsed.party_count(), 5);
            assert_eq!(parsed.public_key(), pk);
            assert_eq!(parsed.commitment(), &out.commitments[i]);
            assert_eq!(parsed.commitment_digest(), &out.commitment_digest);
        }
    }

    #[test]
    fn dealer_round_trip_all_sets() {
        dealer_round_trip_for::<MlDsa44>();
        dealer_round_trip_for::<MlDsa65>();
        dealer_round_trip_for::<MlDsa87>();
    }

    #[test]
    fn dealer_reproduces_the_original_secret_coefficients() {
        // With T = N = 5, Shamir with Lagrange over all 5 parties must
        // reproduce the secret vectors exactly. This exercises the
        // full share → reconstruct path against the key we shared.
        let params = Params::of::<MlDsa44>();
        let (sk_bytes, pk) = expanded_key_for::<MlDsa44>(0x77);
        let out = dealer_share::<MlDsa44>(&sk_bytes, 5, 5).expect("dealer");

        let parsed: Vec<PartyShare> = out
            .shares
            .iter()
            .map(|b| parse_share::<MlDsa44>(b).expect("parse"))
            .collect();
        let xs: Vec<u16> = (1..=5).collect();
        let lambdas = crate::lagrange::lagrange_coefficients(&xs);

        let mut s1_rec = vec![[0u32; N]; params.l];
        for (i, lambda) in lambdas.iter().enumerate() {
            for (poly_index, poly) in parsed[i].s1.iter().enumerate() {
                for c in 0..N {
                    s1_rec[poly_index][c] =
                        crate::poly::add(s1_rec[poly_index][c], crate::poly::mul(poly[c], *lambda));
                }
            }
        }
        // Compare with the s1 region of the original expanded key.
        let s1_len = params.expanded_s1_bytes();
        let original_s1 =
            decode_eta(&params, params.l, &sk_bytes[128..128 + s1_len]).expect("decode s1");
        assert_eq!(s1_rec, original_s1);
        assert_eq!(out.public_key, pk);
    }

    #[test]
    fn tampered_share_is_rejected() {
        let (sk_bytes, _pk) = expanded_key_for::<MlDsa65>(0x11);
        let out = dealer_share::<MlDsa65>(&sk_bytes, 2, 3).expect("dealer");
        let mut blob = out.shares[1].clone();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        match parse_share::<MlDsa65>(&blob) {
            Err(Error::ShareCommitmentMismatch) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("tampered share parsed successfully"),
        }
    }

    #[test]
    fn truncated_share_is_rejected() {
        let (sk_bytes, _) = expanded_key_for::<MlDsa65>(0x12);
        let out = dealer_share::<MlDsa65>(&sk_bytes, 2, 3).expect("dealer");
        let short = &out.shares[0][..out.shares[0].len() - 1];
        assert!(matches!(
            parse_share::<MlDsa65>(short),
            Err(Error::MalformedShare(_))
        ));
    }

    #[test]
    fn wrong_parameter_set_is_rejected() {
        let (sk_bytes, _) = expanded_key_for::<MlDsa65>(0x21);
        let out = dealer_share::<MlDsa65>(&sk_bytes, 2, 3).expect("dealer");
        assert!(matches!(
            parse_share::<MlDsa87>(&out.shares[0]),
            Err(Error::ShareParameterMismatch {
                found: 65,
                expected: 87
            })
        ));
    }

    #[test]
    fn wrong_length_key_is_rejected() {
        let err = dealer_share::<MlDsa44>(&[0u8; 10], 1, 2).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidKeyLength {
                expected: 2560,
                found: 10
            }
        ));
    }

    #[test]
    fn invalid_threshold_rejected() {
        let (sk_bytes, _) = expanded_key_for::<MlDsa44>(0x31);
        assert!(matches!(
            dealer_share::<MlDsa44>(&sk_bytes, 0, 3),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            dealer_share::<MlDsa44>(&sk_bytes, 4, 3),
            Err(Error::RosterConfig(_))
        ));
    }

    #[test]
    fn t1_of_the_recomputed_key_matches_ml_dsa() {
        // The dealer's public key must decode with the unmodified
        // ml-dsa verifier machinery and equal the original key's.
        use ml_dsa::VerifyingKey;
        let (sk_bytes, pk) = expanded_key_for::<MlDsa87>(0x99);
        let out = dealer_share::<MlDsa87>(&sk_bytes, 3, 5).expect("dealer");
        assert_eq!(
            out.public_key.len(),
            Params::of::<MlDsa87>().public_key_bytes
        );
        let enc: ml_dsa::EncodedVerifyingKey<MlDsa87> = out
            .public_key
            .as_slice()
            .try_into()
            .expect("pk length matches");
        let _vk = VerifyingKey::<MlDsa87>::decode(&enc);
        assert_eq!(out.public_key, pk);
    }
}
