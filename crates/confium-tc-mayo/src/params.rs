//! NIST Round 3 MAYO parameter sets (MAYO-1, MAYO-2, MAYO-3, MAYO-5).
//!
//! Constants match the official NIST on-ramp Round 3 reference submission
//! (`mayo-sys/upstream/include/mayo_constants.h`), including the MDS whipping
//! schedules and `f(z)` reduction tails.

/// Supported NIST Round 3 MAYO parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamSet {
    /// MAYO-1 (NIST category 1, `m=80, n=88, o=8, k=10`).
    Mayo1,
    /// MAYO-2 (NIST category 1 compact-sig, `m=64, n=86, o=13, k=5`).
    Mayo2,
    /// MAYO-3 (NIST category 3, `m=108, n=118, o=10, k=11`).
    Mayo3,
    /// MAYO-5 (NIST category 5, `m=142, n=154, o=12, k=12`).
    Mayo5,
}

impl ParamSet {
    /// Upstream `CRYPTO_ALGNAME` string.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mayo1 => "MAYO-1",
            Self::Mayo2 => "MAYO-2",
            Self::Mayo3 => "MAYO-3",
            Self::Mayo5 => "MAYO-5",
        }
    }

    /// Runtime parameter descriptor for this set.
    #[must_use]
    pub const fn params(self) -> Params {
        match self {
            Self::Mayo1 => MAYO_1,
            Self::Mayo2 => MAYO_2,
            Self::Mayo3 => MAYO_3,
            Self::Mayo5 => MAYO_5,
        }
    }
}

/// Complete NIST Round 3 parameter table for one MAYO variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Variant identifier.
    pub set: ParamSet,
    /// Number of quadratic equations `m`.
    pub m: usize,
    /// Number of variables `n = v + o`.
    pub n: usize,
    /// Oil dimension `o`.
    pub o: usize,
    /// Vinegar dimension `v = n - o`.
    pub v: usize,
    /// Whipping parameter `k`.
    pub k: usize,
    /// Number of 64-bit limbs per `m`-vector (`ceil(m / 16)`).
    pub m_vec_limbs: usize,
    /// Bytes per `m`-vector (`m / 2`).
    pub m_bytes: usize,
    /// Bytes in encoded oil matrix `O` (`ceil(v * o / 2)`).
    pub o_bytes: usize,
    /// Bytes in packed `P1`.
    pub p1_bytes: usize,
    /// Bytes in packed `P2`.
    pub p2_bytes: usize,
    /// Compact secret key seed bytes.
    pub csk_bytes: usize,
    /// Compact public key bytes (`pk_seed_bytes + P3_bytes`).
    pub cpk_bytes: usize,
    /// Signature length (`ceil(k * n / 2) + salt_bytes`).
    pub sig_bytes: usize,
    /// Salt length in bytes.
    pub salt_bytes: usize,
    /// Message digest length in bytes.
    pub digest_bytes: usize,
    /// Public key seed length in bytes (always 16 for AES-128).
    pub pk_seed_bytes: usize,
    /// `f(z)` low-degree reduction tail (4 GF(16) coefficients for `z^0..z^3`).
    pub f_tail: [u8; 4],
    /// MDS whipping schedule: `whip_pos[2*l], whip_pos[2*l+1]` gives `(row, col)`
    /// for exponent `z^l` (`0 <= l < k*(k+1)/2`).
    pub whip_pos: &'static [u8],
}

impl Params {
    /// Number of `m`-vectors in upper-triangular `P1` (`v * (v + 1) / 2`).
    #[must_use]
    pub const fn p1_vecs(&self) -> usize {
        self.v * (self.v + 1) / 2
    }

    /// Number of `m`-vectors in `P2` (`v * o`).
    #[must_use]
    pub const fn p2_vecs(&self) -> usize {
        self.v * self.o
    }

    /// Number of `m`-vectors in upper-triangular `P3` (`o * (o + 1) / 2`).
    #[must_use]
    pub const fn p3_vecs(&self) -> usize {
        self.o * (self.o + 1) / 2
    }

    /// Number of unknown oil variables in `A * x = y` (`k * o`).
    #[must_use]
    pub const fn ko(&self) -> usize {
        self.k * self.o
    }

    /// Number of vinegar coordinates across all `k` signature blocks (`k * v`).
    #[must_use]
    pub const fn kv(&self) -> usize {
        self.k * self.v
    }
}

/// Seed bytes squeezed from SHAKE256 right after `t` to derive the Round 3
/// hash-derived linear term `lambda` (`16` key + `16` IV).
pub const LAMBDA_SEED_BYTES: usize = 32;

const WHIP_POS_5: &[u8] = &[
    1, 1, 3, 2, 4, 1, 2, 0, 3, 0, 4, 2, 4, 0, 4, 4, 2, 2, 4, 3, 3, 1, 0, 0, 3, 3, 1, 0, 2, 1,
];

const WHIP_POS_10: &[u8] = &[
    5, 1, 6, 4, 8, 5, 8, 8, 9, 2, 8, 0, 1, 1, 2, 0, 7, 2, 9, 7, 0, 0, 6, 1, 6, 0, 5, 5, 7, 1, 3, 3,
    3, 2, 7, 5, 9, 4, 4, 1, 7, 6, 8, 2, 4, 4, 8, 3, 5, 0, 1, 0, 5, 3, 9, 0, 9, 9, 8, 7, 5, 2, 9, 8,
    7, 0, 5, 4, 9, 3, 7, 4, 6, 6, 8, 1, 7, 7, 4, 3, 4, 0, 8, 4, 4, 2, 9, 6, 3, 0, 2, 1, 6, 5, 9, 5,
    6, 3, 8, 6, 3, 1, 2, 2, 9, 1, 6, 2, 7, 3,
];

const WHIP_POS_11: &[u8] = &[
    5, 4, 9, 6, 10, 8, 8, 5, 4, 0, 4, 3, 2, 2, 5, 0, 10, 5, 9, 8, 7, 3, 3, 1, 9, 1, 1, 0, 7, 0, 3,
    2, 6, 2, 10, 6, 3, 3, 5, 1, 10, 1, 5, 3, 5, 5, 10, 4, 9, 3, 8, 8, 7, 7, 6, 5, 6, 3, 7, 4, 8, 6,
    10, 3, 3, 0, 10, 10, 7, 2, 0, 0, 8, 1, 6, 6, 4, 4, 2, 0, 6, 0, 10, 7, 2, 1, 8, 0, 8, 2, 7, 6,
    9, 2, 5, 2, 9, 5, 7, 1, 10, 2, 8, 3, 8, 7, 9, 9, 8, 4, 1, 1, 6, 4, 4, 2, 6, 1, 9, 7, 9, 4, 7,
    5, 9, 0, 4, 1, 10, 0, 10, 9,
];

const WHIP_POS_12: &[u8] = &[
    5, 0, 9, 5, 7, 4, 11, 9, 8, 4, 6, 3, 6, 4, 1, 1, 10, 3, 9, 1, 7, 2, 10, 2, 7, 0, 11, 10, 6, 6,
    11, 1, 4, 3, 9, 3, 7, 3, 11, 2, 9, 0, 10, 5, 6, 5, 8, 5, 4, 0, 6, 0, 3, 2, 5, 4, 9, 9, 7, 6, 1,
    0, 6, 1, 11, 0, 8, 8, 9, 2, 8, 1, 10, 8, 2, 1, 11, 4, 10, 7, 8, 2, 4, 4, 8, 3, 4, 1, 8, 6, 5,
    2, 10, 9, 7, 1, 11, 5, 7, 5, 10, 10, 9, 4, 2, 0, 3, 0, 6, 2, 3, 1, 11, 7, 10, 0, 7, 7, 9, 7, 5,
    3, 3, 3, 0, 0, 5, 5, 2, 2, 9, 6, 11, 11, 8, 7, 10, 4, 10, 1, 5, 1, 8, 0, 11, 6, 9, 8, 11, 8,
    11, 3, 4, 2, 10, 6,
];

/// MAYO-1 parameter set.
pub const MAYO_1: Params = Params {
    set: ParamSet::Mayo1,
    m: 80,
    n: 88,
    o: 8,
    v: 80,
    k: 10,
    m_vec_limbs: 5,
    m_bytes: 40,
    o_bytes: 320,
    p1_bytes: 129_600,
    p2_bytes: 25_600,
    csk_bytes: 24,
    cpk_bytes: 1456,
    sig_bytes: 464,
    salt_bytes: 24,
    digest_bytes: 32,
    pk_seed_bytes: 16,
    f_tail: [2, 0, 4, 2],
    whip_pos: WHIP_POS_10,
};

/// MAYO-2 parameter set.
pub const MAYO_2: Params = Params {
    set: ParamSet::Mayo2,
    m: 64,
    n: 86,
    o: 13,
    v: 73,
    k: 5,
    m_vec_limbs: 4,
    m_bytes: 32,
    o_bytes: 475,
    p1_bytes: 86_432,
    p2_bytes: 30_368,
    csk_bytes: 24,
    cpk_bytes: 2928,
    sig_bytes: 239,
    salt_bytes: 24,
    digest_bytes: 32,
    pk_seed_bytes: 16,
    f_tail: [8, 0, 2, 8],
    whip_pos: WHIP_POS_5,
};

/// MAYO-3 parameter set.
pub const MAYO_3: Params = Params {
    set: ParamSet::Mayo3,
    m: 108,
    n: 118,
    o: 10,
    v: 108,
    k: 11,
    m_vec_limbs: 7,
    m_bytes: 54,
    o_bytes: 540,
    p1_bytes: 317_844,
    p2_bytes: 58_320,
    csk_bytes: 32,
    cpk_bytes: 2986,
    sig_bytes: 681,
    salt_bytes: 32,
    digest_bytes: 48,
    pk_seed_bytes: 16,
    f_tail: [8, 0, 1, 7],
    whip_pos: WHIP_POS_11,
};

/// MAYO-5 parameter set.
pub const MAYO_5: Params = Params {
    set: ParamSet::Mayo5,
    m: 142,
    n: 154,
    o: 12,
    v: 142,
    k: 12,
    m_vec_limbs: 9,
    m_bytes: 71,
    o_bytes: 852,
    p1_bytes: 720_863,
    p2_bytes: 120_984,
    csk_bytes: 40,
    cpk_bytes: 5554,
    sig_bytes: 964,
    salt_bytes: 40,
    digest_bytes: 64,
    pk_seed_bytes: 16,
    f_tail: [4, 0, 8, 1],
    whip_pos: WHIP_POS_12,
};
