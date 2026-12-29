//! Word-parallel Boolean-MPC `Keccak-f[1600]`, `SHA3-512`, and `SHAKE256`
//! over 64-bit Beaver triples (`GF(2)^64`).
//!
//! All linear Keccak steps (`theta`, `rho`, `pi`, `iota`) run locally with
//! zero interaction; only the non-linear `chi` layer consumes 25 64-bit
//! Beaver triples per round (600 lane triples = 38,400 bit triples per
//! permutation, 24 online rounds).

use zeroize::Zeroize;

use crate::error::{Error, Result};

/// Keccak-f[1600] round constants (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Keccak-f[1600] rotation offsets indexed by `x + 5 * y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

pub use confium_tc::boolean_mpc::{LaneBeaverPool, LaneBeaverShare};

impl From<confium_tc::boolean_mpc::BooleanMpcError> for Error {
    fn from(e: confium_tc::boolean_mpc::BooleanMpcError) -> Self {
        match e {
            confium_tc::boolean_mpc::BooleanMpcError::PartyCountZero => {
                Error::RosterConfig("party count must be positive")
            }
            confium_tc::boolean_mpc::BooleanMpcError::PartyCountMismatch { .. } => {
                Error::RosterConfig("party count mismatch")
            }
            confium_tc::boolean_mpc::BooleanMpcError::Randomness(msg) => Error::Randomness(msg),
            confium_tc::boolean_mpc::BooleanMpcError::TooFewParties { .. } => {
                Error::RosterConfig("at least two parties are required")
            }
            confium_tc::boolean_mpc::BooleanMpcError::MacCheckFailed { parties }
            | confium_tc::boolean_mpc::BooleanMpcError::ZqMacCheckFailed { parties } => {
                Error::MacCheckFailed { parties }
            }
            confium_tc::boolean_mpc::BooleanMpcError::Ot(_) => {
                Error::MalformedShare("OT preprocessing failed")
            }
        }
    }
}

/// Evaluate `Keccak-f[1600]` in Boolean MPC over XOR-shared 25-lane states.
///
/// Consumes exactly `24 * 25 = 600` 64-bit Beaver triples per call (24 online
/// communication rounds, one per `chi` layer).
///
/// # Errors
///
/// Propagates errors from [`LaneBeaverPool::and_lanes`].
pub fn mpc_keccak_f1600(states: &mut [[u64; 25]], pool: &mut LaneBeaverPool) -> Result<()> {
    let n = states.len();
    if n != pool.party_count() {
        return Err(Error::RosterConfig("state party count mismatch"));
    }

    let mut b_states = vec![[0u64; 25]; n];
    let mut lhs = vec![vec![0u64; 25]; n];
    let mut rhs = vec![vec![0u64; 25]; n];

    for &rc in &RC {
        // Theta + Rho + Pi: 100% linear (local per party, 0 rounds).
        for p in 0..n {
            let a = &states[p];
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            let mut d = [0u64; 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            let b = &mut b_states[p];
            for y in 0..5 {
                for (x, &dx) in d.iter().enumerate() {
                    let idx = x + 5 * y;
                    let after_theta = a[idx] ^ dx;
                    let pi_x = y;
                    let pi_y = (2 * x + 3 * y) % 5;
                    b[pi_x + 5 * pi_y] = after_theta.rotate_left(RHO[idx]);
                }
            }
            // Prepare Chi inputs: `lhs = ~B[x+1, y]` (party 0 flips all bits), `rhs = B[x+2, y]`.
            for y in 0..5 {
                for x in 0..5 {
                    let idx = x + 5 * y;
                    let b1 = b[((x + 1) % 5) + 5 * y];
                    let b2 = b[((x + 2) % 5) + 5 * y];
                    lhs[p][idx] = if p == 0 { !b1 } else { b1 };
                    rhs[p][idx] = b2;
                }
            }
        }

        // Chi non-linear AND across all 25 lanes in parallel (1 online round).
        let prod = pool.and_lanes(&lhs, &rhs)?;

        // Finish Chi + Iota (party 0 XORs round constant into lane 0).
        for p in 0..n {
            for idx in 0..25 {
                states[p][idx] = b_states[p][idx] ^ prod[p][idx];
            }
        }
        states[0][0] ^= rc;
    }

    for st in &mut b_states {
        st.zeroize();
    }
    Ok(())
}

/// XOR a byte slice into a party's 25-lane Keccak state starting at byte `offset`.
fn xor_bytes_into_state(state: &mut [u64; 25], offset: usize, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        let pos = offset + i;
        state[pos / 8] ^= u64::from(b) << ((pos % 8) * 8);
    }
}

/// Read `len` bytes out of a party's 25-lane Keccak state starting at byte 0.
fn read_bytes_from_state(state: &[u64; 25], out: &mut [u8]) {
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = ((state[i / 8] >> ((i % 8) * 8)) & 0xff) as u8;
    }
}

/// Evaluate a generic Keccak sponge (`rate`, `domain_sep`) in Boolean MPC on
/// `secret_prefix` (XOR-shared across parties) concatenated with `public_suffix`.
///
/// Returns per-party XOR-additive shares of `out_len` output bytes without
/// reconstructing any secret input or intermediate sponge state.
fn mpc_keccak_sponge(
    rate: usize,
    domain_sep: u8,
    secret_prefix_shares: &[Vec<u8>],
    public_suffix: &[u8],
    out_len: usize,
    pool: &mut LaneBeaverPool,
) -> Result<Vec<Vec<u8>>> {
    let n = secret_prefix_shares.len();
    if n != pool.party_count() {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let secret_len = secret_prefix_shares[0].len();
    if secret_prefix_shares.iter().any(|s| s.len() != secret_len) {
        return Err(Error::MalformedShare("secret prefix share length mismatch"));
    }

    let mut states = vec![[0u64; 25]; n];
    let mut pos = 0usize;

    // Absorb secret-shared prefix bytes.
    let mut off = 0usize;
    while off < secret_len {
        let take = (rate - pos).min(secret_len - off);
        for p in 0..n {
            xor_bytes_into_state(
                &mut states[p],
                pos,
                &secret_prefix_shares[p][off..off + take],
            );
        }
        pos += take;
        off += take;
        if pos == rate {
            mpc_keccak_f1600(&mut states, pool)?;
            pos = 0;
        }
    }

    // Absorb public suffix bytes (party 0 only).
    let mut pub_off = 0usize;
    while pub_off < public_suffix.len() {
        let take = (rate - pos).min(public_suffix.len() - pub_off);
        xor_bytes_into_state(&mut states[0], pos, &public_suffix[pub_off..pub_off + take]);
        pos += take;
        pub_off += take;
        if pos == rate {
            mpc_keccak_f1600(&mut states, pool)?;
            pos = 0;
        }
    }

    // Pad10*1 with domain separator (public: party 0 only).
    xor_bytes_into_state(&mut states[0], pos, &[domain_sep]);
    xor_bytes_into_state(&mut states[0], rate - 1, &[0x80]);
    mpc_keccak_f1600(&mut states, pool)?;

    // Squeeze `out_len` bytes per party.
    let mut out = vec![vec![0u8; out_len]; n];
    let mut written = 0usize;
    while written < out_len {
        let take = rate.min(out_len - written);
        for p in 0..n {
            read_bytes_from_state(&states[p], &mut out[p][written..written + take]);
        }
        written += take;
        if written < out_len {
            mpc_keccak_f1600(&mut states, pool)?;
        }
    }

    for st in &mut states {
        st.zeroize();
    }
    Ok(out)
}

/// Number of 64-bit lane Beaver triples consumed by [`mpc_sha3_512`].
#[must_use]
pub const fn triples_for_sha3_512(total_input_bytes: usize) -> usize {
    let rate = 72;
    let blocks = (total_input_bytes / rate) + 1;
    blocks * 600
}

/// Number of 64-bit lane Beaver triples consumed by [`mpc_shake256`].
#[must_use]
pub const fn triples_for_shake256(total_input_bytes: usize, out_len: usize) -> usize {
    let rate = 136;
    let absorb_blocks = (total_input_bytes / rate) + 1;
    let squeeze_extra = if out_len <= rate {
        0
    } else {
        (out_len - 1) / rate
    };
    (absorb_blocks + squeeze_extra) * 600
}

/// Boolean-MPC `SHA3-512(secret_prefix || public_suffix)` (FIPS 202, rate 72 B).
///
/// Used for FIPS 203 `G(m' || H(ek)) -> (K', r')` without revealing `m'`, `K'`, or `r'`.
///
/// # Errors
///
/// Propagates errors from the underlying Beaver pool.
pub fn mpc_sha3_512(
    secret_prefix_shares: &[Vec<u8>],
    public_suffix: &[u8],
    pool: &mut LaneBeaverPool,
) -> Result<Vec<[u8; 64]>> {
    let raw = mpc_keccak_sponge(72, 0x06, secret_prefix_shares, public_suffix, 64, pool)?;
    Ok(raw
        .into_iter()
        .map(|v| v.try_into().expect("64-byte SHA3-512 digest"))
        .collect())
}

/// Boolean-MPC `SHAKE256(secret_prefix || public_suffix, out_len)` (FIPS 202, rate 136 B).
///
/// Used for FIPS 203 `J(z || c) -> K_perp` and `PRF(r', N)` without revealing `z`, `r'`,
/// or the derived noise bytes.
///
/// # Errors
///
/// Propagates errors from the underlying Beaver pool.
pub fn mpc_shake256(
    secret_prefix_shares: &[Vec<u8>],
    public_suffix: &[u8],
    out_len: usize,
    pool: &mut LaneBeaverPool,
) -> Result<Vec<Vec<u8>>> {
    mpc_keccak_sponge(
        136,
        0x1f,
        secret_prefix_shares,
        public_suffix,
        out_len,
        pool,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest as _, Sha3_512};
    use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    fn xor_share(secret: &[u8], n: usize) -> Vec<Vec<u8>> {
        let mut shares = vec![vec![0u8; secret.len()]; n];
        let mut acc = vec![0u8; secret.len()];
        for s in shares.iter_mut().take(n - 1) {
            getrandom::fill(s).expect("rng");
            for (a, &b) in acc.iter_mut().zip(s.iter()) {
                *a ^= b;
            }
        }
        for i in 0..secret.len() {
            shares[n - 1][i] = secret[i] ^ acc[i];
        }
        shares
    }

    fn xor_open(shares: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; shares[0].len()];
        for s in shares {
            for (d, &b) in out.iter_mut().zip(s) {
                *d ^= b;
            }
        }
        out
    }

    #[test]
    fn mpc_sha3_512_matches_sha3_crate_bit_for_bit() {
        for n in [2usize, 3, 5] {
            let mut m = [0u8; 32];
            let mut h_ek = [0u8; 32];
            getrandom::fill(&mut m).expect("rng");
            getrandom::fill(&mut h_ek).expect("rng");

            let mut expected = Sha3_512::new();
            sha3::Digest::update(&mut expected, m);
            sha3::Digest::update(&mut expected, h_ek);
            let expected = expected.finalize();

            let m_shares = xor_share(&m, n);
            let need = triples_for_sha3_512(m.len() + h_ek.len());
            let mut pool = LaneBeaverPool::generate(n, need).expect("pool");
            let out_shares = mpc_sha3_512(&m_shares, &h_ek, &mut pool).expect("sha3_512");
            let opened: Vec<u8> =
                xor_open(&out_shares.iter().map(|a| a.to_vec()).collect::<Vec<_>>());
            assert_eq!(opened.as_slice(), expected.as_slice());
            assert_eq!(pool.remaining(), 0);
        }
    }

    #[test]
    fn mpc_shake256_matches_shake_crate_multi_block_absorb_and_squeeze() {
        let n = 3usize;
        let mut z = [0u8; 32];
        let mut ct = vec![0u8; 1088]; // ML-KEM-768 ciphertext -> 9 absorb blocks!
        getrandom::fill(&mut z).expect("rng");
        getrandom::fill(&mut ct).expect("rng");

        // Test both J(z || c) (32B out) and PRF(r, N) (192B out -> 2 squeeze blocks).
        for (suffix, out_len) in [(&ct[..], 32usize), (&[7u8][..], 192usize)] {
            let mut xof = shake::Shake256::default();
            xof.update(&z);
            xof.update(suffix);
            let mut expected = vec![0u8; out_len];
            xof.finalize_xof().read(&mut expected);

            let z_shares = xor_share(&z, n);
            let need = triples_for_shake256(z.len() + suffix.len(), out_len);
            let mut pool = LaneBeaverPool::generate(n, need).expect("pool");
            let out_shares = mpc_shake256(&z_shares, suffix, out_len, &mut pool).expect("shake256");
            assert_eq!(xor_open(&out_shares), expected);
            assert_eq!(pool.remaining(), 0);
        }
    }
}
