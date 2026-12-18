//! Fuzz target: Merkle consistency-proof verification.
//!
//! Builds a small tree from the input, generates a real consistency
//! proof, then verifies it against arbitrary (usually wrong) roots.

#![no_main]

use confium_transparency::entry::{ArtifactType, MerkleEntry};
use confium_transparency::merkle::{Hash, MerkleTree};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }

    // Cap at 16 leaves so each fuzz iteration is fast.
    let n_leaves = (data[0] as usize % 16) + 1;
    let mut tree = MerkleTree::new();
    for i in 0..n_leaves as u64 {
        let hash_byte = data[(i as usize + 1) % data.len()];
        let hash = [hash_byte.wrapping_add(i as u8); 32];
        let entry = MerkleEntry::new(i, ArtifactType::CertificateIssuance, hash);
        tree.append(entry);
    }

    let old_size = (data.get(1).copied().unwrap_or(0) as usize) % (n_leaves + 1);
    let new_size = n_leaves;

    let mut old_root: Hash = [0u8; 32];
    let mut new_root: Hash = [0u8; 32];
    for i in 0..32 {
        old_root[i] = data.get(2 + i).copied().unwrap_or(0);
        new_root[i] = data.get(34 + i).copied().unwrap_or(0);
    }

    let Ok(proof) = tree.consistency_proof(old_size) else {
        return;
    };
    let _ = tree.verify_consistency(old_root, new_root, old_size, new_size, &proof);
});
