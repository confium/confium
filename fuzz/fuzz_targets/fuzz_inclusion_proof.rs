//! Fuzz target: Merkle inclusion-proof verification.
//!
//! Builds a proof from arbitrary bytes and verifies it against an
//! arbitrary root; the verifier must not panic on any input.

#![no_main]

use confium_transparency::entry::{ArtifactType, MerkleEntry};
use confium_transparency::merkle::{Hash, InclusionProof, MerkleTree, ProofStep, Side};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 {
        return;
    }
    let (root_bytes, rest) = data.split_at(32);
    let mut root: Hash = [0u8; 32];
    root.copy_from_slice(root_bytes);

    let entry = MerkleEntry::new(
        0,
        ArtifactType::ThresholdSignature,
        [rest.first().copied().unwrap_or(0); 32],
    );

    let steps: Vec<ProofStep> = rest
        .chunks(33)
        .take(32)
        .filter(|c| c.len() == 33)
        .map(|c| {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&c[0..32]);
            let side = if c[32] & 1 == 0 {
                Side::Left
            } else {
                Side::Right
            };
            ProofStep {
                sibling: hash,
                side,
            }
        })
        .collect();

    let proof = InclusionProof { sequence: 0, steps };
    let _ = MerkleTree::verify_inclusion(&entry, &proof, root);
});
