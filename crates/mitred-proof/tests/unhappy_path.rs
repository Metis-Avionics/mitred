//! Unhappy-path battery (2026-12-19): Merkle evidence invariants
//! under proptest (proptest is already in the workspace lockfile —
//! adopted, not built; see docs/unhappy-path.md). Determinism:
//! insertion order never changes the root. Tamper: any flipped
//! sibling/root/index/leaf-count fails verification closed.

use mitred_proof::{EvidenceTree, hash_artifact, verify_inclusion};
use proptest::prelude::*;

fn hashes(seeds: &[u8]) -> Vec<[u8; 32]> {
    // Distinct artifact hashes from distinct seeds.
    let mut seen = std::collections::BTreeSet::new();
    seeds
        .iter()
        .filter(|s| seen.insert(**s))
        .map(|s| hash_artifact(&[*s, s.wrapping_add(1)]))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn merkle_root_is_insertion_order_independent(
        seeds in proptest::collection::vec(any::<u8>(), 1..=24),
        rotate in 0usize..24,
    ) {
        let leaves = hashes(&seeds);
        prop_assume!(!leaves.is_empty());
        let forward = EvidenceTree::from_artifact_hashes(&leaves).expect("tree");
        let mut shuffled = leaves.clone();
        let r = rotate % shuffled.len();
        shuffled.rotate_left(r);
        shuffled.reverse();
        let reordered = EvidenceTree::from_artifact_hashes(&shuffled).expect("tree");
        prop_assert_eq!(forward.root(), reordered.root());
        prop_assert_eq!(forward.root_hex(), reordered.root_hex());
        // Every leaf's inclusion proof verifies against the root.
        for leaf in &leaves {
            let proof = forward.proof_for(leaf).expect("proof");
            prop_assert!(verify_inclusion(leaf, &proof, &forward.root()));
            prop_assert!(forward.verify(leaf, &proof));
        }
        // A leaf not in the tree has no proof.
        let outsider = hash_artifact(b"not-in-this-tree");
        if !leaves.contains(&outsider) {
            prop_assert!(forward.proof_for(&outsider).is_none());
        }
    }

    #[test]
    fn merkle_tampering_always_fails_closed(
        seeds in proptest::collection::vec(any::<u8>(), 2..=16),
        flip in 0usize..32,
    ) {
        let leaves = hashes(&seeds);
        prop_assume!(leaves.len() >= 2);
        let tree = EvidenceTree::from_artifact_hashes(&leaves).expect("tree");
        let leaf = leaves[0];
        let proof = tree.proof_for(&leaf).expect("proof");
        // Tampered root.
        let mut bad_root = tree.root();
        bad_root[flip] ^= 0xff;
        prop_assert!(!verify_inclusion(&leaf, &proof, &bad_root));
        // Tampered leaf.
        let mut bad_leaf = leaf;
        bad_leaf[flip] ^= 0xff;
        prop_assert!(!verify_inclusion(&bad_leaf, &proof, &tree.root()));
        // Tampered sibling (when the proof carries one).
        if let Some(sibling) = proof.siblings.iter().flatten().next() {
            let mut bad_proof = proof.clone();
            let pos = bad_proof.siblings.iter().position(|s| s.is_some()).expect("sibling");
            let mut forged = *sibling;
            forged[flip] ^= 0xff;
            bad_proof.siblings[pos] = Some(forged);
            prop_assert!(!verify_inclusion(&leaf, &bad_proof, &tree.root()));
        }
        // Wrong leaf count: the tree-bound verify refuses any
        // count but its own. (Standalone `verify_inclusion` cannot
        // bind the count when the path shape is identical — the
        // documented limitation a downstream checker closes by
        // comparing the published count.)
        let mut bad_count = proof.clone();
        bad_count.leaf_count += 1;
        prop_assert!(!tree.verify(&leaf, &bad_count));
        // A count whose level shape differs refuses standalone too.
        let mut bad_shape = proof.clone();
        bad_shape.leaf_count = 1usize << (proof.siblings.len() + 2);
        prop_assert!(!verify_inclusion(&leaf, &bad_shape, &tree.root()));
        let mut bad_index = proof;
        bad_index.leaf_index = bad_index.leaf_count + 1;
        prop_assert!(!verify_inclusion(&leaf, &bad_index, &tree.root()));
    }
}

#[test]
fn merkle_empty_and_duplicate_sets_refuse() {
    assert!(EvidenceTree::from_artifact_hashes(&[]).is_err());
    let leaf = hash_artifact(b"same evidence twice");
    assert!(EvidenceTree::from_artifact_hashes(&[leaf, leaf]).is_err());
}
