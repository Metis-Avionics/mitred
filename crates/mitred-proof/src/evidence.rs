//! Merkle evidence tree over artifact hashes (proof, not harm —
//! and proof, not trust).
//!
//! Purpose: make a run's evidence checkable by anyone downstream
//! (vendor, auditor, bounty program) without trusting the
//! reporter. Every artifact as published, *after redaction*,
//! contributes its SHA-256 hash as a leaf; the tree root commits
//! to the whole set, and an inclusion proof shows one artifact
//! was in the set the root commits to.
//!
//! Hash scheme: RFC 6962 domain separation — leaf hash
//! `SHA256(0x00 || artifact_hash)`, node hash
//! `SHA256(0x01 || left || right)` — so a leaf preimage can never
//! be mistaken for a node preimage (second-preimage attack on the
//! tree shape). An odd node at a level is promoted unchanged to
//! the next level. Leaves are sorted by artifact hash before the
//! tree is built, so the root is deterministic regardless of
//! insertion order; duplicate artifact hashes are refused (the
//! same evidence twice is one artifact, and a duplicate would
//! make proof indices ambiguous).
//!
//! What the tree proves, honestly: that nothing changed *since
//! the root was computed*. It does not prove the evidence was
//! true when captured. A bare root is UNSIGNED
//! ([`ROOT_SIGNING_STATUS`]) and only binds whoever publishes it;
//! [`EvidenceTree::sign_root`] produces a [`SignedEvidenceRoot`]
//! (ML-DSA-65 over root + leaf count + signer + timestamp) when a
//! custodied signer is presented. Transparency-log anchoring of
//! the signed root remains owed and is not claimed here.
//!
//! Fail-closed edges: an empty artifact set is refused (no root
//! is invented for an empty run); a single leaf's root is its
//! leaf hash; verification returns `false` for any tampered
//! leaf, sibling, index, leaf count or root — never an error the
//! caller can mistake for success, never a panic.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signing status of every root this module produces. Recorded
/// closure: no key infrastructure exists in this crate, so roots
/// are unsigned and must be presented as such.
pub const ROOT_SIGNING_STATUS: &str = "UNSIGNED — bare root is a hash commitment only, not a signed attestation; sign via EvidenceTree::sign_root with a custodied ML-DSA-65 signer (transparency anchoring still owed)";

/// RFC 6962 domain-separation prefixes.
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// SHA-256 of an artifact's bytes as published, after redaction.
/// The caller redacts first — the leaf must commit to what is
/// published, never to a raw capture holding secrets.
#[must_use]
pub fn hash_artifact(published_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(published_bytes).into()
}

/// Leaf hash of an artifact hash: `SHA256(0x00 || artifact_hash)`.
#[must_use]
pub fn leaf_hash(artifact_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(artifact_hash);
    hasher.finalize().into()
}

/// Node hash: `SHA256(0x01 || left || right)`.
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Lowercase hex for a hash (roots are published as hex).
#[must_use]
pub fn hash_hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// An inclusion proof for one leaf: its index in the sorted leaf
/// order, the leaf count the proof was minted under, and one
/// sibling per tree level (`None` where the node was the odd one
/// promoted unchanged). Verification needs nothing else — the
/// artifact hash, this proof, and the published root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Index of the leaf in sorted-leaf order.
    pub leaf_index: usize,
    /// Number of leaves in the tree the proof was minted from.
    pub leaf_count: usize,
    /// Sibling hash per level, bottom-up; `None` = promoted.
    pub siblings: Vec<Option<[u8; 32]>>,
}

/// Levels in a tree of `leaf_count` leaves (0 for a single leaf).
fn level_count(leaf_count: usize) -> usize {
    let mut levels = 0;
    let mut width = leaf_count;
    while width > 1 {
        width = width.div_ceil(2);
        levels += 1;
    }
    levels
}

/// A Merkle tree over one run's artifact hashes (post-redaction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceTree {
    /// Artifact hashes in sorted (leaf) order.
    artifact_hashes: Vec<[u8; 32]>,
    /// Leaf hashes in the same order.
    leaf_hashes: Vec<[u8; 32]>,
    /// The root hash (the single leaf hash for a one-leaf tree).
    root: [u8; 32],
}

impl EvidenceTree {
    /// Build a tree from artifact hashes. The hashes are sorted
    /// first, so insertion order never changes the root. Refuses
    /// (fail-closed): an empty set, and duplicate artifact hashes.
    pub fn from_artifact_hashes(artifact_hashes: &[[u8; 32]]) -> Result<Self, MitredError> {
        if artifact_hashes.is_empty() {
            return Err(MitredError::InvalidInput(
                "evidence tree: no artifacts — an empty run has no root to publish".to_string(),
            ));
        }
        let mut sorted: Vec<[u8; 32]> = artifact_hashes.to_vec();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(MitredError::InvalidInput(
                "evidence tree: duplicate artifact hash — the same evidence twice is one artifact"
                    .to_string(),
            ));
        }
        // Rayon ordered map: leaf order = sorted order at any thread
        // count, so the root is bit-identical serial vs parallel.
        let (leaf_hashes, _backend) =
            mitred_compute::map_ordered(&sorted, mitred_compute::Preference::Auto, leaf_hash);
        let root = compute_root(&leaf_hashes);
        Ok(Self {
            artifact_hashes: sorted,
            leaf_hashes,
            root,
        })
    }

    /// The root hash. UNSIGNED — see [`ROOT_SIGNING_STATUS`].
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// The root as lowercase hex, for publication in a report.
    #[must_use]
    pub fn root_hex(&self) -> String {
        hash_hex(&self.root)
    }

    /// Number of leaves.
    #[must_use]
    pub fn leaf_count(&self) -> usize {
        self.leaf_hashes.len()
    }

    /// Artifact hashes in sorted (leaf) order.
    #[must_use]
    pub fn artifact_hashes(&self) -> &[[u8; 32]] {
        &self.artifact_hashes
    }

    /// Inclusion proof for the leaf at `leaf_index` (sorted
    /// order), or `None` when the index is out of range.
    #[must_use]
    pub fn proof(&self, leaf_index: usize) -> Option<InclusionProof> {
        if leaf_index >= self.leaf_hashes.len() {
            return None;
        }
        let mut siblings = Vec::with_capacity(level_count(self.leaf_hashes.len()));
        let mut level: Vec<[u8; 32]> = self.leaf_hashes.clone();
        let mut index = leaf_index;
        while level.len() > 1 {
            let sibling = if index.is_multiple_of(2) {
                level.get(index + 1).copied()
            } else {
                Some(level[index - 1])
            };
            siblings.push(sibling);
            level = next_level(&level);
            index /= 2;
        }
        Some(InclusionProof {
            leaf_index,
            leaf_count: self.leaf_hashes.len(),
            siblings,
        })
    }

    /// Inclusion proof for one artifact hash, or `None` when the
    /// artifact is not in this tree.
    #[must_use]
    pub fn proof_for(&self, artifact_hash: &[u8; 32]) -> Option<InclusionProof> {
        let index = self.artifact_hashes.binary_search(artifact_hash).ok()?;
        self.proof(index)
    }

    /// Verify `artifact_hash` against this tree's root under
    /// `proof`. Fail-closed: any inconsistency is `false`.
    #[must_use]
    pub fn verify(&self, artifact_hash: &[u8; 32], proof: &InclusionProof) -> bool {
        // The tree knows its own leaf count: a proof minted under a
        // different count refuses here even when the path shape (and
        // therefore the standalone recomputation) is identical —
        // the root alone does not bind the count (see
        // `verify_inclusion`). Found by the unhappy-path proptest
        // 2026-12-19.
        proof.leaf_count == self.leaf_count() && verify_inclusion(artifact_hash, proof, &self.root)
    }
}

/// One tree level up: pair neighbours, promote an odd tail.
fn next_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => node_hash(left, right),
            [only] => *only,
            _ => unreachable!("chunks(2) yields 1 or 2 items"),
        })
        .collect()
}

/// Root of a non-empty leaf-hash level.
fn compute_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level[0]
}

/// Verify an inclusion proof standalone: the artifact hash, the
/// proof, and the published root are all a downstream checker
/// needs. The `leaf_count` inside the proof must match the count
/// published alongside the root: the root alone does not bind the
/// count when a different count yields the identical path shape,
/// so a checker that trusts a presenter-supplied count has not
/// verified the tree size. Fail-closed — `false` for an out-of-range index, a
/// sibling count that does not match the claimed leaf count, a
/// sibling present where promotion requires `None` (or absent
/// where a pair requires one), or a recomputed root that differs
/// from `root` in any byte.
#[must_use]
pub fn verify_inclusion(artifact_hash: &[u8; 32], proof: &InclusionProof, root: &[u8; 32]) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }
    if proof.siblings.len() != level_count(proof.leaf_count) {
        return false;
    }
    let mut current = leaf_hash(artifact_hash);
    let mut index = proof.leaf_index;
    let mut width = proof.leaf_count;
    for sibling in &proof.siblings {
        let is_odd_tail = index == width - 1 && width % 2 == 1;
        match (is_odd_tail, sibling) {
            // Promoted unchanged: no sibling may be claimed.
            (true, None) => {}
            (true, Some(_)) => return false,
            // Paired: a sibling is required, on the side the
            // index parity dictates.
            (false, Some(sibling)) => {
                current = if index.is_multiple_of(2) {
                    node_hash(&current, sibling)
                } else {
                    node_hash(sibling, &current)
                };
            }
            (false, None) => return false,
        }
        index /= 2;
        width = width.div_ceil(2);
    }
    current == *root
}

/// Signing seam for evidence roots. Same shape as mitred-verify's
/// `PolicySigner` (seed file / OS keyring / PKCS#11 custody); kept
/// local so mitred-proof does not depend on the policy crate.
/// Implementors sign exactly the canonical bytes handed to them;
/// domain separation lives in [`signed_root_bytes`].
pub trait RootSigner {
    fn signer_id(&self) -> &str;
    fn verifying_key_bytes(&self) -> Vec<u8>;
    /// # Errors
    /// A reason string; never includes key material.
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String>;
}

/// ML-DSA-65 signed evidence root. Binds root, leaf count (the root
/// alone does not bind it), signer identity and signing time.
/// Verifying key is carried for checking, not trusted by carriage:
/// a checker must anchor it (trust file / pinned key) or the
/// signature proves only self-consistency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEvidenceRoot {
    pub root: [u8; 32],
    pub leaf_count: usize,
    pub signer_id: String,
    pub signed_at: String,
    pub verifying_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Canonical domain-separated bytes a root signature commits to.
#[must_use]
pub fn signed_root_bytes(
    root: &[u8; 32],
    leaf_count: usize,
    signer_id: &str,
    signed_at: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"mitred-evidence-root-v1\0");
    out.extend_from_slice(root);
    out.extend_from_slice(&(leaf_count as u64).to_be_bytes());
    for field in [signer_id, signed_at] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

impl EvidenceTree {
    /// Sign this tree's root with a custodied signer. Refuses an
    /// empty signer id/timestamp and a non-ML-DSA-65 verifying key;
    /// never falls back to an unsigned root on signing failure.
    ///
    /// # Errors
    /// Named refusal; no partial attestation is produced.
    pub fn sign_root(
        &self,
        signer: &dyn RootSigner,
        signed_at: &str,
    ) -> Result<SignedEvidenceRoot, String> {
        if signer.signer_id().trim().is_empty() {
            return Err("evidence root signer id must be non-empty; refusing".into());
        }
        if signed_at.trim().is_empty() {
            return Err("evidence root signed_at must be non-empty; refusing".into());
        }
        let verifying_key = signer.verifying_key_bytes();
        if verifying_key.len() != 1952 {
            return Err(format!(
                "evidence root verifying key is {} bytes, ML-DSA-65 requires 1952; refusing",
                verifying_key.len()
            ));
        }
        let bytes = signed_root_bytes(&self.root, self.leaf_count(), signer.signer_id(), signed_at);
        let signature = signer.sign(&bytes)?;
        let signed = SignedEvidenceRoot {
            root: self.root,
            leaf_count: self.leaf_count(),
            signer_id: signer.signer_id().to_string(),
            signed_at: signed_at.to_string(),
            verifying_key,
            signature,
        };
        // Self-check before release: a signer returning garbage
        // must not mint an unverifiable attestation.
        if !verify_signed_root(&signed) {
            return Err("evidence root signature does not verify; refusing to release".into());
        }
        Ok(signed)
    }
}

/// Verify a signed root fail-closed: any malformed key/signature,
/// empty field, zero leaf count or byte difference is `false`.
/// Anchoring `verifying_key` to a trusted identity is the
/// checker's duty (see [`SignedEvidenceRoot`]).
#[must_use]
pub fn verify_signed_root(signed: &SignedEvidenceRoot) -> bool {
    if signed.leaf_count == 0
        || signed.signer_id.trim().is_empty()
        || signed.signed_at.trim().is_empty()
    {
        return false;
    }
    let Ok(vk) = <ml_dsa::VerifyingKey<ml_dsa::MlDsa65> as ml_dsa::KeyInit>::new_from_slice(
        &signed.verifying_key,
    ) else {
        return false;
    };
    let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signed.signature.as_slice())
    else {
        return false;
    };
    let bytes = signed_root_bytes(
        &signed.root,
        signed.leaf_count,
        &signed.signer_id,
        &signed.signed_at,
    );
    <ml_dsa::VerifyingKey<ml_dsa::MlDsa65> as ml_dsa::Verifier<
        ml_dsa::Signature<ml_dsa::MlDsa65>,
    >>::verify(&vk, &bytes, &sig)
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(label: &str) -> [u8; 32] {
        hash_artifact(label.as_bytes())
    }

    /// Independent leaf/node computation for the known-root test:
    /// written out from the RFC 6962 scheme, not via the module's
    /// own helpers, so the test pins the wire format.
    fn expected_leaf(artifact_hash: &[u8; 32]) -> [u8; 32] {
        let mut data = vec![0x00_u8];
        data.extend_from_slice(artifact_hash);
        Sha256::digest(&data).into()
    }

    fn expected_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut data = vec![0x01_u8];
        data.extend_from_slice(left);
        data.extend_from_slice(right);
        Sha256::digest(&data).into()
    }

    #[test]
    fn known_root_for_fixed_leaves() {
        let a = artifact("artifact-a");
        let b = artifact("artifact-b");
        let c = artifact("artifact-c");
        let mut sorted = [a, b, c];
        sorted.sort_unstable();
        let leaves: Vec<[u8; 32]> = sorted.iter().map(expected_leaf).collect();
        // Three leaves: node(l0, l1) pairs with promoted l2.
        let expected_root = expected_node(&expected_node(&leaves[0], &leaves[1]), &leaves[2]);
        let tree = EvidenceTree::from_artifact_hashes(&[a, b, c]).expect("tree builds");
        assert_eq!(tree.root(), expected_root);
        assert_eq!(tree.root_hex(), hash_hex(&expected_root));
        assert_eq!(tree.root_hex().len(), 64);
    }

    #[test]
    fn root_is_deterministic_regardless_of_insertion_order() {
        let hashes: Vec<[u8; 32]> = (0..7).map(|i| artifact(&format!("artifact-{i}"))).collect();
        let forward = EvidenceTree::from_artifact_hashes(&hashes).expect("builds");
        let mut reversed = hashes.clone();
        reversed.reverse();
        let backward = EvidenceTree::from_artifact_hashes(&reversed).expect("builds");
        assert_eq!(forward, backward);
        assert_eq!(forward.root_hex(), backward.root_hex());
    }

    #[test]
    fn empty_and_duplicate_sets_are_refused() {
        assert!(matches!(
            EvidenceTree::from_artifact_hashes(&[]),
            Err(MitredError::InvalidInput(msg)) if msg.contains("no artifacts")
        ));
        let a = artifact("artifact-a");
        assert!(matches!(
            EvidenceTree::from_artifact_hashes(&[a, a]),
            Err(MitredError::InvalidInput(msg)) if msg.contains("duplicate")
        ));
    }

    #[test]
    fn single_leaf_root_is_the_leaf_hash() {
        let a = artifact("only");
        let tree = EvidenceTree::from_artifact_hashes(&[a]).expect("builds");
        assert_eq!(tree.root(), expected_leaf(&a));
        let proof = tree.proof_for(&a).expect("proof");
        assert!(proof.siblings.is_empty());
        assert!(tree.verify(&a, &proof));
        assert!(verify_inclusion(&a, &proof, &tree.root()));
    }

    #[test]
    fn inclusion_proofs_roundtrip_for_every_leaf() {
        for n in 1..=9_usize {
            let hashes: Vec<[u8; 32]> = (0..n)
                .map(|i| artifact(&format!("n{n}-artifact-{i}")))
                .collect();
            let tree = EvidenceTree::from_artifact_hashes(&hashes).expect("builds");
            assert_eq!(tree.leaf_count(), n);
            for hash in &hashes {
                let proof = tree.proof_for(hash).expect("proof for member");
                assert!(tree.verify(hash, &proof), "n={n}");
                assert!(verify_inclusion(hash, &proof, &tree.root()), "n={n}");
            }
            assert!(tree.proof(n).is_none(), "out-of-range index, n={n}");
            assert!(tree.proof_for(&artifact("not-a-member")).is_none());
        }
    }

    #[test]
    fn tampering_is_rejected_fail_closed() {
        let hashes: Vec<[u8; 32]> = (0..5).map(|i| artifact(&format!("artifact-{i}"))).collect();
        let tree = EvidenceTree::from_artifact_hashes(&hashes).expect("builds");
        let member = tree.artifact_hashes()[2];
        let proof = tree.proof_for(&member).expect("proof");
        assert!(tree.verify(&member, &proof));

        // Tampered leaf: a different artifact under the same proof.
        let mut tampered_leaf = member;
        tampered_leaf[0] ^= 0x01;
        assert!(!tree.verify(&tampered_leaf, &proof));

        // Tampered sibling.
        let mut bad_proof = proof.clone();
        let sibling = bad_proof.siblings[0].as_mut().expect("paired at level 0");
        sibling[31] ^= 0x80;
        assert!(!tree.verify(&member, &bad_proof));

        // Tampered root.
        let mut bad_root = tree.root();
        bad_root[0] ^= 0x01;
        assert!(!verify_inclusion(&member, &proof, &bad_root));

        // Wrong index / leaf count / sibling count.
        let mut wrong_index = proof.clone();
        wrong_index.leaf_index = (wrong_index.leaf_index + 1) % wrong_index.leaf_count;
        assert!(!tree.verify(&member, &wrong_index));
        // A leaf count that changes the tree shape is rejected.
        // (A count with the identical path shape, e.g. 5 -> 6 for
        // this leaf, recomputes the same root: the root alone does
        // not bind the count, so leaf_count must be published with
        // the root and taken from that record, not from the proof
        // presenter — see verify_inclusion.)
        let mut wrong_count = proof.clone();
        wrong_count.leaf_count = 4;
        assert!(!tree.verify(&member, &wrong_count));
        let mut short_proof = proof.clone();
        short_proof.siblings.pop();
        assert!(!tree.verify(&member, &short_proof));
        let mut zero_count = proof.clone();
        zero_count.leaf_count = 0;
        assert!(!tree.verify(&member, &zero_count));

        // A proof from another tree does not verify here.
        let other_hashes: Vec<[u8; 32]> = (0..5).map(|i| artifact(&format!("other-{i}"))).collect();
        let other = EvidenceTree::from_artifact_hashes(&other_hashes).expect("builds");
        let foreign = other.proof(2).expect("proof");
        assert!(!verify_inclusion(&member, &foreign, &tree.root()));
    }

    #[test]
    fn domain_separation_leaf_is_not_a_bare_or_node_hash() {
        let a = artifact("artifact-a");
        assert_ne!(leaf_hash(&a), a);
        assert_ne!(leaf_hash(&a), node_hash(&a, &a));
        // The artifact hash itself is plain SHA-256 of the bytes.
        assert_eq!(a, <[u8; 32]>::from(Sha256::digest(b"artifact-a")));
    }

    #[test]
    fn root_signing_closure_is_recorded_unsigned() {
        assert!(ROOT_SIGNING_STATUS.starts_with("UNSIGNED"));
    }

    struct EphemeralSigner {
        id: String,
        seed: Vec<u8>,
        vk: Vec<u8>,
    }
    impl EphemeralSigner {
        fn new(id: &str) -> Self {
            let sk = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Generate>::generate();
            let seed = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::KeyExport>::to_bytes(&sk)
                .as_slice()
                .to_vec();
            let vk = <ml_dsa::VerifyingKey<ml_dsa::MlDsa65> as ml_dsa::KeyExport>::to_bytes(
                &<ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Keypair>::verifying_key(&sk),
            )
            .as_slice()
            .to_vec();
            Self {
                id: id.into(),
                seed,
                vk,
            }
        }
    }
    impl RootSigner for EphemeralSigner {
        fn signer_id(&self) -> &str {
            &self.id
        }
        fn verifying_key_bytes(&self) -> Vec<u8> {
            self.vk.clone()
        }
        fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, String> {
            let sk = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::KeyInit>::new_from_slice(
                &self.seed,
            )
            .map_err(|_| "seed".to_string())?;
            let sig = <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Signer<
                ml_dsa::Signature<ml_dsa::MlDsa65>,
            >>::try_sign(&sk, bytes)
            .map_err(|_| "sign".to_string())?;
            Ok(
                <ml_dsa::Signature<ml_dsa::MlDsa65> as ml_dsa::SignatureEncoding>::to_bytes(&sig)
                    .as_slice()
                    .to_vec(),
            )
        }
    }

    #[test]
    fn signed_root_verifies_and_tampering_refuses() {
        let tree =
            EvidenceTree::from_artifact_hashes(&[artifact("a"), artifact("b"), artifact("c")])
                .expect("tree");
        let signer = EphemeralSigner::new("evidence-signer-test");
        let signed = tree
            .sign_root(&signer, "2026-12-25T19:30:00Z")
            .expect("sign");
        assert!(verify_signed_root(&signed));
        assert_eq!(signed.leaf_count, 3);
        for mutate in [
            |s: &mut SignedEvidenceRoot| s.root[0] ^= 1,
            |s: &mut SignedEvidenceRoot| s.leaf_count = 4,
            |s: &mut SignedEvidenceRoot| s.signer_id = "other".into(),
            |s: &mut SignedEvidenceRoot| s.signed_at = "2026-12-26T00:00:00Z".into(),
            |s: &mut SignedEvidenceRoot| s.signature[0] ^= 1,
            |s: &mut SignedEvidenceRoot| s.verifying_key.truncate(100),
        ] {
            let mut bad = signed.clone();
            mutate(&mut bad);
            assert!(!verify_signed_root(&bad));
        }
        // Wrong-key signature under claimed identity refuses.
        let other = EphemeralSigner::new("evidence-signer-test");
        let mut swapped = signed.clone();
        swapped.verifying_key = other.vk.clone();
        assert!(!verify_signed_root(&swapped));
        assert!(tree.sign_root(&signer, "").is_err());
        assert!(
            tree.sign_root(&EphemeralSigner::new(" "), "2026-12-25T19:30:00Z")
                .is_err()
        );
    }
    #[test]
    fn rayon_leaf_path_root_bit_identical_to_serial_oracle() {
        let hashes: Vec<[u8; 32]> = (0..1_001).map(|i| artifact(&format!("leaf-{i}"))).collect();
        let tree = EvidenceTree::from_artifact_hashes(&hashes).expect("builds");
        let mut sorted = hashes.clone();
        sorted.sort();
        let serial_leaves: Vec<[u8; 32]> = sorted.iter().map(leaf_hash).collect();
        assert_eq!(tree.root(), compute_root(&serial_leaves));
    }
}
