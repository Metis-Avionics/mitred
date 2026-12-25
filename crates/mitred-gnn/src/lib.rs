//! mitred-gnn: deterministic sparse GraphSAGE-lite structural
//! autoencoder over a frozen codegraph quad snapshot.
//!
//! Purpose: automate the *initial search* — propose where to look
//! first. Hard rule: **the GNN proposes, evidence disposes.** No score
//! from this crate is a verdict, a finding, a severity, or evidence.
//! [`CandidateProposal`] cannot represent a verdict (single-variant
//! state), priors are clamped and labelled UNCALIBRATED, and there is
//! no suppression API.
//!
//! Cold-start honesty: the labelled register is ~10 rows. A supervised
//! classifier on that would be fabrication, so there is no supervised
//! head. Training is unsupervised link reconstruction on the codegraph
//! itself. No accuracy claim is made anywhere in this crate; the only
//! measured numbers are on a labelled synthetic fixture
//! ([`evaluate_synthetic`]).
//!
//! Design lineage: theLiGI PR #7 sparse-GNN spec (CSR adjacency,
//! degree cap 32, latent 8, Adam structural autoencoder, seeded He
//! init, z-scored features, early stop, fail-closed memory caps),
//! GeLU as x·Φ(x) with Φ after mitred-economics `bsm.rs`, and
//! splitmix64/Adam patterns after mitred-matchgorithm (reimplemented
//! in-crate with attribution to keep this crate standalone).
#![forbid(unsafe_code)]

pub mod candidate;
pub mod eval;
pub mod graph;
pub mod math;
pub mod model;
pub mod rng;
pub mod snapshot;

pub use candidate::{
    CandidateProposal, PRIOR_MAX, PRIOR_MIN, ProposalState, baseline_scores, clamp_prior,
    node_anomaly_scores, propose_candidates, rank_by_score,
};
pub use eval::{SyntheticEvalReport, evaluate_synthetic, synthetic_fixture};
pub use graph::{
    CsrAdjacency, FEATURE_DIM, FEATURE_SCHEMA_VERSION, build_csr, build_features, node_facts,
};
pub use math::{gelu, gelu_derivative, normal_cdf};
pub use model::{
    HyperParams, ModelArtifact, SourceKind, SourceRecord, TrainStats, TrainingProvenance, embed,
    train,
};
pub use snapshot::{Edge, Node, NodeKind, Snapshot, SnapshotCaps, parse_nquads};

use std::fmt;

/// Typed, fail-closed errors. A partially parsed snapshot, an
/// unverifiable artifact, or an over-cap input is refused whole.
#[derive(Debug, Clone, PartialEq)]
pub enum GnnError {
    MalformedQuad {
        line: usize,
        reason: String,
    },
    CapExceeded {
        cap: &'static str,
        limit: usize,
        observed: usize,
    },
    EmptySnapshot,
    InvalidHyperParams(String),
    Artifact(String),
}

impl fmt::Display for GnnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedQuad { line, reason } => {
                write!(f, "malformed N-Quads at line {line}: {reason}")
            }
            Self::CapExceeded {
                cap,
                limit,
                observed,
            } => {
                write!(
                    f,
                    "cap {cap} exceeded: limit {limit}, observed {observed} (refused, fail-closed)"
                )
            }
            Self::EmptySnapshot => write!(f, "empty snapshot: no usable quads/edges"),
            Self::InvalidHyperParams(reason) => write!(f, "invalid hyperparameters: {reason}"),
            Self::Artifact(reason) => write!(f, "artifact refused: {reason}"),
        }
    }
}

impl std::error::Error for GnnError {}
