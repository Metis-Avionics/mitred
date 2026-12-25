//! 2-layer GraphSAGE-lite mean-aggregation encoder, GeLU hidden layer,
//! f64 throughout, latent 8 by default, splitmix64-seeded He init.
//! Trained as a structural autoencoder: link reconstruction with seeded
//! negative sampling, Adam, early stop on held-out edge loss.
//!
//! This is unsupervised. There is deliberately no supervised head: at
//! cold start the labelled register is ~10 rows, and a supervised
//! classifier on that would be fabrication.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::GnnError;
use crate::graph::{
    CsrAdjacency, FEATURE_DIM, FEATURE_SCHEMA_VERSION, build_csr, build_features, node_facts,
};
use crate::math::{gelu, gelu_derivative, sigmoid};
use crate::rng::{Adam, SplitMix64};
use crate::snapshot::Snapshot;

/// Artifact floats serialise as exact decimal strings: JSON number
/// parsing is not guaranteed bit-exact, and the artifact hash must
/// verify after a roundtrip. `format!("{:.17e}")` + std parse is.
mod exact_f64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:.17e}"))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        let text = String::deserialize(d)?;
        text.parse::<f64>().map_err(serde::de::Error::custom)
    }
}

mod exact_f64_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[f64], s: S) -> Result<S::Ok, S::Error> {
        let texts: Vec<String> = v.iter().map(|w| format!("{w:.17e}")).collect();
        serde::Serialize::serialize(&texts, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<f64>, D::Error> {
        let texts = Vec::<String>::deserialize(d)?;
        texts
            .iter()
            .map(|t| t.parse::<f64>().map_err(serde::de::Error::custom))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct HyperParams {
    pub hidden_dim: usize,
    pub latent_dim: usize,
    pub degree_cap: usize,
    #[serde(with = "exact_f64")]
    pub learning_rate: f64,
    pub max_epochs: usize,
    pub early_stop_patience: usize,
    /// Fraction of edges held out for early stopping, in (0, 0.5].
    pub holdout_fraction: f64,
}

impl Default for HyperParams {
    fn default() -> Self {
        Self {
            hidden_dim: 16,
            latent_dim: 8,
            degree_cap: 32,
            learning_rate: 0.01,
            max_epochs: 200,
            early_stop_patience: 25,
            holdout_fraction: 0.2,
        }
    }
}

impl HyperParams {
    fn validate(&self) -> Result<(), GnnError> {
        let bad = |reason: &str| GnnError::InvalidHyperParams(reason.to_string());
        if self.hidden_dim == 0 || self.hidden_dim > 128 {
            return Err(bad("hidden_dim must be in 1..=128"));
        }
        if self.latent_dim == 0 || self.latent_dim > 64 {
            return Err(bad("latent_dim must be in 1..=64"));
        }
        if self.degree_cap == 0 || self.degree_cap > 1024 {
            return Err(bad("degree_cap must be in 1..=1024"));
        }
        if !self.learning_rate.is_finite() || self.learning_rate <= 0.0 || self.learning_rate > 1.0
        {
            return Err(bad("learning_rate must be in (0, 1]"));
        }
        if self.max_epochs == 0 || self.max_epochs > 5000 {
            return Err(bad("max_epochs must be in 1..=5000 (epochs are capped)"));
        }
        if !(0.0..=0.5).contains(&self.holdout_fraction) || self.holdout_fraction == 0.0 {
            return Err(bad("holdout_fraction must be in (0, 0.5]"));
        }
        Ok(())
    }
}

/// Where training data came from. Synthetic data is labelled synthetic;
/// it can never be silently presented as register/intel data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Register,
    Intel,
    Synthetic,
    Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRecord {
    pub kind: SourceKind,
    pub label: String,
    /// SHA-256 hex of the source content, as supplied by the caller.
    pub hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrainingProvenance {
    pub sources: Vec<SourceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainStats {
    pub epochs_run: usize,
    pub early_stopped: bool,
    pub train_edges: usize,
    pub holdout_edges: usize,
    #[serde(with = "exact_f64")]
    pub initial_train_loss: f64,
    #[serde(with = "exact_f64")]
    pub final_train_loss: f64,
    #[serde(with = "exact_f64")]
    pub best_holdout_loss: f64,
    pub truncated_neighbour_entries: usize,
}

/// Serialised model artifact: weights + full provenance. The artifact
/// hash covers the canonical JSON of everything except the hash itself;
/// loading verifies it fail-closed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelArtifact {
    pub format_version: u32,
    pub feature_schema_version: u32,
    pub feature_dim: usize,
    pub hyper: HyperParams,
    pub seed: u64,
    pub snapshot_hash: String,
    pub provenance: TrainingProvenance,
    pub train_stats: TrainStats,
    /// Flat parameters: W1, b1, W2, b2 (see module docs).
    #[serde(with = "exact_f64_vec")]
    pub weights: Vec<f64>,
    pub artifact_hash: String,
}

fn param_count(hyper: &HyperParams) -> usize {
    let (f, h, l) = (FEATURE_DIM, hyper.hidden_dim, hyper.latent_dim);
    2 * f * h + h + 2 * h * l + l
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl ModelArtifact {
    fn compute_hash(&self) -> Result<String, GnnError> {
        let mut clone = self.clone();
        clone.artifact_hash = String::new();
        let json = serde_json::to_string(&clone).map_err(|e| GnnError::Artifact(e.to_string()))?;
        Ok(sha256_hex(json.as_bytes()))
    }

    /// Canonical JSON serialisation. Deterministic: same training run
    /// (snapshot + seed + hyper) => byte-identical artifact.
    ///
    /// # Errors
    /// [`GnnError::Artifact`] if serialisation fails.
    pub fn to_json(&self) -> Result<String, GnnError> {
        serde_json::to_string(self).map_err(|e| GnnError::Artifact(e.to_string()))
    }

    /// Parse and verify an artifact. Refuses (fail-closed) on hash
    /// mismatch, unknown format/schema version, or wrong weight count.
    ///
    /// # Errors
    /// [`GnnError::Artifact`] on any verification failure.
    pub fn from_json(json: &str) -> Result<Self, GnnError> {
        let artifact: Self =
            serde_json::from_str(json).map_err(|e| GnnError::Artifact(e.to_string()))?;
        if artifact.format_version != 1 {
            return Err(GnnError::Artifact(format!(
                "unknown format_version {}",
                artifact.format_version
            )));
        }
        if artifact.feature_schema_version != FEATURE_SCHEMA_VERSION
            || artifact.feature_dim != FEATURE_DIM
        {
            return Err(GnnError::Artifact(
                "feature schema mismatch; refusing to load".to_string(),
            ));
        }
        artifact.hyper.validate()?;
        if artifact.weights.len() != param_count(&artifact.hyper)
            || artifact.weights.iter().any(|w| !w.is_finite())
        {
            return Err(GnnError::Artifact("weight vector invalid".to_string()));
        }
        if artifact.compute_hash()? != artifact.artifact_hash {
            return Err(GnnError::Artifact(
                "artifact hash mismatch; refusing to load".to_string(),
            ));
        }
        Ok(artifact)
    }
}

type Matrix = Vec<Vec<f64>>;

/// Encoder forward pass. Returns (pre-activation1, hidden, embeddings).
fn forward(
    params: &[f64],
    hyper: &HyperParams,
    features: &[Vec<f64>],
    csr: &CsrAdjacency,
) -> (Matrix, Matrix, Matrix) {
    let (f, h, l) = (FEATURE_DIM, hyper.hidden_dim, hyper.latent_dim);
    let n = features.len();
    let w1 = &params[0..2 * f * h];
    let b1 = &params[2 * f * h..2 * f * h + h];
    let w2_off = 2 * f * h + h;
    let w2 = &params[w2_off..w2_off + 2 * h * l];
    let b2 = &params[w2_off + 2 * h * l..w2_off + 2 * h * l + l];

    // Layer 1: concat(self, mean neighbours) -> GeLU.
    let mut pre1 = vec![vec![0.0; h]; n];
    let mut hidden = vec![vec![0.0; h]; n];
    for i in 0..n {
        let neigh = csr.neighbours(i);
        let mut input = vec![0.0; 2 * f];
        input[..f].copy_from_slice(&features[i]);
        if !neigh.is_empty() {
            for &j in neigh {
                for k in 0..f {
                    input[f + k] += features[j][k] / neigh.len() as f64;
                }
            }
        }
        for a in 0..h {
            let mut acc = b1[a];
            for k in 0..2 * f {
                acc += input[k] * w1[k * h + a];
            }
            pre1[i][a] = acc;
            hidden[i][a] = gelu(acc);
        }
    }
    // Layer 2: concat(hidden self, mean hidden neighbours) -> latent.
    let mut emb = vec![vec![0.0; l]; n];
    for i in 0..n {
        let neigh = csr.neighbours(i);
        let mut input = vec![0.0; 2 * h];
        input[..h].copy_from_slice(&hidden[i]);
        if !neigh.is_empty() {
            for &j in neigh {
                for k in 0..h {
                    input[h + k] += hidden[j][k] / neigh.len() as f64;
                }
            }
        }
        for a in 0..l {
            let mut acc = b2[a];
            for k in 0..2 * h {
                acc += input[k] * w2[k * l + a];
            }
            emb[i][a] = acc;
        }
    }
    (pre1, hidden, emb)
}

/// Embeddings for every node under a trained artifact. The snapshot
/// hash must match the artifact's training snapshot (fail-closed: an
/// embedding is meaningless against a different graph/feature order).
///
/// # Errors
/// [`GnnError::Artifact`] on snapshot-hash mismatch.
pub fn embed(artifact: &ModelArtifact, snapshot: &Snapshot) -> Result<Vec<Vec<f64>>, GnnError> {
    if artifact.snapshot_hash != snapshot.snapshot_hash {
        return Err(GnnError::Artifact(
            "snapshot hash does not match artifact training snapshot".to_string(),
        ));
    }
    let facts = node_facts(snapshot);
    let features = build_features(snapshot, &facts);
    let csr = build_csr(snapshot, artifact.hyper.degree_cap);
    let (_, _, emb) = forward(&artifact.weights, &artifact.hyper, &features, &csr);
    Ok(emb)
}

fn link_loss(emb: &[Vec<f64>], pairs: &[(usize, usize, f64)]) -> f64 {
    if pairs.is_empty() {
        return 0.0;
    }
    let mut total = 0.0;
    for &(u, v, y) in pairs {
        let s: f64 = emb[u].iter().zip(&emb[v]).map(|(a, b)| a * b).sum();
        // BCE in stable form: softplus(s) - y*s.
        let softplus = if s > 30.0 { s } else { (1.0 + s.exp()).ln() };
        total += softplus - y * s;
    }
    total / pairs.len() as f64
}

/// Train the structural autoencoder on a frozen snapshot.
///
/// Deterministic: same snapshot + seed + hyper + provenance =>
/// byte-identical artifact JSON.
///
/// # Errors
/// [`GnnError::InvalidHyperParams`] on out-of-range hyperparameters;
/// [`GnnError::EmptySnapshot`] if the snapshot has no usable edges.
pub fn train(
    snapshot: &Snapshot,
    hyper: HyperParams,
    seed: u64,
    provenance: TrainingProvenance,
) -> Result<ModelArtifact, GnnError> {
    hyper.validate()?;
    let facts = node_facts(snapshot);
    let features = build_features(snapshot, &facts);
    let csr = build_csr(snapshot, hyper.degree_cap);
    let n = snapshot.nodes.len();

    // Undirected unique edge pairs (u < v), sorted: the reconstruction
    // target. Self-loops excluded.
    let edge_set: BTreeSet<(usize, usize)> = snapshot
        .edges
        .iter()
        .filter(|e| e.subject != e.object)
        .map(|e| {
            if e.subject < e.object {
                (e.subject, e.object)
            } else {
                (e.object, e.subject)
            }
        })
        .collect();
    if edge_set.len() < 2 {
        return Err(GnnError::EmptySnapshot);
    }
    let mut rng = SplitMix64::new(seed);

    // Seeded holdout split.
    let mut edges: Vec<(usize, usize)> = edge_set.iter().copied().collect();
    rng.shuffle(&mut edges);
    let holdout_n =
        ((edges.len() as f64 * hyper.holdout_fraction).round() as usize).clamp(1, edges.len() - 1);
    let (holdout_edges, train_edges) = edges.split_at(holdout_n);

    // Seeded He init.
    let (f, h, l) = (FEATURE_DIM, hyper.hidden_dim, hyper.latent_dim);
    let mut params = vec![0.0; param_count(&hyper)];
    let scale1 = (2.0 / (2 * f) as f64).sqrt();
    for w in &mut params[0..2 * f * h] {
        *w = rng.next_normal() * scale1;
    }
    let w2_off = 2 * f * h + h;
    let scale2 = (2.0 / (2 * h) as f64).sqrt();
    for w in &mut params[w2_off..w2_off + 2 * h * l] {
        *w = rng.next_normal() * scale2;
    }
    // Biases stay zero.

    let sample_negatives = |rng: &mut SplitMix64, count: usize| -> Vec<(usize, usize)> {
        let mut negs = Vec::with_capacity(count);
        let mut attempts = 0_usize;
        while negs.len() < count && attempts < count * 100 + 100 {
            attempts += 1;
            let u = rng.next_below(n);
            let v = rng.next_below(n);
            if u == v {
                continue;
            }
            let key = if u < v { (u, v) } else { (v, u) };
            if !edge_set.contains(&key) {
                negs.push(key);
            }
        }
        negs
    };

    // Fixed holdout pairs (positives + seeded negatives) for early stop.
    let holdout_negs = sample_negatives(&mut rng, holdout_edges.len());
    let holdout_pairs: Vec<(usize, usize, f64)> = holdout_edges
        .iter()
        .map(|&(u, v)| (u, v, 1.0))
        .chain(holdout_negs.iter().map(|&(u, v)| (u, v, 0.0)))
        .collect();

    let mut adam = Adam::new(params.len(), hyper.learning_rate);
    let mut best_params = params.clone();
    let mut best_holdout = f64::INFINITY;
    let mut epochs_since_best = 0_usize;
    let mut initial_train_loss = f64::NAN;
    let mut final_train_loss = f64::NAN;
    let mut epochs_run = 0_usize;
    let mut early_stopped = false;

    for epoch in 0..hyper.max_epochs {
        epochs_run = epoch + 1;
        // Fresh seeded negatives each epoch (stream continues: still
        // fully determined by the seed).
        let negs = sample_negatives(&mut rng, train_edges.len());
        let pairs: Vec<(usize, usize, f64)> = train_edges
            .iter()
            .map(|&(u, v)| (u, v, 1.0))
            .chain(negs.iter().map(|&(u, v)| (u, v, 0.0)))
            .collect();

        let (pre1, hidden, emb) = forward(&params, &hyper, &features, &csr);
        let loss = link_loss(&emb, &pairs);
        if epoch == 0 {
            initial_train_loss = loss;
        }
        final_train_loss = loss;

        // Gradients.
        let mut grads = vec![0.0; params.len()];
        let mut d_emb = vec![vec![0.0; l]; n];
        let m = pairs.len() as f64;
        for &(u, v, y) in &pairs {
            let s: f64 = emb[u].iter().zip(&emb[v]).map(|(a, b)| a * b).sum();
            let ds = (sigmoid(s) - y) / m;
            for k in 0..l {
                d_emb[u][k] += ds * emb[v][k];
                d_emb[v][k] += ds * emb[u][k];
            }
        }
        // Backprop layer 2.
        let w2 = params[w2_off..w2_off + 2 * h * l].to_vec();
        let mut d_hidden = vec![vec![0.0; h]; n];
        for i in 0..n {
            let neigh = csr.neighbours(i);
            let mut input2 = vec![0.0; 2 * h];
            input2[..h].copy_from_slice(&hidden[i]);
            if !neigh.is_empty() {
                for &j in neigh {
                    for k in 0..h {
                        input2[h + k] += hidden[j][k] / neigh.len() as f64;
                    }
                }
            }
            let mut d_input2 = vec![0.0; 2 * h];
            for a in 0..l {
                grads[w2_off + 2 * h * l + a] += d_emb[i][a];
                for k in 0..2 * h {
                    grads[w2_off + k * l + a] += input2[k] * d_emb[i][a];
                    d_input2[k] += d_emb[i][a] * w2[k * l + a];
                }
            }
            for k in 0..h {
                d_hidden[i][k] += d_input2[k];
            }
            if !neigh.is_empty() {
                for &j in neigh {
                    for k in 0..h {
                        d_hidden[j][k] += d_input2[h + k] / neigh.len() as f64;
                    }
                }
            }
        }
        // Backprop layer 1.
        for i in 0..n {
            let neigh = csr.neighbours(i);
            let mut input1 = vec![0.0; 2 * f];
            input1[..f].copy_from_slice(&features[i]);
            if !neigh.is_empty() {
                for &j in neigh {
                    for k in 0..f {
                        input1[f + k] += features[j][k] / neigh.len() as f64;
                    }
                }
            }
            for a in 0..h {
                let d_pre = d_hidden[i][a] * gelu_derivative(pre1[i][a]);
                grads[2 * f * h + a] += d_pre;
                for k in 0..2 * f {
                    grads[k * h + a] += input1[k] * d_pre;
                }
            }
        }
        adam.update(&mut params, &grads);

        // Early stop on held-out edge loss.
        let (_, _, emb_after) = forward(&params, &hyper, &features, &csr);
        let holdout_loss = link_loss(&emb_after, &holdout_pairs);
        if holdout_loss < best_holdout - 1e-12 {
            best_holdout = holdout_loss;
            best_params = params.clone();
            epochs_since_best = 0;
        } else {
            epochs_since_best += 1;
            if epochs_since_best >= hyper.early_stop_patience {
                early_stopped = true;
                break;
            }
        }
    }

    let mut artifact = ModelArtifact {
        format_version: 1,
        feature_schema_version: FEATURE_SCHEMA_VERSION,
        feature_dim: FEATURE_DIM,
        hyper,
        seed,
        snapshot_hash: snapshot.snapshot_hash.clone(),
        provenance,
        train_stats: TrainStats {
            epochs_run,
            early_stopped,
            train_edges: train_edges.len(),
            holdout_edges: holdout_edges.len(),
            initial_train_loss,
            final_train_loss,
            best_holdout_loss: best_holdout,
            truncated_neighbour_entries: csr.stats.truncated_neighbour_entries,
        },
        weights: best_params,
        artifact_hash: String::new(),
    };
    artifact.artifact_hash = artifact.compute_hash()?;
    Ok(artifact)
}
