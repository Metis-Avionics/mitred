//! The matchgorithm ↔ Almgren-Chriss / BSM coupling (MATCHGOITHM-AC
//! wave, 2026-12-15). This module closes the loop the program's
//! "ultimate dogfood" doctrine demands: the two halves of the
//! quantitative story — the matchgorithm analytics (k-means risk
//! tiers over `[fan_in, fan_out, heat]`, the GBDT exposure prediction
//! over findings-v1 severity labels) and the risk-financial suite
//! (Almgren-Chriss scheduling, BSM pricing) — currently analyze the
//! same surfaces but do not pipe into each other. Here the pipe is
//! built, at two seams:
//!
//! 1. **Tier → η (the AC scheduler).** The surface's k-means risk
//!    tier (the matchgorithm clustering over `[fan_in, fan_out,
//!    heat]`, same seed convention as the analytics suite) derives a
//!    bounded `urgency_multiplier`. Tier-1 (the tier whose members
//!    carry the highest mean telemetry exposure) gets an AC schedule
//!    that front-loads MORE aggressively; Tier-3 gets a smoother
//!    curve. The multiplier enters the AC closed form as
//!    `η_eff = η / u` — `κ = √(λσ²/η_eff)` therefore GROWS with
//!    urgency (κ_eff = κ·√u), which is what front-loading means in
//!    the Almgren-Chriss trajectory. σ is deliberately untouched: it
//!    is the CVSS/LEF exposure accrual and the tier must not re-price
//!    it. This is a **first-approximation coupling — risk-driven
//!    urgency, not a full causal model**; the honest-limits rule
//!    travels with every report row.
//!
//! 2. **GBDT → S (the BSM premium, dual engine).** The GBDT severity
//!    prediction becomes a SECOND opinion for the BSM loss estimate
//!    `S` alongside the Monte-Carlo ALE: when both agree, confidence
//!    is HIGH; when they diverge by more than the contract threshold,
//!    the report prints both premiums and the delta loudly — a
//!    falsifiable cross-check, not one engine's answer.
//!
//! Determinism: BTreeMaps, fixed scan order, seeded k-means/GBDT —
//! same inputs → byte-identical couplings (the report's two-run byte
//! equality depends on it).

use crate::loss::LossCurve;
use crate::tenant::{Surface, Tenant};
use mitred_core::MitredError;
use mitred_matchgorithm::attack_surface::{self};
use mitred_matchgorithm::boosting::{self, BoostModel, BoostParams};
use mitred_matchgorithm::heatmap::{self};
use mitred_matchgorithm::kmeans::{self, KMeansFit, KMeansParams};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The AC urgency-coupling contract id of record (`mitred.ac.urgency/v1`)
/// — the bounded schedule-shape seam; the interval it names is
/// [`URGENCY_MIN`]…[`URGENCY_MAX`], the neutral multiplier
/// [`DEFAULT_URGENCY`].
pub const AC_URGENCY_CONTRACT: &str = "mitred.ac.urgency/v1";
/// The BSM dual-engine contract id of record (`mitred.bsm.crossmodel/v1`)
/// — the second-opinion comparison; the threshold it names is
/// [`DIVERGENCE_THRESHOLD`], the engine labels [`BSM_ENGINES`].
pub const BSM_CROSS_MODEL_CONTRACT: &str = "mitred.bsm.crossmodel/v1";

/// The urgency multiplier's lower bound — a Tier-3 surface is
/// smoothed, never frozen (bounded scaling, not runaway).
pub const URGENCY_MIN: f64 = 0.5;
/// The urgency multiplier's upper bound — a Tier-1 surface is
/// front-loaded harder, never doubled past the bounded interval.
pub const URGENCY_MAX: f64 = 2.0;
/// The urgency bounds as a contract-row pair (`[min, max]`).
pub const URGENCY_BOUNDS: (f64, f64) = (URGENCY_MIN, URGENCY_MAX);
/// The typed fallback: a surface with no tier assignment schedules at
/// the neutral multiplier — recorded, never implied.
pub const DEFAULT_URGENCY: f64 = 1.0;
/// The dual-engine divergence threshold: above this share of Δ|S|/S
/// the two engines DISAGREE and the report says so loudly.
pub const DIVERGENCE_THRESHOLD: f64 = 0.20;
/// The dual-engine engine labels, in report order (primary first).
pub const BSM_ENGINES: [&str; 2] = ["mc-ale", "gbdt-prediction"];

/// Is `u` inside the bounded scaling interval (finite, inclusive)?
#[must_use]
pub fn is_bounded_urgency(u: f64) -> bool {
    u.is_finite() && (URGENCY_MIN..=URGENCY_MAX).contains(&u)
}

/// The coupling inputs the caller supplies — the findings-v1 document
/// the matchgorithm analytics read their severity labels from.
/// Everything else (tenant graph, catalog defenses) is already in
/// hand upstream of `build_report`.
pub struct CouplingInputs<'a> {
    /// The parsed findings-v1 document (severity labels + TESTED_BY).
    pub findings: &'a attack_surface::FindingsV1,
}

/// One surface's matchgorithm tier-features (`[fan_in, fan_out, heat]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierFeatures {
    /// fan-in: how many declared surfaces depend on this one.
    pub fan_in: u32,
    /// fan-out: how many surfaces this one declares as dependencies.
    pub fan_out: u32,
    /// The mitred.heatmap.v1 aggregate over the surface's declared
    /// techniques (test coverage from findings TESTED_BY, defense
    /// coverage from the ontology catalog).
    pub heat: f64,
    /// Per-technique heatmap scores (technique → score), for the
    /// report's provenance of the heat value.
    pub vector: BTreeMap<String, f64>,
}

/// One surface's k-means risk-tier assignment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierAssignment {
    /// The raw k-means cluster index in `0..tiers`.
    pub tier: usize,
    /// The tier's rank by mean telemetry exposure, `0` = the
    /// highest-exposure (most urgent) tier. Tier-1 = rank 0.
    pub tier_rank: usize,
    /// The tier count the clustering ran with.
    pub tiers: usize,
}

/// The tier map: one assignment per surface id, deterministic order
/// (BTreeMap — the tenant's id order).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TierMap {
    /// Per-surface assignments.
    pub rows: BTreeMap<String, TierAssignment>,
    /// Tier indices ordered best→worst by mean telemetry exposure
    /// (the ordering the ranks derive from; recorded for the report).
    pub tier_order: Vec<usize>,
    /// Mean telemetry exposure per tier index.
    pub tier_mean_exposure: Vec<f64>,
    /// The clustering record (termination facts, inertia, seed).
    pub fit: Option<KMeansFitRecord>,
}

/// The k-means facts the coupling records for the report (the shape
/// the analytics suite publishes — reproducibility of the tiering).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KMeansFitRecord {
    /// Lloyd iterations actually run.
    pub iterations: u32,
    /// Whether the loop ended via tolerance.
    pub converged: bool,
    /// Sum of squared distances to the assigned centroids.
    pub inertia: f64,
}

/// A derived or default urgency multiplier, with its derivation type.
/// The type IS the honest record: a `Default` urgency is not a
/// computed value pretending to be derived.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Urgency {
    /// The multiplier value `u` (η enters the scheduler as η/u).
    pub value: f64,
    /// `true` when the value came from a tier assignment; `false`
    /// when it is the typed fallback (`DEFAULT_URGENCY`).
    pub derived: bool,
    /// The derivation note (the report carries it verbatim).
    pub note: String,
}

/// The tier → urgency derivation (bounded, interpolated):
/// rank 0 (the most-exposed tier) → [`URGENCY_MAX`], the last rank →
/// [`URGENCY_MIN`], evenly interpolated in between; a single-tier
/// clustering and a missing assignment both fall back to
/// [`DEFAULT_URGENCY`] (typed, recorded — never implied).
#[must_use]
pub fn urgency_from_tier(assignment: Option<&TierAssignment>) -> Urgency {
    match assignment {
        None => Urgency {
            value: DEFAULT_URGENCY,
            derived: false,
            note: format!(
                "default {DEFAULT_URGENCY} — no tier assignment for this surface (typed fallback, recorded)"
            ),
        },
        Some(a) => {
            assert!(a.tiers >= 1, "tier count is positive");
            assert!(a.tier_rank < a.tiers, "rank inside the tier count");
            let value = if a.tiers == 1 {
                DEFAULT_URGENCY
            } else {
                let fraction = a.tier_rank as f64 / (a.tiers - 1) as f64;
                assert!((0.0..=1.0).contains(&fraction), "rank fraction in range");
                let raw = URGENCY_MAX - (URGENCY_MAX - URGENCY_MIN) * fraction;
                assert!(
                    is_bounded_urgency(raw),
                    "the interpolated urgency stays inside the bounded interval"
                );
                raw
            };
            assert!(
                is_bounded_urgency(value),
                "u stays inside the bounded scaling interval by construction"
            );
            Urgency {
                value,
                derived: true,
                note: format!(
                    "derived from the k-means risk tier (tier {} of {}, rank {} by mean telemetry exposure) — bounded scaling [{URGENCY_MIN}, {URGENCY_MAX}]",
                    a.tier, a.tiers, a.tier_rank
                ),
            }
        }
    }
}

/// The matchgorithm feature geometry, one row per tenant surface, in
/// the tenant's deterministic id order:
///   - `fan_out` = the surface's declared `depends_on` length,
///   - `fan_in`  = how many other surfaces declare it as a dependency,
///   - `heat`    = the mitred.heatmap.v1 aggregate over the surface's
///     declared techniques (TESTED_BY from findings v1, defenses from
///     the catalog — `mitred_matchgorithm::heatmap::surface_heatmap`
///     is the identical code path the attack-surface report renders),
///   - `telemetry` = the severity-weighted exposure from findings v1
///     mapped by technique (the matchgorithm technique mapping —
///     `attack_surface::severity_weight` is the identical ladder).
pub struct CouplingFeatures {
    /// Surface ids, tenant id order (deterministic).
    pub ids: Vec<String>,
    /// The `[fan_in, fan_out, heat]` clustering rows, same order.
    pub tier_points: Vec<Vec<f64>>,
    /// The 6-dim GBDT feature rows (the `exposure_feature_row`
    /// layout the analytics suite feeds its models), same order.
    pub gbdt_rows: Vec<Vec<f64>>,
    /// The telemetry exposure per surface, same order.
    pub telemetry: Vec<f64>,
    /// The tier features + heatmap vectors per surface (report rows).
    pub features: BTreeMap<String, TierFeatures>,
}

/// Build the feature geometry over the tenant's surfaces.
#[must_use]
pub fn coupling_features(
    tenant: &Tenant,
    catalog: &mitred_ingest::catalog::OntologyCatalog,
    findings: &attack_surface::FindingsV1,
) -> CouplingFeatures {
    let ids = tenant.surface_ids();
    assert!(!ids.is_empty(), "a tenant surfaces at least one surface");
    // fan-out from the declared dependencies; fan-in counted across
    // the declared surfaces' rows (the GRC dependency graph).
    let mut fan_in: BTreeMap<&str, u32> = BTreeMap::new();
    for surface in tenant.surfaces.values() {
        for dependency in &surface.depends_on {
            *fan_in.entry(dependency.as_str()).or_insert(0) += 1;
        }
    }
    // TESTED_BY map: surface → tested techniques (edges naming
    // surfaces the tenant world does not declare simply never match —
    // recorded as uncovered, never assumed covered).
    let mut tested: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for edge in &findings.tested_by {
        tested
            .entry(edge.surface.as_str())
            .or_default()
            .extend(edge.techniques.iter().map(String::as_str));
    }
    // Severity ladder per technique (same collapse semantics as the
    // analytics suite: BTreeMap, last write wins per technique).
    let severity_by_technique: BTreeMap<&str, f64> = findings
        .findings
        .iter()
        .flat_map(|finding| {
            let w = attack_surface::severity_weight(&finding.severity);
            finding
                .attack_ids
                .iter()
                .map(move |t| (t.as_str(), w))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut ids_out = Vec::with_capacity(ids.len());
    let mut tier_points = Vec::with_capacity(ids.len());
    let mut gbdt_rows = Vec::with_capacity(ids.len());
    let mut telemetry = Vec::with_capacity(ids.len());
    let mut features = BTreeMap::new();
    for id in &ids {
        let surface = &tenant.surfaces[id];
        assert!(!id.is_empty(), "surface ids are never empty");
        let fan_out = surface.depends_on.len() as u32;
        let fan_in_v = fan_in.get(id.as_str()).copied().unwrap_or(0);
        // The matchgorithm heat vector over the surface's techniques.
        let vector = technique_heatmap_vector(id, surface, catalog, &tested);
        let heat = heatmap::surface_heatmap(id, &vector).aggregate;
        let techniques = surface.techniques.len();
        let test_covered = vector.iter().filter(|row| row.test_covered).count();
        // Unique defenses countering the surface's techniques (the
        // joint-defense shape the mapping produces).
        let defenses = controls_defense_count(catalog, &surface.techniques);
        // Telemetry exposure: Σ severity weight over the declared
        // techniques the findings touch.
        let exposure: f64 = surface
            .techniques
            .iter()
            .filter_map(|t| severity_by_technique.get(t.as_str()))
            .sum();
        assert!(
            exposure.is_finite() && exposure >= 0.0,
            "telemetry stays finite"
        );
        assert!(heat.is_finite(), "heat stays finite");
        let vector_scores: BTreeMap<String, f64> = vector
            .iter()
            .map(|row| (row.technique.clone(), row.score()))
            .collect();
        ids_out.push(id.clone());
        tier_points.push(vec![fan_in_v as f64, fan_out as f64, heat]);
        gbdt_rows.push(attack_surface::exposure_feature_row(
            fan_in_v,
            fan_out,
            techniques,
            test_covered,
            defenses,
            heat,
        ));
        telemetry.push(exposure);
        features.insert(
            id.clone(),
            TierFeatures {
                fan_in: fan_in_v,
                fan_out,
                heat,
                vector: vector_scores,
            },
        );
    }
    assert_eq!(ids_out.len(), tenant.surfaces.len(), "one row per surface");
    assert_eq!(
        tier_points.len(),
        ids.len(),
        "one clustering row per surface"
    );
    assert_eq!(gbdt_rows.len(), ids.len(), "one GBDT row per surface");
    assert_eq!(telemetry.len(), ids.len(), "one telemetry row per surface");
    CouplingFeatures {
        ids: ids_out,
        tier_points,
        gbdt_rows,
        telemetry,
        features,
    }
}

/// Per-technique coverage rows for one tenant surface: tests from the
/// findings TESTED_BY map (keyed by surface id), defenses from the
/// ontology catalog.
fn technique_heatmap_vector(
    surface_id: &str,
    surface: &Surface,
    catalog: &mitred_ingest::catalog::OntologyCatalog,
    tested: &BTreeMap<&str, BTreeSet<&str>>,
) -> Vec<heatmap::TechniqueCoverage> {
    assert!(!surface_id.is_empty(), "surface ids are never empty");
    let surface_tests = tested.get(surface_id);
    surface
        .techniques
        .iter()
        .map(|t| heatmap::TechniqueCoverage {
            technique: t.clone(),
            test_covered: surface_tests.is_some_and(|set| set.contains(t.as_str())),
            defense_mitigated: !catalog.defenses_for(t).is_empty(),
        })
        .collect()
}

/// Unique defenses countering any of the surface's techniques.
fn controls_defense_count(
    catalog: &mitred_ingest::catalog::OntologyCatalog,
    techniques: &[String],
) -> usize {
    catalog
        .defenses
        .iter()
        .filter(|d| d.counters.iter().any(|t| techniques.contains(t)))
        .map(|d| d.id.as_str())
        .collect::<BTreeSet<_>>()
        .len()
}

/// The k-means risk-tier assignment over the tenant surfaces, tier
/// ranks by mean telemetry exposure (the analytics-suite ordering
/// rule: highest mean exposure ranks first = Tier-1). Fewer surfaces
/// than tiers → every surface takes tier 0 with rank 0 (the
/// analytics-suite fallback, recorded — not a silently invented
/// clustering).
pub fn risk_tier_assignments(
    features: &CouplingFeatures,
    seed: u64,
    tiers: usize,
) -> Result<TierMap, MitredError> {
    assert!(tiers >= 1, "tier count is positive");
    assert_eq!(
        features.ids.len(),
        features.telemetry.len(),
        "row alignment"
    );
    let n = features.ids.len();
    if n < tiers {
        // The analytics-suite tiny-set fallback: tier 0, rank 0.
        let mut rows = BTreeMap::new();
        for id in &features.ids {
            rows.insert(
                id.clone(),
                TierAssignment {
                    tier: 0,
                    tier_rank: 0,
                    tiers,
                },
            );
        }
        assert_eq!(rows.len(), n, "one assignment per surface");
        return Ok(TierMap {
            rows,
            tier_order: vec![0],
            tier_mean_exposure: vec![mean_of(&features.telemetry)],
            fit: None,
        });
    }
    let params = KMeansParams::new(tiers, seed).map_err(|e| {
        MitredError::InvalidInput(format!("coupling: risk-tier params rejected: {e}"))
    })?;
    let fit = kmeans::fit(&features.tier_points, &params).map_err(|e| {
        MitredError::InvalidInput(format!("coupling: risk-tier clustering failed: {e}"))
    })?;
    tier_map_from_fit(features, &fit, tiers)
}

/// Tier map + ordering from an existing fit (shared by the direct
/// path and the tests; deterministic tie-break on tier index).
fn tier_map_from_fit(
    features: &CouplingFeatures,
    fit: &KMeansFit,
    tiers: usize,
) -> Result<TierMap, MitredError> {
    assert_eq!(
        fit.assignments.len(),
        features.ids.len(),
        "one row per point"
    );
    let mut tier_exposure = vec![0.0_f64; tiers];
    let mut tier_count = vec![0usize; tiers];
    for (i, &tier) in fit.assignments.iter().enumerate() {
        assert!(tier < tiers, "assignment inside range");
        tier_exposure[tier] += features.telemetry[i];
        tier_count[tier] += 1;
    }
    let means: Vec<f64> = (0..tiers)
        .map(|t| tier_exposure[t] / tier_count[t].max(1) as f64)
        .collect();
    let mut tier_order: Vec<usize> = (0..tiers).collect();
    tier_order.sort_by(|a, b| {
        let ea = means[*a];
        let eb = means[*b];
        eb.partial_cmp(&ea)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(b))
    });
    assert_eq!(tier_order.len(), tiers, "every tier is ranked");
    let mut rows = BTreeMap::new();
    for (i, id) in features.ids.iter().enumerate() {
        let tier = fit.assignments[i];
        let rank = tier_order.iter().position(|t| *t == tier).unwrap_or(0usize);
        assert!(rank < tiers, "rank inside range");
        rows.insert(
            id.clone(),
            TierAssignment {
                tier,
                tier_rank: rank,
                tiers,
            },
        );
    }
    assert_eq!(rows.len(), features.ids.len(), "one assignment per surface");
    Ok(TierMap {
        rows,
        tier_order,
        tier_mean_exposure: means,
        fit: Some(KMeansFitRecord {
            iterations: fit.iterations,
            converged: fit.converged,
            inertia: fit.inertia,
        }),
    })
}

/// Mean of a non-empty slice (0.0 for empty — recorded, not invented).
fn mean_of(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let total: f64 = values.iter().sum();
    let mean = total / values.len() as f64;
    assert!(mean.is_finite(), "mean stays finite");
    mean
}

/// The dual-engine loss predictions: the GBDT trained on the tenant's
/// 6-dim feature rows with findings-v1 severity labels converted to
/// currency by a disclosed, total-preserving calibration scale —
///   `scale = Σ_s MC quarterly loss / Σ_s telemetry exposure`.
/// The GBDT therefore returns the *telemetry's redistribution* of the
/// tenant's Monte-Carlo loss mass across surfaces: where the two
/// models disagree is a WHERE question, not a units question. When
/// the telemetry assigns zero exposure on the whole tenant, every
/// prediction is 0.0 and the caller reports the second opinion as
/// unavailable (honest absence — not an invented floor).
pub fn predict_gbdt_losses(
    features: &CouplingFeatures,
    curves: &BTreeMap<String, LossCurve>,
) -> Result<BTreeMap<String, f64>, MitredError> {
    assert_eq!(
        features.ids.len(),
        features.telemetry.len(),
        "row alignment"
    );
    assert_eq!(
        features.ids.len(),
        features.gbdt_rows.len(),
        "row alignment"
    );
    let telemetry_total: f64 = features.telemetry.iter().sum();
    assert!(
        telemetry_total.is_finite() && telemetry_total >= 0.0,
        "Σ telemetry"
    );
    let mc_total: f64 = features
        .ids
        .iter()
        .map(|id| curves.get(id).map_or(0.0, |c| c.expected_quarterly_loss))
        .sum();
    assert!(mc_total.is_finite() && mc_total >= 0.0, "Σ MC quarterly");
    let scale = if telemetry_total > 1e-12 {
        mc_total / telemetry_total
    } else {
        0.0
    };
    assert!(
        scale.is_finite() && scale >= 0.0,
        "calibration scale stays finite"
    );
    let labels: Vec<f64> = features
        .telemetry
        .iter()
        .map(|t| {
            let label = t * scale;
            assert!(label.is_finite() && label >= 0.0, "labels stay finite");
            label
        })
        .collect();
    let params = BoostParams::build(
        attack_surface_analytics_stages(),
        analytics_learning_rate(),
        attack_surface::ANALYSIS_SEED,
    )
    .map_err(|e| MitredError::InvalidInput(format!("coupling: GBDT params rejected: {e}")))?;
    let model = boosting::train(&features.gbdt_rows, &labels, &params).map_err(|e| {
        MitredError::InvalidInput(format!("coupling: exposure GBDT failed to train: {e}"))
    })?;
    let mut out = BTreeMap::new();
    for (i, id) in features.ids.iter().enumerate() {
        let predicted = predict_non_negative(&model, &features.gbdt_rows[i]);
        out.insert(id.clone(), predicted);
    }
    assert_eq!(out.len(), features.ids.len(), "one prediction per surface");
    Ok(out)
}

/// The analytics-suite GBDT stage count (`analytics()` runs
/// `BoostParams::build(50, 0.5, ANALYSIS_SEED)` — mirrored, and the
/// config-contract test pins the parameters so drift fails loudly).
fn attack_surface_analytics_stages() -> u32 {
    50
}

fn analytics_learning_rate() -> f64 {
    0.5
}

/// One prediction: finite, floored at zero — the GBDT is a squared
/// loss regressor over non-negative labels, so a negative overshoot
/// is recorded as zero exposure, never propagates into a premium.
fn predict_non_negative(model: &BoostModel, row: &[f64]) -> f64 {
    let predicted = model.predict(row);
    assert!(predicted.is_finite(), "prediction stays finite");
    if predicted < 0.0 { 0.0 } else { predicted }
}

/// The cross-model verdict for one surface — the dual-engine S
/// comparison of record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossModelVerdict {
    /// Engine A's loss (the Monte-Carlo ALE quarterly mean).
    pub mc_loss: f64,
    /// Engine B's loss (the GBDT telemetry prediction), `None` when
    /// the telemetry assigns no exposure (the second opinion declines
    /// honestly rather than pricing an invented floor).
    pub gbdt_loss: Option<f64>,
    /// |ΔS| in currency, when both engines priced.
    pub delta: Option<f64>,
    /// |ΔS|/S_mc, when both engines priced.
    pub delta_pct: Option<f64>,
    /// The classification of record.
    pub confidence: CrossModelConfidence,
    /// The verdict note (the report carries it verbatim).
    pub note: String,
}

/// The dual-engine classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossModelConfidence {
    /// Both engines agree within the contract threshold.
    High,
    /// The engines disagree by more than the threshold — the report
    /// prints both values and the delta loudly.
    Divergent,
    /// The second opinion is unavailable (no telemetry exposure).
    Unavailable,
}

impl CrossModelConfidence {
    /// The report-facing label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            CrossModelConfidence::High => "HIGH",
            CrossModelConfidence::Divergent => "DIVERGENT",
            CrossModelConfidence::Unavailable => "UNAVAILABLE",
        }
    }
}

/// Classify one surface's dual-engine comparison. `mc_loss` must be
/// positive (the MC quarterly loss of a live surface); a non-positive
/// or absent GBDT prediction classifies [`CrossModelConfidence::Unavailable`].
#[must_use]
pub fn cross_model_verdict(mc_loss: f64, gbdt_loss: Option<f64>) -> CrossModelVerdict {
    assert!(mc_loss.is_finite() && mc_loss > 0.0, "MC loss positive");
    match gbdt_loss {
        Some(g) if g.is_finite() && g > 0.0 => {
            let delta = (g - mc_loss).abs();
            assert!(delta.is_finite() && delta >= 0.0, "delta stays finite");
            let delta_pct = delta / mc_loss;
            assert!((0.0..=10_000.0).contains(&delta_pct), "delta share sane");
            let (confidence, note) = if delta_pct > DIVERGENCE_THRESHOLD {
                (
                    CrossModelConfidence::Divergent,
                    format!(
                        "the engines disagree by {:.1}% (> the 20% contract threshold) — both premiums and the delta are printed; a falsifiable cross-check, not one engine's answer",
                        100.0 * delta_pct
                    ),
                )
            } else {
                (
                    CrossModelConfidence::High,
                    format!(
                        "the engines agree within the 20% contract threshold (Δ {:.1}%) — confidence HIGH",
                        100.0 * delta_pct
                    ),
                )
            };
            CrossModelVerdict {
                mc_loss,
                gbdt_loss: Some(g),
                delta: Some(delta),
                delta_pct: Some(delta_pct),
                confidence,
                note,
            }
        }
        _ => CrossModelVerdict {
            mc_loss,
            gbdt_loss,
            delta: None,
            delta_pct: None,
            confidence: CrossModelConfidence::Unavailable,
            note: "second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor".to_string(),
        },
    }
}

/// The coupling provenance of record (open methodology: the same
/// disclosure the analytics suite carries, plus the
/// first-approximation caveat).
#[must_use]
pub fn coupling_provenance() -> crate::provenance::Provenance {
    crate::provenance::Provenance::new(
        "mitred-matchgorithm analytics (kmeans/boosting/heatmap) × mitred-economics (AC/BSM)",
        "MATCHGOITHM-AC wave, 2026-12-15",
        "first-approximation coupling — risk-driven urgency, not a full causal model; the tier feature geometry and severity ladder are the analytics suite's identical code paths",
    )
}

/// The one-call chain of record: the matchgorithm analytics (k-means
/// tiers over `[fan_in, fan_out, heat]`, the GBDT severity
/// redistribution) coupled into the economics engines — per surface
/// the urgency multiplier `u` (the AC schedule shape) and the
/// dual-engine BSM second opinion. Everything it produces is
/// deterministic on the shared splitmix64 pin: fixed scan order
/// (BTreeMaps, tenant id order), seeded clustering/boosting on
/// `ANALYSIS_SEED`, the MC calibration the caller's curves carry.
pub struct CouplingOutput {
    /// The features the analytics ran on (one row per surface, id
    /// order — the report's provenance of the inputs).
    pub features: CouplingFeatures,
    /// The tier map of record (assignment + ranks + fit facts).
    pub tier_map: TierMap,
    /// The per-surface urgency multiplier with its derivation record.
    pub urgencies: BTreeMap<String, Urgency>,
    /// The per-surface dual-engine verdicts (both engines' losses).
    pub verdicts: BTreeMap<String, CrossModelVerdict>,
    /// The per-surface raw GBDT predictions (currency, floored ≥ 0).
    pub predictions: BTreeMap<String, f64>,
    /// The coupling provenance (open methodology, first-approximation
    /// rule).
    pub provenance: crate::provenance::Provenance,
}

/// Run the full coupling for one tenant over its loss curves: the
/// tiering (seeded on `ANALYSIS_SEED`, the shared splitmix64 pin),
/// the urgencies (`u ∈ [0.5, 2.0]`), and the GBDT second opinions.
/// `curves` must carry the MC quarterly loss per surface id (the
/// primary engine the GBDT cross-checks against).
pub fn couple(
    tenant: &Tenant,
    catalog: &mitred_ingest::catalog::OntologyCatalog,
    findings: &attack_surface::FindingsV1,
    curves: &BTreeMap<String, LossCurve>,
) -> Result<CouplingOutput, MitredError> {
    let features = coupling_features(tenant, catalog, findings);
    let tier_map = risk_tier_assignments(
        &features,
        attack_surface::ANALYSIS_SEED,
        attack_surface::RISK_TIERS,
    )?;
    let predictions = predict_gbdt_losses(&features, curves)?;
    let mut verdicts = BTreeMap::new();
    for id in &features.ids {
        let mc_loss = curves
            .get(id)
            .map(|c| c.expected_quarterly_loss)
            .ok_or_else(|| {
                MitredError::InvalidInput(format!(
                    "{id}: no MC loss curve supplied; refusing to treat missing loss as zero"
                ))
            })?;
        if !mc_loss.is_finite() || mc_loss <= 0.0 {
            return Err(MitredError::InvalidInput(format!(
                "{id}: MC loss {mc_loss} is not positive and finite"
            )));
        }
        verdicts.insert(
            id.clone(),
            cross_model_verdict(mc_loss, predictions.get(id).copied()),
        );
    }
    assert_eq!(
        verdicts.len(),
        features.ids.len(),
        "one verdict per surface"
    );
    let mut urgencies = BTreeMap::new();
    for id in &features.ids {
        urgencies.insert(id.clone(), urgency_from_tier(tier_map.rows.get(id)));
    }
    assert_eq!(
        urgencies.len(),
        features.ids.len(),
        "one urgency per surface"
    );
    Ok(CouplingOutput {
        features,
        tier_map,
        urgencies,
        verdicts,
        predictions,
        provenance: coupling_provenance(),
    })
}

/// Parse a findings-v1 document (the coupling's label + TESTED_BY
/// source), typed at the crate boundary so callers (the CLI) need no
/// matchgorithm dependency.
pub fn load_findings(text: &str) -> Result<attack_surface::FindingsV1, MitredError> {
    attack_surface::parse_findings(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{DEADLINE_REGISTRY, HEALTHCARE_DC_TENANT, NVD_SAMPLE};
    use crate::tenant::load_tenant;

    fn findings() -> attack_surface::FindingsV1 {
        attack_surface::parse_findings(crate::provenance::FINDINGS_V1).expect("findings parse")
    }

    fn healthcare() -> Tenant {
        load_tenant(HEALTHCARE_DC_TENANT).expect("tenant")
    }

    fn catalog() -> mitred_ingest::catalog::OntologyCatalog {
        mitred_ingest::load_sample_catalog().expect("catalog").0
    }

    #[test]
    fn urgency_stays_bounded_and_interpolates_the_contract_interval() {
        // Tier-1 (rank 0 of 3) sits at the max bound.
        let tier1 = TierAssignment {
            tier: 0,
            tier_rank: 0,
            tiers: 3,
        };
        let u = urgency_from_tier(Some(&tier1));
        assert!(u.derived);
        assert!((u.value - URGENCY_MAX).abs() < 1e-12, "{}", u.value);
        // Tier-3 (last rank) sits at the min bound.
        let tier3 = TierAssignment {
            tier: 2,
            tier_rank: 2,
            tiers: 3,
        };
        let u = urgency_from_tier(Some(&tier3));
        assert!((u.value - URGENCY_MIN).abs() < 1e-12, "{}", u.value);
        // The middle rank interpolates inside the interval — and a
        // Tier-2 urgency (1.25) is above 1.0: a mid tier still
        // front-loads, just less than Tier-1.
        let tier2 = TierAssignment {
            tier: 1,
            tier_rank: 1,
            tiers: 3,
        };
        let u = urgency_from_tier(Some(&tier2));
        assert!(u.value > 1.0 && u.value < URGENCY_MAX, "{}", u.value);
        // Missing assignment: the typed default, derived = false.
        let fallback = urgency_from_tier(None);
        assert!(!fallback.derived);
        assert_eq!(fallback.value, DEFAULT_URGENCY);
    }

    #[test]
    fn single_tier_clustering_defaults_the_urgency() {
        let single = TierAssignment {
            tier: 0,
            tier_rank: 0,
            tiers: 1,
        };
        let u = urgency_from_tier(Some(&single));
        assert_eq!(u.value, DEFAULT_URGENCY, "one tier cannot express urgency");
    }

    #[test]
    fn the_tenant_tiers_by_telemetry_and_derives_urgencies() {
        let tenant = healthcare();
        let catalog = catalog();
        let findings = findings();
        let features = coupling_features(&tenant, &catalog, &findings);
        assert_eq!(features.ids.len(), 5);
        // The telemetry exposure follows the matchgorithm technique
        // mapping: hl7-interface declares T1110.001 (high finding),
        // phr-vault declares T1098 (medium finding); the rest take 0.
        let hl7 = features.telemetry[features
            .ids
            .iter()
            .position(|i| i == "hl7-interface")
            .expect("hl7")];
        let vault = features.telemetry[features
            .ids
            .iter()
            .position(|i| i == "phr-vault")
            .expect("vault")];
        assert!((hl7 - attack_surface::severity_weight("high")).abs() < 1e-12);
        assert!((vault - attack_surface::severity_weight("medium")).abs() < 1e-12);
        let tiers = risk_tier_assignments(&features, attack_surface::ANALYSIS_SEED, 3)
            .expect("tier assignment");
        assert_eq!(tiers.rows.len(), 5);
        assert!(tiers.fit.is_some(), "the clustering record is carried");
        // Ranks: the most-urgent rank held by the tier with the
        // highest mean telemetry exposure; the seeded k-means
        // geometry over [fan_in, fan_out, heat] splits 2/2/1, so the
        // shared-out ranks read [0, 0, 1, 1, 2] — every rank of
        // 0..3 present, deterministic.
        let mut ranks: Vec<usize> = tiers.rows.values().map(|a| a.tier_rank).collect();
        ranks.sort_unstable();
        assert_eq!(ranks, vec![0, 0, 1, 1, 2], "3 tiers → ranks shared out");
        // Every derived urgency is bounded.
        for row in tiers.rows.values() {
            let u = urgency_from_tier(Some(row));
            assert!(is_bounded_urgency(u.value));
        }
    }

    #[test]
    fn missing_tier_assignment_falls_back_typed() {
        let tenant = healthcare();
        let catalog = catalog();
        let findings = findings();
        let features = coupling_features(&tenant, &catalog, &findings);
        let mut tiers =
            risk_tier_assignments(&features, attack_surface::ANALYSIS_SEED, 3).expect("tiers");
        // The negative case: a surface whose row is absent (the
        // defensive copy) gets the typed default, and its schedule
        // runs unmodulated.
        tiers.rows.remove("phr-vault");
        assert!(!tiers.rows.contains_key("phr-vault"));
        let u = urgency_from_tier(tiers.rows.get("phr-vault"));
        assert!(!u.derived, "the fallback is typed, not derived");
        assert_eq!(u.value, DEFAULT_URGENCY);
        let u_vault_present = urgency_from_tier(tiers.rows.get("hl7-interface"));
        assert!(u_vault_present.derived, "peers still derive");
    }

    #[test]
    fn tiny_surface_sets_take_the_recorded_fallback() {
        // A tenant with fewer surfaces than tiers cannot cluster —
        // recorded fallback, no invented clustering.
        let mut tenant = healthcare();
        let keep = "phr-vault".to_string();
        let kept: Vec<(String, crate::tenant::Surface)> = tenant
            .surfaces
            .iter()
            .filter(|(id, _)| *id == &keep)
            .map(|(id, s)| (id.clone(), s.clone()))
            .collect();
        tenant.surfaces.clear();
        for (id, s) in kept {
            tenant.surfaces.insert(id, s);
        }
        assert_eq!(tenant.surfaces.len(), 1);
        let features = coupling_features(&tenant, &catalog(), &findings());
        let tiers = risk_tier_assignments(&features, attack_surface::ANALYSIS_SEED, 3)
            .expect("fallback tiers");
        assert!(tiers.fit.is_none(), "no clustering ran");
        assert!(tiers.rows.values().all(|a| a.tier == 0 && a.tier_rank == 0));
    }

    #[test]
    fn the_heat_vector_is_the_matchgorithm_contract_shape() {
        let tenant = healthcare();
        let catalog = catalog();
        let findings = findings();
        let features = coupling_features(&tenant, &catalog, &findings);
        // The union of per-surface techniques is the interchange's
        // sample techniques; each surface's vector is one row per
        // technique IT declares (none invented, none dropped).
        let total_rows: usize = features.features.values().map(|tf| tf.vector.len()).sum();
        assert_eq!(
            total_rows,
            tenant
                .surfaces
                .values()
                .map(|s| s.techniques.len())
                .sum::<usize>(),
            "one heatmap row per declared technique, no rows invented"
        );
        for (id, tf) in &features.features {
            assert!(
                !tf.vector.is_empty(),
                "{id}: the declared techniques are never empty"
            );
            assert!(
                (0.0..=1.0).contains(&tf.heat),
                "{id}: heat inside the contract range, got {}",
                tf.heat
            );
            assert_eq!(
                tf.vector.len(),
                tenant.surfaces[id].techniques.len(),
                "{id}: one heatmap row per declared technique"
            );
            for score in tf.vector.values() {
                assert!((0.0..=1.0).contains(score));
            }
        }
        // Defense-mitigated, untested techniques score the contract's
        // mitigated row (0.5) — the tenant techniques all counter-map.
        let vault = &features.features["phr-vault"];
        assert_eq!(vault.vector["T1098"], heatmap::MITIGATED_SCORE);
    }

    #[test]
    fn the_gbdt_losses_redistribute_the_mc_mass() {
        let tenant = healthcare();
        let catalog = catalog();
        let findings = findings();
        let features = coupling_features(&tenant, &catalog, &findings);
        let curves = test_curves(&tenant);
        let predictions = predict_gbdt_losses(&features, &curves).expect("predictions");
        assert_eq!(predictions.len(), 5);
        // Total preservation to fitting error: Σ predictions ≈ Σ MC
        // quarterly loss (the GBDT fits the telemetry-weighted labels;
        // with five points and six features the fit is close).
        let sum_pred: f64 = predictions.values().sum();
        let sum_mc: f64 = curves.values().map(|c| c.expected_quarterly_loss).sum();
        assert!(
            (sum_pred - sum_mc).abs() / sum_mc < 0.25,
            "the redistribution preserves the MC mass (Σpred {sum_pred:.0} vs ΣMC {sum_mc:.0})"
        );
        // Surfaces without telemetry predictions predict ~0 (the
        // telemetry concentrates the loss): dc-fabric carries no
        // finding, so its prediction sits far below its MC share.
        let dc = predictions["dc-fabric"];
        let dc_mc = curves["dc-fabric"].expected_quarterly_loss;
        assert!(
            dc < dc_mc,
            "no-telemetry surfaces lose mass in the GBDT view"
        );
    }

    #[test]
    fn zero_telemetry_is_an_honest_absence() {
        let tenant = healthcare();
        // All-telemetry-zero labels → predictions 0 → verdicts
        // unavailable (the opinion declines, it does not invent).
        let empty: attack_surface::FindingsV1 = attack_surface::parse_findings(
            "{\"contract\":\"mitred.findings.v1\",\"findings\":[],\"tested_by\":[]}",
        )
        .expect("empty findings parse");
        let empty_features = coupling_features(&tenant, &catalog(), &empty);
        let curves = test_curves(&tenant);
        let predictions = predict_gbdt_losses(&empty_features, &curves).expect("predictions");
        assert!(predictions.values().all(|p| *p == 0.0));
        let verdict = cross_model_verdict(curves["phr-vault"].expected_quarterly_loss, Some(0.0));
        assert_eq!(verdict.confidence, CrossModelConfidence::Unavailable);
        assert!(verdict.delta.is_none());
    }

    #[test]
    fn the_dual_engine_verdict_classifies_high_and_divergent() {
        // Agreement inside the 20% threshold → HIGH.
        let ok = cross_model_verdict(100_000.0, Some(105_000.0));
        assert_eq!(ok.confidence, CrossModelConfidence::High);
        assert!((ok.delta_pct.expect("HIGH priced") - 0.05).abs() < 1e-12);
        // Disagreement beyond the threshold → DIVERGENT, both values
        // carried, delta computed honestly.
        let div = cross_model_verdict(100_000.0, Some(130_000.0));
        assert_eq!(div.confidence, CrossModelConfidence::Divergent);
        assert_eq!(div.delta.expect("DIVERGENT priced"), 30_000.0);
        assert!((div.delta_pct.expect("DIVERGENT priced") - 0.30).abs() < 1e-12);
        assert!(div.note.contains("20%"), "{}", div.note);
        // The GBDT loss may sit below the MC loss — divergence is
        // absolute, not directional.
        let below = cross_model_verdict(100_000.0, Some(70_000.0));
        assert_eq!(below.confidence, CrossModelConfidence::Divergent);
        assert!((below.delta_pct.expect("DIVERGENT priced") - 0.30).abs() < 1e-12);
    }

    #[test]
    fn the_threshold_is_the_boundary_of_the_contract_interval() {
        // Exactly at 20%: not divergent (the contract is "disagree by
        // > 20%"), still HIGH — and just above flips DIVERGENT.
        let at = cross_model_verdict(100.0, Some(120.0));
        assert_eq!(at.confidence, CrossModelConfidence::High);
        assert!(at.note.contains("(Δ 20.0%)"), "{}", at.note);
        assert!(!at.note.contains("disagree"));
        let over = cross_model_verdict(100.0, Some(120.0001));
        assert_eq!(over.confidence, CrossModelConfidence::Divergent);
        assert!(over.note.contains("20.0%"), "{}", over.note);
    }

    /// Monte-Carlo curves for the healthcare tenant (the real runs —
    /// the same construction `report::build_report` uses).
    fn test_curves(tenant: &Tenant) -> BTreeMap<String, LossCurve> {
        let mut curves = BTreeMap::new();
        for (id, surface) in &tenant.surfaces {
            let mc_inputs = crate::montecarlo::LossInputs {
                surface_id: id.clone(),
                lef_median_year: surface.lef_median_per_year,
                lef_sigma: surface.lef_sigma,
                lm_min: surface.lm_min_eur,
                lm_mode: surface.lm_mode_eur,
                lm_max: surface.lm_max_eur,
                currency: tenant.operator.currency.clone(),
            };
            let cfg = crate::montecarlo::McRunConfig::small_paths(42, 10_000);
            let mc =
                crate::montecarlo::run_loss_monte_carlo(&mc_inputs, &cfg, None).expect("mc run");
            let curve =
                crate::loss::loss_curve(&mc, surface.asset_value_eur, &tenant.operator.currency)
                    .expect("curve");
            curves.insert(id.clone(), curve);
        }
        assert_eq!(curves.len(), 5);
        curves
    }

    #[test]
    fn the_provenance_declares_the_first_approximation() {
        let p = coupling_provenance();
        assert!(p.line().contains("first-approximation"));
        assert!(p.line().contains("not a full causal model"));
    }

    #[test]
    fn the_report_fixture_inputs_load() {
        // The findings fixture the coupling labels come from parses
        // and carries the contract of record.
        let f = findings();
        assert_eq!(f.contract, attack_surface::FINDINGS_CONTRACT);
        assert!(!f.findings.is_empty());
        // Registry/NVD sanity pins (the coupling touches the same
        // embedded fixtures the report does).
        assert!(DEADLINE_REGISTRY.contains("mitred.econ.deadlines/v1"));
        assert!(NVD_SAMPLE.contains("vulnerabilities"));
    }
}

/// Property tests at the coupling's trust boundaries: bounded scaling
/// over arbitrary tier geometries, and verdict classification over
/// arbitrary engine disagreements.
#[cfg(test)]
mod prop_suite {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// The urgency multiplier stays inside [0.5, 2.0] for every
        /// rank/tier geometry — bounded scaling, never runaway.
        #[test]
        fn urgency_is_bounded_for_every_geometry(
            rank in 0usize..64usize,
            tiers in 1usize..64usize,
        ) {
            let rank = rank.min(tiers - 1);
            let a = TierAssignment { tier: rank, tier_rank: rank, tiers };
            let u = urgency_from_tier(Some(&a));
            prop_assert!(is_bounded_urgency(u.value), "u {} out of bounds", u.value);
            prop_assert!(u.derived);
            // Rank 0 is always the most urgent and the last rank the
            // least (within the bounds).
            let top = urgency_from_tier(Some(&TierAssignment { tier_rank: 0, tiers, ..a.clone() }));
            let bottom = urgency_from_tier(Some(&TierAssignment { tier_rank: tiers - 1, tiers, ..a }));
            prop_assert!(top.value >= u.value && u.value >= bottom.value);
        }

        /// The dual-engine verdict classifies monotonically: the delta
        /// share grows with the engine gap, HIGH before the threshold,
        /// DIVERGENT after, and the delta always equals |ΔS| exactly.
        #[test]
        fn verdicts_classify_by_the_threshold(
            mc in 1.0f64..1_000_000.0,
            gap in -5.0f64..5.0,
        ) {
            let gbdt = mc * (1.0 + gap);
            let v = cross_model_verdict(mc, Some(if gbdt <= 0.0 { 0.0 } else { gbdt }));
            match v.confidence {
                CrossModelConfidence::Unavailable => {
                    prop_assert!(v.gbdt_loss.unwrap_or(0.0) <= 0.0);
                }
                _ => {
                    let share = v.delta_pct.expect("priced verdict carries its share");
                    prop_assert_eq!(v.delta.expect("priced verdict carries the delta"), (v.gbdt_loss.expect("priced verdict carries both engines") - mc).abs());
                    prop_assert_eq!(share, v.delta.expect("priced verdict carries the delta") / mc);
                    if share > DIVERGENCE_THRESHOLD {
                        prop_assert_eq!(v.confidence, CrossModelConfidence::Divergent);
                    } else {
                        prop_assert_eq!(v.confidence, CrossModelConfidence::High);
                    }
                }
            }
        }
    }
}
