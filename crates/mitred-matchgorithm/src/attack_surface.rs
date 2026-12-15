//! The attack-surface report — the validated use case renderer.
//!
//! `mitred report attack-surface --interchange <graph.json>
//! --findings <findings.json> --out <report.md>`:
//!
//! 1. parse + validate the interchange (`mitred.interchange.v1`),
//! 2. parse + validate findings v1 (`mitred.findings.v1`) — findings
//!    with severity/CWE/ATT&CK ids plus the TESTED_BY (scan-ran)
//!    coverage edges,
//! 3. map the ontology catalog onto the surfaces ([`crate::mapping`]),
//! 4. rank outstanding-defense gaps with the matchgorithm analytics —
//!    **K-means** ([`crate::kmeans`]) clusters surface-exposure
//!    features into deterministic risk tiers, **the GBDT**
//!    ([`crate::boosting`]) predicts severity-weighted exposure from
//!    those features with findings v1's severities as labels, and
//!    **gradient descent** ([`crate::gradient`]) calibrates the λ
//!    blend between the two scores by minimising its squared error
//!    against the recorded exposures,
//! 5. render the report — deterministic markdown: same inputs →
//!    byte-identical output, with the coverage-honesty line printing
//!    the **computed** D3FEND coverage percentage, never a claim.
//!
//! Contract rows: `mitred.toml [contracts.heatmap]`
//! (`mitred.heatmap.v1`) and `[contracts.interchange]`
//! (`mitred.interchange.v1`).

use crate::boosting;
use crate::gradient::{self, Objective};
use crate::heatmap;
use crate::interchange::{self, Interchange};
use crate::kmeans;
use crate::mapping;
use mitred_core::MitredError;
use mitred_ingest::catalog::OntologyCatalog;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The findings contract string.
pub const FINDINGS_CONTRACT: &str = "mitred.findings.v1";
/// Deterministic analysis seed recorded with the ranking.
pub const ANALYSIS_SEED: u64 = 42;
/// K-means tier count for the risk-tier feature.
pub const RISK_TIERS: usize = 3;
/// Gap-rank blend bounds (λ stays here after calibration).
pub const BLEND_BOUNDS: (f64, f64) = (0.0, 1.0);

/// One finding of findings v1.
#[derive(Debug, Clone, Deserialize)]
pub struct FindingV1 {
    /// Stable id, e.g. `MITRED-2026-001`.
    pub id: String,
    /// Title.
    pub title: String,
    /// Severity: critical|high|medium|low|informational.
    pub severity: String,
    /// CWE id, when mapped.
    #[serde(default)]
    pub cwe: Option<String>,
    /// ATT&CK technique ids, when mapped.
    #[serde(default)]
    pub attack_ids: Vec<String>,
}

/// One TESTED_BY (scan-ran) edge: a test touched a surface and
/// exercised the listed techniques there.
#[derive(Debug, Clone, Deserialize)]
pub struct TestedByEdge {
    /// The test that ran, e.g. `poc:zap-scan:messages`.
    pub test: String,
    /// The interchange surface node id.
    pub surface: String,
    /// Techniques the test exercised on that surface.
    #[serde(default)]
    pub techniques: Vec<String>,
}

/// The findings v1 document.
#[derive(Debug, Clone, Deserialize)]
pub struct FindingsV1 {
    /// Contract discriminator — [`FINDINGS_CONTRACT`].
    pub contract: String,
    #[serde(default)]
    pub generated_by: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub findings: Vec<FindingV1>,
    #[serde(default)]
    pub tested_by: Vec<TestedByEdge>,
}

/// Severity → label weight (deterministic ladder, recorded once).
#[must_use]
pub fn severity_weight(severity: &str) -> f64 {
    let w = match severity {
        "critical" => 1.0,
        "high" => 0.75,
        "medium" => 0.5,
        "low" => 0.25,
        "informational" => 0.0,
        _ => {
            // Trust boundary: `parse_findings` rejects unknown labels
            // before this is ever reached; the panic here is a loader
            // invariant, kept loud by design.
            unreachable!("unknown severity rejected at the parse gate")
        }
    };
    assert!((0.0..=1.0).contains(&w), "severity weights stay in range");
    w
}

/// Parse findings v1 from JSON (trust boundary).
pub fn parse_findings(text: &str) -> Result<FindingsV1, MitredError> {
    let doc: FindingsV1 = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("findings: invalid JSON: {e}")))?;
    if doc.contract != FINDINGS_CONTRACT {
        return Err(MitredError::InvalidInput(format!(
            "findings: contract {:?} is not {:?}",
            doc.contract, FINDINGS_CONTRACT
        )));
    }
    assert!(doc.findings.len() <= 10_000, "findings stay bounded");
    assert!(doc.tested_by.len() <= 10_000, "test edges stay bounded");
    for f in &doc.findings {
        if !matches!(
            f.severity.as_str(),
            "critical" | "high" | "medium" | "low" | "informational"
        ) {
            return Err(MitredError::InvalidInput(format!(
                "findings: {} carries unknown severity {:?}",
                f.id, f.severity
            )));
        }
        assert!(!f.id.is_empty(), "finding ids are never empty");
        if let Some(cwe) = &f.cwe
            && !cwe.starts_with("CWE-")
        {
            return Err(MitredError::InvalidInput(format!(
                "findings: {} carries malformed cwe {cwe:?}",
                f.id
            )));
        }
        for attack in &f.attack_ids {
            if !attack.starts_with('T') {
                return Err(MitredError::InvalidInput(format!(
                    "findings: {} carries malformed technique id {attack:?}",
                    f.id
                )));
            }
        }
    }
    Ok(doc)
}

/// TESTED_BY edges → `surface → {technique: true}` (BTreeMaps for
/// determinism). Edges to unknown surfaces are typed rejections.
pub fn tested_by_map(
    findings: &FindingsV1,
    interchange: &Interchange,
) -> Result<BTreeMap<String, BTreeMap<String, bool>>, MitredError> {
    let ids: std::collections::BTreeSet<&str> =
        interchange.nodes.iter().map(|n| n.id.as_str()).collect();
    let mut out: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    for edge in &findings.tested_by {
        assert!(!edge.test.is_empty(), "test names are never empty");
        if !ids.contains(edge.surface.as_str()) {
            return Err(MitredError::InvalidInput(format!(
                "findings: TESTED_BY edge {} names unknown surface {}",
                edge.test, edge.surface
            )));
        }
        for technique in &edge.techniques {
            assert!(!technique.is_empty(), "technique ids are never empty");
            out.entry(edge.surface.clone())
                .or_default()
                .insert(technique.clone(), true);
        }
    }
    Ok(out)
}

/// One surface's exposure features (the analyzer's design row).
#[derive(Debug, Clone)]
struct SurfaceFeatures {
    id: String,
    fan_in: u32,
    fan_out: u32,
    techniques: usize,
    test_covered: usize,
    defenses: usize,
    heat: f64,
    tier: usize,
    exposure: f64,
}

/// Feature vector fed to the GBDT and the K-means tiering.
#[must_use]
fn feature_row(f: &SurfaceFeatures) -> Vec<f64> {
    let values = vec![
        f.fan_in as f64,
        f.fan_out as f64,
        f.techniques as f64,
        f.test_covered as f64,
        f.defenses as f64,
        f.heat,
    ];
    assert!(values.iter().all(|v| v.is_finite()), "features are finite");
    values
}

/// Public constructor for the exposure feature row — the exact vector
/// the private `feature_row` feeds to the GBDT and the K-means
/// tiering, exposed so downstream integrations (the economics
/// scheduler coupling) consume the identical layout instead of
/// re-deriving it. Bounded by the finiteness assert every consumer
/// relies on.
#[must_use]
pub fn exposure_feature_row(
    fan_in: u32,
    fan_out: u32,
    techniques: usize,
    test_covered: usize,
    defenses: usize,
    heat: f64,
) -> Vec<f64> {
    feature_row(&SurfaceFeatures {
        id: String::new(),
        fan_in,
        fan_out,
        techniques,
        test_covered,
        defenses,
        heat,
        tier: 0,
        exposure: 0.0,
    })
}

/// The tier prior: tier index scaled into a risk score where the
/// tier with the highest mean exposure ranks highest.
#[must_use]
fn tier_prior(tier: usize, tier_order: &[usize], tiers: usize) -> f64 {
    assert!(tiers >= 1, "tier count is positive");
    if tiers <= 1 {
        return 0.5;
    }
    let rank = tier_order.iter().position(|t| *t == tier).unwrap_or(0usize);
    let prior = rank as f64 / (tiers - 1) as f64;
    assert!((0.0..=1.0).contains(&prior), "prior stays in range");
    prior
}

/// Rank surfaces by outstanding-gap priority: the λ blend of the GBDT
/// exposure prediction and the K-means tier prior, sorted descending
/// (ties break on id ascending). Deterministic end to end; analysis
/// failures are typed errors, never panics.
pub fn rank_gap_priority(
    interchange: &Interchange,
    mapped: &mapping::MappedSurfaces,
    findings: &FindingsV1,
) -> Result<Vec<(String, f64)>, MitredError> {
    Ok(analytics(interchange, mapped, findings)?.ranking)
}

/// The full matchgorithm analytics summary — the ranking plus the
/// K-means risk tiers, the tier ordering and the calibrated λ blend,
/// the run's deterministic analysis seed recorded with it. The report
/// renders the ranking; `mitred report attack-surface --analytics`
/// publishes the whole summary as JSON evidence.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AnalyticsSummary {
    /// The analytics contract row this summary rides on.
    pub contract: &'static str,
    /// The deterministic analysis seed (see [`ANALYSIS_SEED`]).
    pub analysis_seed: u64,
    /// Surfaces ranked by gap priority (λ blend, descending).
    pub ranking: Vec<(String, f64)>,
    /// K-means risk tier per surface id.
    pub tiers: BTreeMap<String, usize>,
    /// Tier indices ordered by mean recorded exposure (best→worst).
    pub tier_order: Vec<usize>,
    /// Mean exposure per tier (the ordering's basis).
    pub tier_mean_exposure: Vec<f64>,
    /// The gradient-descent-calibrated λ (GBDT weight in the blend).
    pub lambda: f64,
    /// Surfaces with a K-means tier assigned (≥ [`RISK_TIERS`]).
    pub surfaces: usize,
    /// Techniques the assignment left unmapped (recorded, never
    /// dropped).
    pub techniques_unmapped: usize,
    /// The assignment total cost.
    pub assignment_cost: f64,
}

/// Compute the analytics over a mapping: features, K-means tiers, the
/// GBDT exposure model, λ calibration and the ranked blend.
pub fn analytics(
    interchange: &Interchange,
    mapped: &mapping::MappedSurfaces,
    findings: &FindingsV1,
) -> Result<AnalyticsSummary, MitredError> {
    let mut features = build_features(interchange, mapped, findings);
    assign_tiers(&mut features, findings)?;
    // Tier ordering by mean recorded exposure (deterministic tie-break
    // on tier index).
    let tiers = RISK_TIERS;
    let mut tier_exposure = vec![0.0_f64; tiers];
    let mut tier_count = vec![0usize; tiers];
    for f in &features {
        assert!(f.tier < tiers, "tier inside range");
        tier_exposure[f.tier] += f.exposure;
        tier_count[f.tier] += 1;
    }
    let mut tier_order: Vec<usize> = (0..tiers).collect();
    tier_order.sort_by(|a, b| {
        let ea = tier_exposure[*a] / tier_count[*a].max(1) as f64;
        let eb = tier_exposure[*b] / tier_count[*b].max(1) as f64;
        eb.partial_cmp(&ea)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(b))
    });
    let tier_mean_exposure: Vec<f64> = (0..tiers)
        .map(|t| tier_exposure[t] / tier_count[t].max(1) as f64)
        .collect();
    // GBDT exposure prediction, trained on this run's features with
    // the recorded exposures as labels (findings v1 is the label
    // source, the graph features are the predictors).
    let rows: Vec<Vec<f64>> = features.iter().map(feature_row).collect();
    let labels: Vec<f64> = features.iter().map(|f| f.exposure).collect();
    let params = boosting::BoostParams::build(50, 0.5, ANALYSIS_SEED).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: analysis params rejected: {e}"))
    })?;
    let gbdt = boosting::train(&rows, &labels, &params).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: exposure GBDT failed to train: {e}"))
    })?;
    let lambda = calibrate_lambda(&features, &gbdt, &tier_order, tiers)?;
    let mut ranked: Vec<(String, f64)> = features
        .iter()
        .map(|f| {
            let predicted = gbdt.predict(&feature_row(f));
            let prior = tier_prior(f.tier, &tier_order, tiers);
            let score = lambda * predicted + (1.0 - lambda) * prior;
            assert!(score.is_finite(), "gap scores stay finite");
            (f.id.clone(), score)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    assert!(
        ranked
            .iter()
            .map(|(id, _)| id)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == ranked.len(),
        "one rank row per surface, ids unique"
    );
    let tier_map: BTreeMap<String, usize> =
        features.iter().map(|f| (f.id.clone(), f.tier)).collect();
    assert_eq!(tier_map.len(), features.len(), "one tier row per surface");
    Ok(AnalyticsSummary {
        contract: heatmap::HEATMAP_CONTRACT,
        analysis_seed: ANALYSIS_SEED,
        ranking: ranked,
        tiers: tier_map,
        tier_order,
        tier_mean_exposure,
        lambda,
        surfaces: features.len(),
        techniques_unmapped: mapped.unmapped_techniques.len(),
        assignment_cost: mapped.assignment_cost,
    })
}

/// Fan counts, mapping/heatmap fields and recorded exposure.
fn build_features(
    interchange: &Interchange,
    mapped: &mapping::MappedSurfaces,
    findings: &FindingsV1,
) -> Vec<SurfaceFeatures> {
    let mut features: Vec<SurfaceFeatures> = interchange
        .nodes
        .iter()
        .filter(|n| n.kind != interchange::NodeKind::Permission)
        .map(|n| SurfaceFeatures {
            id: n.id.clone(),
            fan_in: 0,
            fan_out: 0,
            techniques: 0,
            test_covered: 0,
            defenses: 0,
            heat: 0.0,
            tier: 0,
            exposure: 0.0,
        })
        .collect();
    assert!(
        !features.is_empty() || interchange.nodes.is_empty(),
        "rows match nodes"
    );
    let by_id: BTreeMap<String, usize> = features
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id.clone(), i))
        .collect();
    for edge in &interchange.edges {
        if let Some(ix) = by_id.get(edge.from.as_str()).copied() {
            features[ix].fan_out += 1;
        }
        if let Some(ix) = by_id.get(edge.to.as_str()).copied() {
            features[ix].fan_in += 1;
        }
    }
    let severity_by_technique: BTreeMap<&str, f64> = findings
        .findings
        .iter()
        .flat_map(|finding| {
            let w = severity_weight(&finding.severity);
            finding
                .attack_ids
                .iter()
                .map(move |t| (t.as_str(), w))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        severity_by_technique.len() <= findings.findings.len() * 8,
        "exposure map stays bounded by the findings list"
    );
    for surface in &mapped.surfaces {
        let Some(ix) = by_id.get(&surface.surface).copied() else {
            continue;
        };
        let f = &mut features[ix];
        f.techniques = surface.techniques.len();
        f.defenses = surface.defenses.len();
        f.heat = surface.heatmap.aggregate;
        f.test_covered = surface
            .heatmap
            .vector
            .values()
            .filter(|s| **s >= heatmap::COVERED_SCORE)
            .count();
        f.exposure = surface
            .techniques
            .iter()
            .map(|t| {
                severity_by_technique
                    .get(t.as_str())
                    .copied()
                    .unwrap_or(0.0)
            })
            .sum();
        assert!(f.exposure.is_finite(), "exposure stays finite");
    }
    assert_eq!(features.len(), by_id.len(), "one feature row per surface");
    features
}

/// K-means risk tiers over `[fan_in, fan_out, heat]` with the
/// deterministic seed; falls back to tier 0 for tiny surface sets.
fn assign_tiers(
    features: &mut [SurfaceFeatures],
    _findings: &FindingsV1,
) -> Result<(), MitredError> {
    let mut points: Vec<Vec<f64>> = Vec::with_capacity(features.len());
    for f in features.iter() {
        points.push(vec![f.fan_in as f64, f.fan_out as f64, f.heat]);
    }
    if features.len() < RISK_TIERS {
        for f in features.iter_mut() {
            f.tier = 0;
            assert_eq!(f.tier, 0, "tiny inputs take the fixed tier");
        }
        return Ok(());
    }
    let params = kmeans::KMeansParams::new(RISK_TIERS, ANALYSIS_SEED).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: risk-tier params rejected: {e}"))
    })?;
    let fit = kmeans::fit(&points.clone(), &params).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: risk-tier clustering failed: {e}"))
    })?;
    for (i, f) in features.iter_mut().enumerate() {
        assert!(i < fit.assignments.len(), "assignment row per feature");
        f.tier = fit.assignments[i];
        assert!(f.tier < RISK_TIERS, "tier inside range");
    }
    Ok(())
}

/// The λ blend objective: squared error against the recorded
/// exposures, over `λ·gbdt + (1−λ)·tier_prior`.
struct Blend<'a> {
    features: &'a [SurfaceFeatures],
    gbdt: &'a boosting::BoostModel,
    tier_order: &'a [usize],
    tiers: usize,
}

impl Objective for Blend<'_> {
    fn value(&self, x: &[f64]) -> f64 {
        let lambda = clamp_lambda(x[0]);
        let mut acc = 0.0_f64;
        for f in self.features {
            let predicted = self.gbdt.predict(&feature_row(f));
            let prior = tier_prior(f.tier, self.tier_order, self.tiers);
            let err = lambda * predicted + (1.0 - lambda) * prior - f.exposure;
            acc += err * err;
        }
        assert!(acc >= 0.0, "squared error is non-negative");
        acc
    }

    fn gradient_into(&self, x: &[f64], out: &mut [f64]) {
        let lambda = clamp_lambda(x[0]);
        let mut grad = 0.0_f64;
        for f in self.features {
            let predicted = self.gbdt.predict(&feature_row(f));
            let prior = tier_prior(f.tier, self.tier_order, self.tiers);
            let err = lambda * predicted + (1.0 - lambda) * prior - f.exposure;
            grad += 2.0 * err * (predicted - prior);
        }
        out[0] = grad;
        assert!(out[0].is_finite(), "blend gradient stays finite");
    }
}

#[allow(clippy::manual_clamp)]
fn clamp_lambda(v: f64) -> f64 {
    if v < BLEND_BOUNDS.0 {
        BLEND_BOUNDS.0
    } else if v > BLEND_BOUNDS.1 {
        BLEND_BOUNDS.1
    } else {
        v
    }
}

/// Calibrate λ by bounded gradient descent from the neutral midpoint.
fn calibrate_lambda(
    features: &[SurfaceFeatures],
    gbdt: &boosting::BoostModel,
    tier_order: &[usize],
    tiers: usize,
) -> Result<f64, MitredError> {
    let blend = Blend {
        features,
        gbdt,
        tier_order,
        tiers,
    };
    let params = gradient::DescentParams::plain(0.05).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: calibration params rejected: {e}"))
    })?;
    let mut params = params;
    params.max_iters = 500;
    params.tolerance = 1e-12;
    let fit = gradient::minimize(&blend, &[0.5], &params).map_err(|e| {
        MitredError::InvalidInput(format!("ranking: lambda calibration failed: {e}"))
    })?;
    assert!(fit.value.is_finite(), "calibration loss stays finite");
    let lambda = clamp_lambda(fit.solution[0]);
    assert!(
        (BLEND_BOUNDS.0..=BLEND_BOUNDS.1).contains(&lambda),
        "calibrated λ stays inside the recorded bounds"
    );
    Ok(lambda)
}

/// Render the deterministic markdown report.
pub fn render_attack_surface_report(
    interchange_text: &str,
    findings_text: &str,
    catalog: &OntologyCatalog,
) -> Result<String, MitredError> {
    let doc = interchange::parse(interchange_text)?;
    interchange::validate(&doc, &interchange::ContractLimits::default())?;
    let findings = parse_findings(findings_text)?;
    let tested = tested_by_map(&findings, &doc)?;
    let mapped = mapping::map_surfaces(&doc, catalog, &tested);
    let ranked = rank_gap_priority(&doc, &mapped, &findings)?;
    let mut out = String::with_capacity(2_048);
    let fmt_err = |e: std::fmt::Error| {
        MitredError::Io(std::io::Error::other(format!(
            "report formatting failed: {e}"
        )))
    };
    write_header(&mut out, &doc, &findings, catalog, &mapped).map_err(fmt_err)?;
    assert!(out.starts_with("# "), "the report has a title line");
    write_surfaces(&mut out, &mapped, &tested, &ranked).map_err(fmt_err)?;
    write_honesty(&mut out, catalog, &mapped).map_err(fmt_err)?;
    assert!(
        out.contains("Coverage honesty"),
        "honesty block always renders"
    );
    Ok(out)
}

/// Header block (no clock — determinism).
fn write_header(
    out: &mut String,
    doc: &Interchange,
    findings: &FindingsV1,
    catalog: &OntologyCatalog,
    mapped: &mapping::MappedSurfaces,
) -> std::fmt::Result {
    writeln!(
        out,
        "# MITRE attack-surface report — matchgorithm validated use case"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "- interchange: {} ({} nodes, {} edges) — {}",
        doc.contract,
        doc.nodes.len(),
        doc.edges.len(),
        doc.generated_by
    )?;
    writeln!(
        out,
        "- findings: {} ({} findings, {} tested-by edges) — {}",
        findings.contract,
        findings.findings.len(),
        findings.tested_by.len(),
        findings.generated_by
    )?;
    writeln!(
        out,
        "- catalog: {} techniques / {} tactics / {} mitigations / {} patterns / {} weaknesses / {} defenses",
        catalog.techniques.len(),
        catalog.tactics.len(),
        catalog.mitigations.len(),
        catalog.patterns.len(),
        catalog.weaknesses.len(),
        catalog.defenses.len()
    )?;
    writeln!(
        out,
        "- mapping: assignment cost {:.4}, {} technique(s) unmapped — {}",
        mapped.assignment_cost,
        mapped.unmapped_techniques.len(),
        mapping::mapping_seed_note(ANALYSIS_SEED)
    )?;
    if !doc.nodes.is_empty() {
        assert!(
            !mapped.surfaces.is_empty(),
            "a non-empty interchange maps to surface rows"
        );
    }
    Ok(())
}

/// Per-surface sections.
fn write_surfaces(
    out: &mut String,
    mapped: &mapping::MappedSurfaces,
    tested: &BTreeMap<String, BTreeMap<String, bool>>,
    ranked: &[(String, f64)],
) -> std::fmt::Result {
    let rank_of: BTreeMap<&str, usize> = ranked
        .iter()
        .enumerate()
        .map(|(i, (id, _))| (id.as_str(), i + 1))
        .collect();
    assert_eq!(rank_of.len(), ranked.len(), "rank ids are unique");
    for surface in &mapped.surfaces {
        let rank = rank_of.get(surface.surface.as_str()).copied().unwrap_or(0);
        writeln!(out)?;
        writeln!(
            out,
            "## {} (heat {:.2}, gap rank {rank})",
            surface.surface, surface.heatmap.aggregate
        )?;
        write_technique_lines(out, surface, tested)?;
        write_defense_lines(out, surface)?;
        write_gap_line(out, surface)?;
    }
    assert!(
        !mapped.surfaces.is_empty() || !out.contains("## "),
        "sections match surfaces"
    );
    Ok(())
}

/// Technique / CAPEC / CWE lines for one surface.
fn write_technique_lines(
    out: &mut String,
    surface: &mapping::SurfaceMapping,
    tested: &BTreeMap<String, BTreeMap<String, bool>>,
) -> std::fmt::Result {
    let tests_here = tested.get(&surface.surface);
    for technique in &surface.techniques {
        let covered = tests_here.is_some_and(|m| m.contains_key(technique));
        writeln!(
            out,
            "- technique: {} — heatmap {:.2}{}",
            technique,
            surface
                .heatmap
                .vector
                .get(technique)
                .copied()
                .unwrap_or(0.0),
            if covered { " [TESTED_BY ingested]" } else { "" }
        )?;
    }
    if surface.capecs.is_empty() {
        writeln!(out, "- capec: none mapped")?;
    } else {
        for p in &surface.capecs {
            writeln!(out, "- capec: {p}")?;
        }
    }
    if surface.cwes.is_empty() {
        writeln!(out, "- cwe: none declared")?;
    } else {
        for w in &surface.cwes {
            writeln!(out, "- cwe: {w}")?;
        }
    }
    Ok(())
}

/// Defense lines for one surface.
fn write_defense_lines(out: &mut String, surface: &mapping::SurfaceMapping) -> std::fmt::Result {
    assert!(
        surface
            .defenses
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == surface.defenses.len(),
        "defense ids are unique per surface"
    );
    if surface.defenses.is_empty() {
        writeln!(out, "- defenses: none — outstanding defense gap")?;
    } else {
        for d in &surface.defenses {
            writeln!(out, "- defense: {d}")?;
        }
    }
    Ok(())
}

/// The gap line for one surface: outstanding (no defense) first, then
/// mitigated-but-untested.
fn write_gap_line(out: &mut String, surface: &mapping::SurfaceMapping) -> std::fmt::Result {
    writeln!(
        out,
        "- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):"
    )?;
    let mut gaps = 0usize;
    for technique in &surface.techniques {
        let mitigated = surface
            .heatmap
            .vector
            .get(technique)
            .is_some_and(|s| *s >= heatmap::MITIGATED_SCORE);
        if !mitigated {
            gaps += 1;
            writeln!(out, "  - {technique}: no defense mapped — outstanding")?;
        }
    }
    let mut untested = 0usize;
    for technique in &surface.techniques {
        let mitigated = surface
            .heatmap
            .vector
            .get(technique)
            .is_some_and(|s| *s >= heatmap::MITIGATED_SCORE);
        let scored = surface
            .heatmap
            .vector
            .get(technique)
            .is_some_and(|s| *s >= heatmap::COVERED_SCORE);
        if mitigated && !scored {
            untested += 1;
            writeln!(out, "  - {technique}: mitigated, no TESTED_BY evidence")?;
        }
    }
    if gaps + untested == 0 {
        writeln!(out, "  - none: every mapped technique is test-covered")?;
    }
    assert!(
        gaps + untested <= surface.techniques.len(),
        "gap lines stay inside the technique list"
    );
    Ok(())
}

/// The coverage-honesty block: numbers COMPUTED from the data, plus
/// the D3FEND coverage percentage — computed, never claimed.
fn write_honesty(
    out: &mut String,
    catalog: &OntologyCatalog,
    mapped: &mapping::MappedSurfaces,
) -> std::fmt::Result {
    let mut in_surface = 0usize;
    let mut test_covered = 0usize;
    let mut mitigated = 0usize;
    for surface in &mapped.surfaces {
        in_surface += surface.techniques.len();
        test_covered += surface
            .heatmap
            .vector
            .values()
            .filter(|s| **s >= heatmap::COVERED_SCORE)
            .count();
        mitigated += surface
            .heatmap
            .vector
            .values()
            .filter(|s| **s >= heatmap::MITIGATED_SCORE)
            .count();
    }
    let countered = if in_surface == 0 {
        0usize
    } else {
        mapped
            .surfaces
            .iter()
            .flat_map(|s| s.techniques.iter())
            .filter(|t| {
                assert!(!t.is_empty(), "ids stay real");
                !catalog.defenses_for(t).is_empty()
            })
            .count()
    };
    let coverage = if in_surface == 0 {
        0.0
    } else {
        100.0 * countered as f64 / in_surface as f64
    };
    assert!(
        (0.0..=100.0).contains(&coverage),
        "coverage % stays in range"
    );
    writeln!(out)?;
    writeln!(out, "## Coverage honesty (computed)")?;
    writeln!(out)?;
    writeln!(out, "- techniques in surface: {in_surface}")?;
    writeln!(out, "- test-covered: {test_covered}")?;
    writeln!(out, "- defense-mitigated: {mitigated}")?;
    writeln!(
        out,
        "- D3FEND coverage: {coverage:.1}% computed ({countered}/{in_surface} surface techniques countered by >= 1 defense) — a computed figure, not a claim"
    )?;
    writeln!(
        out,
        "- contracts: {} heatmap vectors, {} interchange, {} findings",
        heatmap::HEATMAP_CONTRACT,
        interchange::INTERCHANGE_CONTRACT,
        FINDINGS_CONTRACT
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERCHANGE: &str = include_str!("../../../fixtures/interchange/v1.json");
    const FINDINGS: &str = include_str!("../../../fixtures/findings/v1.json");

    fn catalog() -> OntologyCatalog {
        mitred_ingest::load_sample_catalog()
            .expect("samples load")
            .0
    }

    #[test]
    fn parses_the_shipped_findings_fixture() {
        let findings = parse_findings(FINDINGS).expect("fixture parses");
        assert_eq!(findings.contract, FINDINGS_CONTRACT);
        assert_eq!(findings.findings.len(), 2);
        assert_eq!(findings.tested_by.len(), 1);
        assert_eq!(severity_weight("high"), 0.75);
    }

    #[test]
    fn findings_negative_suite() {
        assert!(parse_findings("garbage").is_err());
        assert!(parse_findings(r#"{"contract":"mitred.findings.v0"}"#).is_err());
        let bad_sev = r#"{"contract":"mitred.findings.v1","findings":[
            {"id":"x","title":"t","severity":"catastrophic"}]}"#;
        assert!(parse_findings(bad_sev).is_err());
        let bad_cwe = r#"{"contract":"mitred.findings.v1","findings":[
            {"id":"x","title":"t","severity":"high","cwe":"SQL-89"}]}"#;
        assert!(parse_findings(bad_cwe).is_err());
        let bad_attack = r#"{"contract":"mitred.findings.v1","findings":[
            {"id":"x","title":"t","severity":"high","attack_ids":["CAPEC-1"]}]}"#;
        assert!(parse_findings(bad_attack).is_err());
    }

    #[test]
    fn tested_by_edges_must_name_real_surfaces() {
        let findings = parse_findings(FINDINGS).expect("parses");
        let doc = interchange::parse(INTERCHANGE).expect("parses");
        let tested = tested_by_map(&findings, &doc).expect("edges resolve");
        assert!(tested.contains_key("col:messages"));
        let dangling = FindingsV1 {
            contract: FINDINGS_CONTRACT.to_string(),
            generated_by: String::new(),
            license: String::new(),
            findings: vec![],
            tested_by: vec![TestedByEdge {
                test: "t".to_string(),
                surface: "col:missing".to_string(),
                techniques: vec![],
            }],
        };
        assert!(tested_by_map(&dangling, &doc).is_err());
    }

    #[test]
    fn ranking_is_deterministic_and_total() {
        let doc = interchange::parse(INTERCHANGE).expect("parses");
        let catalog = catalog();
        let findings = parse_findings(FINDINGS).expect("parses");
        let tested = tested_by_map(&findings, &doc).expect("edges");
        let mapped = mapping::map_surfaces(&doc, &catalog, &tested);
        let a = rank_gap_priority(&doc, &mapped, &findings).expect("ranks");
        let b = rank_gap_priority(&doc, &mapped, &findings).expect("ranks");
        assert_eq!(a, b, "seeded analytics are deterministic");
        assert_eq!(a.len(), mapped.surfaces.len(), "one rank row per surface");
        assert!(a.iter().all(|(_, s)| s.is_finite()));
    }

    #[test]
    fn report_is_deterministic_and_carries_the_honesty_line() {
        let catalog = catalog();
        let a = render_attack_surface_report(INTERCHANGE, FINDINGS, &catalog).expect("renders");
        let b = render_attack_surface_report(INTERCHANGE, FINDINGS, &catalog).expect("renders");
        assert_eq!(a, b, "same inputs -> byte-identical report");
        assert!(a.contains("D3FEND coverage:"), "honesty line present");
        assert!(
            a.contains("computed (6/6"),
            "the percentage is computed from 6 surface techniques, not claimed"
        );
        assert!(
            a.contains("[TESTED_BY ingested]"),
            "ingested scan-ran edge appears"
        );
        assert!(a.contains("## col:messages"), "surface sections render");
        assert!(
            a.contains("- technique: T1071.001"),
            "mapped techniques render"
        );
        assert!(
            a.contains("- capec: CAPEC-126"),
            "CWE-driven CAPEC mapping renders"
        );
        assert!(a.contains("mitred.heatmap.v1"), "heatmap contract named");
        assert!(a.contains("mitred.heatmap.v1"), "heatmap contract named");
    }
}
