//! The DMAIC engine: the phase-gated project with its artifacts.
//!
//! Artifact rule (the "gate" in the suite): a phase's artifacts are
//! recorded by typed constructors that refuse to run from the wrong
//! phase, and phase advances re-verify every upstream artifact — including
//! the honest Black Belt rule (Measure's SPC baseline + MSA pass must be
//! on the record before Analyze, transitively before Improve). Nothing is
//! a flag: the MSA's pass is COMPUTED from the evidence.

#![forbid(unsafe_code)]

use crate::error::LeanError;
use crate::msa;
use crate::spc::{AttributeChart, CusumChart, EwmaChart, ImrChart, XbarRChart};
use crate::state::{DmaicPhase, TransitionRecord};

/// Where the project's data lives in the governed GRC store (the
/// directus-rs GRC schema pack's client/process ids, recorded — feeds
/// improvement projects back to the platform).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrcLinkage {
    /// The client id.
    pub client_id: String,
    /// The process id.
    pub process_id: String,
}

/// The Define-phase artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct DefineArtifacts {
    /// The project charter.
    pub charter: Charter,
    /// The CTQ tree.
    pub ctq_tree: CtqTree,
    /// The in-scope stakeholders.
    pub stakeholders: Vec<Stakeholder>,
}

/// The charter: problem, goal, scope.
#[derive(Debug, Clone, PartialEq)]
pub struct Charter {
    /// The problem statement (the honest one: no solution smuggled in).
    pub problem: String,
    /// The goal statement (measurable; the CTQ tree grounds it).
    pub goal: String,
    /// What is in scope.
    pub in_scope: Vec<String>,
    /// What is out of scope (recorded so the boundary is a fact).
    pub out_of_scope: Vec<String>,
}

/// The CTQ tree: the customer need broken into measurable critical-to-quality
/// characteristics (each branch carries its metric, target and unit).
#[derive(Debug, Clone, PartialEq)]
pub struct CtqTree {
    /// The root customer need.
    pub root: String,
    /// The measurable branches.
    pub branches: Vec<CtqBranch>,
}

/// One CTQ branch.
#[derive(Debug, Clone, PartialEq)]
pub struct CtqBranch {
    /// The driver this branch decomposes.
    pub driver: String,
    /// The CTQ metric.
    pub metric: String,
    /// The target value.
    pub target_value: f64,
    /// The unit.
    pub unit: String,
}

/// A stakeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stakeholder {
    /// The name.
    pub name: String,
    /// The role.
    pub role: String,
    /// Whether the stakeholder is inside the process scope.
    pub in_scope: bool,
}

/// The Measure-phase SPC baseline (one chart of record, metric named).
#[derive(Debug, Clone, PartialEq)]
pub struct SpcBaseline {
    /// The metric the baseline measures.
    pub metric: String,
    /// The unit.
    pub unit: String,
    /// The chart of record.
    pub chart: BaselineChart,
}

/// The chart kinds a baseline may carry.
#[derive(Debug, Clone, PartialEq)]
pub enum BaselineChart {
    /// Individuals + moving range.
    Imr(ImrChart),
    /// X-bar + R.
    XbarR(Box<XbarRChart>),
    /// An attribute chart (p/np/c/u).
    Attribute(Box<AttributeChart>),
    /// EWMA at the recorded (lambda, L).
    Ewma(Box<EwmaChart>),
    /// CUSUM at the recorded (k, h).
    Cusum(Box<CusumChart>),
}

impl BaselineChart {
    /// The violation count the baseline carries (the honest state line).
    #[must_use]
    pub fn violation_count(&self) -> usize {
        match self {
            Self::Imr(c) => c.violations.len(),
            Self::XbarR(c) => c.violations.len(),
            Self::Attribute(c) => c.violations.len(),
            Self::Ewma(c) => c.violations.len(),
            Self::Cusum(c) => c.violations.len(),
        }
    }

    /// The chart kind label.
    #[must_use]
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Imr(_) => "I-MR",
            Self::XbarR(_) => "X-bar/R",
            Self::Attribute(_) => "attribute",
            Self::Ewma(_) => "EWMA",
            Self::Cusum(_) => "CUSUM",
        }
    }
}

/// The Measure-phase MSA gate: the evidence, with the pass COMPUTED.
#[derive(Debug, Clone, PartialEq)]
pub struct MsaGate {
    /// What was measured (the measurement instrument of record).
    pub instrument: String,
    /// The MSA evidence.
    pub evidence: MsaEvidence,
}

/// The MSA evidence kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum MsaEvidence {
    /// A crossed Gage R&R ANOVA.
    GageRr(Box<msa::GageRrReport>),
    /// An attribute-agreement (kappa) study.
    AttributeAgreement(Box<msa::AttributeAgreementReport>),
}

impl MsaGate {
    /// The COMPUTED pass (never a stored flag): Gage R&R requires a band
    /// better than unacceptable and at least two distinct categories; the
    /// attribute study requires a kappa verdict of moderate or higher.
    #[must_use]
    pub fn passed(&self) -> bool {
        match &self.evidence {
            MsaEvidence::GageRr(g) => {
                g.band != msa::GrrBand::Unacceptable && g.distinct_categories >= 2.0
            }
            MsaEvidence::AttributeAgreement(a) => {
                a.verdict == msa::KappaVerdict::Moderate
                    || a.verdict == msa::KappaVerdict::Substantial
                    || a.verdict == msa::KappaVerdict::AlmostPerfect
            }
        }
    }

    /// The human pass line.
    #[must_use]
    pub fn verdict_line(&self) -> String {
        match &self.evidence {
            MsaEvidence::GageRr(g) => format!(
                "Gage R&R: %GRR {:.1} ({}), {} distinct categories — PASS = {}",
                g.pct_grr,
                match g.band {
                    msa::GrrBand::Excellent => "excellent",
                    msa::GrrBand::Acceptable => "acceptable",
                    msa::GrrBand::Unacceptable => "unacceptable",
                },
                g.distinct_categories,
                self.passed()
            ),
            MsaEvidence::AttributeAgreement(a) => format!(
                "attribute agreement: Fleiss kappa {:.3} ({}) across {} raters — PASS = {}",
                a.kappa,
                a.verdict.as_str(),
                a.raters,
                self.passed()
            ),
        }
    }
}

/// The Measure-phase artifacts: the SPC baseline + the MSA gate.
#[derive(Debug, Clone, PartialEq)]
pub struct MeasureArtifacts {
    /// The baseline SPC chart (REQUIRED — no baseline, no Analyze).
    pub spc_baseline: SpcBaseline,
    /// The MSA gate (REQUIRED PASS — no improvement claim on an
    /// unverified measurement system).
    pub msa: MsaGate,
    /// The data provenance (where the numbers came from).
    pub data_provenance: String,
}

/// The Analyze-phase artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzeArtifacts {
    /// The Pareto of the loss categories (deterministic sort).
    pub pareto: Pareto,
    /// The fishbone structure.
    pub fishbone: Fishbone,
    /// The hypothesis test of record (when one ran).
    pub hypothesis: Option<HypothesisResult>,
    /// The root-cause candidates.
    pub root_causes: Vec<RootCause>,
}

/// The Pareto: categories sorted descending with the cumulative share.
#[derive(Debug, Clone, PartialEq)]
pub struct Pareto {
    /// The sorted rows (label, value, cumulative share).
    pub rows: Vec<ParetoRow>,
}

/// One Pareto row.
#[derive(Debug, Clone, PartialEq)]
pub struct ParetoRow {
    /// The category label.
    pub label: String,
    /// The value (count / cost / minutes — the metric declared by the chart).
    pub value: f64,
    /// The cumulative share (0..1).
    pub cumulative_share: f64,
}

impl Pareto {
    /// Build the Pareto: stable sort by value descending, ties by label
    /// ascending (deterministic), cumulative shares computed once.
    #[must_use]
    pub fn new(mut rows: Vec<(String, f64)>) -> Self {
        rows.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        let total: f64 = rows.iter().map(|r| r.1).sum();
        let mut running = 0.0;
        let out = rows
            .into_iter()
            .map(|(label, value)| {
                if total > 0.0 {
                    running += value;
                }
                ParetoRow {
                    label,
                    value,
                    cumulative_share: if total > 0.0 { running / total } else { 0.0 },
                }
            })
            .collect();
        Self { rows: out }
    }

    /// The labels up to (and including) the first row that reaches the
    /// requested cumulative share — the vital few, computed.
    #[must_use]
    pub fn vital_few(&self, share: f64) -> Vec<String> {
        let mut out = Vec::new();
        for row in &self.rows {
            out.push(row.label.clone());
            if row.cumulative_share >= share {
                break;
            }
        }
        out
    }
}

/// The fishbone: category → causes, cyber-ops flavored naming.
#[derive(Debug, Clone, PartialEq)]
pub struct Fishbone {
    /// The category → causes map rows (order preserved as declared).
    pub categories: Vec<(String, Vec<String>)>,
}

/// One hypothesis test of record (deterministic numeric implementations
/// from the numeric module).
#[derive(Debug, Clone, PartialEq)]
pub struct HypothesisResult {
    /// The test name.
    pub name: String,
    /// The statistic.
    pub statistic: f64,
    /// The p-value.
    pub p_value: f64,
    /// The alpha the verdict was read against.
    pub alpha: f64,
    /// The verdict (computed: p < alpha).
    pub reject_null: bool,
}

/// A root-cause candidate (recorded with its evidence — never a vibe).
#[derive(Debug, Clone, PartialEq)]
pub struct RootCause {
    /// The statement.
    pub statement: String,
    /// The evidence that grounds it.
    pub evidence: String,
    /// The analyzed Pareto categories it addresses.
    pub addresses: Vec<String>,
}

/// The Improve-phase artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct ImproveArtifacts {
    /// The solution candidates with weighted scores.
    pub candidates: Vec<SolutionCandidate>,
    /// The deterministic selection.
    pub selection: WeightedDecision,
    /// The pilot design (a DOE), when one ran.
    pub pilot: Option<PilotDoe>,
}

/// One solution candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct SolutionCandidate {
    /// The name.
    pub name: String,
    /// The criterion scores with weights.
    pub scores: Vec<(String, f64, f64)>,
}

/// The weighted decision (criterion weights shared across candidates).
#[derive(Debug, Clone, PartialEq)]
pub struct WeightedDecision {
    /// The criteria with weights (declared once, applied to all).
    pub criteria: Vec<(String, f64)>,
    /// The weighted totals, descending, ties by name (deterministic).
    pub ranking: Vec<(String, f64)>,
    /// The winner.
    pub selected: String,
}

impl WeightedDecision {
    /// Decide from the candidates (their scores carry per-criterion
    /// weights — the candidate declares, the decision computes).
    #[must_use]
    pub fn decide(candidates: &[SolutionCandidate]) -> Self {
        let mut criteria: Vec<(String, f64)> = Vec::new();
        for candidate in candidates {
            for (criterion, weight, _score) in &candidate.scores {
                if !criteria.iter().any(|(c, _)| c == criterion) {
                    criteria.push((criterion.clone(), *weight));
                }
            }
        }
        let mut ranking: Vec<(String, f64)> = candidates
            .iter()
            .map(|c| {
                let total: f64 = c
                    .scores
                    .iter()
                    .map(|(_criterion, weight, score)| weight * score)
                    .sum();
                (c.name.clone(), total)
            })
            .collect();
        ranking.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        let selected = ranking.first().map(|(n, _)| n.clone()).unwrap_or_default();
        Self {
            criteria,
            ranking,
            selected,
        }
    }
}

/// The pilot DOE record.
#[derive(Debug, Clone, PartialEq)]
pub struct PilotDoe {
    /// The design label.
    pub design_label: String,
    /// The ANOVA summary rows of record.
    pub significant_terms: Vec<(String, f64, Option<f64>)>,
    /// The chosen setting, summarized.
    pub chosen_setting: String,
}

/// The Control-phase artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlArtifacts {
    /// The control plan rows.
    pub control_plan: Vec<ControlRow>,
    /// The post-pilot monitoring chart (the same chart family as the
    /// baseline — rebuilt on post-improvement data).
    pub monitoring: SpcBaseline,
    /// The out-of-control action plan.
    pub ocap: Vec<OcapRule>,
}

/// One control-plan row.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlRow {
    /// The metric under control.
    pub metric: String,
    /// The charting method.
    pub method: String,
    /// The reaction when the chart signals.
    pub reaction: String,
    /// The GRC control task the reaction wires into (the platform id).
    pub grc_task: String,
}

/// One OCAP rule (the reaction plan the control plan points at).
#[derive(Debug, Clone, PartialEq)]
pub struct OcapRule {
    /// The trigger (a rule id / shift signal).
    pub trigger: String,
    /// The action.
    pub action: String,
}

/// The DMAIC project: phase, artifacts, history.
#[derive(Debug, Clone, PartialEq)]
pub struct DmaicProject {
    /// The project name.
    pub name: String,
    /// The GRC linkage.
    pub grc: GrcLinkage,
    /// The current phase.
    pub phase: DmaicPhase,
    /// The Define artifacts (present from construction — a project
    /// cannot exist without its charter).
    pub define: DefineArtifacts,
    /// The Measure artifacts.
    pub measure: Option<MeasureArtifacts>,
    /// The Analyze artifacts.
    pub analyze: Option<AnalyzeArtifacts>,
    /// The Improve artifacts.
    pub improve: Option<ImproveArtifacts>,
    /// The Control artifacts.
    pub control: Option<ControlArtifacts>,
    /// The transition history (the audit trail).
    pub history: Vec<TransitionRecord>,
    /// Whether the Control phase closed on a complete control plan.
    pub closed: bool,
}

impl DmaicProject {
    /// Start a project: the charter IS the construction. Refuses loudly
    /// on an empty charter/CTQ/stakeholder record (the Define gate in
    /// miniature).
    pub fn start(
        name: impl Into<String>,
        grc: GrcLinkage,
        define: DefineArtifacts,
    ) -> Result<Self, LeanError> {
        if define.charter.problem.trim().is_empty() {
            return Err(LeanError::PhaseGateRefused {
                from: "none".to_string(),
                to: "Define".to_string(),
                missing: "a non-empty problem statement".to_string(),
            });
        }
        if define.ctq_tree.branches.is_empty() || define.stakeholders.iter().all(|s| !s.in_scope) {
            return Err(LeanError::PhaseGateRefused {
                from: "none".to_string(),
                to: "Define".to_string(),
                missing: "at least one CTQ branch and one in-scope stakeholder".to_string(),
            });
        }
        Ok(Self {
            name: name.into(),
            grc,
            phase: DmaicPhase::Define,
            define,
            measure: None,
            analyze: None,
            improve: None,
            control: None,
            history: Vec::new(),
            closed: false,
        })
    }

    /// Record the Measure artifacts (from the Measure phase only).
    pub fn record_measure(&mut self, artifacts: MeasureArtifacts) -> Result<(), LeanError> {
        if self.phase != DmaicPhase::Measure {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Measure".to_string(),
                missing: "the project must be sitting IN Measure to record its artifacts"
                    .to_string(),
            });
        }
        self.measure = Some(artifacts);
        Ok(())
    }

    /// Record the Analyze artifacts (from the Analyze phase only).
    pub fn record_analyze(&mut self, artifacts: AnalyzeArtifacts) -> Result<(), LeanError> {
        if self.phase != DmaicPhase::Analyze {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Analyze".to_string(),
                missing: "the project must be sitting IN Analyze to record its artifacts"
                    .to_string(),
            });
        }
        self.analyze = Some(artifacts);
        Ok(())
    }

    /// Record the Improve artifacts (from the Improve phase only).
    pub fn record_improve(&mut self, artifacts: ImproveArtifacts) -> Result<(), LeanError> {
        if self.phase != DmaicPhase::Improve {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Improve".to_string(),
                missing: "the project must be sitting IN Improve to record its artifacts"
                    .to_string(),
            });
        }
        self.improve = Some(artifacts);
        Ok(())
    }

    /// Record the Control artifacts (from the Control phase only).
    pub fn record_control(&mut self, artifacts: ControlArtifacts) -> Result<(), LeanError> {
        if self.phase != DmaicPhase::Control {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Control".to_string(),
                missing: "the project must be sitting IN Control to record its artifacts"
                    .to_string(),
            });
        }
        self.control = Some(artifacts);
        Ok(())
    }

    /// Advance one phase (strictly forward, one at a time), re-verifying
    /// the ENTIRE upstream chain every time — the honest Black Belt rule
    /// is enforced here, machine-checked.
    pub fn advance(&mut self, target: DmaicPhase) -> Result<(), LeanError> {
        let current = self.phase;
        if target <= current {
            return Err(LeanError::PhaseGateRefused {
                from: current.as_str().to_string(),
                to: target.as_str().to_string(),
                missing:
                    "phases never go backwards (amend by recording artifacts in the current phase)"
                        .to_string(),
            });
        }
        // Chain verification: leaving a phase demands its artifacts, so
        // entering T requires the whole chain below T on the record, AND
        // the honest Black Belt rule re-verified at every step beyond
        // Measure: the MSA pass is computed from the evidence, never a
        // stored flag. A skipped step is named FIRST — the refusal lists
        // both the machine violation and every missing artifact.
        let mut missing: Vec<String> = Vec::new();
        if Some(target) != current.next() {
            missing.push("the machine's own order: phases advance one step at a time".to_string());
        }
        let target_rank = match target {
            DmaicPhase::Define => 0,
            DmaicPhase::Measure => 1,
            DmaicPhase::Analyze => 2,
            DmaicPhase::Improve => 3,
            DmaicPhase::Control => 4,
        };
        if target_rank >= 2 {
            match &self.measure {
                None => {
                    missing.push("Measure SPC baseline + MSA artifacts".to_string());
                }
                Some(measure) => {
                    if !measure.msa.passed() {
                        missing.push(
                            "a PASSING MSA (the honest Black Belt rule: no analysis on an unverified measurement system)"
                                .to_string(),
                        );
                    }
                }
            }
        }
        if target_rank >= 3 && self.analyze.is_none() {
            missing.push("Analyze artifacts (Pareto + fishbone + root causes)".to_string());
        }
        if target_rank >= 4 && self.improve.is_none() {
            missing.push("Improve artifacts (weighted decision + pilot)".to_string());
        }
        if !missing.is_empty() {
            return Err(LeanError::PhaseGateRefused {
                from: current.as_str().to_string(),
                to: target.as_str().to_string(),
                missing: missing.join("; "),
            });
        }
        let verified = match target {
            DmaicPhase::Define => {
                return Err(LeanError::PhaseGateRefused {
                    from: current.as_str().to_string(),
                    to: "Define".to_string(),
                    missing: "Define is the entry phase — projects start there, they do not advance into it".to_string(),
                });
            }
            DmaicPhase::Measure => "charter + CTQ + stakeholders verified".to_string(),
            DmaicPhase::Analyze => {
                format!(
                    "SPC baseline ({} chart, {} violation(s)) + MSA [{}] verified",
                    self.measure
                        .as_ref()
                        .map(|m| m.spc_baseline.chart.kind_label())
                        .unwrap_or("?"),
                    self.measure
                        .as_ref()
                        .map(|m| m.spc_baseline.chart.violation_count())
                        .unwrap_or(0),
                    self.measure
                        .as_ref()
                        .map(|m| m.msa.verdict_line())
                        .unwrap_or_default()
                )
            }
            DmaicPhase::Improve => {
                "Pareto/fishbone/root causes + the honest Black Belt chain re-verified".to_string()
            }
            DmaicPhase::Control => "solution selection + pilot DOE verified".to_string(),
        };
        self.history.push(TransitionRecord {
            from: current.as_str().to_string(),
            to: target.as_str().to_string(),
            verified,
        });
        self.phase = target;
        Ok(())
    }

    /// Close the Control phase: the control plan must be complete (every
    /// row reacts through a GRC task) and the monitoring chart must be on
    /// the record. The project stays in Control (Control is forever —
    /// that is the point), and `closed` records the completion.
    pub fn close(&mut self) -> Result<(), LeanError> {
        if self.phase != DmaicPhase::Control {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Control/close".to_string(),
                missing: "close happens from Control".to_string(),
            });
        }
        let control = self
            .control
            .as_ref()
            .ok_or_else(|| LeanError::PhaseGateRefused {
                from: "Control".to_string(),
                to: "Control/close".to_string(),
                missing: "control plan + monitoring chart + OCAP".to_string(),
            })?;
        if control.control_plan.is_empty() || control.ocap.is_empty() {
            return Err(LeanError::PhaseGateRefused {
                from: "Control".to_string(),
                to: "Control/close".to_string(),
                missing: "a non-empty control plan and OCAP".to_string(),
            });
        }
        for row in &control.control_plan {
            if row.grc_task.trim().is_empty() {
                return Err(LeanError::PhaseGateRefused {
                    from: "Control".to_string(),
                    to: "Control/close".to_string(),
                    missing: format!(
                        "control row '{}' wires its reaction into a GRC control task (the OCAP must land somewhere governed)",
                        row.metric
                    ),
                });
            }
        }
        self.closed = true;
        Ok(())
    }
}
