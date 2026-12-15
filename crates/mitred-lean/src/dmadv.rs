//! The DMADV engine: Define / Measure / Analyze / Design / Verify — the
//! new-process engine. QFD-style requirements trace in Define, a baseline
//! measurement + MSA in Measure (the same honest rule as DMAIC: no design
//! claim on an unverified measurement system), concept analysis, the
//! design scorecard + tolerance design in Design, and a verification gate
//! in Verify that mirrors the DMAIC discipline.

#![forbid(unsafe_code)]

use crate::capability::CapabilityReport;
use crate::dmaic::{GrcLinkage, MsaGate};
use crate::error::LeanError;
use crate::state::{DmadvPhase, TransitionRecord};

/// The Define-phase QFD-style requirements trace row.
#[derive(Debug, Clone, PartialEq)]
pub struct QfdRow {
    /// The requirement.
    pub requirement: String,
    /// Its measure (how it will be verified).
    pub metric: String,
    /// The target the design must meet.
    pub target: String,
    /// What in the design traces back to this requirement (the trace is
    /// bidirectional: a requirement nothing satisfies is recorded, never
    /// dropped).
    pub traced_to: Vec<String>,
}

/// The Define artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvDefine {
    /// The opportunity statement.
    pub opportunity: String,
    /// The requirements trace.
    pub qfd: Vec<QfdRow>,
    /// The stakeholders.
    pub stakeholders: Vec<String>,
    /// The GRC linkage.
    pub grc: GrcLinkage,
}

/// The Measure artifacts (baseline + MSA).
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvMeasure {
    /// The baseline measurement series (metric, unit, values).
    pub baseline: BaselineSeries,
    /// The MSA gate on the collection method.
    pub msa: MsaGate,
}

/// A baseline series (metric name, unit, values).
#[derive(Debug, Clone, PartialEq)]
pub struct BaselineSeries {
    /// The metric.
    pub metric: String,
    /// The unit.
    pub unit: String,
    /// The values.
    pub values: Vec<f64>,
}

/// The Analyze artifacts: concept evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvAnalyze {
    /// The risk analysis rows (concept, residual risk note).
    pub concepts: Vec<(String, String)>,
    /// The chosen concept direction.
    pub direction: String,
}

/// One design-scorecard row (criterion, weight, score 0..=5).
#[derive(Debug, Clone, PartialEq)]
pub struct ScorecardRow {
    /// The criterion.
    pub criterion: String,
    /// The weight.
    pub weight: f64,
    /// The score (0..=5).
    pub score: f64,
}

/// The Design artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvDesign {
    /// The design scorecard (weighted rows; the total is computed).
    pub scorecard: Vec<ScorecardRow>,
    /// The tolerance design: the component-tolerance assignments.
    pub tolerances: Vec<ToleranceAssignment>,
}

/// One tolerance assignment (component search result).
#[derive(Debug, Clone, PartialEq)]
pub struct ToleranceAssignment {
    /// The component.
    pub component: String,
    /// The assigned tolerance.
    pub tolerance: String,
    /// Why this tolerance (the search's recorded reason).
    pub reason: String,
}

/// The Verify artifacts.
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvVerify {
    /// The capability check of the new design's metric.
    pub capability: CapabilityReport,
    /// The pass criterion (recorded, machine-checked below).
    pub criterion: VerifyCriterion,
}

/// The verification gate's pass criterion.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VerifyCriterion {
    /// Cpk must reach the given floor.
    CpkAtLeast(f64),
}

impl VerifyCriterion {
    /// The criterion's human record.
    #[must_use]
    pub fn as_str(self) -> String {
        match self {
            Self::CpkAtLeast(x) => format!("Cpk >= {x:.2}"),
        }
    }

    /// Whether the capability evidence satisfies the criterion.
    #[must_use]
    pub fn passed(self, capability: &CapabilityReport) -> bool {
        match self {
            Self::CpkAtLeast(floor) => {
                capability.cpk >= floor || (capability.cpk.is_infinite() && capability.cpk > 0.0)
            }
        }
    }
}

/// The DMADV project.
#[derive(Debug, Clone, PartialEq)]
pub struct DmadvProject {
    /// The project name.
    pub name: String,
    /// The current phase.
    pub phase: DmadvPhase,
    /// The Define artifacts (the opportunity IS the construction).
    pub define: Option<DmadvDefine>,
    /// The Measure artifacts.
    pub measure: Option<DmadvMeasure>,
    /// The Analyze artifacts.
    pub analyze: Option<DmadvAnalyze>,
    /// The Design artifacts.
    pub design: Option<DmadvDesign>,
    /// The Verify artifacts.
    pub verify: Option<DmadvVerify>,
    /// The transition history.
    pub history: Vec<TransitionRecord>,
}

impl DmadvProject {
    /// Create the project in Define; the Define record may attach now or
    /// later (the gate enforces presence before Measure).
    #[must_use]
    pub fn build(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            phase: DmadvPhase::Define,
            define: None,
            measure: None,
            analyze: None,
            design: None,
            verify: None,
            history: Vec::new(),
        }
    }

    /// Record the Define artifacts (Define phase only).
    pub fn record_define(&mut self, artifacts: DmadvDefine) -> Result<(), LeanError> {
        if self.phase != DmadvPhase::Define {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Define".to_string(),
                missing: "record Define artifacts while IN Define".to_string(),
            });
        }
        self.define = Some(artifacts);
        Ok(())
    }

    /// Record the Measure artifacts (Measure phase only).
    pub fn record_measure(&mut self, artifacts: DmadvMeasure) -> Result<(), LeanError> {
        if self.phase != DmadvPhase::Measure {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Measure".to_string(),
                missing: "record Measure artifacts while IN Measure".to_string(),
            });
        }
        self.measure = Some(artifacts);
        Ok(())
    }

    /// Record the Analyze artifacts (Analyze phase only).
    pub fn record_analyze(&mut self, artifacts: DmadvAnalyze) -> Result<(), LeanError> {
        if self.phase != DmadvPhase::Analyze {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Analyze".to_string(),
                missing: "record Analyze artifacts while IN Analyze".to_string(),
            });
        }
        self.analyze = Some(artifacts);
        Ok(())
    }

    /// Record the Design artifacts (Design phase only).
    pub fn record_design(&mut self, artifacts: DmadvDesign) -> Result<(), LeanError> {
        if self.phase != DmadvPhase::Design {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Design".to_string(),
                missing: "record Design artifacts while IN Design".to_string(),
            });
        }
        self.design = Some(artifacts);
        Ok(())
    }

    /// Record the Verify artifacts (Verify phase only).
    pub fn record_verify(&mut self, artifacts: DmadvVerify) -> Result<(), LeanError> {
        if self.phase != DmadvPhase::Verify {
            return Err(LeanError::PhaseGateRefused {
                from: self.phase.as_str().to_string(),
                to: "Verify".to_string(),
                missing: "record Verify artifacts while IN Verify".to_string(),
            });
        }
        self.verify = Some(artifacts);
        Ok(())
    }

    /// Advance one phase (strictly forward one step; the whole upstream
    /// chain re-verifies, honest rule included).
    pub fn advance(&mut self, target: DmadvPhase) -> Result<(), LeanError> {
        let current = self.phase;
        if target <= current {
            return Err(LeanError::PhaseGateRefused {
                from: current.as_str().to_string(),
                to: target.as_str().to_string(),
                missing: "phases never go backwards".to_string(),
            });
        }
        let mut missing: Vec<String> = Vec::new();
        if Some(target) != current.next() {
            missing.push("the machine's own order: phases advance one step at a time".to_string());
        }
        let target_rank = match target {
            DmadvPhase::Define => 0,
            DmadvPhase::Measure => 1,
            DmadvPhase::Analyze => 2,
            DmadvPhase::Design => 3,
            DmadvPhase::Verify => 4,
        };
        if target_rank >= 1 && self.define.is_none() {
            missing.push("a Define record (opportunity + QFD trace + stakeholders)".to_string());
        }
        if target_rank >= 2 {
            match &self.measure {
                None => {
                    missing.push("Measure artifacts (baseline + MSA)".to_string());
                }
                Some(measure) => {
                    if !measure.msa.passed() {
                        missing.push("a PASSING MSA on the collection method".to_string());
                    }
                }
            }
        }
        if target_rank >= 3 && self.analyze.is_none() {
            missing.push("Analyze artifacts (concept evaluation)".to_string());
        }
        if target_rank >= 4 && self.design.is_none() {
            missing.push("Design artifacts (scorecard + tolerances)".to_string());
        }
        if !missing.is_empty() {
            return Err(LeanError::PhaseGateRefused {
                from: current.as_str().to_string(),
                to: target.as_str().to_string(),
                missing: missing.join("; "),
            });
        }
        self.history.push(TransitionRecord {
            from: current.as_str().to_string(),
            to: target.as_str().to_string(),
            verified: "the upstream chain re-verified at the gate".to_string(),
        });
        self.phase = target;
        Ok(())
    }
}
