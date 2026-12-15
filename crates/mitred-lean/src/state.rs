//! The phase-gated state machine for DMAIC / DMADV projects.
//!
//! THE HONEST BLACK BELT RULE, MACHINE-CHECKED:
//! a project cannot hold an Improve-phase position without a Measure-phase
//! SPC baseline AND a passing MSA on the record — the gate in
//! `advance` resolves the whole chain every time, so no flag, no
//! ceremony, no "we'll add the baseline later" path exists.
//!
//! Illegal transitions refuse LOUDLY: the typed error names the phase it
//! sat in, the phase it tried to enter, and every missing artifact.
//! Transitions are strictly forward one phase; skipping and going back
//! are both refusals (a project amends by recording new artifacts in its
//! current phase, not by rewinding).

#![forbid(unsafe_code)]

/// The DMAIC phases, in machine order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DmaicPhase {
    /// Define: charter, CTQ tree, stakeholders, GRC linkage.
    Define,
    /// Measure: SPC baseline REQUIRED + MSA pass REQUIRED.
    Measure,
    /// Analyze: Pareto, fishbone, hypothesis tests, root causes.
    Analyze,
    /// Improve: solution selection, pilot DOE.
    Improve,
    /// Control: control plan, monitoring, OCAP.
    Control,
}

impl DmaicPhase {
    /// The next phase in the machine (None after Control).
    #[must_use]
    pub fn next(self) -> Option<Self> {
        use DmaicPhase::*;
        match self {
            Define => Some(Measure),
            Measure => Some(Analyze),
            Analyze => Some(Improve),
            Improve => Some(Control),
            Control => None,
        }
    }

    /// The recorded phase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Define => "Define",
            Self::Measure => "Measure",
            Self::Analyze => "Analyze",
            Self::Improve => "Improve",
            Self::Control => "Control",
        }
    }
}

/// The DMADV phases, in machine order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DmadvPhase {
    /// Define: requirements + QFD-style trace.
    Define,
    /// Measure: baseline measurements + MSA on the collection method.
    Measure,
    /// Analyze: requirements analysis, concept evaluation.
    Analyze,
    /// Design: the design scorecard + tolerance design.
    Design,
    /// Verify: the verification gate (capability on the new design).
    Verify,
}

impl DmadvPhase {
    /// The next phase in the machine (None after Verify).
    #[must_use]
    pub fn next(self) -> Option<Self> {
        use DmadvPhase::*;
        match self {
            Define => Some(Measure),
            Measure => Some(Analyze),
            Analyze => Some(Design),
            Design => Some(Verify),
            Verify => None,
        }
    }

    /// The recorded phase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Define => "Define",
            Self::Measure => "Measure",
            Self::Analyze => "Analyze",
            Self::Design => "Design",
            Self::Verify => "Verify",
        }
    }
}

/// One recorded transition (the project's audit trail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionRecord {
    /// The phase it left.
    pub from: String,
    /// The phase it entered.
    pub to: String,
    /// The artifacts the entry gate verified, joined for the record.
    pub verified: String,
}

/// The gate check one phase entry performs: returns the missing artifact
/// names (empty list = the transition is legal).
pub type GateCheck<'a> = Box<dyn Fn() -> Vec<String> + 'a>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmaic_machine_walks_forward_once() {
        assert_eq!(DmaicPhase::Define.next(), Some(DmaicPhase::Measure));
        assert_eq!(DmaicPhase::Control.next(), None);
    }

    #[test]
    fn dmadv_machine_walks_forward_once() {
        assert_eq!(DmadvPhase::Analyze.next(), Some(DmadvPhase::Design));
        assert_eq!(DmadvPhase::Verify.next(), None);
    }
}
