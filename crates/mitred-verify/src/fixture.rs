//! Recorded-candidate fixtures: a candidate plus the captures that were
//! actually recorded for it, and an explicit list of what is absent.
//! Absence is data — it is what keeps a potentially-caught candidate from
//! reading as verified.

use crate::{CandidateFinding, Capture, VerifyError};
use serde::{Deserialize, Serialize};

/// A candidate with its recorded captures and named absences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateFixture {
    pub candidate: CandidateFinding,
    pub captures: Vec<Capture>,
    /// Evidence that does not exist, named plainly (e.g. "port capture:
    /// prose only, never recorded").
    #[serde(default)]
    pub absent: Vec<String>,
}

impl CandidateFixture {
    pub fn from_json(raw: &str) -> Result<Self, VerifyError> {
        let fixture: Self =
            serde_json::from_str(raw).map_err(|e| VerifyError::MalformedFixture(e.to_string()))?;
        fixture.candidate.validate()?;
        Ok(fixture)
    }
}

/// The first case: `grc2-create-gate-read-action-403-parity`, encoded from
/// the directus-rs findings register and its golden captures. The oracle
/// capture is recorded; the pre-fix port capture is absent (prose only),
/// so hermetic replay judges Inconclusive — see docs/verification-layer.md
/// for the full analysis and what would settle it.
pub fn grc2_first_case() -> Result<CandidateFixture, VerifyError> {
    CandidateFixture::from_json(include_str!(
        "../fixtures/grc2-create-gate-read-action-403-parity.json"
    ))
}
