//! Calibration state, mirroring `mitred-hybrid` / `mitred-pdf`
//! conventions exactly (same variants, same serde shape
//! `{state, justification}`, same worst-first combination), so a
//! figure's label means the same thing in every crate that prints it.
//!
//! The hard rule, inherited: **uncalibrated figures are never
//! presented as results.** Every input to this crate is a
//! [`CalibratedF64`]; every output carries the worst-first
//! combination of its inputs' states; a `Refused` input refuses the
//! whole computation.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::BoardError;

/// The calibration state of a figure. Construct via
/// [`CalibrationState::calibrated`], [`CalibrationState::uncalibrated`],
/// [`CalibrationState::refused`] — each requires its justification
/// text non-empty, so `Calibrated` cannot be claimed without naming
/// evidence. Deserialization enforces the same gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalibrationState {
    /// Fitted/validated against named evidence.
    Calibrated { evidence: String },
    /// A placeholder or unfitted figure; the reason says why and what
    /// would calibrate it.
    Uncalibrated { reason: String },
    /// Must not be used as a number at all.
    Refused { reason: String },
}

fn require_non_empty(field: &'static str, text: &str) -> Result<String, BoardError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(BoardError::InvalidText {
            field,
            reason: "must be non-empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

impl CalibrationState {
    pub fn calibrated(evidence: &str) -> Result<Self, BoardError> {
        Ok(CalibrationState::Calibrated {
            evidence: require_non_empty("calibration evidence", evidence)?,
        })
    }

    pub fn uncalibrated(reason: &str) -> Result<Self, BoardError> {
        Ok(CalibrationState::Uncalibrated {
            reason: require_non_empty("uncalibrated reason", reason)?,
        })
    }

    pub fn refused(reason: &str) -> Result<Self, BoardError> {
        Ok(CalibrationState::Refused {
            reason: require_non_empty("refused reason", reason)?,
        })
    }

    #[must_use]
    pub fn is_refused(&self) -> bool {
        matches!(self, CalibrationState::Refused { .. })
    }

    #[must_use]
    pub fn is_uncalibrated(&self) -> bool {
        matches!(self, CalibrationState::Uncalibrated { .. })
    }

    /// Worst-first combination: `Refused` beats `Uncalibrated` beats
    /// `Calibrated`. Justifications are joined, never dropped (exact
    /// duplicates collapse to one), so the label on a combined figure
    /// explains every weak input without repeating itself.
    #[must_use]
    pub fn combine(&self, other: &CalibrationState) -> CalibrationState {
        use CalibrationState::{Calibrated, Refused, Uncalibrated};
        match (self, other) {
            (Refused { reason: a }, Refused { reason: b }) => Refused {
                reason: join_justifications(a, b),
            },
            (Refused { reason }, _) | (_, Refused { reason }) => Refused {
                reason: reason.clone(),
            },
            (Uncalibrated { reason: a }, Uncalibrated { reason: b }) => Uncalibrated {
                reason: join_justifications(a, b),
            },
            (Uncalibrated { reason }, _) | (_, Uncalibrated { reason }) => Uncalibrated {
                reason: reason.clone(),
            },
            (Calibrated { evidence: a }, Calibrated { evidence: b }) => Calibrated {
                evidence: join_justifications(a, b),
            },
        }
    }

    /// The label printed next to every figure, e.g.
    /// `UNCALIBRATED (hazard rate is an analyst placeholder)`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            CalibrationState::Calibrated { evidence } => {
                format!("CALIBRATED (evidence: {evidence})")
            }
            CalibrationState::Uncalibrated { reason } => {
                format!("UNCALIBRATED ({reason})")
            }
            CalibrationState::Refused { reason } => format!("REFUSED ({reason})"),
        }
    }

    /// Short label for table headers, where the full justification
    /// already stands in the banner: `UNCALIBRATED` / `CALIBRATED`.
    #[must_use]
    pub fn short_label(&self) -> &'static str {
        match self {
            CalibrationState::Calibrated { .. } => "CALIBRATED",
            CalibrationState::Uncalibrated { .. } => "UNCALIBRATED",
            CalibrationState::Refused { .. } => "REFUSED",
        }
    }

    /// Short machine-readable tag: `calibrated` / `uncalibrated` /
    /// `refused`.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            CalibrationState::Calibrated { .. } => "calibrated",
            CalibrationState::Uncalibrated { .. } => "uncalibrated",
            CalibrationState::Refused { .. } => "refused",
        }
    }
}

fn join_justifications(a: &str, b: &str) -> String {
    if a == b || a.split("; ").any(|part| part == b) {
        a.to_string()
    } else {
        format!("{a}; {b}")
    }
}

impl Serialize for CalibrationState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a> {
            state: &'a str,
            justification: &'a str,
        }
        let (state, justification) = match self {
            CalibrationState::Calibrated { evidence } => ("calibrated", evidence.as_str()),
            CalibrationState::Uncalibrated { reason } => ("uncalibrated", reason.as_str()),
            CalibrationState::Refused { reason } => ("refused", reason.as_str()),
        };
        Repr {
            state,
            justification,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CalibrationState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Repr {
            state: String,
            justification: String,
        }
        let repr = Repr::deserialize(deserializer)?;
        // Same gate as the constructors: no empty justification, so a
        // deserialized `calibrated` always names its evidence.
        let make = match repr.state.as_str() {
            "calibrated" => CalibrationState::calibrated(&repr.justification),
            "uncalibrated" => CalibrationState::uncalibrated(&repr.justification),
            "refused" => CalibrationState::refused(&repr.justification),
            other => {
                return Err(de::Error::unknown_variant(
                    other,
                    &["calibrated", "uncalibrated", "refused"],
                ));
            }
        };
        make.map_err(de::Error::custom)
    }
}

/// A numeric input that cannot exist without its calibration state.
/// This is the type-level enforcement behind "calibration state on
/// every number": there is no constructor taking a bare `f64`, and
/// deserialization requires the `calibration` field with a non-empty
/// justification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibratedF64 {
    pub value: f64,
    pub calibration: CalibrationState,
}

impl CalibratedF64 {
    pub fn calibrated(value: f64, evidence: &str) -> Result<Self, BoardError> {
        Ok(CalibratedF64 {
            value,
            calibration: CalibrationState::calibrated(evidence)?,
        })
    }

    pub fn uncalibrated(value: f64, reason: &str) -> Result<Self, BoardError> {
        Ok(CalibratedF64 {
            value,
            calibration: CalibrationState::uncalibrated(reason)?,
        })
    }

    pub fn refused(value: f64, reason: &str) -> Result<Self, BoardError> {
        Ok(CalibratedF64 {
            value,
            calibration: CalibrationState::refused(reason)?,
        })
    }
}
