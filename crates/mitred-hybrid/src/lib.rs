//! Bayesian-Financial Informed GNN Hybrid (Leo directive, 2026-12-18).
//!
//! GNN candidate ranking informed by financial quantification: the GNN
//! *proposes* candidates with a prior score, the Bayesian loop *disposes*
//! with a posterior, and this crate ranks candidates by expected loss —
//! `posterior × size-scaled exposure mean` — so probe order follows
//! quantified exposure, not model confidence alone.
//!
//! # Hard caveat, enforced in the types
//!
//! **Uncalibrated financial outputs are never presented as results.**
//! Every number this crate emits carries a [`CalibrationState`]:
//! `Calibrated { evidence }`, `Uncalibrated { reason }`, or
//! `Refused { reason }`. The state is a field of the output types
//! ([`ExpectedLoss`], [`RankedCandidates`], [`FinancialClaim`], the
//! rendered report, the emitted quads) — it cannot be stripped by a
//! consumer without visibly discarding a field. Calibration propagates
//! worst-first: combining a calibrated input with an uncalibrated one
//! yields an uncalibrated output, and any refused input refuses the
//! whole computation (fail-closed, typed [`HybridError::Refused`]).
//!
//! In practice, today, **every size-scaled figure is `Uncalibrated`**:
//! the [`CompanySize`] multipliers are documented placeholder constants,
//! not fitted to loss data, because no calibration dataset exists yet
//! (see `docs/bayesian-financial-gnn-hybrid.md`, closures). The type
//! system permits a `Calibrated` path (see
//! [`ExpectedLoss::unscaled`]) so that when evidence exists, it can be
//! attached — with the evidence named, never implied.
//!
//! # Boundaries
//!
//! Plain data only: no dependencies on sibling crates. Posteriors arrive
//! as validated values from the Bayesian eval loop; GNN scores arrive as
//! plain `f64` with a mandatory origin label. Currency is explicit
//! ([`Currency`]); there is no FX conversion anywhere in this crate —
//! mixing currencies in one ranking is refused, not converted.
//! Deterministic: same inputs, same ranking, same report, same quads
//! (tie-breaks are specified, never iteration-order accidents).

#![forbid(unsafe_code)]

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

/// Everything that can refuse, as a typed error. Fail-closed: invalid,
/// missing, non-finite, or refused inputs produce one of these instead
/// of a number.
#[derive(Debug, Clone, PartialEq)]
pub enum HybridError {
    /// An input carried `CalibrationState::Refused`, or a required
    /// input was missing: the computation is refused, with the reason.
    Refused { reason: String },
    /// A numeric input was non-finite, out of range, or negative where
    /// that is meaningless.
    InvalidNumber { field: &'static str, value: f64 },
    /// A required text field (evidence, provenance, origin, reason,
    /// candidate id) was empty or malformed.
    InvalidText { field: &'static str, reason: String },
    /// Candidates in one ranking disagreed on currency. No FX is
    /// invented to paper over this.
    MixedCurrencies { expected: Currency, found: Currency },
    /// A ranking was requested over zero candidates.
    EmptyRanking,
    /// The report renderer was asked to print a `Refused` figure as a
    /// number. It refuses, typed.
    RenderRefused { reason: String },
}

impl fmt::Display for HybridError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HybridError::Refused { reason } => write!(f, "refused: {reason}"),
            HybridError::InvalidNumber { field, value } => {
                write!(f, "invalid number for {field}: {value}")
            }
            HybridError::InvalidText { field, reason } => {
                write!(f, "invalid text for {field}: {reason}")
            }
            HybridError::MixedCurrencies { expected, found } => write!(
                f,
                "mixed currencies in one ranking: expected {}, found {} (no FX conversion is performed)",
                expected.code(),
                found.code()
            ),
            HybridError::EmptyRanking => write!(f, "refused: ranking over zero candidates"),
            HybridError::RenderRefused { reason } => {
                write!(f, "renderer refused to print a refused figure: {reason}")
            }
        }
    }
}

impl std::error::Error for HybridError {}

fn require_non_empty(field: &'static str, text: &str) -> Result<String, HybridError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(HybridError::InvalidText {
            field,
            reason: "must be non-empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn require_finite_non_negative(field: &'static str, value: f64) -> Result<f64, HybridError> {
    if !value.is_finite() || value < 0.0 {
        return Err(HybridError::InvalidNumber { field, value });
    }
    Ok(value)
}

/// The calibration state of a figure. Part of every number this crate
/// emits; see the crate docs for the hard caveat.
///
/// Construct via [`CalibrationState::calibrated`],
/// [`CalibrationState::uncalibrated`], [`CalibrationState::refused`] —
/// each requires its justification text non-empty, so `Calibrated`
/// cannot be claimed without naming evidence. Deserialization enforces
/// the same gate.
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

impl CalibrationState {
    pub fn calibrated(evidence: &str) -> Result<Self, HybridError> {
        Ok(CalibrationState::Calibrated {
            evidence: require_non_empty("calibration evidence", evidence)?,
        })
    }

    pub fn uncalibrated(reason: &str) -> Result<Self, HybridError> {
        Ok(CalibrationState::Uncalibrated {
            reason: require_non_empty("uncalibrated reason", reason)?,
        })
    }

    pub fn refused(reason: &str) -> Result<Self, HybridError> {
        Ok(CalibrationState::Refused {
            reason: require_non_empty("refused reason", reason)?,
        })
    }

    pub fn is_refused(&self) -> bool {
        matches!(self, CalibrationState::Refused { .. })
    }

    pub fn is_uncalibrated(&self) -> bool {
        matches!(self, CalibrationState::Uncalibrated { .. })
    }

    /// Worst-first combination: `Refused` beats `Uncalibrated` beats
    /// `Calibrated`. Justifications are joined, never dropped, so the
    /// label on a combined figure explains every weak input.
    pub fn combine(&self, other: &CalibrationState) -> CalibrationState {
        use CalibrationState::{Calibrated, Refused, Uncalibrated};
        match (self, other) {
            (Refused { reason: a }, Refused { reason: b }) => Refused {
                reason: format!("{a}; {b}"),
            },
            (Refused { reason }, _) | (_, Refused { reason }) => Refused {
                reason: reason.clone(),
            },
            (Uncalibrated { reason: a }, Uncalibrated { reason: b }) => Uncalibrated {
                reason: format!("{a}; {b}"),
            },
            (Uncalibrated { reason }, _) | (_, Uncalibrated { reason }) => Uncalibrated {
                reason: reason.clone(),
            },
            (Calibrated { evidence: a }, Calibrated { evidence: b }) => Calibrated {
                evidence: format!("{a}; {b}"),
            },
        }
    }

    /// The label printed next to every figure, e.g.
    /// `UNCALIBRATED (size multipliers are placeholder constants)`.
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

    /// Short machine-readable tag: `calibrated` / `uncalibrated` /
    /// `refused`.
    pub fn tag(&self) -> &'static str {
        match self {
            CalibrationState::Calibrated { .. } => "calibrated",
            CalibrationState::Uncalibrated { .. } => "uncalibrated",
            CalibrationState::Refused { .. } => "refused",
        }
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

/// Explicit currency. The set matches `mitred-economics` tenant
/// currencies (`EUR`, `USD`, `GBP`, `SGD`). There is deliberately no
/// conversion between them anywhere in this crate: no FX rate is ever
/// invented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Currency {
    #[serde(rename = "EUR")]
    Eur,
    #[serde(rename = "USD")]
    Usd,
    #[serde(rename = "GBP")]
    Gbp,
    #[serde(rename = "SGD")]
    Sgd,
}

impl Currency {
    pub fn code(&self) -> &'static str {
        match self {
            Currency::Eur => "EUR",
            Currency::Usd => "USD",
            Currency::Gbp => "GBP",
            Currency::Sgd => "SGD",
        }
    }

    pub fn parse(code: &str) -> Result<Self, HybridError> {
        match code {
            "EUR" => Ok(Currency::Eur),
            "USD" => Ok(Currency::Usd),
            "GBP" => Ok(Currency::Gbp),
            "SGD" => Ok(Currency::Sgd),
            other => Err(HybridError::InvalidText {
                field: "currency",
                reason: format!("unknown currency code {other:?} (supported: EUR, USD, GBP, SGD)"),
            }),
        }
    }
}

/// Company-size band. Exposure cost scales with band via
/// [`CompanySize::multiplier`].
///
/// Thresholds (convention, documented — not fitted):
///
/// | Band       | Headcount   | Annual revenue (nominal currency units) |
/// |------------|-------------|------------------------------------------|
/// | Micro      | 1–9         | ≤ 2,000,000                              |
/// | Small      | 10–49       | ≤ 10,000,000                             |
/// | Medium     | 50–249      | ≤ 50,000,000                             |
/// | Large      | 250–999     | ≤ 250,000,000                            |
/// | Enterprise | ≥ 1,000     | > 250,000,000                            |
///
/// The micro/small/medium rows follow the EU SME definition's
/// headcount and turnover ceilings (Commission Recommendation
/// 2003/361/EC) as a naming convention. Large/enterprise are this
/// crate's extension of the same ladder. Revenue thresholds are in
/// nominal units of the stated currency with **no FX conversion** —
/// a documented approximation, one more reason scaled figures are
/// `Uncalibrated` until fitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CompanySize {
    Micro,
    Small,
    Medium,
    Large,
    Enterprise,
}

/// Why every size-scaled figure is uncalibrated today. Attached to the
/// output calibration of every scaling operation.
pub const MULTIPLIER_UNCALIBRATED_REASON: &str =
    "company-size exposure multipliers are placeholder constants, not fitted to loss data";

impl CompanySize {
    /// All bands, smallest first. The sensitivity table iterates this.
    pub const ALL: [CompanySize; 5] = [
        CompanySize::Micro,
        CompanySize::Small,
        CompanySize::Medium,
        CompanySize::Large,
        CompanySize::Enterprise,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            CompanySize::Micro => "micro",
            CompanySize::Small => "small",
            CompanySize::Medium => "medium",
            CompanySize::Large => "large",
            CompanySize::Enterprise => "enterprise",
        }
    }

    /// Exposure multiplier relative to the medium band (the reference,
    /// 1.0).
    ///
    /// **UNCALIBRATED placeholder constants.** Rationale for the shape
    /// only: incident cost grows with company size but sublinearly
    /// (fixed response costs dominate small incidents; record-count and
    /// downtime exposure grow slower than headcount), so the ladder
    /// rises by roughly ×2 per band at the small end, flattening to
    /// ×2.4–×2.5 at the large end: 0.25 / 0.5 / 1.0 / 2.5 / 6.0. These
    /// numbers are invented placeholders with that shape, **not**
    /// estimates from data. They exist so the scaling law is visible
    /// and testable; every figure they touch is labelled
    /// `Uncalibrated` with [`MULTIPLIER_UNCALIBRATED_REASON`] until a
    /// loss dataset fits them.
    pub fn multiplier(&self) -> f64 {
        match self {
            CompanySize::Micro => 0.25,
            CompanySize::Small => 0.5,
            CompanySize::Medium => 1.0,
            CompanySize::Large => 2.5,
            CompanySize::Enterprise => 6.0,
        }
    }

    /// The calibration state of the multiplier constants themselves.
    pub fn multiplier_calibration() -> CalibrationState {
        CalibrationState::Uncalibrated {
            reason: MULTIPLIER_UNCALIBRATED_REASON.to_string(),
        }
    }

    fn from_headcount(headcount: u32) -> CompanySize {
        match headcount {
            0..=9 => CompanySize::Micro,
            10..=49 => CompanySize::Small,
            50..=249 => CompanySize::Medium,
            250..=999 => CompanySize::Large,
            _ => CompanySize::Enterprise,
        }
    }

    fn from_revenue(annual_revenue: f64) -> CompanySize {
        if annual_revenue <= 2_000_000.0 {
            CompanySize::Micro
        } else if annual_revenue <= 10_000_000.0 {
            CompanySize::Small
        } else if annual_revenue <= 50_000_000.0 {
            CompanySize::Medium
        } else if annual_revenue <= 250_000_000.0 {
            CompanySize::Large
        } else {
            CompanySize::Enterprise
        }
    }

    /// Classify a company from headcount and/or annual revenue.
    ///
    /// Fail-closed: both inputs missing is refused (size is never
    /// guessed), a zero headcount is refused (a missing value in
    /// disguise), and non-finite/negative revenue is invalid. When
    /// both signals are present the **larger** band wins — exposure is
    /// not understated by picking the smaller signal. Revenue is in
    /// nominal units of the caller's currency; no FX is applied.
    pub fn classify(
        headcount: Option<u32>,
        annual_revenue: Option<f64>,
    ) -> Result<CompanySize, HybridError> {
        let by_headcount = match headcount {
            Some(0) => {
                return Err(HybridError::Refused {
                    reason: "headcount of zero refused: treated as missing, size is not guessed"
                        .to_string(),
                });
            }
            Some(n) => Some(CompanySize::from_headcount(n)),
            None => None,
        };
        let by_revenue = match annual_revenue {
            Some(r) => Some(CompanySize::from_revenue(require_finite_non_negative(
                "annual_revenue",
                r,
            )?)),
            None => None,
        };
        match (by_headcount, by_revenue) {
            (Some(a), Some(b)) => Ok(a.max(b)),
            (Some(a), None) => Ok(a),
            (None, Some(b)) => Ok(b),
            (None, None) => Err(HybridError::Refused {
                reason: "company size unknown: neither headcount nor annual revenue supplied"
                    .to_string(),
            }),
        }
    }
}

/// Base loss-distribution summary for one exposure (one candidate
/// finding, if real), at the medium-band reference size. Caller-supplied
/// with its own calibration state — this crate invents no default base
/// loss. `p90` is not required to exceed `mean`: for heavy-tailed loss
/// the mean can sit above the 90th percentile, and forcing otherwise
/// would falsify the input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExposureCostModel {
    mean: f64,
    p90: f64,
    currency: Currency,
    calibration: CalibrationState,
}

impl ExposureCostModel {
    pub fn new(
        mean: f64,
        p90: f64,
        currency: Currency,
        calibration: CalibrationState,
    ) -> Result<Self, HybridError> {
        Ok(ExposureCostModel {
            mean: require_finite_non_negative("exposure mean", mean)?,
            p90: require_finite_non_negative("exposure p90", p90)?,
            currency,
            calibration,
        })
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn p90(&self) -> f64 {
        self.p90
    }

    pub fn currency(&self) -> Currency {
        self.currency
    }

    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }

    /// Scale the base distribution to a company-size band. The output
    /// calibration combines the base calibration with the multipliers'
    /// own `Uncalibrated` state, so a scaled figure is at best
    /// `Uncalibrated` until the multipliers are fitted — even from a
    /// calibrated base. A refused base refuses the scaling.
    pub fn scaled(&self, band: CompanySize) -> Result<ScaledExposure, HybridError> {
        if let CalibrationState::Refused { reason } = &self.calibration {
            return Err(HybridError::Refused {
                reason: format!("exposure base refused: {reason}"),
            });
        }
        let multiplier = band.multiplier();
        let mean = self.mean * multiplier;
        let p90 = self.p90 * multiplier;
        require_finite_non_negative("scaled exposure mean", mean)?;
        require_finite_non_negative("scaled exposure p90", p90)?;
        Ok(ScaledExposure {
            band,
            multiplier,
            mean,
            p90,
            currency: self.currency,
            calibration: self
                .calibration
                .combine(&CompanySize::multiplier_calibration()),
        })
    }
}

/// An exposure scaled to a company-size band. Carries its calibration;
/// see [`ExposureCostModel::scaled`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScaledExposure {
    band: CompanySize,
    multiplier: f64,
    mean: f64,
    p90: f64,
    currency: Currency,
    calibration: CalibrationState,
}

impl ScaledExposure {
    pub fn band(&self) -> CompanySize {
        self.band
    }
    pub fn multiplier(&self) -> f64 {
        self.multiplier
    }
    pub fn mean(&self) -> f64 {
        self.mean
    }
    pub fn p90(&self) -> f64 {
        self.p90
    }
    pub fn currency(&self) -> Currency {
        self.currency
    }
    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }
}

/// A Bayesian posterior probability that a candidate is real, from the
/// eval loop. Validated to the open interval (0, 1): a posterior of
/// exactly 0 or 1 claims certainty no evidence loop may claim, and is
/// refused as invalid. Carries the calibration state of the loop that
/// produced it (e.g. uncalibrated until its Brier score is measured on
/// held-out verification outcomes).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Posterior {
    value: f64,
    calibration: CalibrationState,
}

impl Posterior {
    pub fn new(value: f64, calibration: CalibrationState) -> Result<Self, HybridError> {
        if !value.is_finite() || value <= 0.0 || value >= 1.0 {
            return Err(HybridError::InvalidNumber {
                field: "posterior (must be in the open interval (0, 1))",
                value,
            });
        }
        Ok(Posterior { value, calibration })
    }

    pub fn value(&self) -> f64 {
        self.value
    }

    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }
}

impl<'de> Deserialize<'de> for Posterior {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Repr {
            value: f64,
            calibration: CalibrationState,
        }
        let repr = Repr::deserialize(deserializer)?;
        Posterior::new(repr.value, repr.calibration).map_err(de::Error::custom)
    }
}

/// A GNN prior score for a candidate: the model *proposing*, nothing
/// more. The score is clamped into [0, 1] (models emit out-of-range
/// scores; the clamp is recorded in `was_clamped`, never silent), but a
/// non-finite score is refused outright — NaN is not a proposal.
/// `origin` is mandatory and travels with the score into every output,
/// so a GNN-proposed candidate is always visibly GNN-proposed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GnnPrior {
    score: f64,
    was_clamped: bool,
    origin: String,
}

impl GnnPrior {
    pub fn new(score: f64, origin: &str) -> Result<Self, HybridError> {
        if !score.is_finite() {
            return Err(HybridError::InvalidNumber {
                field: "gnn prior score",
                value: score,
            });
        }
        let clamped = score.clamp(0.0, 1.0);
        Ok(GnnPrior {
            score: clamped,
            was_clamped: clamped != score,
            origin: require_non_empty("gnn origin", origin)?,
        })
    }

    pub fn score(&self) -> f64 {
        self.score
    }

    pub fn was_clamped(&self) -> bool {
        self.was_clamped
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
}

impl<'de> Deserialize<'de> for GnnPrior {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Repr {
            score: f64,
            was_clamped: bool,
            origin: String,
        }
        let repr = Repr::deserialize(deserializer)?;
        let mut prior = GnnPrior::new(repr.score, &repr.origin).map_err(de::Error::custom)?;
        // Preserve a recorded clamp; a stored score outside [0, 1] is
        // clamped again by the constructor above.
        prior.was_clamped = prior.was_clamped || repr.was_clamped;
        Ok(prior)
    }
}

/// Expected loss: `posterior × exposure mean`, with currency and
/// calibration state attached. There is no way to obtain the amount
/// without the type that also carries its label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpectedLoss {
    amount: f64,
    currency: Currency,
    calibration: CalibrationState,
}

impl ExpectedLoss {
    /// Expected loss against a size-scaled exposure. Refused if either
    /// input is refused; otherwise calibration is the worst-first
    /// combination (in practice `Uncalibrated`, via the multipliers).
    pub fn from_scaled(
        posterior: &Posterior,
        exposure: &ScaledExposure,
    ) -> Result<Self, HybridError> {
        Self::compute(
            posterior,
            exposure.mean,
            exposure.currency,
            &exposure.calibration,
        )
    }

    /// Expected loss against an unscaled mean amount — the path by
    /// which a genuinely `Calibrated` expected loss can exist, when
    /// both the posterior and the exposure mean are calibrated against
    /// named evidence and no placeholder multiplier is involved.
    pub fn unscaled(
        posterior: &Posterior,
        exposure_mean: f64,
        currency: Currency,
        exposure_calibration: &CalibrationState,
    ) -> Result<Self, HybridError> {
        require_finite_non_negative("exposure mean", exposure_mean)?;
        Self::compute(posterior, exposure_mean, currency, exposure_calibration)
    }

    fn compute(
        posterior: &Posterior,
        exposure_mean: f64,
        currency: Currency,
        exposure_calibration: &CalibrationState,
    ) -> Result<Self, HybridError> {
        if let CalibrationState::Refused { reason } = posterior.calibration() {
            return Err(HybridError::Refused {
                reason: format!("posterior refused: {reason}"),
            });
        }
        if let CalibrationState::Refused { reason } = exposure_calibration {
            return Err(HybridError::Refused {
                reason: format!("exposure refused: {reason}"),
            });
        }
        let amount = posterior.value() * exposure_mean;
        require_finite_non_negative("expected loss", amount)?;
        Ok(ExpectedLoss {
            amount,
            currency,
            calibration: posterior.calibration().combine(exposure_calibration),
        })
    }

    pub fn amount(&self) -> f64 {
        self.amount
    }

    pub fn currency(&self) -> Currency {
        self.currency
    }

    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }
}

/// One candidate entering the ranking: GNN proposal, Bayesian posterior,
/// and base exposure kept as three distinct inputs. The ranking output
/// keeps them distinct too — GNN proposes, posterior disposes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    id: String,
    gnn: GnnPrior,
    posterior: Posterior,
    exposure: ExposureCostModel,
}

impl Candidate {
    /// `id` must be IRI-safe (`[A-Za-z0-9._-]`, non-empty) because it
    /// becomes a quad subject; anything else is refused here rather
    /// than escaped into ambiguity later.
    pub fn new(
        id: &str,
        gnn: GnnPrior,
        posterior: Posterior,
        exposure: ExposureCostModel,
    ) -> Result<Self, HybridError> {
        let id = require_non_empty("candidate id", id)?;
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(HybridError::InvalidText {
                field: "candidate id",
                reason: format!("{id:?} is not IRI-safe ([A-Za-z0-9._-] only)"),
            });
        }
        Ok(Candidate {
            id,
            gnn,
            posterior,
            exposure,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn gnn(&self) -> &GnnPrior {
        &self.gnn
    }
    pub fn posterior(&self) -> &Posterior {
        &self.posterior
    }
    pub fn exposure(&self) -> &ExposureCostModel {
        &self.exposure
    }
}

/// One ranked candidate. `gnn` and `posterior` are separate fields by
/// design: the output shows what the model proposed and what the
/// evidence loop concluded, side by side, never merged into one score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedEntry {
    rank: usize,
    candidate_id: String,
    expected_loss: ExpectedLoss,
    scaled_exposure: ScaledExposure,
    posterior: Posterior,
    gnn: GnnPrior,
}

impl RankedEntry {
    pub fn rank(&self) -> usize {
        self.rank
    }
    pub fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    pub fn expected_loss(&self) -> &ExpectedLoss {
        &self.expected_loss
    }
    pub fn scaled_exposure(&self) -> &ScaledExposure {
        &self.scaled_exposure
    }
    pub fn posterior(&self) -> &Posterior {
        &self.posterior
    }
    pub fn gnn(&self) -> &GnnPrior {
        &self.gnn
    }
}

/// A completed ranking. `calibration` is the worst-first combination
/// across every entry — if any input was uncalibrated, the ranking as
/// a whole is labelled uncalibrated, in the type, where a consumer
/// cannot strip it without discarding the field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedCandidates {
    band: CompanySize,
    currency: Currency,
    calibration: CalibrationState,
    entries: Vec<RankedEntry>,
}

impl RankedCandidates {
    pub fn band(&self) -> CompanySize {
        self.band
    }
    pub fn currency(&self) -> Currency {
        self.currency
    }
    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }
    pub fn entries(&self) -> &[RankedEntry] {
        &self.entries
    }
}

/// Rank candidates by expected loss at a company-size band.
///
/// Order: expected loss descending; ties broken by candidate id
/// ascending (lexicographic) — fully deterministic, independent of
/// input order. Fail-closed: an empty candidate list, mixed
/// currencies, or any refused input refuses the whole ranking with a
/// typed error naming the cause. A partial ranking that silently drops
/// a refused candidate would understate exposure; it is not offered.
pub fn rank_candidates(
    candidates: &[Candidate],
    band: CompanySize,
) -> Result<RankedCandidates, HybridError> {
    if candidates.is_empty() {
        return Err(HybridError::EmptyRanking);
    }
    let currency = candidates[0].exposure.currency();
    let mut entries: Vec<RankedEntry> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if candidate.exposure.currency() != currency {
            return Err(HybridError::MixedCurrencies {
                expected: currency,
                found: candidate.exposure.currency(),
            });
        }
        let scaled = candidate.exposure.scaled(band).map_err(|e| match e {
            HybridError::Refused { reason } => HybridError::Refused {
                reason: format!("candidate {}: {reason}", candidate.id),
            },
            other => other,
        })?;
        let expected_loss =
            ExpectedLoss::from_scaled(&candidate.posterior, &scaled).map_err(|e| match e {
                HybridError::Refused { reason } => HybridError::Refused {
                    reason: format!("candidate {}: {reason}", candidate.id),
                },
                other => other,
            })?;
        entries.push(RankedEntry {
            rank: 0, // assigned after sorting
            candidate_id: candidate.id.clone(),
            expected_loss,
            scaled_exposure: scaled,
            posterior: candidate.posterior.clone(),
            gnn: candidate.gnn.clone(),
        });
    }
    entries.sort_by(|a, b| {
        b.expected_loss
            .amount
            .total_cmp(&a.expected_loss.amount)
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });
    let mut calibration: Option<CalibrationState> = None;
    for (i, entry) in entries.iter_mut().enumerate() {
        entry.rank = i + 1;
        calibration = Some(match calibration {
            None => entry.expected_loss.calibration.clone(),
            Some(acc) => acc.combine(&entry.expected_loss.calibration),
        });
    }
    Ok(RankedCandidates {
        band,
        currency,
        // entries is non-empty (checked above), so this is always Some.
        calibration: calibration.expect("non-empty ranking has a calibration state"),
        entries,
    })
}

/// One row of the size-sensitivity table: the same posterior and base
/// exposure at one company-size band, so the scaling law is visible
/// rather than buried in a single number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensitivityRow {
    band: CompanySize,
    multiplier: f64,
    scaled_mean: f64,
    scaled_p90: f64,
    expected_loss: ExpectedLoss,
}

impl SensitivityRow {
    pub fn band(&self) -> CompanySize {
        self.band
    }
    pub fn multiplier(&self) -> f64 {
        self.multiplier
    }
    pub fn scaled_mean(&self) -> f64 {
        self.scaled_mean
    }
    pub fn scaled_p90(&self) -> f64 {
        self.scaled_p90
    }
    pub fn expected_loss(&self) -> &ExpectedLoss {
        &self.expected_loss
    }
}

/// Expected loss of one exposure across all five size bands, smallest
/// first, deterministic. Refused inputs refuse the table.
pub fn sensitivity_across_bands(
    posterior: &Posterior,
    exposure: &ExposureCostModel,
) -> Result<Vec<SensitivityRow>, HybridError> {
    let mut rows = Vec::with_capacity(CompanySize::ALL.len());
    for band in CompanySize::ALL {
        let scaled = exposure.scaled(band)?;
        let expected_loss = ExpectedLoss::from_scaled(posterior, &scaled)?;
        rows.push(SensitivityRow {
            band,
            multiplier: scaled.multiplier,
            scaled_mean: scaled.mean,
            scaled_p90: scaled.p90,
            expected_loss,
        });
    }
    Ok(rows)
}

/// Verification status of a [`FinancialClaim`]. `Verified` carries its
/// evidence reference in the variant itself: there is no representation
/// of "verified, evidence unspecified".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    Unverified,
    Verified { evidence: String },
    Refuted,
}

/// A quantified financial claim: amount, currency, calibration state,
/// provenance, and verification status. Fields are private; the only
/// routes to `Verified` are [`FinancialClaim::verified`] and
/// [`FinancialClaim::verify`], both of which require a non-empty
/// evidence reference. Deserialization enforces the same gate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FinancialClaim {
    amount: f64,
    currency: Currency,
    calibration: CalibrationState,
    provenance: String,
    status: VerificationStatus,
}

impl FinancialClaim {
    /// A new, unverified claim. Amount must be finite and
    /// non-negative; provenance must name where the figure came from.
    pub fn new(
        amount: f64,
        currency: Currency,
        calibration: CalibrationState,
        provenance: &str,
    ) -> Result<Self, HybridError> {
        Ok(FinancialClaim {
            amount: require_finite_non_negative("claim amount", amount)?,
            currency,
            calibration,
            provenance: require_non_empty("claim provenance", provenance)?,
            status: VerificationStatus::Unverified,
        })
    }

    /// A claim constructed already-verified. The evidence reference is
    /// a required, non-empty argument — verified-without-evidence does
    /// not typecheck as a call, and empty evidence is refused. A claim
    /// whose calibration is `Refused` cannot be verified: there is no
    /// number there to verify.
    pub fn verified(
        amount: f64,
        currency: Currency,
        calibration: CalibrationState,
        provenance: &str,
        evidence: &str,
    ) -> Result<Self, HybridError> {
        Self::new(amount, currency, calibration, provenance)?.verify(evidence)
    }

    /// Mark verified against an evidence reference (non-empty).
    pub fn verify(self, evidence: &str) -> Result<Self, HybridError> {
        let evidence = require_non_empty("verification evidence", evidence)?;
        if let CalibrationState::Refused { reason } = &self.calibration {
            return Err(HybridError::Refused {
                reason: format!("cannot verify a refused figure: {reason}"),
            });
        }
        Ok(FinancialClaim {
            status: VerificationStatus::Verified { evidence },
            ..self
        })
    }

    /// Mark refuted. A refuted claim keeps its amount for the record
    /// but the renderer prints it as refuted, never as a live figure.
    pub fn refute(self) -> Self {
        FinancialClaim {
            status: VerificationStatus::Refuted,
            ..self
        }
    }

    pub fn amount(&self) -> f64 {
        self.amount
    }
    pub fn currency(&self) -> Currency {
        self.currency
    }
    pub fn calibration(&self) -> &CalibrationState {
        &self.calibration
    }
    pub fn provenance(&self) -> &str {
        &self.provenance
    }
    pub fn status(&self) -> &VerificationStatus {
        &self.status
    }
}

impl<'de> Deserialize<'de> for FinancialClaim {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct StatusRepr {
            kind: String,
            evidence: Option<String>,
        }
        #[derive(Deserialize)]
        struct Repr {
            amount: f64,
            currency: Currency,
            calibration: CalibrationState,
            provenance: String,
            status: StatusRepr,
        }
        let repr = Repr::deserialize(deserializer)?;
        let claim = FinancialClaim::new(
            repr.amount,
            repr.currency,
            repr.calibration,
            &repr.provenance,
        )
        .map_err(de::Error::custom)?;
        match repr.status.kind.as_str() {
            "Unverified" => Ok(claim),
            // The gate: verified without a non-empty evidence
            // reference does not deserialize.
            "Verified" => {
                let evidence = repr.status.evidence.ok_or_else(|| {
                    de::Error::custom("verified claim without an evidence reference")
                })?;
                claim.verify(&evidence).map_err(de::Error::custom)
            }
            "Refuted" => Ok(claim.refute()),
            other => Err(de::Error::unknown_variant(
                other,
                &["Unverified", "Verified", "Refuted"],
            )),
        }
    }
}

// VerificationStatus serializes as {"kind": ..., "evidence": ...} to
// match the deserializer above (the derived form would not).
impl Serialize for VerificationStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a> {
            kind: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            evidence: Option<&'a str>,
        }
        let repr = match self {
            VerificationStatus::Unverified => Repr {
                kind: "Unverified",
                evidence: None,
            },
            VerificationStatus::Verified { evidence } => Repr {
                kind: "Verified",
                evidence: Some(evidence.as_str()),
            },
            VerificationStatus::Refuted => Repr {
                kind: "Refuted",
                evidence: None,
            },
        };
        repr.serialize(serializer)
    }
}

fn fmt_money(amount: f64, currency: Currency) -> String {
    format!("{amount:.2} {}", currency.code())
}

/// Render the quantified exposure report as markdown.
///
/// Every figure is printed with its calibration state next to it —
/// expected losses, scaled exposures, posteriors, sensitivity rows,
/// and claims. If any figure to be printed is `Refused`, the renderer
/// refuses with [`HybridError::RenderRefused`] instead of printing it
/// as a number. Refuted claims are printed as refuted, without their
/// amount presented as a live figure. GNN scores are printed with
/// their origin and labelled proposed/unverified, distinct from the
/// posterior column.
pub fn render_exposure_report(
    title: &str,
    ranked: &RankedCandidates,
    claims: &[FinancialClaim],
) -> Result<String, HybridError> {
    let title = require_non_empty("report title", title)?;
    // Defense in depth: rank_candidates already refuses refused
    // inputs, but the renderer checks again — it is the last gate
    // before a human reads a number.
    for entry in &ranked.entries {
        for calibration in [
            entry.expected_loss.calibration(),
            entry.scaled_exposure.calibration(),
            entry.posterior.calibration(),
        ] {
            if let CalibrationState::Refused { reason } = calibration {
                return Err(HybridError::RenderRefused {
                    reason: format!("candidate {}: {reason}", entry.candidate_id),
                });
            }
        }
    }
    for claim in claims {
        if let CalibrationState::Refused { reason } = claim.calibration() {
            return Err(HybridError::RenderRefused {
                reason: format!("claim from {}: {reason}", claim.provenance()),
            });
        }
    }

    let mut out = String::new();
    out.push_str(&format!("# {title}\n\n"));
    out.push_str(&format!(
        "Company-size band: {} (exposure multiplier x{:.2}). Currency: {}. \
         Ranking calibration: {}.\n\n",
        ranked.band.label(),
        ranked.band.multiplier(),
        ranked.currency.code(),
        ranked.calibration.label(),
    ));
    if ranked.calibration.is_uncalibrated() {
        out.push_str(
            "> These figures are UNCALIBRATED. They order a probe queue; \
             they are not loss estimates and must not be quoted as results.\n\n",
        );
    }
    out.push_str(
        "| Rank | Candidate | Expected loss | Scaled exposure mean (p90) | \
         Posterior (Bayesian) | GNN prior (proposed, unverified) |\n",
    );
    out.push_str("|---|---|---|---|---|---|\n");
    for entry in &ranked.entries {
        let el = &entry.expected_loss;
        let scaled = &entry.scaled_exposure;
        let posterior = &entry.posterior;
        let gnn = &entry.gnn;
        out.push_str(&format!(
            "| {} | {} | {} [{}] | {} ({}) [{}] | {:.4} [{}] | {:.4} (origin: {}{}) |\n",
            entry.rank,
            entry.candidate_id,
            fmt_money(el.amount, el.currency),
            el.calibration.label(),
            fmt_money(scaled.mean, scaled.currency),
            fmt_money(scaled.p90, scaled.currency),
            scaled.calibration.label(),
            posterior.value,
            posterior.calibration.label(),
            gnn.score,
            gnn.origin,
            if gnn.was_clamped {
                ", clamped to [0, 1]"
            } else {
                ""
            },
        ));
    }

    if !claims.is_empty() {
        out.push_str("\n## Financial claims\n\n");
        for claim in claims {
            match &claim.status {
                VerificationStatus::Refuted => {
                    out.push_str(&format!(
                        "- REFUTED claim (provenance: {}); amount not presented as a live figure.\n",
                        claim.provenance
                    ));
                }
                VerificationStatus::Unverified => {
                    out.push_str(&format!(
                        "- {} [{}] — UNVERIFIED (provenance: {})\n",
                        fmt_money(claim.amount, claim.currency),
                        claim.calibration.label(),
                        claim.provenance
                    ));
                }
                VerificationStatus::Verified { evidence } => {
                    out.push_str(&format!(
                        "- {} [{}] — VERIFIED (evidence: {}; provenance: {})\n",
                        fmt_money(claim.amount, claim.currency),
                        claim.calibration.label(),
                        evidence,
                        claim.provenance
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// Render a size-sensitivity table as markdown, calibration state on
/// every row. Refuses (typed) if any row's figure is `Refused`.
pub fn render_sensitivity_markdown(rows: &[SensitivityRow]) -> Result<String, HybridError> {
    for row in rows {
        if let CalibrationState::Refused { reason } = row.expected_loss.calibration() {
            return Err(HybridError::RenderRefused {
                reason: format!("{} band: {reason}", row.band.label()),
            });
        }
    }
    let mut out = String::new();
    out.push_str("| Company-size band | Multiplier | Scaled mean | Scaled p90 | Expected loss |\n");
    out.push_str("|---|---|---|---|---|\n");
    for row in rows {
        let el = &row.expected_loss;
        out.push_str(&format!(
            "| {} | x{:.2} | {} [{}] | {} [{}] | {} [{}] |\n",
            row.band.label(),
            row.multiplier,
            fmt_money(row.scaled_mean, el.currency),
            el.calibration.label(),
            fmt_money(row.scaled_p90, el.currency),
            el.calibration.label(),
            fmt_money(el.amount, el.currency),
            el.calibration.label(),
        ));
    }
    Ok(out)
}

/// The named graph hybrid economics quads are emitted into.
pub const ECONOMICS_GRAPH_IRI: &str = "urn:mitred:graph:economics";

fn escape_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// Emit a ranking as deterministic N-Quads into
/// `urn:mitred:graph:economics`.
///
/// Order is rank order, then a fixed predicate order per candidate, so
/// the same ranking always emits byte-identical quads. The calibration
/// tag and label are emitted as quads alongside every expected-loss
/// figure — the label enters the graph with the number and cannot be
/// stripped downstream without deleting quads. GNN score and posterior
/// are separate predicates with the GNN origin attached.
pub fn emit_quads(ranked: &RankedCandidates) -> String {
    let mut out = String::new();
    for entry in &ranked.entries {
        let subject = format!("<urn:mitred:hybrid:candidate:{}>", entry.candidate_id);
        let graph = format!("<{ECONOMICS_GRAPH_IRI}>");
        let el = &entry.expected_loss;
        let lines: [String; 9] = [
            format!(
                "{subject} <urn:mitred:hybrid:rank> \"{}\"^^<http://www.w3.org/2001/XMLSchema#integer> {graph} .",
                entry.rank
            ),
            format!(
                "{subject} <urn:mitred:hybrid:expectedLoss> \"{:.6}\"^^<http://www.w3.org/2001/XMLSchema#decimal> {graph} .",
                el.amount
            ),
            format!(
                "{subject} <urn:mitred:hybrid:currency> \"{}\" {graph} .",
                el.currency.code()
            ),
            format!(
                "{subject} <urn:mitred:hybrid:calibrationState> \"{}\" {graph} .",
                el.calibration.tag()
            ),
            format!(
                "{subject} <urn:mitred:hybrid:calibrationLabel> \"{}\" {graph} .",
                escape_literal(&el.calibration.label())
            ),
            format!(
                "{subject} <urn:mitred:hybrid:posterior> \"{:.6}\"^^<http://www.w3.org/2001/XMLSchema#decimal> {graph} .",
                entry.posterior.value
            ),
            format!(
                "{subject} <urn:mitred:hybrid:gnnPriorScore> \"{:.6}\"^^<http://www.w3.org/2001/XMLSchema#decimal> {graph} .",
                entry.gnn.score
            ),
            format!(
                "{subject} <urn:mitred:hybrid:gnnOrigin> \"{}\" {graph} .",
                escape_literal(&entry.gnn.origin)
            ),
            format!(
                "{subject} <urn:mitred:hybrid:companySizeBand> \"{}\" {graph} .",
                ranked.band.label()
            ),
        ];
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uncal(reason: &str) -> CalibrationState {
        CalibrationState::uncalibrated(reason).unwrap()
    }

    fn candidate(id: &str, gnn_score: f64, posterior: f64, base_mean: f64) -> Candidate {
        Candidate::new(
            id,
            GnnPrior::new(gnn_score, "mitred-gnn test fixture").unwrap(),
            Posterior::new(
                posterior,
                uncal("eval loop not yet scored on held-out outcomes"),
            )
            .unwrap(),
            ExposureCostModel::new(
                base_mean,
                base_mean * 3.0,
                Currency::Eur,
                uncal("base loss is a caller placeholder"),
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn expected_loss_arithmetic_hand_computed() {
        // Posterior 0.25, base mean 400,000 EUR at medium (x1.0):
        // expected loss = 0.25 * 400,000 = 100,000 EUR exactly.
        let c = candidate("cand-a", 0.9, 0.25, 400_000.0);
        let scaled = c.exposure().scaled(CompanySize::Medium).unwrap();
        assert_eq!(scaled.mean(), 400_000.0);
        assert_eq!(scaled.p90(), 1_200_000.0);
        let el = ExpectedLoss::from_scaled(c.posterior(), &scaled).unwrap();
        assert_eq!(el.amount(), 100_000.0);
        assert_eq!(el.currency(), Currency::Eur);
        // Large band x2.5: mean 1,000,000, expected loss 250,000.
        let scaled_large = c.exposure().scaled(CompanySize::Large).unwrap();
        assert_eq!(scaled_large.mean(), 1_000_000.0);
        let el_large = ExpectedLoss::from_scaled(c.posterior(), &scaled_large).unwrap();
        assert_eq!(el_large.amount(), 250_000.0);
    }

    #[test]
    fn scaling_is_monotonic_across_bands() {
        let multipliers: Vec<f64> = CompanySize::ALL.iter().map(|b| b.multiplier()).collect();
        assert_eq!(multipliers, vec![0.25, 0.5, 1.0, 2.5, 6.0]);
        for pair in multipliers.windows(2) {
            assert!(pair[0] < pair[1], "multipliers must strictly increase");
        }
        // And therefore scaled means strictly increase for a positive base.
        let exposure = ExposureCostModel::new(
            80_000.0,
            200_000.0,
            Currency::Gbp,
            uncal("placeholder base"),
        )
        .unwrap();
        let means: Vec<f64> = CompanySize::ALL
            .iter()
            .map(|b| exposure.scaled(*b).unwrap().mean())
            .collect();
        assert_eq!(
            means,
            vec![20_000.0, 40_000.0, 80_000.0, 200_000.0, 480_000.0]
        );
    }

    #[test]
    fn classify_thresholds_and_fail_closed() {
        assert_eq!(
            CompanySize::classify(Some(1), None).unwrap(),
            CompanySize::Micro
        );
        assert_eq!(
            CompanySize::classify(Some(9), None).unwrap(),
            CompanySize::Micro
        );
        assert_eq!(
            CompanySize::classify(Some(10), None).unwrap(),
            CompanySize::Small
        );
        assert_eq!(
            CompanySize::classify(Some(49), None).unwrap(),
            CompanySize::Small
        );
        assert_eq!(
            CompanySize::classify(Some(50), None).unwrap(),
            CompanySize::Medium
        );
        assert_eq!(
            CompanySize::classify(Some(249), None).unwrap(),
            CompanySize::Medium
        );
        assert_eq!(
            CompanySize::classify(Some(250), None).unwrap(),
            CompanySize::Large
        );
        assert_eq!(
            CompanySize::classify(Some(999), None).unwrap(),
            CompanySize::Large
        );
        assert_eq!(
            CompanySize::classify(Some(1_000), None).unwrap(),
            CompanySize::Enterprise
        );
        assert_eq!(
            CompanySize::classify(None, Some(2_000_000.0)).unwrap(),
            CompanySize::Micro
        );
        assert_eq!(
            CompanySize::classify(None, Some(50_000_001.0)).unwrap(),
            CompanySize::Large
        );
        // Larger signal wins: 5 staff but 300M revenue is enterprise.
        assert_eq!(
            CompanySize::classify(Some(5), Some(300_000_000.0)).unwrap(),
            CompanySize::Enterprise
        );
        // Fail-closed: nothing supplied, zero headcount, non-finite revenue.
        assert!(matches!(
            CompanySize::classify(None, None),
            Err(HybridError::Refused { .. })
        ));
        assert!(matches!(
            CompanySize::classify(Some(0), None),
            Err(HybridError::Refused { .. })
        ));
        assert!(matches!(
            CompanySize::classify(None, Some(f64::NAN)),
            Err(HybridError::InvalidNumber { .. })
        ));
        assert!(matches!(
            CompanySize::classify(None, Some(-1.0)),
            Err(HybridError::InvalidNumber { .. })
        ));
    }

    #[test]
    fn ranking_order_and_deterministic_tie_break() {
        // Medium band. Expected losses by hand:
        //   cand-b: 0.5 * 200,000 = 100,000
        //   cand-a: 0.25 * 400,000 = 100,000  (tie with cand-b)
        //   cand-c: 0.1 * 100,000 = 10,000
        // Tie-break is candidate id ascending: cand-a before cand-b,
        // regardless of input order (input deliberately shuffled).
        let candidates = vec![
            candidate("cand-b", 0.2, 0.5, 200_000.0),
            candidate("cand-c", 0.99, 0.1, 100_000.0),
            candidate("cand-a", 0.9, 0.25, 400_000.0),
        ];
        let ranked = rank_candidates(&candidates, CompanySize::Medium).unwrap();
        let ids: Vec<&str> = ranked.entries().iter().map(|e| e.candidate_id()).collect();
        assert_eq!(ids, vec!["cand-a", "cand-b", "cand-c"]);
        let ranks: Vec<usize> = ranked.entries().iter().map(|e| e.rank()).collect();
        assert_eq!(ranks, vec![1, 2, 3]);
        assert_eq!(ranked.entries()[0].expected_loss().amount(), 100_000.0);
        assert_eq!(ranked.entries()[2].expected_loss().amount(), 10_000.0);
        // GNN proposes, posterior disposes: cand-c has the highest GNN
        // score (0.99) and still ranks last; both numbers stay distinct.
        let last = &ranked.entries()[2];
        assert_eq!(last.gnn().score(), 0.99);
        assert_eq!(last.posterior().value(), 0.1);
        assert_eq!(last.gnn().origin(), "mitred-gnn test fixture");
        // Input order does not change the output.
        let mut reversed = candidates.clone();
        reversed.reverse();
        let ranked2 = rank_candidates(&reversed, CompanySize::Medium).unwrap();
        assert_eq!(ranked, ranked2);
    }

    #[test]
    fn uncalibrated_label_propagates_through_ranking() {
        // Even with calibrated posterior and calibrated base exposure,
        // the placeholder size multiplier makes the scaled figure — and
        // therefore the ranking — UNCALIBRATED, with the reason named.
        let c = Candidate::new(
            "cand-x",
            GnnPrior::new(0.5, "fixture gnn").unwrap(),
            Posterior::new(
                0.5,
                CalibrationState::calibrated("Brier-scored on 200 held-out outcomes").unwrap(),
            )
            .unwrap(),
            ExposureCostModel::new(
                100_000.0,
                300_000.0,
                Currency::Eur,
                CalibrationState::calibrated("fitted to 2024-2026 incident register").unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let ranked = rank_candidates(&[c], CompanySize::Small).unwrap();
        assert!(ranked.calibration().is_uncalibrated());
        assert!(
            ranked
                .calibration()
                .label()
                .contains(MULTIPLIER_UNCALIBRATED_REASON)
        );
        assert!(
            ranked.entries()[0]
                .expected_loss()
                .calibration()
                .is_uncalibrated()
        );
        // The unscaled path is the only calibrated route, and it works
        // when both inputs name evidence: 0.5 * 100,000 = 50,000.
        let posterior = Posterior::new(
            0.5,
            CalibrationState::calibrated("Brier-scored on 200 held-out outcomes").unwrap(),
        )
        .unwrap();
        let el = ExpectedLoss::unscaled(
            &posterior,
            100_000.0,
            Currency::Eur,
            &CalibrationState::calibrated("fitted to incident register").unwrap(),
        )
        .unwrap();
        assert_eq!(el.amount(), 50_000.0);
        assert!(matches!(
            el.calibration(),
            CalibrationState::Calibrated { .. }
        ));
    }

    #[test]
    fn refusal_cases_fail_closed() {
        // Posterior outside the open interval (0, 1), and non-finite.
        for bad in [0.0, 1.0, -0.1, 1.1, f64::NAN, f64::INFINITY] {
            assert!(
                matches!(
                    Posterior::new(bad, uncal("x")),
                    Err(HybridError::InvalidNumber { .. })
                ),
                "posterior {bad} must be refused"
            );
        }
        // GNN score non-finite refused; out-of-range clamped + recorded.
        assert!(matches!(
            GnnPrior::new(f64::NAN, "gnn"),
            Err(HybridError::InvalidNumber { .. })
        ));
        let clamped = GnnPrior::new(1.7, "gnn").unwrap();
        assert_eq!(clamped.score(), 1.0);
        assert!(clamped.was_clamped());
        let clamped_low = GnnPrior::new(-0.25, "gnn").unwrap();
        assert_eq!(clamped_low.score(), 0.0);
        assert!(clamped_low.was_clamped());
        // GNN origin is mandatory.
        assert!(matches!(
            GnnPrior::new(0.5, "  "),
            Err(HybridError::InvalidText { .. })
        ));
        // Exposure non-finite / negative refused.
        assert!(ExposureCostModel::new(f64::NAN, 1.0, Currency::Eur, uncal("x")).is_err());
        assert!(ExposureCostModel::new(-5.0, 1.0, Currency::Eur, uncal("x")).is_err());
        // Empty ranking refused.
        assert!(matches!(
            rank_candidates(&[], CompanySize::Medium),
            Err(HybridError::EmptyRanking)
        ));
        // Mixed currencies refused, never converted.
        let eur = candidate("cand-eur", 0.5, 0.5, 100_000.0);
        let usd = Candidate::new(
            "cand-usd",
            GnnPrior::new(0.5, "gnn").unwrap(),
            Posterior::new(0.5, uncal("x")).unwrap(),
            ExposureCostModel::new(100_000.0, 300_000.0, Currency::Usd, uncal("x")).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            rank_candidates(&[eur, usd], CompanySize::Medium),
            Err(HybridError::MixedCurrencies { .. })
        ));
        // A refused input refuses the whole ranking, naming the candidate.
        let refused = Candidate::new(
            "cand-refused",
            GnnPrior::new(0.5, "gnn").unwrap(),
            Posterior::new(
                0.5,
                CalibrationState::refused("eval loop diverged").unwrap(),
            )
            .unwrap(),
            ExposureCostModel::new(100_000.0, 300_000.0, Currency::Eur, uncal("x")).unwrap(),
        )
        .unwrap();
        match rank_candidates(
            &[candidate("cand-ok", 0.5, 0.5, 100_000.0), refused],
            CompanySize::Medium,
        ) {
            Err(HybridError::Refused { reason }) => {
                assert!(reason.contains("cand-refused"), "reason: {reason}");
                assert!(reason.contains("eval loop diverged"), "reason: {reason}");
            }
            other => panic!("expected typed refusal, got {other:?}"),
        }
        // Candidate id must be IRI-safe.
        assert!(
            Candidate::new(
                "bad id!",
                GnnPrior::new(0.5, "gnn").unwrap(),
                Posterior::new(0.5, uncal("x")).unwrap(),
                ExposureCostModel::new(1.0, 1.0, Currency::Eur, uncal("x")).unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn claim_verification_gate() {
        // Verified requires a non-empty evidence reference.
        assert!(matches!(
            FinancialClaim::verified(10_000.0, Currency::Eur, uncal("placeholder"), "fixture", ""),
            Err(HybridError::InvalidText { .. })
        ));
        assert!(matches!(
            FinancialClaim::verified(
                10_000.0,
                Currency::Eur,
                uncal("placeholder"),
                "fixture",
                "   "
            ),
            Err(HybridError::InvalidText { .. })
        ));
        let claim = FinancialClaim::verified(
            10_000.0,
            Currency::Eur,
            uncal("placeholder"),
            "fixture",
            "evidence:register-row-42",
        )
        .unwrap();
        assert_eq!(
            claim.status(),
            &VerificationStatus::Verified {
                evidence: "evidence:register-row-42".to_string()
            }
        );
        // A refused figure cannot be verified.
        let refused_claim = FinancialClaim::new(
            10_000.0,
            Currency::Eur,
            CalibrationState::refused("source withdrawn").unwrap(),
            "fixture",
        )
        .unwrap();
        assert!(matches!(
            refused_claim.verify("evidence:x"),
            Err(HybridError::Refused { .. })
        ));
        // Calibrated without evidence cannot even be constructed.
        assert!(CalibrationState::calibrated("").is_err());
        // Serde round-trip preserves a verified claim...
        let json = serde_json::to_string(&claim).unwrap();
        let back: FinancialClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(claim, back);
        // ...but verified-without-evidence does not deserialize.
        let forged = r#"{"amount":10000.0,"currency":"EUR",
            "calibration":{"state":"uncalibrated","justification":"x"},
            "provenance":"fixture","status":{"kind":"Verified"}}"#;
        assert!(serde_json::from_str::<FinancialClaim>(forged).is_err());
        let forged_empty = r#"{"amount":10000.0,"currency":"EUR",
            "calibration":{"state":"calibrated","justification":""},
            "provenance":"fixture","status":{"kind":"Unverified"}}"#;
        assert!(serde_json::from_str::<FinancialClaim>(forged_empty).is_err());
    }

    #[test]
    fn renderer_prints_calibration_next_to_every_figure() {
        let candidates = vec![candidate("cand-a", 0.9, 0.25, 400_000.0)];
        let ranked = rank_candidates(&candidates, CompanySize::Medium).unwrap();
        let claims = vec![
            FinancialClaim::new(
                50_000.0,
                Currency::Eur,
                uncal("caller placeholder"),
                "fixture",
            )
            .unwrap(),
            FinancialClaim::verified(
                12_000.0,
                Currency::Eur,
                CalibrationState::calibrated("incident register 2025").unwrap(),
                "fixture",
                "evidence:row-7",
            )
            .unwrap(),
            FinancialClaim::new(999_000.0, Currency::Eur, uncal("placeholder"), "fixture")
                .unwrap()
                .refute(),
        ];
        let report = render_exposure_report("Exposure report", &ranked, &claims).unwrap();
        // Expected loss figure carries its label on the same line.
        assert!(
            report.contains("100000.00 EUR [UNCALIBRATED"),
            "report:\n{report}"
        );
        assert!(report.contains("Ranking calibration: UNCALIBRATED"));
        assert!(report.contains("must not be quoted as results"));
        // Posterior and GNN are distinct columns; GNN labelled proposed.
        assert!(report.contains("Posterior (Bayesian)"));
        assert!(report.contains("GNN prior (proposed, unverified)"));
        assert!(report.contains("origin: mitred-gnn test fixture"));
        // Claims: unverified and verified labelled; refuted amount not
        // presented as a live figure.
        assert!(report.contains("50000.00 EUR [UNCALIBRATED (caller placeholder)] — UNVERIFIED"));
        assert!(report.contains("12000.00 EUR [CALIBRATED (evidence: incident register 2025)] — VERIFIED (evidence: evidence:row-7"));
        assert!(report.contains("REFUTED claim"));
        assert!(!report.contains("999000.00"));
        // Deterministic.
        assert_eq!(
            report,
            render_exposure_report("Exposure report", &ranked, &claims).unwrap()
        );
    }

    #[test]
    fn renderer_refuses_refused_figures() {
        let ranked = rank_candidates(
            &[candidate("cand-a", 0.9, 0.25, 400_000.0)],
            CompanySize::Medium,
        )
        .unwrap();
        let refused_claim = FinancialClaim::new(
            10_000.0,
            Currency::Eur,
            CalibrationState::refused("source withdrawn").unwrap(),
            "fixture",
        )
        .unwrap();
        assert!(matches!(
            render_exposure_report("t", &ranked, &[refused_claim]),
            Err(HybridError::RenderRefused { .. })
        ));
    }

    #[test]
    fn sensitivity_table_hand_computed() {
        // Posterior 0.2, base mean 100,000, p90 300,000 EUR.
        // Bands x0.25/0.5/1.0/2.5/6.0 -> means 25k/50k/100k/250k/600k,
        // expected losses 5k/10k/20k/50k/120k.
        let posterior = Posterior::new(0.2, uncal("unscored loop")).unwrap();
        let exposure = ExposureCostModel::new(
            100_000.0,
            300_000.0,
            Currency::Eur,
            uncal("placeholder base"),
        )
        .unwrap();
        let rows = sensitivity_across_bands(&posterior, &exposure).unwrap();
        let bands: Vec<CompanySize> = rows.iter().map(|r| r.band()).collect();
        assert_eq!(bands, CompanySize::ALL.to_vec());
        let means: Vec<f64> = rows.iter().map(|r| r.scaled_mean()).collect();
        assert_eq!(
            means,
            vec![25_000.0, 50_000.0, 100_000.0, 250_000.0, 600_000.0]
        );
        let losses: Vec<f64> = rows.iter().map(|r| r.expected_loss().amount()).collect();
        assert_eq!(
            losses,
            vec![5_000.0, 10_000.0, 20_000.0, 50_000.0, 120_000.0]
        );
        assert!(
            rows.iter()
                .all(|r| r.expected_loss().calibration().is_uncalibrated())
        );
        let md = render_sensitivity_markdown(&rows).unwrap();
        assert!(md.contains("| enterprise | x6.00 | 600000.00 EUR [UNCALIBRATED"));
        assert_eq!(md, render_sensitivity_markdown(&rows).unwrap());
    }

    #[test]
    fn quads_deterministic_and_labelled() {
        let candidates = vec![
            candidate("cand-b", 0.2, 0.5, 200_000.0),
            candidate("cand-a", 0.9, 0.25, 400_000.0),
        ];
        let ranked = rank_candidates(&candidates, CompanySize::Medium).unwrap();
        let quads = emit_quads(&ranked);
        assert_eq!(quads, emit_quads(&ranked));
        // 9 quads per candidate, all into the economics graph.
        assert_eq!(quads.lines().count(), 18);
        assert!(
            quads
                .lines()
                .all(|l| l.ends_with("<urn:mitred:graph:economics> ."))
        );
        // Rank order in emission: cand-a (tie-break winner) first.
        assert!(quads.starts_with("<urn:mitred:hybrid:candidate:cand-a>"));
        // The calibration label travels with the number into the graph.
        assert!(quads.contains("<urn:mitred:hybrid:calibrationState> \"uncalibrated\""));
        assert!(quads.contains(MULTIPLIER_UNCALIBRATED_REASON));
        // Posterior and GNN score are separate predicates.
        assert!(quads.contains("<urn:mitred:hybrid:posterior> \"0.250000\""));
        assert!(quads.contains("<urn:mitred:hybrid:gnnPriorScore> \"0.900000\""));
        assert!(quads.contains("<urn:mitred:hybrid:expectedLoss> \"100000.000000\""));
    }

    #[test]
    fn calibration_combine_worst_first() {
        let cal = CalibrationState::calibrated("evidence a").unwrap();
        let unc = uncal("reason b");
        let refused = CalibrationState::refused("reason c").unwrap();
        assert!(cal.combine(&unc).is_uncalibrated());
        assert!(unc.combine(&cal).is_uncalibrated());
        assert!(cal.combine(&refused).is_refused());
        assert!(unc.combine(&refused).is_refused());
        // Justifications are joined, not dropped.
        let both_unc = uncal("first").combine(&uncal("second"));
        assert_eq!(both_unc.label(), "UNCALIBRATED (first; second)");
        let both_cal = cal.combine(&CalibrationState::calibrated("evidence b").unwrap());
        assert_eq!(
            both_cal.label(),
            "CALIBRATED (evidence: evidence a; evidence b)"
        );
    }
}
