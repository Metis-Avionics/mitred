//! Economics — the risk-financial suite: CVSS correlation, Monte
//! Carlo loss quantification, BSM pricing, Almgren-Chriss mitigation
//! scheduling, regulation deadlines, GRC tenants, deterministic
//! reports and the economic gates.
//!
//! Purpose: the C-suite view of a cyber risk, turned into a timed,
//! priced, deadline-honouring decision. The Almgren-Chriss governor —
//! repurposed from "best time to execute a trade" to "best time to
//! mitigate a cyber risk" — watches BSM risk/volatility valuations
//! against the FAIR-U ALE, and schedules mitigation across a horizon
//! under hard regulatory constraints (NIS2 24 h/72 h/1 month, CER,
//! SG-PDPA 3-day, ID 3×24 h — the deadline authority is the
//! regulation registry fixture).
//!
//! Status: ECONOMIC GATES IMPLEMENTED (the MITRED-ECON wave):
//!   - `cvss` — NVD-shaped ingestion onto the ontology crosswalk
//!     (CAPEC ↔ CWE ↔ CVE), v3.1 + v4 severity model, provenance on
//!     every number;
//!   - `montecarlo` — the native convergence harness (Welford,
//!     antithetic pairs, Gaussian control variates, deterministic
//!     batch seeds, atomic checkpoints, finite-metric checks) with
//!     the PR #9 discipline and a recorded REUSE DECISION (the prv
//!     engine stays behind the `prv-engine` feature until economic-prv
//!     PR #9 merges — the harness is mitred's own);
//!   - `loss` — loss-exceedance curves and the ALE ≤ asset gate;
//!   - `bsm` — BSM/Black-76 with CONTRACTED assumptions (lognormal
//!     loss process, quarter horizon, disclosed risk-free proxy;
//!     premium monotone in volatility and time; zero-vol
//!     deterministic);
//!   - `ac` — Almgren-Chriss mitigation scheduling: temporary impact
//!     → disruption η(Δx)², permanent analog → exposure accrual σ·x;
//!     hard deadline constraints, typed `impossible deadline`
//!     refusals, preregistered baselines;
//!   - `coupling` — the matchgorithm ↔ AC/BSM coupling (the
//!     MATCHGOITHM-AC wave): k-means risk tiers → bounded urgency
//!     multiplier u ∈ [0.5, 2.0] modulating the schedule shape
//!     (η_eff = η/u), GBDT telemetry redistribution → the BSM
//!     second-opinion premium (divergence > 20% surfaced loudly), all
//!     deterministic on the shared splitmix64 seed pin;
//!   - `deadlines` — the regulation registry (the deadline
//!     authority), market-coverage record gate;
//!   - `tenant` — the machine-checked GRC tenant fixture;
//!   - `controls` — the NIST 800-53 ↔ D3FEND crosswalk and the
//!     priority ranking of what to execute next;
//!   - `report` — the deterministic risk-financial report (markdown +
//!     JSON, cents-exact cost decomposition);
//!   - `gates` — `mitred gate economic`: convergence, monotonicity,
//!     deadline feasibility, ALE sanity, control coverage, registry
//!     market coverage, cost sum.
//!
//! Still scaffold (documented): the DCF/NPV builder, the
//! three-statement effects builder, and the whole-engagement
//! executive summary (the risk-financial report is this wave's
//! C-suite view). The heavy 100M-path production run stays with the
//! prv engine behind the `prv-engine` feature; this VM's gate is the
//! small-path correctness run (10k–100k paths) — see
//! `[economics] small_paths`.
//!
//! Falsifiability discipline (adopted from PR #9): a simulated
//! optimum is not a proven optimum — preregistered baselines travel
//! with every schedule, and a schedule that does not beat both is
//! reported `inconclusive`, never as a winner.

#![forbid(unsafe_code)]

pub mod ac;
pub mod bsm;
pub mod controls;
pub mod coupling;
pub mod cvss;
pub mod deadlines;
pub mod gates;
pub mod loss;
pub mod montecarlo;
pub mod provenance;
pub mod report;
pub mod rng;
pub mod tenant;

use mitred_core::MitredError;
use mitred_quantify::Distribution;
use mitred_quantify::FindingQuantification;
use serde::{Deserialize, Serialize};

pub use crate::ac::AcSchedule;
pub use crate::bsm::BsmValuation;
pub use crate::bsm::PricingAssumptions;
pub use crate::bsm::RiskFreeProxy;
pub use crate::montecarlo::McResult;

// ---------------------------------------------------------------------
// Market rollout order (Leo, 2026-12-10 23:45)
// ---------------------------------------------------------------------
/// The market rollout order, in build order. Phase 1 UK + Ireland
/// first, then EU, wider EMEA, NA, and APAC led by Singapore and
/// Hong Kong.
pub const MARKET_ROLLOUT_ORDER: [&str; 6] = ["UK", "IE", "EU", "EMEA", "NA", "APAC"];

/// Which phase of the rollout a market belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarketPhase {
    /// Phase 1 — UK and Ireland, built first.
    Phase1,
    /// Phase 2 — EU.
    Phase2,
    /// Phase 3 — wider EMEA.
    Phase3,
    /// Phase 4 — North America.
    Phase4,
    /// Phase 5 — APAC, led by Singapore and Hong Kong.
    Phase5,
}

/// How far a market's compliance matrix has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarketStatus {
    /// Frameworks named and mappings being built.
    Populated,
    /// Slot reserved; frameworks named where verified, mappings
    /// not yet built — never an invented mapping.
    Slot,
}

/// One market in the rollout, with its frameworks.
///
/// Compile-time data (static tables): `Serialize` only — a
/// `&'static [FrameworkRef]` cannot be deserialized.
#[derive(Debug, Clone, Serialize)]
pub struct MarketEntry {
    /// Market code, in rollout order: `UK`, `IE`, `EU`, `EMEA`,
    /// `NA`, `APAC`.
    pub code: &'static str,
    /// Market name.
    pub name: &'static str,
    /// Rollout phase.
    pub phase: MarketPhase,
    /// Build status.
    pub status: MarketStatus,
    /// Frameworks for this market (verified names only — see
    /// docs/economics.md for the verification notes).
    pub frameworks: &'static [FrameworkRef],
}

/// One regulatory framework: name, reference, status, scope.
///
/// Compile-time data: `Serialize` only (see `MarketEntry`).
#[derive(Debug, Clone, Serialize)]
pub struct FrameworkRef {
    /// Framework name, e.g. `NIS2 Directive`.
    pub name: &'static str,
    /// Reference, e.g. `Directive (EU) 2022/2555`.
    pub reference: &'static str,
    /// Status as of 2026-12-10 (verified — see docs/economics.md).
    pub status: &'static str,
    /// Scope in one line.
    pub scope: &'static str,
}

// Phase 1 — UK.
const UK_FRAMEWORKS: &[FrameworkRef] = &[
    FrameworkRef {
        name: "Network and Information Systems Regulations 2018",
        reference: "SI 2018/506",
        status: "in force",
        scope: "Operators of essential services and relevant digital service providers; risk management and incident reporting. Banking and financial market infrastructure are EXCLUDED from OES scope (covered by their own regulators).",
    },
    FrameworkRef {
        name: "Cyber Security and Resilience (Network and Information Systems) Bill",
        reference: "Bill 329 (introduced 12 November 2025)",
        status: "not yet law — final parliamentary stages, December 2026",
        scope: "Amends the NIS Regulations 2018; adds managed service providers, data centres and designated critical suppliers; 24-hour initial / 72-hour full incident reporting.",
    },
    FrameworkRef {
        name: "Cyber Essentials",
        reference: "NCSC scheme (Cyber Essentials / Cyber Essentials Plus)",
        status: "in force (scheme, not law)",
        scope: "Baseline cyber-security controls; certification, not proof of NIS compliance.",
    },
];

// Phase 1 — Ireland.
const IE_FRAMEWORKS: &[FrameworkRef] = &[
    FrameworkRef {
        name: "NIS2 Directive",
        reference: "Directive (EU) 2022/2555",
        status: "transposition pending — National Cyber Security Bill 2026 (Cabinet approval to publish, December 2026; General Scheme 30 August 2024)",
        scope: "Essential and important entities in 18 sectors; the Directive's obligations are fixed at EU level, so the content is known before transposition.",
    },
    FrameworkRef {
        name: "Network and Information Systems Regulations 2018 (NIS1)",
        reference: "S.I. No. 360/2018",
        status: "in force until replaced",
        scope: "Designated operators of essential services; remains in full effect until the NIS2 law replaces it.",
    },
    FrameworkRef {
        name: "CER Directive",
        reference: "Directive (EU) 2022/2557",
        status: "transposed via S.I. 559/2024, in force 17 October 2024; designation due 17 July 2026",
        scope: "Resilience of critical entities; designation by the sector competent authority (CRU, Central Bank, HIQA, EPA, ComReg, ...). The designated list is not public in full.",
    },
    FrameworkRef {
        name: "Cyber Fundamentals (CyFun)",
        reference: "NCSC framework, based on NIST CSF 2.0",
        status: "voluntary (NCSC-recommended)",
        scope: "Voluntary way to organise and evidence NIS2 risk-management measures; certification optional.",
    },
];

// Phase 2 — EU.
const EU_FRAMEWORKS: &[FrameworkRef] = &[
    FrameworkRef {
        name: "NIS2 Directive",
        reference: "Directive (EU) 2022/2555",
        status: "in force (transposition deadline 17 October 2024)",
        scope: "Essential and important entities; risk-management measures (Art. 21) and incident reporting (Art. 23: 24-hour early warning, 72-hour notification, final report within one month).",
    },
    FrameworkRef {
        name: "CER Directive",
        reference: "Directive (EU) 2022/2557",
        status: "in force (transposition deadline 17 October 2024)",
        scope: "Resilience of critical entities; designation by 17 July 2026; designated-entities lists are not public in full.",
    },
    FrameworkRef {
        name: "DORA",
        reference: "Regulation (EU) 2022/2554",
        status: "in force (applicable from 17 January 2025)",
        scope: "Digital operational resilience for financial entities; ICT risk management and incident reporting.",
    },
    FrameworkRef {
        name: "GDPR",
        reference: "Regulation (EU) 2016/679",
        status: "in force",
        scope: "Personal-data protection; breach notification and security of processing (Art. 32).",
    },
];

// Phase 5 — APAC, Singapore (priority market).
const SG_FRAMEWORKS: &[FrameworkRef] = &[
    FrameworkRef {
        name: "Personal Data Protection Act (PDPA)",
        reference: "PDPA 2012 (Singapore)",
        status: "in force",
        scope: "Collection, use and disclosure of personal data; breach notification.",
    },
    FrameworkRef {
        name: "Cybersecurity Act",
        reference: "Cybersecurity Act 2018 (Singapore), administered by CSA",
        status: "in force",
        scope: "Critical information infrastructure owners; incident reporting (reported 2-hour window for CII owners — verify against CSA text).",
    },
    FrameworkRef {
        name: "MAS Technology Risk Management Guidelines",
        reference: "MAS TRM Guidelines",
        status: "in force (guidelines)",
        scope: "Technology risk management for MAS-regulated financial institutions.",
    },
    FrameworkRef {
        name: "MAS Cyber Hygiene Notice",
        reference: "MAS Notice (2019)",
        status: "in force",
        scope: "Mandatory cyber-hygiene controls for financial institutions.",
    },
];

// Phase 5 — APAC, Hong Kong (priority market).
const HK_FRAMEWORKS: &[FrameworkRef] = &[
    FrameworkRef {
        name: "Personal Data (Privacy) Ordinance (PDPO)",
        reference: "Cap. 486",
        status: "in force",
        scope: "Personal-data protection; data breach handling.",
    },
    FrameworkRef {
        name: "Protection of Critical Infrastructures (Computer Systems) Ordinance (Cap. 653)",
        reference: "Cap. 653",
        status: "in force since 1 January 2026",
        scope: "Designated critical infrastructure operators; 12-hour reporting for serious incidents, 48-hour for others, written report within 14 days.",
    },
    FrameworkRef {
        name: "HKMA General Principles for Technology Risk Management",
        reference: "HKMA guidance",
        status: "in force (supervisory expectations)",
        scope: "Technology risk management for authorised institutions; incident reporting expected immediately.",
    },
    FrameworkRef {
        name: "SFC cybersecurity requirements",
        reference: "Securities and Futures Commission guidance",
        status: "in force (guidance)",
        scope: "Cybersecurity and incident reporting for SFC-licensed firms.",
    },
];

/// The rollout markets, in build order, with their frameworks.
///
/// Phase 1 (UK, IE) and Phase 2 (EU) are populated with verified
/// framework names; Phase 3 (wider EMEA) and Phase 4 (NA) are
/// slots with no frameworks asserted yet; Phase 5 (APAC) is a slot
/// whose two priority markets — Singapore and Hong Kong — have
/// verified framework names but no mappings built yet.
pub static ROLLOUT_MARKETS: &[MarketEntry] = &[
    MarketEntry {
        code: "UK",
        name: "United Kingdom",
        phase: MarketPhase::Phase1,
        status: MarketStatus::Populated,
        frameworks: UK_FRAMEWORKS,
    },
    MarketEntry {
        code: "IE",
        name: "Ireland",
        phase: MarketPhase::Phase1,
        status: MarketStatus::Populated,
        frameworks: IE_FRAMEWORKS,
    },
    MarketEntry {
        code: "EU",
        name: "European Union",
        phase: MarketPhase::Phase2,
        status: MarketStatus::Populated,
        frameworks: EU_FRAMEWORKS,
    },
    MarketEntry {
        code: "EMEA",
        name: "Wider EMEA",
        phase: MarketPhase::Phase3,
        status: MarketStatus::Slot,
        frameworks: &[],
    },
    MarketEntry {
        code: "NA",
        name: "North America",
        phase: MarketPhase::Phase4,
        status: MarketStatus::Slot,
        frameworks: &[],
    },
    MarketEntry {
        code: "APAC",
        name: "Asia-Pacific (Singapore and Hong Kong first)",
        phase: MarketPhase::Phase5,
        status: MarketStatus::Slot,
        frameworks: &[
            // Priority markets inside APAC: frameworks named, mappings
            // not yet built. Kept in the APAC entry so the rollout
            // order is explicit; split into per-market entries when
            // the Phase 5 mappings land.
            FrameworkRef {
                name: "Singapore — PDPA / Cybersecurity Act / MAS TRM (see SG_FRAMEWORKS)",
                reference: "see docs/economics.md, Phase 5",
                status: "frameworks named, mappings not yet built",
                scope: "Priority APAC market.",
            },
            FrameworkRef {
                name: "Hong Kong — PDPO / Cap. 653 / HKMA / SFC (see HK_FRAMEWORKS)",
                reference: "see docs/economics.md, Phase 5",
                status: "frameworks named, mappings not yet built",
                scope: "Priority APAC market.",
            },
        ],
    },
];

/// Singapore's frameworks (Phase 5 priority market), in full.
/// Referenced from the APAC entry above; use directly when the
/// Phase 5 mappings are built.
pub fn singapore_frameworks() -> &'static [FrameworkRef] {
    SG_FRAMEWORKS
}

/// Hong Kong's frameworks (Phase 5 priority market), in full.
pub fn hong_kong_frameworks() -> &'static [FrameworkRef] {
    HK_FRAMEWORKS
}

/// Discount rate for a market, from the config, in rollout order.
///
/// UK and IE use their own (Phase 1, populated first) rates; EU
/// falls back to the EMEA rate as a placeholder until an
/// EU-specific rate is calibrated; EMEA / NA / APAC use their own
/// rates. Every rate is a placeholder pending calibration against
/// the organisation's cost of capital / treasury guidance.
pub fn discount_rate_for(economics: &mitred_config::EconomicsConfig, market: &str) -> Option<f64> {
    match market {
        "UK" => Some(economics.discount_rate_uk),
        "IE" => Some(economics.discount_rate_ie),
        "EU" | "EMEA" => Some(economics.discount_rate_emea),
        "NA" => Some(economics.discount_rate_na),
        "APAC" => Some(economics.discount_rate_apac),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// PCI DSS v4.0.1 (confirmed reference — see note below)
// ---------------------------------------------------------------------

/// PCI DSS — Payment Card Industry Data Security Standard, current
/// version v4.0.1, administered by the PCI Security Standards
/// Council (PCI SSC).
///
/// NOTE (Leo, 2026-12-10 23:43): the earlier wording "PCSS DCI"
/// in the Python prototype was Leo's typo for PCI DSS. The
/// UNRESOLVED marker the prototype carried is resolved here:
/// PCI DSS v4.0.1 is the confirmed reference. Requirement numbers
/// below were verified against the standard text (2026-12-10).
pub const PCI_DSS_VERSION: &str = "4.0.1";
pub const PCI_DSS_BODY: &str = "PCI Security Standards Council (PCI SSC)";

/// One PCI DSS requirement (the 12 principal requirements).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PciDssRequirement {
    /// Requirement number (1–12).
    pub number: u8,
    /// Requirement title.
    pub title: &'static str,
}

/// The 12 principal PCI DSS v4.0.1 requirements, in order.
pub static PCI_DSS_REQUIREMENTS: &[PciDssRequirement] = &[
    PciDssRequirement {
        number: 1,
        title: "Install and maintain network security controls",
    },
    PciDssRequirement {
        number: 2,
        title: "Apply secure configurations to all system components",
    },
    PciDssRequirement {
        number: 3,
        title: "Protect stored account data",
    },
    PciDssRequirement {
        number: 4,
        title: "Protect cardholder data with strong cryptography during transmission over open, public networks",
    },
    PciDssRequirement {
        number: 5,
        title: "Protect all systems and networks from malicious software",
    },
    PciDssRequirement {
        number: 6,
        title: "Develop and maintain secure systems and software",
    },
    PciDssRequirement {
        number: 7,
        title: "Restrict access to system components and cardholder data by business need to know",
    },
    PciDssRequirement {
        number: 8,
        title: "Identify users and authenticate access to system components",
    },
    PciDssRequirement {
        number: 9,
        title: "Restrict physical access to cardholder data",
    },
    PciDssRequirement {
        number: 10,
        title: "Log and monitor all access to system components and cardholder data",
    },
    PciDssRequirement {
        number: 11,
        title: "Test security of systems and networks regularly",
    },
    PciDssRequirement {
        number: 12,
        title: "Support information security with organizational policies and programs",
    },
];

/// Sub-requirements most relevant to a pentest / supply-chain
/// engagement, with what each one demands. Verified against the
/// PCI DSS v4.0.1 text (2026-12-10).
pub static PCI_DSS_RELEVANT_SUBREQUIREMENTS: &[(&str, &str)] = &[
    (
        "3.3.1",
        "Sensitive authentication data must not be retained after authorization.",
    ),
    (
        "3.4.1",
        "Primary account numbers (PAN) must be masked when displayed.",
    ),
    ("3.5.1", "Stored PAN must be rendered unreadable."),
    (
        "4.2.1",
        "Strong cryptography and trusted certificates for PAN transmitted over open, public networks.",
    ),
    (
        "6.3.3",
        "Critical security patches installed within one month.",
    ),
    (
        "6.4.2",
        "Public-facing web applications protected against attacks.",
    ),
    (
        "6.4.3",
        "Payment page scripts managed and integrity-checked.",
    ),
    (
        "8.4.2",
        "Multi-factor authentication for all access into the cardholder data environment (CDE).",
    ),
    (
        "8.3.6",
        "Passwords at least 12 characters (or equivalent strength).",
    ),
    ("11.6.1", "Payment page tamper detection."),
    (
        "12.3.1",
        "Targeted risk analyses performed for each PCI DSS requirement that allows flexibility.",
    ),
];

// ---------------------------------------------------------------------
// Core economics types (ported from the Python prototype)

// ---------------------------------------------------------------------
// Governor + pricing inputs (library forms)
// ---------------------------------------------------------------------

/// Black-Scholes-Merton inputs: the option to delay mitigation.
///
/// The assumptions of record ride with the inputs: the risk-free
/// proxy must be disclosed (a `None` disclosure is a typed refusal —
/// assumptions are contracted, never implied).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BsmInputs {
    /// Current loss exposure (the "underlying").
    pub spot: f64,
    /// Loss if the risk materializes unmitigated (the "strike").
    pub strike: f64,
    /// Time to the compliance deadline, in years.
    pub time_to_deadline_years: f64,
    /// Risk-free rate (per market) — the disclosed proxy.
    pub risk_free_rate: f64,
    /// The disclosure line for the risk-free proxy.
    /// `None` = undisclosed = refused, by contract.
    pub risk_free_disclosure: Option<String>,
    /// Loss volatility, estimated from the FAIR-U loss curve.
    pub volatility: f64,
    /// The contracted horizon label (must be `quarter`).
    pub horizon: String,
    /// The contracted model label (must be `BSM/Black-76`).
    pub model: String,
}

/// Almgren-Chriss governor inputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorInputs {
    /// FAIR-U ALE exposure (the "position").
    pub ale_exposure: f64,
    /// Mitigation cost / disruption (the "market impact": the
    /// cutover cost that full front-loading would incur).
    pub mitigation_cost: f64,
    /// BSM loss volatility (the "timing risk").
    pub volatility: f64,
    /// Risk appetite (λ). Set deliberately per organisation.
    pub risk_aversion_lambda: f64,
    /// Scheduling horizon, in days.
    pub horizon_days: u32,
    /// Compliance deadlines: hard constraints on the schedule, as
    /// hour strings (`"24h"`, `"72h"`, `"720h"`, or `"30d"`). The
    /// earliest parsed hour figure is the front-load clock.
    pub deadlines: Vec<String>,
}

/// Parse a deadline string into hours (`"24h"` → 24, `"30d"` → 720).
/// Unparseable deadlines are typed errors — a constraint the
/// scheduler cannot read is a constraint the scheduler cannot honour.
pub fn parse_deadline_hours(deadline: &str) -> Result<u32, MitredError> {
    let trimmed = deadline.trim();
    if let Some(hours) = trimmed.strip_suffix('h') {
        let value: u32 = hours.trim().parse().map_err(|_| {
            MitredError::InvalidInput(format!("deadline {deadline:?}: hours must parse as u32"))
        })?;
        assert!(value > 0, "a zero-hour deadline is not a deadline");
        return Ok(value);
    }
    if let Some(days) = trimmed.strip_suffix('d') {
        let value: u32 = days.trim().parse().map_err(|_| {
            MitredError::InvalidInput(format!("deadline {deadline:?}: days must parse as u32"))
        })?;
        assert!(value > 0 && value <= 366_000, "day deadline out of range");
        let hours = value.checked_mul(24).ok_or_else(|| {
            MitredError::InvalidInput(format!("deadline {deadline:?}: days overflow hours"))
        })?;
        assert!(hours > 0, "the day conversion never yields zero");
        return Ok(hours);
    }
    Err(MitredError::InvalidInput(format!(
        "deadline {deadline:?} does not parse (expect \"<n>h\" or \"<n>d\")"
    )))
}

/// The daily loss-event hazard from a FAIR-U LEF distribution (the
/// σ construction the scheduler runs on: expected loss per day while
/// exposed = hazard × at-risk exposure). Median-based for lognormal,
/// mean-based for triangular, direct for a point.
#[must_use]
pub fn lef_daily_hazard(lef: &Distribution) -> f64 {
    let per_year = match lef {
        Distribution::Lognormal { median, .. } => *median,
        Distribution::Triangular { min, mode, max } => (min + mode + max) / 3.0,
        Distribution::Normal { mean, .. } => *mean,
        Distribution::Point(value) => *value,
    };
    let hazard = per_year / 365.0;
    assert!(hazard.is_finite() && hazard >= 0.0, "hazard stays finite");
    hazard
}

/// Run the Almgren-Chriss governor — the library form. Schedules the
/// mitigation exposure over the horizon under the deadline
/// constraints: the earliest deadline is the front-load clock
/// (the NIS2 24 h early warning must state containment measures —
/// step 1 must land inside it), and the schedule must clear the
/// exposure inside the horizon. Typed errors, never silent rounding.
pub fn run_governor(
    inputs: &GovernorInputs,
    quantification: &FindingQuantification,
) -> Result<AcSchedule, MitredError> {
    let mut front_load = u32::MAX;
    for deadline in &inputs.deadlines {
        let hours = parse_deadline_hours(deadline)?;
        front_load = front_load.min(hours);
    }
    if front_load == u32::MAX {
        // No declared deadlines: the standing earliest-notice clock
        // (the registry's earliest fixed-hour figure, NIS2 24 h).
        front_load = 24;
    }
    let hazard = lef_daily_hazard(&quantification.lef);
    let schedule_inputs = ac::ac_inputs_from_tenant(
        "governor",
        inputs.ale_exposure,
        inputs.risk_aversion_lambda,
        hazard,
        inputs.mitigation_cost,
        inputs.horizon_days,
        front_load,
    )?;
    ac::optimize_schedule(&schedule_inputs)
}

/// Price the option to delay mitigation (BSM/Black-76) — the
/// library form over [`BsmInputs`]. The risk-free proxy must come
/// with its disclosure; an undisclosed proxy is a typed refusal.
pub fn price_delay_option(inputs: &BsmInputs) -> Result<BsmValuation, MitredError> {
    let disclosure = inputs.risk_free_disclosure.clone().ok_or_else(|| {
        MitredError::Economics(
            "the risk-free proxy is undisclosed — a pricing run without its disclosure is refused (assumptions are contracted, never implied)".to_string(),
        )
    })?;
    let assumptions = PricingAssumptions::from_contract(
        &inputs.model,
        &inputs.horizon,
        inputs.risk_free_rate,
        &disclosure,
    );
    bsm::price_delay_option(
        "governor",
        inputs.spot,
        inputs.strike,
        inputs.time_to_deadline_years,
        inputs.volatility,
        &assumptions,
    )
}

// ---------------------------------------------------------------------
// DCF / NPV + three-statement + executive summary — scaffold
// ---------------------------------------------------------------------

/// DCF inputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcfInputs {
    /// Cash flows per period.
    pub cash_flows: Vec<f64>,
    /// Discount rate (per market — see `discount_rate_for`).
    pub discount_rate: f64,
    /// Periods per year (12 = monthly, 4 = quarterly).
    pub periods_per_year: u32,
}

/// NPV result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpvResult {
    /// Net present value.
    pub npv: f64,
    /// Discount rate used.
    pub discount_rate: f64,
    /// Market the rate came from.
    pub market: String,
}

/// Effect of a risk on the three-statement model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeStatementEffect {
    /// Balance-sheet effect (currency).
    pub balance_sheet: f64,
    /// Profit & loss effect (currency).
    pub profit_and_loss: f64,
    /// Cashflow forecast effect (currency).
    pub cashflow: f64,
}

/// One control mapped to a risk (NIST 800-53 / ISO 27001 / ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlMapping {
    /// Control id, e.g. `AC-2`, `A.5.1`.
    pub control_id: String,
    /// Framework the control comes from.
    pub framework: String,
    /// Finding ids the control mitigates.
    pub finding_ids: Vec<String>,
}

/// Applicability of one compliance framework in one market.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketApplicability {
    /// Market code, in rollout order.
    pub market: String,
    /// Whether the framework applies in this market.
    pub applies: bool,
    /// Status note (e.g. `transposition pending`).
    pub note: String,
}

/// One compliance matrix entry: framework × markets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceMatrix {
    /// Framework name.
    pub framework: String,
    /// Framework version.
    pub version: String,
    /// Applicability flags, in `MARKET_ROLLOUT_ORDER`.
    pub markets: Vec<MarketApplicability>,
}

/// The C-suite summary: one engagement's economics in one place.
/// Status: scaffold — the risk-financial report
/// (`crate::report`) is this wave's C-suite view; this whole-
/// engagement roll-up (NPV per market, three-statement, matrices)
/// lands with the DCF work.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutiveSummary {
    /// Engagement name.
    pub engagement: String,
    /// Total expected loss across quantified findings.
    pub total_expected_loss: f64,
    /// Total residual risk after controls.
    pub total_residual_risk: f64,
    /// Recommended mitigation schedule (governor output).
    pub schedule: Option<AcSchedule>,
    /// NPV of mitigating now vs later, per market.
    pub npv_by_market: Vec<NpvResult>,
    /// Three-statement effects.
    pub three_statement: ThreeStatementEffect,
    /// Compliance matrices applied.
    pub compliance: Vec<ComplianceMatrix>,
}

/// Run the DCF/NPV engine for one market. Scaffold — not implemented.
pub fn run_dcf(_inputs: &DcfInputs, _market: &str) -> Result<NpvResult, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_economics::run_dcf is scaffold-only: DCF/NPV not implemented yet",
    ))
}

/// Build the executive summary for an engagement. Scaffold — not
/// implemented (see `ExecutiveSummary` for what will land with it).
pub fn executive_summary(
    _engagement: &str,
    _config: &mitred_config::Config,
) -> Result<ExecutiveSummary, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_economics::executive_summary is scaffold-only: the whole-engagement C-suite roll-up (NPV per market, three-statement, matrices) is not implemented yet — `mitred report risk-financial` is the implemented C-suite view",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitred_quantify::LossMagnitude;

    fn test_finding() -> FindingQuantification {
        FindingQuantification {
            finding_id: "F-1".to_string(),
            lef: Distribution::Lognormal {
                median: 0.5,
                sigma: 0.5,
            },
            lm: LossMagnitude {
                primary: Distribution::Point(50_000.0),
                secondary: Distribution::Point(0.0),
            },
            controls: vec![],
            input_quality: mitred_quantify::InputQuality::Estimated,
        }
    }

    #[test]
    fn rollout_order_is_uk_ie_first() {
        assert_eq!(
            MARKET_ROLLOUT_ORDER,
            ["UK", "IE", "EU", "EMEA", "NA", "APAC"]
        );
        assert_eq!(ROLLOUT_MARKETS.len(), 6);
        assert_eq!(ROLLOUT_MARKETS[0].code, "UK");
        assert_eq!(ROLLOUT_MARKETS[0].phase, MarketPhase::Phase1);
        assert_eq!(ROLLOUT_MARKETS[1].code, "IE");
        assert_eq!(ROLLOUT_MARKETS[5].code, "APAC");
        assert_eq!(ROLLOUT_MARKETS[5].phase, MarketPhase::Phase5);
    }

    #[test]
    fn phase_1_markets_are_populated_and_later_markets_are_slots() {
        assert_eq!(ROLLOUT_MARKETS[0].status, MarketStatus::Populated);
        assert_eq!(ROLLOUT_MARKETS[1].status, MarketStatus::Populated);
        assert_eq!(ROLLOUT_MARKETS[2].status, MarketStatus::Populated);
        assert_eq!(ROLLOUT_MARKETS[3].status, MarketStatus::Slot);
        assert!(ROLLOUT_MARKETS[3].frameworks.is_empty());
        assert_eq!(ROLLOUT_MARKETS[4].status, MarketStatus::Slot);
        assert!(ROLLOUT_MARKETS[4].frameworks.is_empty());
        assert_eq!(ROLLOUT_MARKETS[5].status, MarketStatus::Slot);
    }

    #[test]
    fn uk_frameworks_include_nis_regs_and_the_bill_not_yet_law() {
        let uk = &ROLLOUT_MARKETS[0];
        assert!(uk.frameworks.iter().any(|f| f.reference == "SI 2018/506"));
        let bill = uk
            .frameworks
            .iter()
            .find(|f| f.name.contains("Cyber Security and Resilience"))
            .expect("UK Bill entry present");
        assert!(bill.status.contains("not yet law"));
    }

    #[test]
    fn ireland_nis2_transposition_is_pending() {
        let ie = &ROLLOUT_MARKETS[1];
        let nis2 = ie
            .frameworks
            .iter()
            .find(|f| f.reference == "Directive (EU) 2022/2555")
            .expect("IE NIS2 entry present");
        assert!(nis2.status.contains("transposition pending"));
    }

    #[test]
    fn apac_priority_markets_have_named_frameworks() {
        assert!(!singapore_frameworks().is_empty());
        assert!(
            singapore_frameworks()
                .iter()
                .any(|f| f.name.contains("PDPA"))
        );
        assert!(
            singapore_frameworks()
                .iter()
                .any(|f| f.name.contains("Cybersecurity Act"))
        );
        assert!(
            singapore_frameworks()
                .iter()
                .any(|f| f.name.contains("MAS Technology Risk Management"))
        );
        assert!(!hong_kong_frameworks().is_empty());
        assert!(
            hong_kong_frameworks()
                .iter()
                .any(|f| f.name.contains("Personal Data (Privacy) Ordinance"))
        );
        assert!(
            hong_kong_frameworks()
                .iter()
                .any(|f| f.name.contains("Cap. 653"))
        );
    }

    #[test]
    fn pci_dss_is_v401_with_twelve_requirements() {
        assert_eq!(PCI_DSS_VERSION, "4.0.1");
        assert_eq!(PCI_DSS_REQUIREMENTS.len(), 12);
        assert_eq!(PCI_DSS_REQUIREMENTS[0].number, 1);
        assert_eq!(PCI_DSS_REQUIREMENTS[11].number, 12);
        assert!(
            PCI_DSS_REQUIREMENTS[2]
                .title
                .contains("stored account data")
        );
        assert!(
            PCI_DSS_RELEVANT_SUBREQUIREMENTS
                .iter()
                .any(|(n, _)| *n == "8.4.2")
        );
        assert!(
            PCI_DSS_RELEVANT_SUBREQUIREMENTS
                .iter()
                .any(|(n, _)| *n == "6.4.3")
        );
    }

    #[test]
    fn discount_rates_follow_rollout_order() {
        let economics = mitred_config::EconomicsConfig::default();
        assert_eq!(discount_rate_for(&economics, "UK"), Some(0.04));
        assert_eq!(discount_rate_for(&economics, "IE"), Some(0.04));
        assert_eq!(discount_rate_for(&economics, "EU"), Some(0.04));
        assert_eq!(discount_rate_for(&economics, "NA"), Some(0.045));
        assert_eq!(discount_rate_for(&economics, "APAC"), Some(0.05));
        assert_eq!(discount_rate_for(&economics, "XX"), None);
    }

    #[test]
    fn deadline_strings_parse_typed() {
        assert_eq!(parse_deadline_hours("24h").expect("24h"), 24);
        assert_eq!(parse_deadline_hours("72h").expect("72h"), 72);
        assert_eq!(parse_deadline_hours("720h").expect("720h"), 720);
        assert_eq!(parse_deadline_hours("30d").expect("30d"), 720);
        assert!(matches!(
            parse_deadline_hours("soon"),
            Err(MitredError::InvalidInput(msg)) if msg.contains("does not parse")
        ));
        assert!(matches!(
            parse_deadline_hours("24x"),
            Err(MitredError::InvalidInput(msg)) if msg.contains("does not parse")
        ));
    }

    #[test]
    fn the_governor_schedules_under_deadlines() {
        // NIS2 clock: 24 h early warning / 72 h notification / 720 h
        // final report. The front-load clock is the earliest (24 h),
        // the horizon is the final-report window.
        let inputs = GovernorInputs {
            ale_exposure: 120_000.0,
            mitigation_cost: 10_000.0,
            volatility: 0.8,
            risk_aversion_lambda: 2.0,
            horizon_days: 30,
            deadlines: vec!["24h".to_string(), "72h".to_string(), "720h".to_string()],
        };
        let finding = test_finding();
        let schedule = run_governor(&inputs, &finding).expect("schedules");
        assert_eq!(schedule.steps.len(), 30);
        assert_eq!(schedule.front_load_deadline_hours, 24);
        assert!((schedule.exposure - 120_000.0).abs() < 1e-9);
        // The decomposition is exact.
        assert!(
            (schedule.total_cost - (schedule.total_disruption + schedule.total_residual_loss))
                .abs()
                < 1e-6
        );
    }

    #[test]
    fn the_governor_refuses_an_unparsable_deadline() {
        let inputs = GovernorInputs {
            ale_exposure: 120_000.0,
            mitigation_cost: 10_000.0,
            volatility: 0.8,
            risk_aversion_lambda: 2.0,
            horizon_days: 30,
            deadlines: vec!["ASAP".to_string()],
        };
        assert!(matches!(
            run_governor(&inputs, &test_finding()),
            Err(MitredError::InvalidInput(msg)) if msg.contains("does not parse")
        ));
    }

    #[test]
    fn the_pricing_wrapper_refuses_undisclosed_proxies() {
        let inputs = BsmInputs {
            spot: 100_000.0,
            strike: 36_000.0,
            time_to_deadline_years: 0.0822,
            risk_free_rate: 0.03,
            risk_free_disclosure: None,
            volatility: 2.0,
            horizon: "quarter".to_string(),
            model: "BSM/Black-76".to_string(),
        };
        assert!(matches!(
            price_delay_option(&inputs),
            Err(MitredError::Economics(msg)) if msg.contains("undisclosed")
        ));
        let disclosed = BsmInputs {
            risk_free_disclosure: Some(
                "config [economics] risk_free_rate — placeholder pending treasury calibration"
                    .to_string(),
            ),
            ..inputs
        };
        let valuation = price_delay_option(&disclosed).expect("prices");
        assert!(valuation.premium >= 0.0);
        assert!(valuation.disclosure.contains("risk_free_rate"));
    }

    #[test]
    fn dcf_and_executive_summary_stay_honest_scaffolds() {
        let dcf = DcfInputs {
            cash_flows: vec![1.0],
            discount_rate: 0.04,
            periods_per_year: 4,
        };
        assert!(matches!(run_dcf(&dcf, "UK"), Err(MitredError::Scaffold(_))));
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            executive_summary("engagement", &config),
            Err(MitredError::Scaffold(_))
        ));
    }

    #[test]
    fn lef_hazard_construction_matches_the_documented_form() {
        let lognormal = Distribution::Lognormal {
            median: 0.4,
            sigma: 0.6,
        };
        assert!((lef_daily_hazard(&lognormal) - 0.4 / 365.0).abs() < 1e-15);
        let triangular = Distribution::Triangular {
            min: 0.0,
            mode: 1.0,
            max: 2.0,
        };
        assert!((lef_daily_hazard(&triangular) - (0.0 + 1.0 + 2.0) / 3.0 / 365.0).abs() < 1e-15);
        let point = Distribution::Point(1.0);
        assert!((lef_daily_hazard(&point) - 1.0 / 365.0).abs() < 1e-15);
    }
}
