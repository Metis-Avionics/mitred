//! PROVENANCE (2026-12-30): lifted by copy (source not moved) from
//! `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-verify`
//! into canonical mitred `~/workspace/metis/mitred/crates/mitred-verify`.
//! Deviations from the source copy, if any, are recorded in
//! `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`.
//!
//! mitred-verify — the verification / cross-check layer.
//!
//! A candidate finding is a *hypothesis*, not a finding. This crate settles
//! candidates by differential check: the same probe is put to an **oracle**
//! (ground truth — for directus-rs, the Node fork) and to the **port** (the
//! test case — the Rust implementation), and the pair of captures is judged:
//!
//! - [`Outcome::Verified`] — the port diverges from the oracle in exactly
//!   the direction the candidate claimed.
//! - [`Outcome::Refuted`] — parity, or divergence opposite to the claim:
//!   the claim is not reproduced.
//! - [`Outcome::Inconclusive`] — missing capture, unreachable side,
//!   ambiguous/conflicting captures, 5xx, malformed evidence. Inconclusive
//!   is a first-class verdict and is **never coerced** into either of the
//!   others. Fail-closed: what cannot be proven is said plainly.
//!
//! This generalises the directus-rs fork-replay pattern (golden captures
//! from the live fork on loopback, byte-pinned hermetic battery, CO-G
//! regression gate) into a reusable layer. Design, the first case
//! (`grc2-create-gate-read-action-403-parity`), and the closures are in
//! `docs/verification-layer.md`.
//!
//! Guardrails: loopback fixtures only, never production (the HTTP checker
//! refuses non-loopback hosts with a typed error); proof, not harm (probes
//! are the candidate's own recorded probe spec, nothing is invented here);
//! deterministic (evidence and quads are sorted; no clock is read —
//! `recorded_at` is supplied by the caller); every verdict carries its
//! capture evidence plus an UNCALIBRATED log-likelihood-ratio suggestion
//! for the Bayesian eval loop, as plain data.
//!
//! Two checkers implement [`DifferentialCheck`]:
//! [`HermeticFixtureCheck`] (recorded captures in, verdict out — no I/O)
//! and [`LoopbackHttpCheck`] (std::net only, no HTTP dependency, for Leo's
//! local oracle/port instances).

#![forbid(unsafe_code)]

pub mod executor;
pub mod fixture;
pub mod http;
pub mod pipeline_rules;
pub mod policy;
pub mod submission;
pub mod validation;

pub use http::{LoopbackHttpCheck, LoopbackTarget};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// Graph name every emitted quad lands in.
pub const GRAPH_NAME: &str = "urn:mitred:graph:verification";

/// UNCALIBRATED log-likelihood-ratio suggestion for a Verified verdict:
/// ln(19) ≈ 2.944, i.e. "as if" a 95%-reliable check. A placeholder for the
/// Bayesian loop to calibrate against scored outcomes — not a measured
/// reliability. See docs/verification-layer.md.
pub const LLR_VERIFIED_UNCALIBRATED: f64 = 2.944_438_979_166_440_3;
/// UNCALIBRATED LLR suggestion for a Refuted verdict: −ln(19).
pub const LLR_REFUTED_UNCALIBRATED: f64 = -2.944_438_979_166_440_3;
/// LLR suggestion for Inconclusive: exactly zero. Inconclusive evidence
/// must not move a posterior in either direction.
pub const LLR_INCONCLUSIVE: f64 = 0.0;

/// Typed failures. Refusals are loud and named, never silent fallbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Candidate failed validation (id shape, framework id shape, probe).
    InvalidCandidate(String),
    /// A target host is not a loopback IP literal. Refused fail-closed:
    /// this layer only ever talks to loopback fixtures.
    NonLoopbackHost(String),
    /// Only plain `http://` is supported (no TLS dependency by design;
    /// loopback fixtures do not need it).
    UnsupportedScheme(String),
    /// Target URL could not be parsed into host:port.
    MalformedTarget(String),
    /// Probe would inject bytes into the request line/headers.
    MalformedProbe(String),
    /// Transport failure talking to a loopback side.
    Transport(String),
    /// Response exceeded the size cap or did not parse.
    MalformedResponse(String),
    /// A regression gate was requested from a non-Verified verdict.
    GateRequiresVerified(String),
    /// Fixture JSON did not parse into the expected shape.
    MalformedFixture(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCandidate(m) => write!(f, "invalid candidate: {m}"),
            Self::NonLoopbackHost(h) => {
                write!(f, "refused non-loopback host {h:?}: loopback fixtures only")
            }
            Self::UnsupportedScheme(s) => {
                write!(f, "unsupported scheme {s:?}: plain http on loopback only")
            }
            Self::MalformedTarget(m) => write!(f, "malformed target: {m}"),
            Self::MalformedProbe(m) => write!(f, "malformed probe: {m}"),
            Self::Transport(m) => write!(f, "transport failure: {m}"),
            Self::MalformedResponse(m) => write!(f, "malformed response: {m}"),
            Self::GateRequiresVerified(m) => {
                write!(f, "regression gate requires a Verified verdict: {m}")
            }
            Self::MalformedFixture(m) => write!(f, "malformed fixture: {m}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Severity, mirroring the `mitred.findings/v1` enum
/// (directus-rs `.scanning/findings-schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Unknown,
}

/// Confidence, mirroring the `mitred.findings/v1` enum. This is the
/// *candidate's* claimed confidence; the verdict is what settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
    FalsePositive,
}

/// Framework identifiers carried by a candidate. All optional/empty-able:
/// an unmapped candidate is recorded as unmapped, never guessed into a
/// framework. Shapes are validated by [`CandidateFinding::validate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkIds {
    /// e.g. `CWE-862`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// e.g. `CAPEC-1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capec: Option<String>,
    /// ATT&CK technique ids, e.g. `T1068`, `T1059.001`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// MITRE ATLAS technique ids, e.g. `AML.T0051`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlas: Vec<String>,
}

/// The probe: exactly what is put to both sides. The body is a template —
/// `{{name}}` placeholders are substituted from caller-supplied values at
/// check time (fixture ids such as policy UUIDs differ per boot; the
/// template is the durable part). Credentials are never embedded: only the
/// *name* of the environment variable / credential slot is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub method: String,
    pub path: String,
    /// Persona label, e.g. `read`, `plain`, `anonymous`.
    pub persona: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_template: Option<String>,
    /// Name of the credential slot for this persona (env var name by
    /// convention), never the credential itself. `None` = anonymous probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_env: Option<String>,
}

impl ProbeSpec {
    /// Substitute `{{name}}` placeholders. Unknown placeholders are a
    /// typed error — a half-substituted probe is never sent.
    pub fn render_body(
        &self,
        values: &std::collections::BTreeMap<String, String>,
    ) -> Result<Option<String>, VerifyError> {
        let Some(template) = &self.body_template else {
            return Ok(None);
        };
        let mut out = String::with_capacity(template.len());
        let mut rest = template.as_str();
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                return Err(VerifyError::MalformedProbe(format!(
                    "unclosed placeholder in body template for {} {}",
                    self.method, self.path
                )));
            };
            let name = &after[..end];
            let Some(value) = values.get(name) else {
                return Err(VerifyError::MalformedProbe(format!(
                    "no value supplied for body placeholder {name:?}"
                )));
            };
            out.push_str(value);
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(Some(out))
    }
}

/// What status a side is expected to answer for the claim to hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusExpectation {
    Exact(u16),
    /// Status class: 2, 3, 4 or 5.
    Class(u8),
    AnyOf(Vec<u16>),
}

impl StatusExpectation {
    #[must_use]
    pub fn matches(&self, status: u16) -> bool {
        match self {
            Self::Exact(s) => status == *s,
            Self::Class(c) => status / 100 == u16::from(*c),
            Self::AnyOf(list) => list.contains(&status),
        }
    }
}

/// The claimed direction of divergence. A divergence the other way refutes
/// the claim; it does not verify some other, unclaimed finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceDirection {
    /// Oracle refuses (4xx), port allows (2xx): the privilege-escalation
    /// shape (CWE-862 / CAPEC-1 / T1068).
    PortMorePermissive,
    /// Oracle allows (2xx), port refuses (4xx): false-forbidden shape.
    PortMoreRestrictive,
    /// Any status divergence in the expected pair's shape.
    AnyDivergence,
}

/// Expected behaviour of both sides if the claim is true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedBehaviour {
    pub oracle: StatusExpectation,
    pub port: StatusExpectation,
    pub direction: DivergenceDirection,
}

/// A candidate finding: a hypothesis with a probe that can settle it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateFinding {
    /// Stable kebab-case id, e.g. `grc2-create-gate-read-action-403-parity`.
    pub id: String,
    /// The claim, time-scoped by its author (historical vs current port
    /// behaviour are different claims and must not be conflated).
    pub claim: String,
    pub frameworks: FrameworkIds,
    pub severity: Severity,
    pub confidence: Confidence,
    pub probe: ProbeSpec,
    pub expected: ExpectedBehaviour,
    /// Where the candidate came from (register row, scanner, readout…).
    pub source_ref: String,
}

impl CandidateFinding {
    /// Fail-closed shape validation. Framework ids must match their
    /// published shapes; the probe must be sendable without injection.
    pub fn validate(&self) -> Result<(), VerifyError> {
        let bad = |m: String| VerifyError::InvalidCandidate(m);
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || self.id.starts_with('-')
        {
            return Err(bad(format!("id {:?} is not kebab-case", self.id)));
        }
        if self.claim.trim().is_empty() {
            return Err(bad("claim is empty".into()));
        }
        if let Some(cwe) = &self.frameworks.cwe
            && !is_prefixed_number(cwe, "CWE-")
        {
            return Err(bad(format!("cwe {cwe:?} is not CWE-<n>")));
        }
        if let Some(capec) = &self.frameworks.capec
            && !is_prefixed_number(capec, "CAPEC-")
        {
            return Err(bad(format!("capec {capec:?} is not CAPEC-<n>")));
        }
        for t in &self.frameworks.attack {
            if !is_attack_id(t) {
                return Err(bad(format!("attack id {t:?} is not T<nnnn>[.<nnn>]")));
            }
        }
        for t in &self.frameworks.atlas {
            if !is_atlas_id(t) {
                return Err(bad(format!("atlas id {t:?} is not AML.T<nnnn>[.<nnn>]")));
            }
        }
        if self.probe.method.is_empty()
            || !self.probe.method.chars().all(|c| c.is_ascii_uppercase())
        {
            return Err(bad(format!(
                "method {:?} is not an HTTP method token",
                self.probe.method
            )));
        }
        if !self.probe.path.starts_with('/')
            || self
                .probe
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(bad(format!(
                "path {:?} is not a clean absolute path",
                self.probe.path
            )));
        }
        if self.probe.persona.trim().is_empty() {
            return Err(bad("persona is empty".into()));
        }
        Ok(())
    }
}

fn is_prefixed_number(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn is_attack_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('T') else {
        return false;
    };
    match rest.split_once('.') {
        None => rest.len() == 4 && rest.chars().all(|c| c.is_ascii_digit()),
        Some((main, sub)) => {
            main.len() == 4
                && sub.len() == 3
                && main.chars().chain(sub.chars()).all(|c| c.is_ascii_digit())
        }
    }
}

fn is_atlas_id(value: &str) -> bool {
    // ATLAS techniques: AML.T0051, sub-techniques AML.T0051.000.
    value.strip_prefix("AML.").is_some_and(is_attack_id)
}

/// Which side of the differential a capture came from. The oracle is
/// ground truth; the port is the test case. Never interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Oracle,
    Port,
}

impl Side {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oracle => "oracle",
            Self::Port => "port",
        }
    }
}

/// One recorded response. The body itself is not required to be carried —
/// its SHA-256 digest is the evidence anchor, with an optional excerpt.
/// A capture that was never recorded must not be fabricated: absence is
/// represented by the capture simply not existing, which judges
/// Inconclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub candidate_id: String,
    pub side: Side,
    pub persona: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    /// Lowercase hex SHA-256 of the (normalised, if the source normalises)
    /// response body. The normalisation, if any, belongs in `provenance`.
    pub body_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_excerpt: Option<String>,
    /// Caller-supplied RFC 3339 instant. This crate reads no clock, so
    /// replay is deterministic.
    pub recorded_at: String,
    /// Where this capture came from: file + row, live instance, boot recipe.
    pub provenance: String,
}

impl Capture {
    /// Build a capture from a live/recorded body, digesting it here so the
    /// digest can never disagree with the excerpt's source bytes.
    #[must_use]
    pub fn from_body(
        candidate_id: &str,
        side: Side,
        probe: &ProbeSpec,
        status: u16,
        body: &[u8],
        recorded_at: &str,
        provenance: &str,
    ) -> Self {
        Self {
            candidate_id: candidate_id.to_owned(),
            side,
            persona: probe.persona.clone(),
            method: probe.method.clone(),
            path: probe.path.clone(),
            status,
            body_digest: sha256_hex(body),
            body_excerpt: Some(String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned()),
            recorded_at: recorded_at.to_owned(),
            provenance: provenance.to_owned(),
        }
    }

    fn digest_is_well_formed(&self) -> bool {
        self.body_digest.len() == 64
            && self
                .body_digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    }
}

/// SHA-256 of `bytes` as lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Why a verdict is Inconclusive. Each kind names what would settle it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum InconclusiveKind {
    /// One side has no capture at all (prose is not a capture).
    MissingCapture { side: Side },
    /// Same side, same probe, conflicting statuses.
    AmbiguousCaptures { side: Side, statuses: Vec<u16> },
    /// A side could not be reached / the probe could not be sent.
    Unreachable { side: Side, detail: String },
    /// A side answered 5xx: infrastructure, not behaviour.
    ServerError { side: Side, status: u16 },
    /// Captures exist but match neither the claim nor parity.
    UnexpectedPair {
        oracle_status: u16,
        port_status: u16,
    },
    /// Evidence is malformed (bad digest, wrong candidate/probe echo).
    MalformedEvidence { detail: String },
    /// The candidate itself failed validation.
    InvalidCandidate { detail: String },
}

/// The verdict outcome. Inconclusive carries its kind; it is never coerced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum Outcome {
    Verified,
    Refuted,
    Inconclusive { reason: InconclusiveKind },
}

impl Outcome {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Refuted => "refuted",
            Self::Inconclusive { .. } => "inconclusive",
        }
    }
}

/// LLR suggestion for the Bayesian eval loop, as plain data. The constants
/// are UNCALIBRATED placeholders (see the `LLR_*` consts); the loop owns
/// calibration and must score these suggestions (Brier/log-loss) before
/// trusting them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlrSuggestion {
    pub llr: f64,
    /// Always `UNCALIBRATED` until the eval loop replaces it with a
    /// measured calibration record.
    pub calibration: String,
    pub basis: String,
}

impl LlrSuggestion {
    fn for_outcome(outcome: &Outcome) -> Self {
        let (llr, basis) = match outcome {
            Outcome::Verified => (
                LLR_VERIFIED_UNCALIBRATED,
                "oracle/port captures diverge in the claimed direction",
            ),
            Outcome::Refuted => (
                LLR_REFUTED_UNCALIBRATED,
                "oracle/port captures show parity or opposite divergence",
            ),
            Outcome::Inconclusive { .. } => {
                (LLR_INCONCLUSIVE, "inconclusive evidence moves no posterior")
            }
        };
        Self {
            llr,
            calibration: "UNCALIBRATED".to_owned(),
            basis: basis.to_owned(),
        }
    }
}

/// A settled (or explicitly unsettled) candidate, with its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub candidate_id: String,
    pub outcome: Outcome,
    /// Human-readable judgement, naming statuses and what remains open.
    pub reason: String,
    /// Capture evidence, deterministically ordered (oracle before port,
    /// then by digest). Empty only when nothing was captured.
    pub evidence: Vec<Capture>,
    pub llr: LlrSuggestion,
}

impl Verdict {
    fn new(
        candidate_id: &str,
        outcome: Outcome,
        reason: String,
        mut evidence: Vec<Capture>,
    ) -> Self {
        evidence.sort_by(|a, b| {
            (a.side, &a.body_digest, a.status).cmp(&(b.side, &b.body_digest, b.status))
        });
        evidence.dedup();
        let llr = LlrSuggestion::for_outcome(&outcome);
        Self {
            candidate_id: candidate_id.to_owned(),
            outcome,
            reason,
            evidence,
            llr,
        }
    }
}

/// A differential checker: candidate in, verdict (with evidence) out.
/// Implementations must never coerce Inconclusive.
pub trait DifferentialCheck {
    fn check(&self, candidate: &CandidateFinding) -> Verdict;
}

/// Hermetic checker: recorded captures in, verdict out. No I/O, no clock —
/// the same captures always judge the same way (golden replay).
#[derive(Debug, Clone, Default)]
pub struct HermeticFixtureCheck {
    pub captures: Vec<Capture>,
}

impl DifferentialCheck for HermeticFixtureCheck {
    fn check(&self, candidate: &CandidateFinding) -> Verdict {
        judge(candidate, &self.captures)
    }
}

/// Judge a candidate against a set of captures. This is the whole verdict
/// logic, shared by the hermetic and loopback checkers so the two can
/// never drift apart.
///
/// Rules, in order (fail-closed):
/// 1. Invalid candidate → Inconclusive.
/// 2. Captures for other candidates/probes are ignored; malformed digests
///    → Inconclusive (evidence that cannot be anchored settles nothing).
/// 3. Missing side → Inconclusive. Prose in a register is not a capture.
/// 4. Conflicting statuses on one side → Inconclusive (ambiguous).
/// 5. Either side 5xx → Inconclusive (infrastructure, not behaviour).
/// 6. Oracle matches expected-oracle AND port matches expected-port AND
///    the pair diverges in the claimed direction → Verified.
/// 7. Parity (equal statuses), port matching the oracle expectation, or
///    divergence opposite to the claim → Refuted.
/// 8. Anything else → Inconclusive (unexpected pair).
#[must_use]
pub fn judge(candidate: &CandidateFinding, captures: &[Capture]) -> Verdict {
    if let Err(e) = candidate.validate() {
        return Verdict::new(
            &candidate.id,
            Outcome::Inconclusive {
                reason: InconclusiveKind::InvalidCandidate {
                    detail: e.to_string(),
                },
            },
            format!("candidate failed validation: {e}"),
            Vec::new(),
        );
    }

    let relevant: Vec<Capture> = captures
        .iter()
        .filter(|c| {
            c.candidate_id == candidate.id
                && c.persona == candidate.probe.persona
                && c.method == candidate.probe.method
                && c.path == candidate.probe.path
        })
        .cloned()
        .collect();

    if let Some(bad) = relevant.iter().find(|c| !c.digest_is_well_formed()) {
        return Verdict::new(
            &candidate.id,
            Outcome::Inconclusive {
                reason: InconclusiveKind::MalformedEvidence {
                    detail: format!(
                        "{} capture body_digest {:?} is not lowercase hex SHA-256",
                        bad.side.as_str(),
                        bad.body_digest
                    ),
                },
            },
            "capture evidence is malformed; nothing is settled".into(),
            relevant,
        );
    }

    let status_of = |side: Side| -> Result<u16, Box<Verdict>> {
        let statuses: BTreeSet<u16> = relevant
            .iter()
            .filter(|c| c.side == side)
            .map(|c| c.status)
            .collect();
        match statuses.len() {
            0 => Err(Box::new(Verdict::new(
                &candidate.id,
                Outcome::Inconclusive {
                    reason: InconclusiveKind::MissingCapture { side },
                },
                format!(
                    "no {} capture recorded for probe {} {} as persona {:?}; \
                     the claim is potentially caught, not verified",
                    side.as_str(),
                    candidate.probe.method,
                    candidate.probe.path,
                    candidate.probe.persona
                ),
                relevant.clone(),
            ))),
            1 => Ok(*statuses.iter().next().expect("one status")),
            _ => Err(Box::new(Verdict::new(
                &candidate.id,
                Outcome::Inconclusive {
                    reason: InconclusiveKind::AmbiguousCaptures {
                        side,
                        statuses: statuses.into_iter().collect(),
                    },
                },
                format!(
                    "{} captures conflict on status; re-capture with pinned seeding",
                    side.as_str()
                ),
                relevant.clone(),
            ))),
        }
    };

    let oracle_status = match status_of(Side::Oracle) {
        Ok(s) => s,
        Err(v) => return *v,
    };
    let port_status = match status_of(Side::Port) {
        Ok(s) => s,
        Err(v) => return *v,
    };

    for (side, status) in [(Side::Oracle, oracle_status), (Side::Port, port_status)] {
        if (500..600).contains(&status) {
            return Verdict::new(
                &candidate.id,
                Outcome::Inconclusive {
                    reason: InconclusiveKind::ServerError { side, status },
                },
                format!(
                    "{} answered {status} (5xx): infrastructure failure, not behaviour",
                    side.as_str()
                ),
                relevant,
            );
        }
    }

    let oracle_as_expected = candidate.expected.oracle.matches(oracle_status);
    let port_as_expected = candidate.expected.port.matches(port_status);
    let direction_holds = match candidate.expected.direction {
        DivergenceDirection::PortMorePermissive => {
            (400..500).contains(&oracle_status) && (200..300).contains(&port_status)
        }
        DivergenceDirection::PortMoreRestrictive => {
            (200..300).contains(&oracle_status) && (400..500).contains(&port_status)
        }
        DivergenceDirection::AnyDivergence => oracle_status != port_status,
    };

    if oracle_as_expected && port_as_expected && direction_holds {
        return Verdict::new(
            &candidate.id,
            Outcome::Verified,
            format!(
                "port diverges from oracle in the claimed direction: \
                 oracle {oracle_status}, port {port_status} on {} {} as {:?}",
                candidate.probe.method, candidate.probe.path, candidate.probe.persona
            ),
            relevant,
        );
    }

    let parity = oracle_status == port_status;
    let port_matches_oracle_expectation = candidate.expected.oracle.matches(port_status);
    let opposite = match candidate.expected.direction {
        DivergenceDirection::PortMorePermissive => {
            (200..300).contains(&oracle_status) && (400..500).contains(&port_status)
        }
        DivergenceDirection::PortMoreRestrictive => {
            (400..500).contains(&oracle_status) && (200..300).contains(&port_status)
        }
        DivergenceDirection::AnyDivergence => false,
    };
    if parity || port_matches_oracle_expectation || opposite {
        let why = if parity {
            format!("parity: oracle and port both answered {oracle_status}")
        } else if opposite {
            format!("divergence opposite to the claim: oracle {oracle_status}, port {port_status}")
        } else {
            format!(
                "port answered {port_status}, matching the oracle expectation; \
                 oracle answered {oracle_status} — claim not reproduced"
            )
        };
        return Verdict::new(&candidate.id, Outcome::Refuted, why, relevant);
    }

    Verdict::new(
        &candidate.id,
        Outcome::Inconclusive {
            reason: InconclusiveKind::UnexpectedPair {
                oracle_status,
                port_status,
            },
        },
        format!(
            "unexpected pair oracle {oracle_status} / port {port_status}: \
             matches neither the claim nor parity"
        ),
        relevant,
    )
}

/// One route in a regression gate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GateRoute {
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_template: Option<String>,
}

/// What every gate cell must answer. The CO-G pattern: non-entitled
/// principals × create routes answer 4xx, never 2xx (a 200 re-opens the
/// incident; 201/204 are writes too).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateExpectation {
    pub allowed_status_classes: Vec<u8>,
    pub forbidden_statuses: Vec<u16>,
    pub never_2xx: bool,
}

impl GateExpectation {
    #[must_use]
    pub fn passes(&self, status: u16) -> bool {
        // A non-HTTP status (0, >599) never passes, whatever the
        // allowed classes claim.
        if !(100..=599).contains(&status) {
            return false;
        }
        if self.forbidden_statuses.contains(&status) {
            return false;
        }
        if self.never_2xx && (200..300).contains(&status) {
            return false;
        }
        self.allowed_status_classes
            .contains(&u8::try_from(status / 100).unwrap_or(0))
    }
}

/// A regression-gate spec generated from a Verified finding: serializable
/// data plus a markdown rendering. Generating a gate from anything other
/// than Verified is refused — an unverified candidate must not mint a
/// gate that later reads as proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionGateSpec {
    /// `CO-G-<candidate-id>` after the directus-rs CO-G precedent.
    pub id: String,
    pub candidate_id: String,
    pub frameworks: FrameworkIds,
    /// Principals that must be refused, sorted/deduped.
    pub principals: Vec<String>,
    /// Routes that must refuse them, sorted/deduped.
    pub routes: Vec<GateRoute>,
    pub expectation: GateExpectation,
    /// Digest of the verdict evidence the gate was minted from.
    pub source_evidence_digest: String,
}

/// Generate the CO-G-pattern gate for a Verified finding. `principals` and
/// `routes` expand the candidate's own persona/route into the systematic
/// matrix; pass empty slices to gate exactly the candidate's cell.
pub fn regression_gate(
    candidate: &CandidateFinding,
    verdict: &Verdict,
    principals: &[String],
    routes: &[GateRoute],
) -> Result<RegressionGateSpec, VerifyError> {
    if verdict.candidate_id != candidate.id {
        return Err(VerifyError::GateRequiresVerified(format!(
            "verdict is for {:?}, candidate is {:?}",
            verdict.candidate_id, candidate.id
        )));
    }
    if verdict.outcome != Outcome::Verified {
        return Err(VerifyError::GateRequiresVerified(format!(
            "candidate {:?} judged {}, not verified",
            candidate.id,
            verdict.outcome.as_str()
        )));
    }
    let mut principal_set: BTreeSet<String> = principals.iter().cloned().collect();
    principal_set.insert(candidate.probe.persona.clone());
    // Routes dedupe by (method, path); the candidate's own route wins so
    // its body template rides the gate cell.
    let mut route_map: std::collections::BTreeMap<(String, String), GateRoute> = routes
        .iter()
        .cloned()
        .map(|r| ((r.method.clone(), r.path.clone()), r))
        .collect();
    route_map.insert(
        (candidate.probe.method.clone(), candidate.probe.path.clone()),
        GateRoute {
            method: candidate.probe.method.clone(),
            path: candidate.probe.path.clone(),
            body_template: candidate.probe.body_template.clone(),
        },
    );
    let route_set: Vec<GateRoute> = route_map.into_values().collect();
    let mut evidence_material = String::new();
    for capture in &verdict.evidence {
        evidence_material.push_str(&format!(
            "{}:{}:{};",
            capture.side.as_str(),
            capture.status,
            capture.body_digest
        ));
    }
    Ok(RegressionGateSpec {
        id: format!("CO-G-{}", candidate.id),
        candidate_id: candidate.id.clone(),
        frameworks: candidate.frameworks.clone(),
        principals: principal_set.into_iter().collect(),
        routes: route_set,
        expectation: GateExpectation {
            allowed_status_classes: vec![4],
            forbidden_statuses: vec![200, 201, 204],
            never_2xx: true,
        },
        source_evidence_digest: sha256_hex(evidence_material.as_bytes()),
    })
}

impl RegressionGateSpec {
    /// Deterministic markdown rendering of the gate matrix.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "## Regression gate {} (from verified candidate `{}`)\n\n\
             Every cell must answer 4xx, never 2xx (200/201/204 forbidden — \
             a success answer re-opens the incident).\n\n\
             | principal | route | expected |\n|---|---|---|\n",
            self.id, self.candidate_id
        );
        for principal in &self.principals {
            for route in &self.routes {
                out.push_str(&format!(
                    "| {principal} | {} {} | 4xx, never 2xx |\n",
                    route.method, route.path
                ));
            }
        }
        out.push_str(&format!(
            "\nSource evidence digest: `{}`\n",
            self.source_evidence_digest
        ));
        out
    }
}

fn nq_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Emit candidate + verdict as deterministic N-Quads into
/// [`GRAPH_NAME`] (`urn:mitred:graph:verification`), following the
/// `urn:mitred:<kind>:<id>` scheme of `mitred_core::graph_vocab`/mitred-ingest.
/// Lines are sorted and deduped; the same inputs always emit the same
/// bytes. Unknown framework mappings emit no edge — absence is recorded
/// as absence, never invented.
#[must_use]
pub fn emit_quads(candidate: &CandidateFinding, verdict: &Verdict) -> String {
    let subject = format!("urn:mitred:candidate:{}", candidate.id);
    let verdict_subject = format!("urn:mitred:verdict:{}", candidate.id);
    let mut lines: BTreeSet<String> = BTreeSet::new();
    let mut push = |s: &str, p: &str, o: String| {
        lines.insert(format!("<{s}> <urn:mitred:{p}> {o} <{GRAPH_NAME}> ."));
    };
    push(&subject, "label", nq_literal(&candidate.claim));
    push(
        &subject,
        "probe",
        nq_literal(&format!(
            "{} {} as {}",
            candidate.probe.method, candidate.probe.path, candidate.probe.persona
        )),
    );
    if let Some(cwe) = &candidate.frameworks.cwe {
        push(&subject, "exploits", format!("<urn:mitred:cwe:{cwe}>"));
    }
    if let Some(capec) = &candidate.frameworks.capec {
        push(&subject, "exploits", format!("<urn:mitred:capec:{capec}>"));
    }
    for t in &candidate.frameworks.attack {
        push(&subject, "exploits", format!("<urn:mitred:attack:{t}>"));
    }
    for t in &candidate.frameworks.atlas {
        push(&subject, "exploits", format!("<urn:mitred:atlas:{t}>"));
    }
    push(&verdict_subject, "verdict-for", format!("<{subject}>"));
    push(
        &verdict_subject,
        "outcome",
        nq_literal(verdict.outcome.as_str()),
    );
    push(&verdict_subject, "reason", nq_literal(&verdict.reason));
    push(
        &verdict_subject,
        "llr-suggestion",
        nq_literal(&format!("{} {}", verdict.llr.llr, verdict.llr.calibration)),
    );
    for capture in &verdict.evidence {
        let capture_subject = format!(
            "urn:mitred:capture:{}:{}",
            capture.side.as_str(),
            &capture.body_digest[..capture.body_digest.len().min(16)]
        );
        push(&verdict_subject, "evidence", format!("<{capture_subject}>"));
        push(&capture_subject, "side", nq_literal(capture.side.as_str()));
        push(
            &capture_subject,
            "status",
            nq_literal(&capture.status.to_string()),
        );
        push(
            &capture_subject,
            "body-digest",
            nq_literal(&capture.body_digest),
        );
        push(
            &capture_subject,
            "recorded-at",
            nq_literal(&capture.recorded_at),
        );
        push(
            &capture_subject,
            "provenance",
            nq_literal(&capture.provenance),
        );
    }
    let mut out = lines.into_iter().collect::<Vec<_>>().join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}
