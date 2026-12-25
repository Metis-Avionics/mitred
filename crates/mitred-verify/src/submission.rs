//! Agentic submission automation (Leo, 2026-12-19 17:49 GMT): platform-
//! tailored reporting from a promoted [`Finding`], Rig-gated submission,
//! browser-driver lanes where no researcher API exists.
//!
//! Pipeline law precondition: only a `Finding` (constructible solely via
//! [`promote`]) can be rendered for submission, and rendering still
//! fail-closed refuses on stale policy checks, missing asset/CWE/CVSS,
//! unhashed attachments, or a duplicate fingerprint already in the ledger.
//! The human approval gate ([`authorize_submission`]) remains the only
//! human step; this module never submits, contacts, or holds credentials.
//! Credentials live in the secure vault and are injected by the executor
//! (API token or browser session) at call time — never in records here.
//!
//! Route honesty (public docs, checked 2026-12-19):
//! - HackerOne: researcher ("Hacker") API exists, token auth, create-report
//!   endpoint; attachment support on that endpoint is doubtful (secondary
//!   reports), so attachment-bearing reports route API-then-browser-attach
//!   or browser outright. Rate limits published (read 600/min, write
//!   25/20s).
//! - Intigriti: researcher API token reportedly exists but may need
//!   support to enable; unverified against official docs — browser lane
//!   is default, API only when token access is confirmed in-account.
//! - Bugcrowd: Hacker API v1 (Dec 2026) is read-only (engagements, scope,
//!   own submissions); draft creation "coming soon" — browser lane.
//! - YesWeHack: no researcher submission API found in public docs;
//!   KYC required to submit — browser lane with human takeover for KYC.
//! - GitHub private vulnerability reporting: reporter flow is the web
//!   form — browser lane.
//! - Email disclosure: rendered draft only; sending is approval-gated.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pipeline_rules::Finding;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    HackerOne,
    Intigriti,
    Bugcrowd,
    YesWeHack,
    GitHubPrivateVuln,
    EmailDisclosure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Researcher API end to end.
    Api,
    /// API create, then browser session attaches evidence.
    ApiThenBrowserAttach,
    /// Browser-driver form automation (Chromium/CDP or Ladybird).
    Browser,
    /// Rendered email draft; send is approval-gated.
    EmailDraft,
}

/// What the executor actually has. No credential values — presence only.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutorAccess {
    pub api_token_confirmed: bool,
    pub browser_session: bool,
}

#[must_use]
pub fn route_for(platform: Platform, access: ExecutorAccess, attachments: usize) -> Route {
    match platform {
        Platform::HackerOne if access.api_token_confirmed && attachments == 0 => Route::Api,
        Platform::HackerOne if access.api_token_confirmed => Route::ApiThenBrowserAttach,
        Platform::Intigriti if access.api_token_confirmed && attachments == 0 => Route::Api,
        Platform::EmailDisclosure => Route::EmailDraft,
        _ => Route::Browser,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub filename: String,
    pub sha256: String,
}

/// Everything a platform form asks for, recorded once. Selections
/// (asset, weakness, severity) are derived, never re-typed per platform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionDetails {
    pub program: String,
    pub asset: String,
    pub endpoint: String,
    pub cwe_ids: Vec<String>,
    pub cvss_vector: String,
    pub cvss_score_tenths: u32, // 70 = 7.0; integer, no float drift
    pub summary: String,
    pub reproduction: String,
    pub impact: String,
    pub fix: String,
    pub attachments: Vec<Attachment>,
    pub credit: String,
    /// ISO date the programme policy/RoE was re-verified.
    pub policy_checked_on: String,
    pub confidentiality: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionRefusal {
    MissingProgram,
    MissingAsset,
    MissingCwe,
    BadCvssVector,
    BadCvssScore,
    MissingBodySection(&'static str),
    AttachmentUnhashed(String),
    PolicyCheckStale { checked: String, today: String },
    DuplicateFingerprint(String),
    MissingCredit,
}

#[must_use]
pub fn severity_band(score_tenths: u32) -> &'static str {
    match score_tenths {
        90..=100 => "critical",
        70..=89 => "high",
        40..=69 => "medium",
        1..=39 => "low",
        _ => "none",
    }
}

/// Bugcrowd priority mapping P1..P5.
#[must_use]
pub fn bugcrowd_priority(score_tenths: u32) -> &'static str {
    match severity_band(score_tenths) {
        "critical" => "P1",
        "high" => "P2",
        "medium" => "P3",
        "low" => "P4",
        _ => "P5",
    }
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Duplicate fingerprint: platform + program + asset + primary CWE +
/// normalised title. Same bug to a different programme is not a dup.
#[must_use]
pub fn fingerprint(platform: Platform, finding: &Finding, d: &SubmissionDetails) -> String {
    let mut h = Sha256::new();
    h.update(format!(
        "{platform:?}|{}|{}|{}|{}",
        d.program.trim().to_lowercase(),
        d.asset.trim().to_lowercase(),
        d.cwe_ids.first().map_or("", String::as_str),
        finding.title().trim().to_lowercase()
    ));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlatformPayload {
    pub platform: Platform,
    pub route: Route,
    pub fingerprint: String,
    /// Ordered form/API fields exactly as the platform names them.
    pub fields: Vec<(String, String)>,
    pub body_markdown: String,
    pub warnings: Vec<String>,
}

fn body(d: &SubmissionDetails, finding: &Finding) -> String {
    format!(
        "## Summary\n{}\n\n## Steps to reproduce\n{}\n\n## Impact\n{}\n\n\
         ## Severity\nCVSS {} ({}) — {}\nWeakness: {}\nAsset: {} {}\n\n\
         ## Suggested fix\n{}\n\n## Credit\n{}\n",
        d.summary,
        d.reproduction,
        d.impact,
        d.cvss_score_tenths as f64 / 10.0,
        severity_band(d.cvss_score_tenths),
        d.cvss_vector,
        d.cwe_ids.join(", "),
        d.asset,
        d.endpoint,
        d.fix,
        d.credit,
    )
    .replace("{title}", finding.title())
}

/// Render a promoted finding into one platform's selections + body.
/// `today` is caller-supplied (no clock read); policy must be checked
/// today — same-day re-verification is law, not diligence.
pub fn render(
    platform: Platform,
    finding: &Finding,
    d: &SubmissionDetails,
    access: ExecutorAccess,
    today: &str,
    ledger: &Ledger,
) -> Result<PlatformPayload, Vec<SubmissionRefusal>> {
    let mut r = Vec::new();
    if d.program.trim().is_empty() {
        r.push(SubmissionRefusal::MissingProgram);
    }
    if d.asset.trim().is_empty() {
        r.push(SubmissionRefusal::MissingAsset);
    }
    if d.cwe_ids.is_empty() || d.cwe_ids.iter().any(|c| !c.starts_with("CWE-")) {
        r.push(SubmissionRefusal::MissingCwe);
    }
    if !(d.cvss_vector.starts_with("CVSS:4.0/") || d.cvss_vector.starts_with("CVSS:3.1/")) {
        r.push(SubmissionRefusal::BadCvssVector);
    }
    if d.cvss_score_tenths > 100 {
        r.push(SubmissionRefusal::BadCvssScore);
    }
    for (name, text) in [
        ("summary", &d.summary),
        ("reproduction", &d.reproduction),
        ("impact", &d.impact),
        ("fix", &d.fix),
    ] {
        if text.trim().is_empty() {
            r.push(SubmissionRefusal::MissingBodySection(name));
        }
    }
    for a in &d.attachments {
        if !is_sha256(&a.sha256) {
            r.push(SubmissionRefusal::AttachmentUnhashed(a.filename.clone()));
        }
    }
    if d.policy_checked_on != today {
        r.push(SubmissionRefusal::PolicyCheckStale {
            checked: d.policy_checked_on.clone(),
            today: today.to_string(),
        });
    }
    if d.credit.trim().is_empty() {
        r.push(SubmissionRefusal::MissingCredit);
    }
    let fp = fingerprint(platform, finding, d);
    if ledger.contains(&fp) {
        r.push(SubmissionRefusal::DuplicateFingerprint(fp.clone()));
    }
    if !r.is_empty() {
        return Err(r);
    }

    let band = severity_band(d.cvss_score_tenths);
    let score = format!("{}.{}", d.cvss_score_tenths / 10, d.cvss_score_tenths % 10);
    let mut warnings = Vec::new();
    let fields: Vec<(String, String)> = match platform {
        Platform::HackerOne => vec![
            ("team_handle".into(), d.program.clone()),
            ("title".into(), finding.title().into()),
            ("asset".into(), d.asset.clone()),
            ("weakness_cwe".into(), d.cwe_ids[0].clone()),
            ("severity_rating".into(), band.into()),
            ("cvss_vector".into(), d.cvss_vector.clone()),
        ],
        Platform::Intigriti => {
            warnings.push("AI-use disclosure + personal verification required".into());
            vec![
                ("program".into(), d.program.clone()),
                ("title".into(), finding.title().into()),
                ("asset".into(), d.asset.clone()),
                ("endpoint".into(), d.endpoint.clone()),
                ("type_cwe".into(), d.cwe_ids[0].clone()),
                ("severity".into(), band.into()),
                ("cvss_score".into(), score),
            ]
        }
        Platform::Bugcrowd => vec![
            ("engagement".into(), d.program.clone()),
            ("title".into(), finding.title().into()),
            ("target".into(), d.asset.clone()),
            ("vrt_cwe".into(), d.cwe_ids[0].clone()),
            (
                "priority".into(),
                bugcrowd_priority(d.cvss_score_tenths).into(),
            ),
        ],
        Platform::YesWeHack => {
            warnings.push("KYC-verified account required; submission may cost credits".into());
            vec![
                ("program".into(), d.program.clone()),
                ("title".into(), finding.title().into()),
                ("asset".into(), d.asset.clone()),
                ("bug_type_cwe".into(), d.cwe_ids[0].clone()),
                ("cvss_vector".into(), d.cvss_vector.clone()),
                ("cvss_score".into(), score),
            ]
        }
        Platform::GitHubPrivateVuln => vec![
            ("repository".into(), d.program.clone()),
            ("title".into(), finding.title().into()),
            ("ecosystem_asset".into(), d.asset.clone()),
            ("cwe".into(), d.cwe_ids[0].clone()),
            ("severity".into(), band.into()),
            ("cvss_vector".into(), d.cvss_vector.clone()),
        ],
        Platform::EmailDisclosure => vec![
            ("to_program".into(), d.program.clone()),
            (
                "subject".into(),
                format!("Vulnerability report: {}", finding.title()),
            ),
            ("credit".into(), d.credit.clone()),
            ("confidentiality".into(), d.confidentiality.clone()),
        ],
    };
    Ok(PlatformPayload {
        platform,
        route: route_for(platform, access, d.attachments.len()),
        fingerprint: fp,
        fields,
        body_markdown: body(d, finding),
        warnings,
    })
}

// ── Browser-driver lane ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    ChromiumCdp,
    Ladybird,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserStep {
    Navigate(String),
    /// Login / 2FA / KYC: human drives, agent waits. Never automated.
    HumanTakeover(&'static str),
    FillField {
        field: String,
        value: String,
    },
    Attach {
        filename: String,
        sha256: String,
    },
    /// Screenshot + hash: demo/evidence capture, differential vs Ladybird.
    CaptureEvidence(&'static str),
    /// Final submit click: only after human approval token verified.
    SubmitApprovalGated,
}

/// Deterministic form plan from a rendered payload. Rate/RoE bound:
/// one report per plan, human-paced steps, no parallel form spam.
#[must_use]
pub fn browser_plan(
    payload: &PlatformPayload,
    d: &SubmissionDetails,
    url: &str,
) -> Vec<BrowserStep> {
    let mut steps = vec![
        BrowserStep::Navigate(url.to_string()),
        BrowserStep::HumanTakeover("login/2FA/KYC if prompted"),
    ];
    for (field, value) in &payload.fields {
        steps.push(BrowserStep::FillField {
            field: field.clone(),
            value: value.clone(),
        });
    }
    steps.push(BrowserStep::FillField {
        field: "body".into(),
        value: payload.body_markdown.clone(),
    });
    for a in &d.attachments {
        steps.push(BrowserStep::Attach {
            filename: a.filename.clone(),
            sha256: a.sha256.clone(),
        });
    }
    steps.push(BrowserStep::CaptureEvidence(
        "pre-submit form, both drivers",
    ));
    steps.push(BrowserStep::SubmitApprovalGated);
    steps.push(BrowserStep::CaptureEvidence("confirmation + submission id"));
    steps
}

// ── Ledger + calibration feedback ────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pending,
    Accepted,
    Duplicate,
    NotApplicable,
    Paid { amount_minor: u64, currency: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub fingerprint: String,
    pub finding_id: String,
    pub platform: Platform,
    pub program: String,
    pub submission_id: Option<String>,
    pub submitted_on: Option<String>,
    pub outcome: Outcome,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ledger {
    pub entries: Vec<LedgerEntry>,
}

impl Ledger {
    #[must_use]
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.entries.iter().any(|e| e.fingerprint == fingerprint)
    }

    pub fn record(&mut self, entry: LedgerEntry) {
        self.entries.push(entry);
    }

    /// Remove an entry by fingerprint. Executor-only rollback path for
    /// a definitively-not-created submission intent; ambiguous
    /// outcomes keep their entry so the fingerprint stays blocked.
    pub fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.fingerprint != fingerprint);
        self.entries.len() != before
    }

    /// Capture the platform submission id (and date) into an existing
    /// intent entry. Returns false when no such entry exists — an id
    /// with nowhere to land is a bug the caller must surface, not
    /// silently drop.
    pub fn set_submission_id(
        &mut self,
        fingerprint: &str,
        submission_id: &str,
        submitted_on: &str,
    ) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|e| e.fingerprint == fingerprint)
        {
            Some(e) => {
                e.submission_id = Some(submission_id.to_string());
                e.submitted_on = Some(submitted_on.to_string());
                true
            }
            None => false,
        }
    }

    /// Settlement feeds the Bayesian/calibration corpus: accepted/paid is
    /// a settled TP, duplicate/N-A a settled non-TP for this candidate.
    /// Returns (tp_delta, non_tp_delta); pending settles nothing.
    pub fn settle(&mut self, fingerprint: &str, outcome: Outcome) -> Option<(u32, u32)> {
        let e = self
            .entries
            .iter_mut()
            .find(|e| e.fingerprint == fingerprint)?;
        e.outcome = outcome;
        Some(match &e.outcome {
            Outcome::Accepted | Outcome::Paid { .. } => (1, 0),
            Outcome::Duplicate | Outcome::NotApplicable => (0, 1),
            Outcome::Pending => (0, 0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline_rules::{
        CandidateRecord, CrossCheck, FixRecord, Quantity, VerificationEvidence, promote,
    };

    fn finding() -> Finding {
        promote(&CandidateRecord {
            id: "A1".into(),
            title: "Cache poisoning via ambiguous key".into(),
            verification: Some(VerificationEvidence {
                fixture_executed: true,
                control_executed: true,
                control_clean: true,
                attack_sha256: "a".repeat(64),
                observed_sha256: "a".repeat(64),
                control_sha256: "b".repeat(64),
                reproduced_runs: 2,
                cleanup_recorded: true,
            }),
            cross_check: Some(CrossCheck {
                primary_method: "e2e fixture".into(),
                second_method: "static reading".into(),
                second_method_agrees: true,
                attack_ids: vec!["T1491.001".into()],
                cwe_ids: vec!["CWE-345".into()],
                capec_ids: vec!["CAPEC-141".into()],
                d3fend_ids: vec!["D3-ACH".into()],
                atlas: "N/A: no ML surface".into(),
                defence: "length-prefix fields".into(),
                quantities: vec![Quantity {
                    name: "cvss".into(),
                    calibration_state: "argued".into(),
                    interval: "6.3-7.0".into(),
                    provenance: "precondition".into(),
                }],
                scope_authorised: true,
                roe_compliant: true,
                confidentiality_recorded: true,
            }),
            fix: Some(FixRecord {
                proposal: "length-prefix".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        })
        .expect("promotes")
    }

    fn details() -> SubmissionDetails {
        SubmissionDetails {
            program: "vercel".into(),
            asset: "Next.js".into(),
            endpoint: "/_next/image".into(),
            cwe_ids: vec!["CWE-345".into()],
            cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N".into(),
            cvss_score_tenths: 70,
            summary: "s".into(),
            reproduction: "r".into(),
            impact: "i".into(),
            fix: "f".into(),
            attachments: vec![Attachment {
                filename: "evidence.zip".into(),
                sha256: "c".repeat(64),
            }],
            credit: "Rayan Aliane (RAliane-REBORN)".into(),
            policy_checked_on: "2026-12-19".into(),
            confidentiality: "2 years".into(),
        }
    }

    #[test]
    fn hackerone_with_attachments_routes_api_then_browser() {
        let p = render(
            Platform::HackerOne,
            &finding(),
            &details(),
            ExecutorAccess {
                api_token_confirmed: true,
                browser_session: true,
            },
            "2026-12-19",
            &Ledger::default(),
        )
        .expect("renders");
        assert_eq!(p.route, Route::ApiThenBrowserAttach);
        assert!(
            p.fields
                .iter()
                .any(|(k, v)| k == "severity_rating" && v == "high")
        );
    }

    #[test]
    fn bugcrowd_is_browser_lane_with_priority() {
        let p = render(
            Platform::Bugcrowd,
            &finding(),
            &details(),
            ExecutorAccess {
                api_token_confirmed: true,
                browser_session: true,
            },
            "2026-12-19",
            &Ledger::default(),
        )
        .expect("renders");
        assert_eq!(p.route, Route::Browser);
        assert!(p.fields.iter().any(|(k, v)| k == "priority" && v == "P2"));
    }

    #[test]
    fn stale_policy_and_duplicate_refused() {
        let mut d = details();
        d.policy_checked_on = "2026-12-18".into();
        let err = render(
            Platform::HackerOne,
            &finding(),
            &d,
            ExecutorAccess::default(),
            "2026-12-19",
            &Ledger::default(),
        )
        .unwrap_err();
        assert!(matches!(err[0], SubmissionRefusal::PolicyCheckStale { .. }));

        let d = details();
        let fp = fingerprint(Platform::HackerOne, &finding(), &d);
        let mut ledger = Ledger::default();
        ledger.record(LedgerEntry {
            fingerprint: fp,
            finding_id: "A1".into(),
            platform: Platform::HackerOne,
            program: "vercel".into(),
            submission_id: Some("123".into()),
            submitted_on: Some("2026-12-19".into()),
            outcome: Outcome::Pending,
        });
        let err = render(
            Platform::HackerOne,
            &finding(),
            &d,
            ExecutorAccess::default(),
            "2026-12-19",
            &ledger,
        )
        .unwrap_err();
        assert!(matches!(err[0], SubmissionRefusal::DuplicateFingerprint(_)));
    }

    #[test]
    fn browser_plan_gates_submit_and_takeover() {
        let d = details();
        let p = render(
            Platform::Intigriti,
            &finding(),
            &d,
            ExecutorAccess::default(),
            "2026-12-19",
            &Ledger::default(),
        )
        .expect("renders");
        let plan = browser_plan(&p, &d, "https://app.intigriti.com/submit");
        assert!(matches!(plan[1], BrowserStep::HumanTakeover(_)));
        assert!(plan.contains(&BrowserStep::SubmitApprovalGated));
        assert!(plan.iter().any(|s| matches!(s, BrowserStep::Attach { .. })));
    }

    #[test]
    fn settlement_feeds_calibration() {
        let mut ledger = Ledger::default();
        ledger.record(LedgerEntry {
            fingerprint: "fp".into(),
            finding_id: "A1".into(),
            platform: Platform::HackerOne,
            program: "vercel".into(),
            submission_id: Some("1".into()),
            submitted_on: None,
            outcome: Outcome::Pending,
        });
        assert_eq!(ledger.settle("fp", Outcome::Duplicate), Some((0, 1)));
    }
}
