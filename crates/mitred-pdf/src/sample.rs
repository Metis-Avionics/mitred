//! The sample report input: the directus-rs case study.
//!
//! Facts are taken from `CASE-STUDY-directus-rs.md` (source-level
//! inspection of the clone at `d10dccd`, 2026-12-18) and are stated
//! with the case study's own caveats: numbers recorded in the repo
//! are claims recorded in the repo, the privilege-escalation item is
//! a candidate (potentially caught, not verified), and every money
//! figure is illustrative and UNCALIBRATED. The client is the
//! author's own product — no third-party client is implied.
//!
//! Section 5 is a worked example (Leo, 2026-12-18): a payment
//! processor shows a payment as not received, the policy engine
//! has failed half-open, and the bank confirms the transaction
//! never went through — what if it is not dealt with for a month?
//! It is illustrative by construction (finding F-05, CANDIDATE,
//! no posterior assigned to a hypothetical), every figure is
//! UNCALIBRATED, and the Almgren-Chriss timeline numbers are plain
//! input data computed for this sample from the stated inputs:
//! the mitred-board crate had no library API yet when checked
//! (2026-12-18), so no board-crate output is claimed. When
//! mitred-board is integrated, its output maps into the same
//! `TimelineSummary` shape at the call site.

use crate::schema::*;
use std::collections::BTreeMap;

fn uncalibrated(reason: &str) -> CalibrationState {
    CalibrationState::Uncalibrated {
        reason: reason.to_string(),
    }
}

fn figure(amount: f64, basis: &str) -> ExposureFigure {
    ExposureFigure {
        amount,
        currency: Currency::EUR,
        basis: basis.to_string(),
        calibration: uncalibrated(
            "per-quantity: severity component evidence-backed by case-study \
             inspection; money component assumption-driven, argued inputs \
             stated in assumptions",
        ),
        interval: Some((amount * 0.25, amount * 4.0)),
        provenance: Some(
            "sample case-study inputs, CASE-STUDY-directus-rs.md; \
             structured estimate, no settled loss outcomes"
                .to_string(),
        ),
        assumptions: vec![
            "deployment size and downtime cost argued, not measured".to_string(),
            "attempt frequency argued, no base rate".to_string(),
        ],
    }
}

/// The sample `ReportInput`, also used as the test fixture.
pub fn sample_input() -> ReportInput {
    let mut versions = BTreeMap::new();
    versions.insert(
        "directus-rs clone".to_string(),
        "d10dccd (source inspection)".to_string(),
    );
    versions.insert(
        "mitred".to_string(),
        "finish/tempo-2026-12-18 (unmerged)".to_string(),
    );
    versions.insert(
        "dictionary".to_string(),
        crate::DICTIONARY_VERSION.to_string(),
    );

    ReportInput {
        schema_version: SCHEMA_VERSION.to_string(),
        sample: true,
        reporter: None,
        security_lead: None,
        client: Client {
            name: "directus-rs (case study)".to_string(),
            descriptor:
                "the author's own Rust port of Directus, migrated from Node by strangler fig; \
                 no third-party client is implied"
                    .to_string(),
        },
        engagement: Engagement {
            title: "Security report — directus-rs migration case study".to_string(),
            date: "2026-12-18".to_string(),
            reference: "METIS-SAMPLE-2026-12-18".to_string(),
            scope:
                "Source-level case study of the directus-rs clone and its mitred-watch \
                 readout loop; schema-apply authorisation surface; GRC findings register. \
                 No live system was attacked and no build was run for the case study. \
                 Section 5 is an illustrative worked example (payment half-open \
                 failure), not part of the case-study scope."
                    .to_string(),
            issuer: "Mētis Avionics".to_string(),
        },
        provenance: Provenance {
            generated_at: "2026-12-18".to_string(),
            tool: "mitred-pdf 0.1.0 (mitred finishing programme)".to_string(),
            versions,
            sources: vec![
                "CASE-STUDY-directus-rs.md — source-level inspection of directus-rs at d10dccd (2026-12-18)".to_string(),
                "directus-rs GRC findings register: 10 rows, 7 fixed, 3 residuals (findings-apply-path.json, CONTRACT-apply-path.toml)".to_string(),
                "directus-rs mitred-watch workflow and committed readouts (reports/latest.md, reports/interchange.json; 6 bot readouts)".to_string(),
                "mitred docs: verification-layer.md, bayesian-financial-gnn-hybrid.md, report-template.md".to_string(),
                "Worked example (section 5): scenario as posed by Leo, 2026-12-18; illustrative assumptions stated in the section; Almgren-Chriss timeline computed for this sample from those inputs (mitred-board had no library API when checked, 2026-12-18; no board-crate output is claimed)".to_string(),
            ],
        },
        executive_summary: vec![
            "This [[sample]] report examines directus-rs, a Rust reimplementation of the \
             Directus headless CMS being migrated from its Node original by the \
             [[strangler-fig]]:  the old system stays running as the [[oracle]], and \
             each replaced piece must answer identically before it takes over. The \
             [[attack-surface]] is re-examined on every change by [[mitred-watch]], whose \
             dated [[readout]]s are committed back to the repository."
                .to_string(),
            "Headline: the migration's safety machinery is real and unusually honest, and \
             its most important security item is a [[candidate]] that must not be oversold. \
             A [[privilege-escalation]] flaw in the schema-apply create gate — a read-only \
             user writing themselves a create permission — was recorded, fixed in code, \
             and fenced by a [[regression-gate]]. What has not happened is the live \
             differential check that would promote it from candidate to [[verified]]: the \
             vulnerable version was never captured side-by-side against the oracle. This \
             report therefore labels it CANDIDATE — UNVERIFIED, with a [[posterior]] of \
             0.72 on current evidence."
                .to_string(),
            "The [[grc-register]] behind this report holds 10 control [[finding]]s: 7 fixed, \
             3 [[residual]]s documented rather than hidden. [[golden-parity]] between the \
             new system and the oracle is met on the 56-case [[fixture]] matrix, and the \
             watch loop's interchange record is byte-identical to its committed golden. \
             That proves the fixture, the capture and the code agree — a scoped claim, \
             stated as such. Money figures in section 4 are illustrative and \
             [[uncalibrated]]: they show how [[quantified-risk]] ranking works, not what \
             this system would lose."
                .to_string(),
            "Section 5 answers a board question as a [[worked-example]]: a \
             [[payment-processor]] shows a payment as not received, the \
             [[policy-engine]] is in [[half-open-failure]], and the bank \
             confirms the transaction never went through — what are the \
             [[consequences-of-inaction]] if it is not dealt with for a month? \
             The example is illustrative, not a client finding (finding F-05, \
             [[candidate]]): on stated [[uncalibrated]] assumptions the \
             [[execute-by-date]] is 2026-12-28 and a 30-day delay carries a \
             [[cost-of-delay]] of EUR 29,646 [UNCALIBRATED], before the \
             [[reconciliation]], [[replay]] and regulatory consequences that the \
             money model does not price."
                .to_string(),
        ],
        board: Some(BoardLayer {
            verdict: "Approve funding for verification and closure by the dates below, or accept the risks on the record. One serious access-control [[candidate]] that is not yet                       [[verified]], a compliance register mostly closed (10 rows,                       7 fixed, 3 remaining), and behaviour matching the original                       product on a 56-case [[fixture]]. The worked example in                       section 5 — a payment system that failed [[half-open-failure]],                       telling the customer one thing while the bank said another —                       shows how a deadline is set and a delay priced; that price                       is illustrative only. The decision is to fund verification                       and closure, not to act as if the candidate were proven."
                .to_string(),
            actions: vec![
                BoardAction {
                    title: "Fix the payment half-open failure mode by the stated deadline"
                        .to_string(),
                    decision: "Ensure that when a payment's status is uncertain the                                system [[fail-closed]] — stops and says so — rather                                than proceeding as if payment had been received."
                        .to_string(),
                    owner: "Engineering lead".to_string(),
                    execute_by: "2026-12-28".to_string(),
                    execute_by_basis: "the [[execute-by-date]] derived in the                                        section 5 worked example"
                        .to_string(),
                    expected_loss: None,
                    ranking_basis: "a payment-integrity failure mode causes direct                                     financial and trust harm; it outranks                                     unverified items"
                        .to_string(),
                    finding_ids: vec!["F-05".to_string()],
                },
                BoardAction {
                    title: "Verify or refute the privilege-escalation candidate                             before quoting it"
                        .to_string(),
                    decision: "Commission the capture and cross-check needed to                                settle the [[candidate]] — CANDIDATE — UNVERIFIED, assessed likelihood 0.72, an estimate and not proof — and until then quote it only                                with that label attached."
                        .to_string(),
                    owner: "Security lead".to_string(),
                    execute_by: "2027-01-15".to_string(),
                    execute_by_basis: "verification needs a controlled test                                        capture; two to three weeks allows it                                        without rushing the evidence"
                        .to_string(),
                    expected_loss: None,
                    ranking_basis: "potentially serious [[authorisation]] impact                                     if true, but unverified; 0.72 is a model                                     estimate, not proof"
                        .to_string(),
                    finding_ids: vec!["F-01".to_string()],
                },
                BoardAction {
                    title: "Close the three remaining register items, or accept                             them on the record"
                        .to_string(),
                    decision: "Schedule fixes for the 3 remaining [[grc-register]]                                rows (10 rows / 7 fixed / 3 [[residual]]s), or                                record dated risk acceptance for each."
                        .to_string(),
                    owner: "Engineering lead (risk acceptance: director/owner)"
                        .to_string(),
                    execute_by: "2027-01-22".to_string(),
                    execute_by_basis: "fits the next development cycle after the                                        payment and verification work"
                        .to_string(),
                    expected_loss: None,
                    ranking_basis: "known, bounded [[residual]] items, below the                                     payment failure mode and the unsettled candidate"
                        .to_string(),
                    finding_ids: vec!["F-02".to_string()],
                },
                BoardAction {
                    title: "Keep the 56-case parity fixture as a release gate"
                        .to_string(),
                    decision: "Require the [[golden-parity]] [[fixture]] — 56 cases                                checked against the [[oracle]] — to pass before                                any release, via the [[regression-gate]]."
                        .to_string(),
                    owner: "QA / release lead".to_string(),
                    execute_by: "2026-12-30".to_string(),
                    execute_by_basis: "the fixture already exists and passes;                                        formalising the gate is a process decision"
                        .to_string(),
                    expected_loss: None,
                    ranking_basis: "cheap insurance against regressions                                     reintroducing fixed flaws"
                        .to_string(),
                    finding_ids: vec!["F-03".to_string()],
                },
                BoardAction {
                    title: "Calibrate before using any money figure for a real                             decision"
                        .to_string(),
                    decision: "Treat the worked-example delay cost — EUR 29,646                                for 30 days, [[uncalibrated]] / ILLUSTRATIVE — as                                method demonstration only, and commission the                                company-size, reachability and loss-history inputs                                a defensible [[expected-loss]] figure needs."
                        .to_string(),
                    owner: "Director/owner, with finance input".to_string(),
                    execute_by: "2027-01-22".to_string(),
                    execute_by_basis: "aligned with the register closure so the                                        next board update can present calibrated                                        figures or state plainly they are unavailable"
                        .to_string(),
                    expected_loss: None,
                    ranking_basis: "prevents an illustrative number hardening into                                     a budget line; it does not itself reduce risk"
                        .to_string(),
                    finding_ids: vec!["F-05".to_string()],
                },
            ],
            delay: BoardDelay {
                per_week: None,
                per_month: Some(figure(
                    29_646.0,
                    "worked-example 30-day cost of delay, section 5",
                )),
                statement: "In the worked example a 30-day delay is priced at                             EUR 29,646 [[uncalibrated]] / ILLUSTRATIVE — the                             [[cost-of-delay]] method demonstrated, not a measured                             loss. In substance, delay keeps the payment failure                             mode live, the candidate quotable-but-unsettled, and                             the residual items ageing from scheduled to overlooked."
                    .to_string(),
            },
            consequences_of_inaction: vec![
                "A further [[half-open-failure]] could tell customers a payment                  was received when the bank confirms it never went through:                  refunds, [[reconciliation]] work and loss of trust."
                    .to_string(),
                "The [[candidate]] could be quoted externally as a confirmed                  [[privilege-escalation]], or dismissed as disproven, when it                  is neither: CANDIDATE — UNVERIFIED."
                    .to_string(),
                "The 3 [[residual]] register items remain open without an owner                  or a date, which is how known risks become incidents."
                    .to_string(),
                "Without the parity gate, a future change could silently break                  behaviour that currently matches on all 56 [[fixture]] cases."
                    .to_string(),
                "The illustrative EUR 29,646 figure could be reused as if it                  were a real [[exposure]] number in budgets or client                  conversations."
                    .to_string(),
            ],
            already_fixed: vec![
                "[[grc-register]]: 7 of 10 rows fixed.".to_string(),
                "[[golden-parity]] established on the 56-case [[fixture]] —                  evidence about those 56 cases, not a guarantee about all                  behaviour."
                    .to_string(),
            ],
            still_open: vec![
                "CANDIDATE — UNVERIFIED: the [[privilege-escalation]]                  [[candidate]], assessed likelihood 0.72. Not verified; not refuted."
                    .to_string(),
                "RESIDUAL: 3 of 10 [[grc-register]] rows remain open.".to_string(),
                "UNCALIBRATED / ILLUSTRATIVE: EUR 29,646 for a 30-day delay                  in the worked example. Method demonstration only."
                    .to_string(),
                "SCOPE LIMIT: parity is proven on a 56-case [[fixture]], not                  exhaustively."
                    .to_string(),
            ],
        }),
        methodology: vec![
            Section {
                heading: "Enumerate, assess, test, report".to_string(),
                paragraphs: vec![
                    "mitred works in four stages, each feeding the next. First it \
                     enumerates: the codebase, its routes, its data and its \
                     [[authorisation]] rules are mapped. Then it assesses: the map is \
                     read as a threat picture — what can reach what, and where a single \
                     missing check would matter most. Then it tests: targeted probes and \
                     control batteries check the promises the system makes, each \
                     [[control-objective]] with a named test. Finally it reports: this \
                     document, where every claim carries its status, its \
                     [[evidence-reference]]s and its [[provenance]]."
                        .to_string(),
                ],
                bullets: vec![
                    "Enumerate — routes, collections, permissions and data flows become a [[knowledge-ontology]].".to_string(),
                    "Assess — attack paths are traced across trust boundaries and mapped to the five frameworks.".to_string(),
                    "Test — probes run against the [[oracle]] and the replacement; divergence is a [[finding]] until explained.".to_string(),
                    "Report — status, [[posterior]], [[exposure]] and [[calibration]] travel with every claim.".to_string(),
                ],
            },
            Section {
                heading: "The knowledge ontology and the live graph".to_string(),
                paragraphs: vec![
                    "Everything mitred learns is held as connected facts in a \
                     [[knowledge-ontology]]: components, permissions, findings and \
                     framework mappings as one queryable map instead of scattered prose. \
                     Each source writes into its own [[named-graph]], so every fact \
                     remembers who asserted it. As code changes and new \
                     [[known-vulnerability]] disclosures arrive, the [[live-graph]] \
                     updates, and the [[mitred-watch]] [[readout]] records the dated \
                     state of the [[attack-surface]] on every commit — six bot readouts \
                     are committed in the case-study history."
                        .to_string(),
                    "A [[gnn]] may propose where to look first by learning patterns over \
                     that map. It proposes; it never verifies. Candidates it surfaces \
                     enter the same evidence process as any other, labelled with their \
                     origin."
                        .to_string(),
                ],
                bullets: vec![],
            },
            Section {
                heading: "Oracle checking during a strangler-fig migration".to_string(),
                paragraphs: vec![
                    "In this engagement the Node Directus original is the [[oracle]] and \
                     the Rust port is the test case. Recorded oracle answers ('goldens') \
                     are replayed against the port; [[golden-parity]] on the 56-case \
                     [[fixture]] matrix is the graduation criterion the watch loop \
                     enforces on every run. Where behaviour diverges, the divergence is \
                     recorded as a [[candidate]] and settled — or left [[inconclusive]] \
                     — by a differential check, never by assertion."
                        .to_string(),
                ],
                bullets: vec![],
            },
            Section {
                heading: "How sure are we: the Bayesian eval loop".to_string(),
                paragraphs: vec![
                    "Each candidate carries a [[prior]] probability, updated by evidence \
                     in the [[bayesian-eval-loop]] to a [[posterior]]. Verification \
                     outcomes feed that loop: a verified check moves the probability \
                     strongly, a refutation moves it down, and an [[inconclusive]] \
                     result moves it not at all. The loop's own [[calibration]] — whether \
                     its probabilities match real outcomes over time — is scored, not \
                     assumed; until that history exists, posteriors in this sample are \
                     labelled illustrative."
                        .to_string(),
                ],
                bullets: vec![],
            },
            Section {
                heading: "Known-vulnerability intelligence".to_string(),
                paragraphs: vec![
                    "Candidates are cross-checked against public [[known-vulnerability]] \
                     records (CVE entries, CISA's known-exploited list, exploit \
                     databases). A match raises the [[prior]] and sharpens the probe; no \
                     match is recorded as evidence, because absence of a known match is \
                     not absence of risk. In this sample, no CVE or KEV record matches \
                     the candidate below — it is a flaw class in new code, not a \
                     catalogued product vulnerability."
                        .to_string(),
                ],
                bullets: vec![],
            },
        ],
        findings: vec![
            Finding {
                id: "F-01".to_string(),
                title: "Privilege-escalation candidate in the schema-apply create gate".to_string(),
                status: FindingStatus::Candidate,
                severity: Severity::High,
                plain_summary:
                    "A user with read-only access could, in the recorded version, create a \
                     new permission row granting themselves create access — a textbook \
                     [[privilege-escalation]]: the gate checked the wrong action. The code \
                     was fixed and a [[regression-gate]] now tests every non-entitled user \
                     against every schema-apply create route. What keeps this a \
                     [[candidate]] rather than [[verified]] is the missing capture: the \
                     vulnerable port's answer was recorded in prose, never captured \
                     side-by-side against the [[oracle]], so the differential proof has \
                     not been run."
                        .to_string(),
                detail:
                    "POST /permissions as the read-only persona: oracle answers 403 \
                     collection-forbidden (capture rows 59-87); pre-fix port answered 200 \
                     with the inserted row, because the create gate ran the read action. \
                     Fixed in a4568d3: the non-admin create gate now rides the fork's \
                     create class (no create row = 403; fields allow-list = 403; \
                     create-only row = 204; create+read = 200). CO-G is the systematic \
                     gate: every non-entitled persona x every schema-apply create route \
                     must answer 4xx FORBIDDEN, never 200. Second instance of the class: \
                     the identical read-action gate on item creates was fixed earlier \
                     (4094aee). Verification gap: no status/body/digest capture of the \
                     vulnerable port exists to replay, and persona seeding drifted \
                     between capture waves."
                        .to_string(),
                framework_ids: FrameworkIds {
                    attack: vec!["T1068".to_string()],
                    d3fend: vec![],
                    atlas: vec![],
                    capec: vec!["CAPEC-1".to_string()],
                    atlas_not_applicable_reason: None,
                    cwe: vec!["CWE-862".to_string()],
                },
                posterior: Some(0.72),
                posterior_basis: Some(
                    "illustrative posterior for this sample; the eval loop has no scored \
                     outcome history yet, so the probability itself is UNCALIBRATED"
                        .to_string(),
                ),
                exposure: Some(figure(
                    120_000.0,
                    "illustrative mean loss if a read-only account escalates to write \
                     access over a production collection set (medium company-size band)",
                )),
                vulnerability_reference:
                    "none recorded — no CVE/KEV match; this is a flaw class in new code, \
                     and the no-match is recorded as evidence, not as safety"
                        .to_string(),
                evidence_refs: vec![
                    "CASE-STUDY-directus-rs.md section 4 (register row grc2-create-gate-read-action-403-parity)".to_string(),
                    "grc2_apply_path.rs CO-E/CO-G battery; apply-path-captures.json rows 59-87".to_string(),
                    "fix commit a4568d3 (crates/api/src/permissions.rs); precedent fix 4094aee".to_string(),
                ],
                verification_reference: None,
                glossary_terms: vec![
                    "privilege-escalation".into(),
                    "candidate".into(),
                    "authorisation".into(),
                    "regression-gate".into(),
                    "oracle".into(),
                ],
                defence: None,
                recommendation:
                    "Run the live differential check: seed oracle and port identically, \
                     replay the read-only POST /permissions probe against both, capture \
                     status/body/digest, and let the verdict promote, refute or leave \
                     this candidate [[inconclusive]]. Until then, keep the CANDIDATE \
                     label and the CO-G gate."
                        .to_string(),
            },
            Finding {
                id: "F-02".to_string(),
                title: "GRC register: 7 fixed, 3 residuals carried open".to_string(),
                status: FindingStatus::Inconclusive,
                severity: Severity::Medium,
                plain_summary:
                    "The [[grc-register]] lists 10 control findings from the schema-apply \
                     battery: 7 fixed with named regression tests, 3 [[residual]]s still \
                     open — a licence entitlement gate that exists only upstream, \
                     unported payload preset/validation rules, and error-message text \
                     differences. None is hidden; each is a documented gap with a known \
                     shape. The item is [[inconclusive]] as a whole because the register \
                     and its contract file are kept in sync by convention, and whether \
                     that sync is machine-checked could not be confirmed from source."
                        .to_string(),
                detail:
                    "Register: findings-apply-path.json (mitred.findings/v1), 10 rows; \
                     fixed/residual split mirrored in CONTRACT-apply-path.toml [findings]. \
                     Battery: grc2_apply_path.rs, 10 control objectives CO-A to CO-J plus \
                     a contract machine-check, five adversarial personas plus admin, \
                     hermetic sqlite. Residuals: licence entitlement gate (fork bytes \
                     pinned), processPayload presets/validation filter rules (presence \
                     slice landed), serde-vs-V8 positioned parse-error text."
                        .to_string(),
                framework_ids: FrameworkIds::default(),
                posterior: None,
                posterior_basis: None,
                exposure: None,
                vulnerability_reference: "none recorded".to_string(),
                evidence_refs: vec![
                    "CASE-STUDY-directus-rs.md section 4 (10 rows, 7 fixed, 3 residuals, verified by parsing the register)".to_string(),
                    "crates/api/tests/goldens/grc/findings-apply-path.json; CONTRACT-apply-path.toml:159-163".to_string(),
                ],
                verification_reference: None,
                glossary_terms: vec!["grc-register".into(), "residual".into(), "control-objective".into()],
                defence: None,
                recommendation:
                    "Machine-check the register/contract sync (one test asserting every \
                     register row is listed fixed or residual), and schedule the three \
                     residuals explicitly rather than letting them age in place."
                        .to_string(),
            },
            Finding {
                id: "F-03".to_string(),
                title: "Golden-parity graduation met — on the fixture, stated as such".to_string(),
                status: FindingStatus::Verified,
                severity: Severity::Informational,
                plain_summary:
                    "The watch loop's graduation criterion is met: the interchange record \
                     emitted from the live seeded registry is byte-identical to the \
                     committed [[golden-parity]] golden (21 nodes, 19 edges), across six \
                     committed [[readout]]s. This is [[verified]] in the narrow sense the \
                     report insists on: the [[fixture]], the emitter and the golden \
                     agree. The scanned surface is a four-collection blog fixture, not a \
                     production schema, and the latest readout records 11 findings with \
                     0 tested-by edges kept — coverage of a toy target, claimed as no \
                     more than that."
                        .to_string(),
                detail:
                    "Criterion: diff of emitted interchange against \
                     crates/schema/tests/goldens/interchange/fixture-schema.v1.json in \
                     mitred-watch.yml, hard failure on drift. Evidence in clone: \
                     reports/interchange.json byte-identical to the golden (verified by \
                     direct diff for the case study); 6 mitred-watch bot commits, \
                     interchange never drifted. reports/latest.md at HEAD: 11 findings, \
                     0 tested-by edges kept / 2 dropped, every mapped technique \
                     'mitigated, no TESTED_BY evidence'."
                        .to_string(),
                framework_ids: FrameworkIds::default(),
                posterior: Some(0.97),
                posterior_basis: Some(
                    "direct byte comparison in the case study; the residual 0.03 covers \
                     clone-vs-remote drift, which source inspection cannot settle"
                        .to_string(),
                ),
                exposure: None,
                vulnerability_reference: "none recorded".to_string(),
                evidence_refs: vec![
                    "CASE-STUDY-directus-rs.md section 3 (golden-parity graduation, direct diff)".to_string(),
                    "reports/interchange.json vs fixture-schema.v1.json (21 nodes, 19 edges)".to_string(),
                ],
                verification_reference: Some(
                    "byte-identical diff of reports/interchange.json against the committed \
                     fixture golden, performed for the case study"
                        .to_string(),
                ),
                glossary_terms: vec!["golden-parity".into(), "fixture".into(), "readout".into()],
                defence: None,
                recommendation:
                    "Keep the graduation gate; widen the fixture toward production-shaped \
                     schemas so parity evidence covers the surface clients actually run, \
                     and record tested-by edges so 'mitigated' is backed by a test that ran."
                        .to_string(),
            },
            Finding {
                id: "F-04".to_string(),
                title: "Extension-host capability seam: default-deny on main, fuller seam unmerged".to_string(),
                status: FindingStatus::Candidate,
                severity: Severity::Medium,
                plain_summary:
                    "Extensions run behind a [[capability-seam]] that is [[fail-closed]]: \
                     no network, file or environment access unless explicitly granted, \
                     with the refusal message matching the original system. On the main \
                     line that seam guards only three operations; the fuller capability \
                     set, sandboxed loader and bridge engine exist on unmerged branches. \
                     The candidate risk is the gap between the seam as designed and the \
                     seam as shipped — recorded here so the stronger branch work is not \
                     mistaken for main-line protection."
                        .to_string(),
                detail:
                    "Main (W1): vendor-only import policy, SandboxScope default-DENY \
                     (request: None, log/sleep: false), URL-glob + method allow-list, \
                     resource caps at fork values (100 MB / 1000 ms), scope re-asserted \
                     at the Rust boundary. Stubbed on main: platform AI/evidence ops \
                     valve to NotImplemented; nothing in the api binary mounts ext-host. \
                     Branches W2/W3/W4 (capability set, loader isolation, bridge engine) \
                     are each ~46 commits behind main."
                        .to_string(),
                framework_ids: FrameworkIds {
                    attack: vec![],
                    d3fend: vec![],
                    atlas: vec![],
                    capec: vec![],
                    atlas_not_applicable_reason: None,
                    cwe: vec!["CWE-862".to_string()],
                },
                posterior: Some(0.35),
                posterior_basis: Some(
                    "illustrative posterior for this sample; UNCALIBRATED, no scored \
                     outcome history"
                        .to_string(),
                ),
                exposure: None,
                vulnerability_reference: "none recorded".to_string(),
                evidence_refs: vec![
                    "CASE-STUDY-directus-rs.md section 5 (ext-host W1 on main; W2-W4 on branches)".to_string(),
                    "crates/ext-host/src/scope.rs default-DENY; CONTRACT.toml invariants".to_string(),
                ],
                verification_reference: None,
                glossary_terms: vec!["capability-seam".into(), "fail-closed".into()],
                defence: None,
                recommendation:
                    "Rebase and merge the W2-W4 seam work, or explicitly scope the \
                     shipped claim to the W1 surface in client-facing material. Do not \
                     describe branch protection as product protection."
                        .to_string(),
            },
            Finding {
                id: "F-05".to_string(),
                title: "Worked example: payment policy engine failed half-open (illustrative)".to_string(),
                status: FindingStatus::Candidate,
                severity: Severity::High,
                plain_summary:
                    "ILLUSTRATIVE [[worked-example]], not a client finding. A \
                     [[payment-processor]] shows a payment as not received, the \
                     [[policy-engine]] that should have judged it has failed \
                     [[half-open-failure]] — degraded enforcement, inconsistent \
                     state — and the bank confirms the transaction never went \
                     through. Three records, three stories, and no record that can \
                     be trusted to say what happened. Section 7 works the board \
                     question through: what if this is not dealt with for a month? \
                     It stays a [[candidate]] because a hypothetical cannot be \
                     [[verified]]; no [[posterior]] is assigned to a scenario \
                     invented to show the analysis."
                        .to_string(),
                detail:
                    "Scenario as posed (Leo, 2026-12-18): processor record 'payment \
                     not received'; policy engine half-open (neither fail-closed \
                     refusal nor clean allow; some checks enforced, some skipped, \
                     no reliable log of which); bank record 'transaction never \
                     arrived'. Weakness class CWE-636 (not failing securely): the \
                     failure path of a security decision must resolve to deny. \
                     No ATT&CK, D3FEND, ATLAS or CAPEC entry is claimed for a \
                     hypothetical — 'none recorded' is the honest mapping. \
                     Quantification, execution timeline and cost of delay: \
                     section 5, all figures UNCALIBRATED."
                        .to_string(),
                framework_ids: FrameworkIds {
                    attack: vec![],
                    d3fend: vec![],
                    atlas: vec![],
                    capec: vec![],
                    atlas_not_applicable_reason: None,
                    cwe: vec!["CWE-636".to_string()],
                },
                posterior: None,
                posterior_basis: None,
                exposure: Some(figure(
                    180_000.0,
                    "illustrative mean loss if a month of half-open inconsistency \
                     crystallises (build-up in section 5)",
                )),
                vulnerability_reference:
                    "none recorded — illustrative scenario, not a catalogued product \
                     vulnerability; weakness class CWE-636"
                        .to_string(),
                evidence_refs: vec![
                    "scenario as posed by Leo, 2026-12-18 (worked example; no real system, no client)".to_string(),
                    "section 5 of this report: stated assumptions, exposure build-up, Almgren-Chriss timeline and cost-of-delay derivation".to_string(),
                ],
                verification_reference: None,
                glossary_terms: vec![
                    "worked-example".into(),
                    "half-open-failure".into(),
                    "policy-engine".into(),
                    "payment-processor".into(),
                    "reconciliation".into(),
                    "replay".into(),
                    "double-processing".into(),
                    "fail-closed".into(),
                ],
                defence: None,
                recommendation:
                    "In a real system: make the [[policy-engine]] [[fail-closed]] \
                     (a check that cannot complete refuses, and the refusal is \
                     logged), add [[idempotency]] keys so [[replay]] cannot become \
                     [[double-processing]], and reconcile processor, bank and \
                     ledger records daily until the inconsistency is explained. \
                     Start by the [[execute-by-date]] in section 5."
                        .to_string(),
            },
        ],
        exposure: Some(ExposureSection {
            paragraphs: vec![
                "[[quantified-risk]] puts probability and money on one scale so this \
                 candidate can be weighed against other uses of the same budget. The \
                 arithmetic is deliberately simple and shown in full: [[expected-loss]] \
                 is the [[posterior]] multiplied by the [[exposure]] mean. Every figure \
                 in this section is illustrative and [[uncalibrated]] — the shape of the \
                 analysis a client engagement would calibrate against their records, \
                 downtime costs and liability, not a measurement of this system."
                    .to_string(),
            ],
            headline: figure(
                86_400.0,
                "expected loss for finding F-01 at the medium company-size band",
            ),
            derivation:
                "Derivation: posterior 0.72 (illustrative, UNCALIBRATED) x exposure mean \
                 EUR 120,000 (illustrative, medium band) = EUR 86,400 expected loss. \
                 Ranking use only: it says F-01 outranks F-04 for the next verification \
                 hour; it does not say EUR 86,400 will be lost."
                    .to_string(),
            size_bands: vec![
                SizeBandRow { band: "Micro".into(), headcount: "1-9".into(), multiplier: 0.25, figure: figure(21_600.0, "illustrative, micro band") },
                SizeBandRow { band: "Small".into(), headcount: "10-49".into(), multiplier: 0.5, figure: figure(43_200.0, "illustrative, small band") },
                SizeBandRow { band: "Medium".into(), headcount: "50-249".into(), multiplier: 1.0, figure: figure(86_400.0, "illustrative, medium band (reference)") },
                SizeBandRow { band: "Large".into(), headcount: "250-999".into(), multiplier: 2.5, figure: figure(216_000.0, "illustrative, large band") },
                SizeBandRow { band: "Enterprise".into(), headcount: "1,000+".into(), multiplier: 6.0, figure: figure(518_400.0, "illustrative, enterprise band") },
            ],
        }),
        verification: vec![
            "A [[candidate]] recording is not a [[verified]] finding. That sentence is the \
             load-bearing wall of this report format. F-01 is recorded, fixed in code and \
             gated by CO-G, and it still carries the CANDIDATE — UNVERIFIED label, because \
             the one check that would settle it — the same probe, the same seeding, run \
             live against [[oracle]] and port with both answers captured — has not been \
             run. A register entry claiming 'fixed with evidence' and a verification \
             verdict are different objects; this report prints both facts and lets neither \
             erase the other."
                .to_string(),
            "Verification outcomes feed the [[bayesian-eval-loop]] as evidence: verified \
             moves the [[posterior]] up, refuted moves it down, [[inconclusive]] moves it \
             not at all. The [[calibration]] of those moves is itself scored over time; \
             until a scored history exists, the sample's posteriors and every money figure \
             are labelled [[uncalibrated]] where they stand, in the same sentence as the \
             number, so the label cannot be stripped by quoting."
                .to_string(),
            "What this sample does not claim: no live system was attacked, no build or \
             test suite was run for the case study, and every 'passing' number quoted is a \
             claim recorded in the repository, labelled with its scope. [[mitre-atlas]] \
             coverage is 'none recorded' throughout — this system has no AI surface in \
             scope, and the empty row is printed rather than omitted so that absence is \
             explicit. Where something could not be proven, the surface is closed and the \
             closure recorded: [[fail-closed]], in the report as in the code."
                .to_string(),
        ],
        worked_example: Some(WorkedExample {
            title: "the payment that three records disagree about".to_string(),
            honesty_label: "ILLUSTRATIVE WORKED EXAMPLE — NOT A CLIENT FINDING".to_string(),
            board_question:
                "The [[payment-processor]] shows a payment as not received, the \
                 [[policy-engine]] is in [[half-open-failure]], and the bank \
                 confirms the transaction never went through. What are the \
                 consequences if this is not dealt with for a month?"
                    .to_string(),
            finding_id: "F-05".to_string(),
            scenario: vec![
                "A customer pays. The [[payment-processor]] — the external service \
                 that takes the card payment and settles it through the banking \
                 system — shows the payment as not received. The merchant's own \
                 [[policy-engine]], the component that decides whether a payment \
                 may proceed, be held or be refused, is in \
                 [[half-open-failure]]: it neither refused cleanly nor allowed \
                 cleanly, enforcement is degraded, and its record of which checks \
                 ran cannot be trusted. The bank, asked directly, confirms the \
                 transaction never went through at all."
                    .to_string(),
                "So the customer may have been told they paid, the merchant has no \
                 money and no reliable record, the processor has no payment, and \
                 the bank has nothing to settle. Nobody is lying; the system has \
                 lost the ability to say what happened. That loss of a trustworthy \
                 record — not any single missing payment — is the exposure. Every \
                 day it persists, more payments pass through a gate whose \
                 decisions cannot be reconstructed, and the [[reconciliation]] \
                 backlog grows: processor, bank and internal ledger drifting \
                 further apart, line by unexplained line."
                    .to_string(),
                "Assumptions for the arithmetic (illustrative, stated so they can \
                 be challenged): a medium-sized merchant taking about 1,500 payment \
                 attempts a day at an average of EUR 80 — roughly EUR 120,000 a day \
                 of flow whose records cannot be fully trusted while the failure \
                 persists. The exposure build-up below is the mean loss if a month \
                 of this crystallises; it is not the gross flow, and it is not a \
                 forecast."
                    .to_string(),
            ],
            observations: vec![
                Observation {
                    source: "Payment processor".to_string(),
                    record: "Payment not received".to_string(),
                    meaning: "No settlement is coming from the processor; if the customer was told they paid, that promise has no money behind it.".to_string(),
                },
                Observation {
                    source: "Policy engine (own system)".to_string(),
                    record: "Half-open: degraded enforcement, inconsistent state".to_string(),
                    meaning: "Some checks ran and some did not, with no reliable record of which — so no later audit can reconstruct why any payment was allowed, held or refused.".to_string(),
                },
                Observation {
                    source: "Bank".to_string(),
                    record: "Transaction never went through".to_string(),
                    meaning: "The money never moved. There is nothing to refund from the bank's side and nothing to reconcile against — the three records cannot be made to agree after the fact.".to_string(),
                },
            ],
            boundary_failure:
                "Half-open is the boundary failure the [[fail-closed]] ruling \
                 prevents. [[fail-closed]] means: when a check cannot be completed, \
                 the system says no, closes the surface, and records the closure. A \
                 clean refusal is an inconvenience a customer can retry; a clean \
                 allow is a payment everyone can reconcile. Half-open is neither — \
                 it is the one state in which the business cannot prove what it did, \
                 to the customer, to the bank, to an auditor or to a regulator. The \
                 fix is not a better error message; it is a boundary that can only \
                 ever answer yes-with-evidence or no."
                    .to_string(),
            exposure_components: vec![
                ExposureComponent {
                    label: "Refunds, chargebacks and processor fees on disputed payments".to_string(),
                    figure: figure(55_000.0, "illustrative component of the section 5 exposure build-up"),
                },
                ExposureComponent {
                    label: "Manual reconciliation and customer-support handling of unexplained lines".to_string(),
                    figure: figure(35_000.0, "illustrative component of the section 5 exposure build-up"),
                },
                ExposureComponent {
                    label: "Lost and abandoned sales, customer credits and remediation".to_string(),
                    figure: figure(40_000.0, "illustrative component of the section 5 exposure build-up"),
                },
                ExposureComponent {
                    label: "Emergency engineering, re-audit and legal/compliance review".to_string(),
                    figure: figure(50_000.0, "illustrative component of the section 5 exposure build-up"),
                },
            ],
            exposure_headline: figure(
                180_000.0,
                "illustrative mean loss if a month of half-open inconsistency \
                 crystallises; components below sum to this headline",
            ),
            derivation:
                "Derivation: components EUR 55,000 + 35,000 + 40,000 + 50,000 = \
                 EUR 180,000 [[exposure]] (illustrative, [[uncalibrated]]). The \
                 [[almgren-chriss]] timeline then prices pace and delay on stated \
                 inputs: [[hazard-rate]] 0.003 per day (about an 8.6% incident \
                 chance over 30 days at full exposure), [[volatility]] 0.05, \
                 [[risk-aversion]] 1.0, one-day emergency cutover \
                 [[disruption-cost]] EUR 120,000, 45-day mitigation window, board \
                 delay threshold EUR 10,000. Timeline figures were computed for \
                 this sample from those inputs and arrive as plain data with this \
                 provenance; they rank and date the decision, they do not forecast \
                 a loss."
                    .to_string(),
            timeline: TimelineSummary {
                start_date: "2026-12-18".to_string(),
                horizon_days: 45,
                execute_by_date: "2026-12-28".to_string(),
                execute_by_basis:
                    "Derived, not picked: starting on 2026-12-28 (10 days after the \
                     start date) the [[cost-of-delay]] is EUR 9,820 [UNCALIBRATED], \
                     within the board's stated EUR 10,000 threshold; starting a day \
                     later it is EUR 10,793 [UNCALIBRATED] and the threshold is \
                     crossed. The binding constraint is the cost-of-delay threshold, \
                     not the 45-day horizon."
                        .to_string(),
                clears_by_date: "2027-01-14".to_string(),
                inputs: vec![
                    ("Exposure at stake".to_string(), "EUR 180,000 [UNCALIBRATED] — build-up above".to_string()),
                    ("Hazard rate".to_string(), "0.003 per day [UNCALIBRATED] — about 8.6% incident chance over 30 days at full exposure".to_string()),
                    ("Volatility".to_string(), "0.05 per square-root day [UNCALIBRATED]".to_string()),
                    ("Risk aversion".to_string(), "1.0 — a board preference, stated explicitly".to_string()),
                    ("Disruption cost".to_string(), "one-day emergency cutover EUR 120,000 [UNCALIBRATED]; spreading the work cuts this sharply, which is why the trajectory is paced rather than instant".to_string()),
                    ("Mitigation window".to_string(), "45 days from 2026-12-18".to_string()),
                    ("Board delay threshold".to_string(), "EUR 10,000 [UNCALIBRATED] of [[cost-of-delay]] the board is willing to accept before the [[execute-by-date]] is crossed".to_string()),
                ],
                trajectory: vec![
                    TrajectoryPoint { day_offset: 0, date: "2026-12-18".to_string(), remaining: figure(180_000.0, "illustrative trajectory point"), mitigated_percent: 0.0 },
                    TrajectoryPoint { day_offset: 3, date: "2026-12-21".to_string(), remaining: figure(135_555.0, "illustrative trajectory point"), mitigated_percent: 25.0 },
                    TrajectoryPoint { day_offset: 7, date: "2026-12-25".to_string(), remaining: figure(88_894.0, "illustrative trajectory point"), mitigated_percent: 51.0 },
                    TrajectoryPoint { day_offset: 14, date: "2027-01-01".to_string(), remaining: figure(34_512.0, "illustrative trajectory point"), mitigated_percent: 81.0 },
                    TrajectoryPoint { day_offset: 21, date: "2027-01-08".to_string(), remaining: figure(6_713.0, "illustrative trajectory point"), mitigated_percent: 96.0 },
                    TrajectoryPoint { day_offset: 27, date: "2027-01-14".to_string(), remaining: figure(0.0, "illustrative trajectory point: exposure cleared"), mitigated_percent: 100.0 },
                ],
                delay_points: vec![
                    DelayPoint { day_offset: 0, date: "2026-12-18".to_string(), total: figure(0.0, "illustrative cost-of-delay point"), expected_loss: figure(0.0, "illustrative component"), variance_penalty: figure(0.0, "illustrative component"), compression: figure(0.0, "illustrative component"), incident_probability_percent: 0.0 },
                    DelayPoint { day_offset: 3, date: "2026-12-21".to_string(), total: figure(2_963.0, "illustrative cost-of-delay point"), expected_loss: figure(1_613.0, "illustrative component"), variance_penalty: figure(1_350.0, "illustrative component"), compression: figure(0.0, "illustrative component"), incident_probability_percent: 0.9 },
                    DelayPoint { day_offset: 7, date: "2026-12-25".to_string(), total: figure(6_891.0, "illustrative cost-of-delay point"), expected_loss: figure(3_741.0, "illustrative component"), variance_penalty: figure(3_150.0, "illustrative component"), compression: figure(0.0, "illustrative component"), incident_probability_percent: 2.1 },
                    DelayPoint { day_offset: 14, date: "2027-01-01".to_string(), total: figure(13_703.0, "illustrative cost-of-delay point"), expected_loss: figure(7_403.0, "illustrative component"), variance_penalty: figure(6_300.0, "illustrative component"), compression: figure(0.0, "illustrative component"), incident_probability_percent: 4.1 },
                    DelayPoint { day_offset: 21, date: "2027-01-08".to_string(), total: figure(20_445.0, "illustrative cost-of-delay point"), expected_loss: figure(10_990.0, "illustrative component"), variance_penalty: figure(9_450.0, "illustrative component"), compression: figure(5.0, "illustrative component"), incident_probability_percent: 6.1 },
                    DelayPoint { day_offset: 30, date: "2027-01-17".to_string(), total: figure(29_646.0, "illustrative cost-of-delay point"), expected_loss: figure(15_492.0, "illustrative component"), variance_penalty: figure(13_500.0, "illustrative component"), compression: figure(654.0, "illustrative component"), incident_probability_percent: 8.6 },
                ],
            },
            consequences: vec![
                "[[reconciliation]] inconsistency compounds daily: at the assumed \
                 volume, a month leaves tens of thousands of payment records whose \
                 processor, bank and ledger lines cannot be made to agree, and each \
                 unexplained line must eventually be investigated by a person or \
                 written off. The backlog, not the first missing payment, is the \
                 operational cost — and it grows whether or not any attacker ever \
                 notices."
                    .to_string(),
                "[[replay]] becomes [[double-processing]]: customers retry, \
                 processors re-deliver notifications, and batches re-run. A healthy \
                 system recognises each repeat by its [[idempotency]] key and acts \
                 once; a half-open system that has lost track of what it already \
                 did can charge twice, credit twice or ship twice — converting an \
                 internal inconsistency into money taken from customers twice, with \
                 refunds, chargebacks and processor penalties attached."
                    .to_string(),
                "Regulatory exposure runs on clocks shorter than a month, where the \
                 regimes apply. If cardholder data is in scope and compromise is \
                 suspected, [[pci-dss]] incident-response duties and notification \
                 through the acquiring bank are measured in days, and a month of \
                 unreconstructable decisions undermines the ability to prove the \
                 scope of any incident. If the organisation is in scope of \
                 [[nis2]] and the incident is significant, the reporting stages — \
                 24-hour early warning, 72-hour notification, one-month final \
                 report — expire inside the month of inaction itself. Neither \
                 regime is claimed to apply to this hypothetical; both are reasons \
                 'deal with it next month' may not be an available answer. This is \
                 not legal advice."
                    .to_string(),
                "Customer trust is spent at the support desk: customers told they \
                 paid, charged twice on retry, or asked to pay again for an order \
                 the bank says never existed do not experience this as a policy \
                 engine defect. They experience it as a business that cannot be \
                 trusted with money, and they say so publicly. The credits and \
                 refunds in the exposure build-up are the priced part; the \
                 customers who simply never return are not in the model."
                    .to_string(),
                "The eventual fix gets harder and more rushed: after a month, only \
                 15 days of the 45-day window remain, so the same mitigation must \
                 be compressed into half the optimal pace — the compression term in \
                 the [[cost-of-delay]] curve — or the completion date slips. Delay \
                 does not preserve options; it spends them."
                    .to_string(),
            ],
            decision:
                "Start mitigation by the [[execute-by-date]], 2026-12-28, on these \
                 illustrative inputs: make the [[policy-engine]] [[fail-closed]] so \
                 an uncompletable check refuses and logs, add [[idempotency]] keys \
                 so [[replay]] cannot become [[double-processing]], and reconcile \
                 processor, bank and ledger daily until every unexplained line is \
                 accounted for. Waiting the full month costs EUR 29,646 \
                 [UNCALIBRATED] on the curve alone, carries an 8.6% incident chance \
                 at the stated [[hazard-rate]], and leaves the [[reconciliation]], \
                 regulatory-clock and customer-trust consequences unpriced on top. \
                 Deferral past the execute-by date should be a recorded board \
                 decision with that price attached, not a default."
                    .to_string(),
        }),
        estimate_provenance: Vec::new(),
        references: vec![
            "MITRE ATT&CK T1068 — Exploitation for Privilege Escalation (attack.mitre.org)".to_string(),
            "CAPEC-1 — Accessing Functionality Not Properly Constrained by ACLs (capec.mitre.org)".to_string(),
            "CWE-862 — Missing Authorization (cwe.mitre.org)".to_string(),
            "MITRE ATLAS — adversarial threat landscape for AI systems (atlas.mitre.org); none recorded in this engagement".to_string(),
            "CASE-STUDY-directus-rs.md (2026-12-18) — source-level case study, clone at d10dccd".to_string(),
            "mitred docs/verification-layer.md; docs/bayesian-financial-gnn-hybrid.md; docs/report-template.md".to_string(),
            "CWE-636 — Not Failing Securely (cwe.mitre.org); weakness class for the section 5 worked example".to_string(),
            "Almgren & Chriss (2000), Optimal execution of portfolio transactions — execution-timeline model repurposed in section 5".to_string(),
            "PCI DSS incident-response requirements (Requirement 12.10) and NIS2 Directive (EU) 2022/2555 Article 23 reporting stages — cited in section 5 as regimes that may apply, not as applicable to this hypothetical".to_string(),
        ],
    }
}
