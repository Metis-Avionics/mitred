//! Named tests for the dictionary, schema validation, honesty rules
//! and PDF generation. Each test name states the rule it pins.

use mitred_pdf::dictionary::{self, Term};
use mitred_pdf::schema::{CalibrationState, ExposureFigure, FindingStatus, validate};
use mitred_pdf::{ReportError, extract_text, render_report, validate_pdf};

fn sample() -> mitred_pdf::ReportInput {
    mitred_pdf::sample::sample_input()
}

// --- Dictionary -------------------------------------------------------

#[test]
fn dictionary_itself_validates_and_version_is_pinned() {
    dictionary::validate_dictionary().expect("shipped dictionary must validate");
    assert_eq!(mitred_pdf::DICTIONARY_VERSION, "1.3.0");
    assert!(
        mitred_pdf::DICTIONARY.len() >= 40,
        "vocabulary covers the report's terms"
    );
    for required in [
        "mitre-attack",
        "mitre-d3fend",
        "mitre-atlas",
        "capec",
        "cwe",
        "privilege-escalation",
        "posterior",
        "candidate",
        "verified",
        "exposure",
        "expected-loss",
        "calibration",
        "named-graph",
        "oracle",
        "strangler-fig",
        // v1.1.0: worked-example / board-timeline vocabulary.
        "worked-example",
        "half-open-failure",
        "fail-closed",
        "reconciliation",
        "replay",
        "double-processing",
        "policy-engine",
        "payment-processor",
        "idempotency",
        "almgren-chriss",
        "execute-by-date",
        "cost-of-delay",
        "mitigation-trajectory",
        "consequences-of-inaction",
        "pci-dss",
        "nis2",
        // v1.2.0: board-layer vocabulary.
        "recommended-action",
        // v1.3.0: BSM value-of-waiting vocabulary.
        "black-scholes-merton",
        "greeks",
    ] {
        assert!(
            dictionary::lookup(required).is_some(),
            "missing term {required}"
        );
    }
}

#[test]
fn dictionary_validation_refuses_duplicates_and_empty_definitions() {
    let dup = [
        Term {
            id: "alpha",
            term: "Alpha",
            plain: "a definition long enough to be substantive here",
        },
        Term {
            id: "alpha",
            term: "Alpha two",
            plain: "a definition long enough to be substantive here",
        },
    ];
    assert!(matches!(
        dictionary::validate_terms(&dup),
        Err(ReportError::DictionaryInvalid { .. })
    ));
    let empty = [Term {
        id: "alpha",
        term: "Alpha",
        plain: "",
    }];
    assert!(matches!(
        dictionary::validate_terms(&empty),
        Err(ReportError::DictionaryInvalid { .. })
    ));
    let bad_id = [Term {
        id: "Not Kebab",
        term: "Alpha",
        plain: "a definition long enough to be substantive here",
    }];
    assert!(matches!(
        dictionary::validate_terms(&bad_id),
        Err(ReportError::DictionaryInvalid { .. })
    ));
}

#[test]
fn unknown_glossary_term_reference_is_refused_typed() {
    let mut input = sample();
    input
        .executive_summary
        .push("Beware the [[quantum-flux]] term.".to_string());
    assert_eq!(
        render_report(&input),
        Err(ReportError::UnknownTerm {
            id: "quantum-flux".to_string()
        })
    );
}

#[test]
fn unknown_finding_glossary_term_is_refused_typed() {
    let mut input = sample();
    input.findings[0]
        .glossary_terms
        .push("not-a-term".to_string());
    assert_eq!(
        render_report(&input),
        Err(ReportError::UnknownTerm {
            id: "not-a-term".to_string()
        })
    );
}

#[test]
fn malformed_term_reference_is_refused_typed() {
    let mut input = sample();
    input
        .executive_summary
        .push("An unclosed [[candidate reference.".to_string());
    assert!(matches!(
        render_report(&input),
        Err(ReportError::MalformedTermReference { .. })
    ));
}

// --- Schema validation --------------------------------------------------

#[test]
fn sample_input_validates_and_uses_dictionary_terms() {
    let used = validate(&sample()).expect("sample must validate");
    assert!(
        used.len() >= 25,
        "sample exercises the dictionary, used {}",
        used.len()
    );
    assert!(used.contains("privilege-escalation"));
    assert!(used.contains("uncalibrated"));
}

#[test]
fn missing_evidence_reference_is_refused() {
    let mut input = sample();
    input.findings[0].evidence_refs.clear();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::MissingReference { .. })
    ));
}

#[test]
fn missing_provenance_sources_are_refused() {
    let mut input = sample();
    input.provenance.sources.clear();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::MissingReference { .. })
    ));
}

#[test]
fn wrong_schema_version_is_refused_not_reinterpreted() {
    let mut input = sample();
    input.schema_version = "mitred.report/v99".to_string();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn malformed_framework_ids_are_refused() {
    for bad in ["CWE-abc", "CAPEC-", "T106", "AML.X1"] {
        let mut input = sample();
        input.findings[0].framework_ids.cwe = vec![bad.to_string()];
        assert!(
            matches!(render_report(&input), Err(ReportError::InvalidInput { .. })),
            "{bad} as CWE id must refuse"
        );
    }
    let mut input = sample();
    input.findings[0].framework_ids.attack = vec!["T1068".to_string(), "T1059.001".to_string()];
    input.findings[0].framework_ids.atlas = vec!["AML.T0051".to_string()];
    assert!(render_report(&input).is_ok(), "well-formed IDs render");
}

#[test]
fn duplicate_finding_ids_are_refused() {
    let mut input = sample();
    input.findings[1].id = input.findings[0].id.clone();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

// --- Status / posterior consistency -------------------------------------

#[test]
fn verified_with_low_posterior_is_refused_as_inconsistent() {
    let mut input = sample();
    input.findings[0].status = FindingStatus::Verified;
    input.findings[0].verification_reference = Some("a check".to_string());
    complete_mapping_and_defence(&mut input.findings[0]);
    // Posterior stays 0.72: "verified" and 0.72 contradict each other.
    assert!(matches!(
        render_report(&input),
        Err(ReportError::StatusPosteriorInconsistent { .. })
    ));
}

#[test]
fn verified_without_verification_reference_is_refused() {
    let mut input = sample();
    let verified = input
        .findings
        .iter_mut()
        .find(|f| f.status == FindingStatus::Verified)
        .expect("sample has a verified finding");
    verified.verification_reference = None;
    assert!(matches!(
        render_report(&input),
        Err(ReportError::MissingReference { .. })
    ));
}

#[test]
fn inconclusive_with_settled_posterior_is_refused() {
    let mut input = sample();
    let inconclusive = input
        .findings
        .iter_mut()
        .find(|f| f.status == FindingStatus::Inconclusive)
        .expect("sample has an inconclusive finding");
    inconclusive.posterior = Some(0.99);
    inconclusive.posterior_basis = Some("basis".to_string());
    assert!(matches!(
        render_report(&input),
        Err(ReportError::StatusPosteriorInconsistent { .. })
    ));
}

#[test]
fn posterior_certainty_and_out_of_range_are_refused() {
    for bad in [0.0, 1.0, -0.1, 1.5, f64::NAN] {
        let mut input = sample();
        input.findings[0].posterior = Some(bad);
        assert!(
            matches!(render_report(&input), Err(ReportError::InvalidInput { .. })),
            "posterior {bad} must refuse"
        );
    }
}

#[test]
fn posterior_without_basis_is_refused() {
    let mut input = sample();
    input.findings[0].posterior_basis = None;
    assert!(matches!(
        render_report(&input),
        Err(ReportError::MissingReference { .. })
    ));
}

// --- Calibration discipline ----------------------------------------------

#[test]
fn uncalibrated_figure_always_renders_its_label() {
    let figure = ExposureFigure {
        amount: 86_400.0,
        currency: mitred_pdf::Currency::EUR,
        basis: "illustrative".to_string(),
        calibration: CalibrationState::Uncalibrated {
            reason: "per-quantity: money component assumption-driven".to_string(),
        },
        interval: Some((20_000.0, 300_000.0)),
        provenance: Some("test fixture".to_string()),
        assumptions: vec!["argued test assumption".to_string()],
    };
    let rendered = figure.render();
    assert!(rendered.contains("EUR 86,400"), "{rendered}");
    assert!(rendered.contains("UNCALIBRATED"), "{rendered}");
}

#[test]
fn figure_without_calibration_does_not_deserialise() {
    // The label is impossible to omit at the type level: JSON with an
    // amount but no calibration state is not a figure.
    let json = r#"{"amount": 1000.0, "currency": "EUR", "basis": "x"}"#;
    assert!(serde_json::from_str::<ExposureFigure>(json).is_err());
}

#[test]
fn calibrated_without_evidence_is_refused() {
    let mut input = sample();
    if let Some(figure) = &mut input.findings[0].exposure {
        figure.calibration = CalibrationState::Calibrated {
            evidence: "  ".to_string(),
        };
    }
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn refused_figure_is_never_printed_as_a_number() {
    let mut input = sample();
    if let Some(exposure) = &mut input.exposure {
        exposure.headline.calibration = CalibrationState::Refused {
            reason: "no basis exists".to_string(),
        };
    }
    assert!(matches!(
        render_report(&input),
        Err(ReportError::RefusedFigure { .. })
    ));
}

// --- PDF generation -------------------------------------------------------

#[test]
fn sample_pdf_is_well_formed_multipage_and_nontrivial() {
    let bytes = render_report(&sample()).expect("sample renders");
    assert!(bytes.starts_with(b"%PDF-"));
    let info = validate_pdf(&bytes).expect("output validation passes");
    assert!(
        info.pages >= 6,
        "expected a full report, got {} pages",
        info.pages
    );
    assert!(
        info.bytes > 30_000,
        "non-trivial size, got {} bytes",
        info.bytes
    );
    assert!(info.text_show_ops > 200);
}

#[test]
fn sample_pdf_text_layer_carries_brand_sample_and_honesty_labels() {
    let bytes = render_report(&sample()).expect("sample renders");
    let text = extract_text(&bytes);
    for needle in [
        "Mētis Avionics",
        "SAMPLE",
        "CANDIDATE — UNVERIFIED",
        "UNCALIBRATED",
        "CWE-862",
        "CAPEC-1",
        "T1068",
        "EUR 86,400",
        "none recorded",
        "Annex D",
        "Privilege escalation",
        "Page 2 of",
        // Worked example (section 5): scenario, honesty, timeline.
        "Worked example",
        "ILLUSTRATIVE WORKED EXAMPLE",
        "NOT A CLIENT FINDING",
        "half-open",
        "Payment not received",
        "never went through",
        "CWE-636",
        "EUR 180,000",
        "Execute-by date: 2026-12-28",
        "EUR 29,646",
        "Consequences of inaction",
        "double-processing",
        "reconciliation",
    ] {
        assert!(text.contains(needle), "extractable text missing {needle:?}");
    }
    // The candidate is never upgraded in print.
    assert!(!text.contains(
        "F-01 — Privilege-escalation candidate in the schema-apply create gate\nVERIFIED"
    ));
}

#[test]
fn rendering_is_byte_deterministic() {
    let first = render_report(&sample()).expect("first render");
    let second = render_report(&sample()).expect("second render");
    assert_eq!(first, second, "same input must produce byte-identical PDF");
}

#[test]
fn sample_json_round_trips_through_the_schema() {
    let input = sample();
    let json = serde_json::to_string(&input).expect("serialise");
    let back: mitred_pdf::ReportInput = serde_json::from_str(&json).expect("deserialise");
    assert_eq!(input, back);
    assert!(render_report(&back).is_ok());
}

#[test]
fn unsupported_character_is_a_typed_refusal_not_a_glyph_box() {
    let mut input = sample();
    input
        .executive_summary
        .push("An arrow → nowhere.".to_string());
    assert_eq!(
        render_report(&input),
        Err(ReportError::UnsupportedCharacter { character: '→' })
    );
}

#[test]
fn validate_pdf_refuses_garbage() {
    assert!(validate_pdf(b"not a pdf").is_err());
    assert!(
        validate_pdf(b"%PDF-1.7\n%%EOF").is_err(),
        "no pages, no text"
    );
}

// --- Worked example -------------------------------------------------------

#[test]
fn worked_example_is_illustrative_candidate_with_month_delay_curve() {
    let input = sample();
    let example = input
        .worked_example
        .as_ref()
        .expect("sample has worked example");
    assert!(example.honesty_label.contains("ILLUSTRATIVE"));
    let finding = input
        .findings
        .iter()
        .find(|f| f.id == example.finding_id)
        .expect("worked example finding exists");
    assert_eq!(finding.status, FindingStatus::Candidate);
    assert!(
        finding.posterior.is_none(),
        "no posterior on a hypothetical"
    );
    let last = example.timeline.delay_points.last().expect("delay curve");
    assert_eq!(last.day_offset, 30, "cost of delay runs out to one month");
    assert_eq!(example.timeline.execute_by_date, "2026-12-28");
    let component_sum: f64 = example
        .exposure_components
        .iter()
        .map(|c| c.figure.amount)
        .sum();
    assert_eq!(component_sum, example.exposure_headline.amount);
}

#[test]
fn worked_example_without_illustrative_label_is_refused() {
    let mut input = sample();
    input.worked_example.as_mut().unwrap().honesty_label = "A scenario".to_string();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn worked_example_with_unknown_finding_is_refused() {
    let mut input = sample();
    input.worked_example.as_mut().unwrap().finding_id = "F-99".to_string();
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn worked_example_exposure_components_must_sum_to_headline() {
    let mut input = sample();
    input.worked_example.as_mut().unwrap().exposure_components[0]
        .figure
        .amount += 10_000.0;
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn worked_example_delay_curve_must_not_decrease_or_disagree_with_components() {
    let mut input = sample();
    input.worked_example.as_mut().unwrap().timeline.delay_points[3]
        .total
        .amount = 1.0;
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
    let mut input = sample();
    input.worked_example.as_mut().unwrap().timeline.delay_points[2]
        .compression
        .amount += 5_000.0;
    assert!(matches!(
        render_report(&input),
        Err(ReportError::InvalidInput { .. })
    ));
}

#[test]
fn worked_example_refused_figure_is_never_printed() {
    let mut input = sample();
    input
        .worked_example
        .as_mut()
        .unwrap()
        .exposure_headline
        .calibration = CalibrationState::Refused {
        reason: "no basis".to_string(),
    };
    assert!(matches!(
        render_report(&input),
        Err(ReportError::RefusedFigure { .. })
    ));
}

// --- Board layer (board-first by construction) ------------------------

#[test]
fn missing_board_layer_is_refused() {
    let mut input = sample();
    input.board = None;
    let err = render_report(&input).expect_err("no board layer, no report");
    assert!(
        matches!(err, ReportError::InvalidInput { ref field, .. } if field == "board"),
        "typed refusal naming the board field, got {err:?}"
    );
}

#[test]
fn board_action_with_unknown_finding_is_refused() {
    let mut input = sample();
    input.board.as_mut().unwrap().actions[0].finding_ids = vec!["F-99".to_string()];
    assert!(render_report(&input).is_err());
}

#[test]
fn board_actions_must_be_ranked_by_expected_loss() {
    let mut input = sample();
    let figure = |amount: f64| ExposureFigure {
        amount,
        currency: mitred_pdf::Currency::EUR,
        basis: "test basis".to_string(),
        calibration: CalibrationState::Uncalibrated {
            reason: "per-quantity: money component assumption-driven".to_string(),
        },
        interval: Some((amount * 0.25, amount * 4.0)),
        provenance: Some("test fixture".to_string()),
        assumptions: vec!["argued test assumption".to_string()],
    };
    let board = input.board.as_mut().unwrap();
    board.actions[0].expected_loss = Some(figure(10_000.0));
    board.actions[1].expected_loss = Some(figure(50_000.0));
    let err = render_report(&input).expect_err("unranked actions refused");
    assert!(
        err.to_string().contains("not ranked by expected loss"),
        "got {err}"
    );
    // Correctly ranked renders.
    let board = input.board.as_mut().unwrap();
    board.actions[0].expected_loss = Some(figure(50_000.0));
    board.actions[1].expected_loss = Some(figure(10_000.0));
    assert!(render_report(&input).is_ok());
}

#[test]
fn board_action_without_execute_by_basis_is_refused() {
    let mut input = sample();
    input.board.as_mut().unwrap().actions[0].execute_by_basis = "  ".to_string();
    assert!(render_report(&input).is_err());
}

#[test]
fn decisions_come_before_method_in_the_text_layer() {
    let bytes = render_report(&sample()).expect("sample renders");
    let text = extract_text(&bytes);
    let pos = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?}"))
    };
    assert!(pos("Decisions required") < pos("What we found"));
    assert!(pos("Recommended actions, in order") < pos("Findings — solution first"));
    assert!(pos("Consequences of inaction") < pos("Annex B"));
    assert!(pos("Annex B") > pos("Findings — solution first"));
    // Solution before how inside a finding.
    assert!(pos("Solution") < pos("Technical detail"));
    // Deterministic generation is stated in the report itself.
    assert!(text.contains("This report wrote itself"));
    assert!(text.contains("No AI agent wrote"));
}

// --- Estimate provenance (self-healing estimation) --------------------

fn provenance_record() -> mitred_pdf::EstimateProvenanceRecord {
    mitred_pdf::EstimateProvenanceRecord {
        quantity: "delay cost per day".to_string(),
        value: 37_551.0,
        unit: "GBP/day".to_string(),
        ci95_low: 30_000.0,
        ci95_high: 45_000.0,
        confidence: "BEST_EFFORT_INCONCLUSIVE".to_string(),
        calibration: "UNCALIBRATED — frequency inputs asserted, no settled outcomes yet"
            .to_string(),
        engines: vec![
            "almgren-chriss".to_string(),
            "black-scholes-merton".to_string(),
        ],
        escalation: vec![
            "round 0: 8192 paths, INCONCLUSIVE".to_string(),
            "round 1: 32768 paths, BEST_EFFORT_INCONCLUSIVE at budget".to_string(),
        ],
        divergences: vec![mitred_pdf::DivergenceRecord {
            name: "delay-cost-per-day-black-scholes-merton-divergence".to_string(),
            owning_engine: "almgren-chriss".to_string(),
            owner_value: 37_551.0,
            challenger_engine: "black-scholes-merton".to_string(),
            challenger_value: 711.0,
            ratio: 52.8,
            explanation: "Theta carries no hazard accrual; the owning engine's figure stands."
                .to_string(),
        }],
        settles_with: "settled finding outcomes scored against predictions".to_string(),
    }
}

#[test]
fn estimate_provenance_renders_in_annex_never_board_layer() {
    let mut input = sample();
    input.estimate_provenance = vec![provenance_record()];
    let bytes = render_report(&input).expect("renders with provenance");
    let text = extract_text(&bytes);
    assert!(text.contains("Estimate provenance"));
    assert!(text.contains("BEST_EFFORT_INCONCLUSIVE"));
    assert!(text.contains("UNCALIBRATED"));
    assert!(text.contains("delay-cost-per-day-black-scholes-merton-divergence"));
    // Annex-only: provenance lands after Annex C heading, and the
    // board layer (Decisions required) precedes it with no
    // technique names introduced by the record.
    let pos = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?}"))
    };
    assert!(pos("Decisions required") < pos("Annex C"));
    assert!(pos("Annex C") < pos("Estimate provenance"));
}

#[test]
fn bare_inconclusive_confidence_is_refused() {
    let mut input = sample();
    let mut record = provenance_record();
    record.confidence = "INCONCLUSIVE".to_string();
    input.estimate_provenance = vec![record];
    assert!(validate(&input).is_err(), "bare inconclusive refused");
    assert!(render_report(&input).is_err());
}

#[test]
fn unlabelled_or_unowned_provenance_is_refused() {
    let mut input = sample();
    let mut record = provenance_record();
    record.calibration = String::new();
    input.estimate_provenance = vec![record];
    assert!(validate(&input).is_err(), "empty calibration refused");

    let mut input = sample();
    let mut record = provenance_record();
    record.divergences[0].owning_engine = String::new();
    input.estimate_provenance = vec![record];
    assert!(validate(&input).is_err(), "unowned divergence refused");

    let mut input = sample();
    let mut record = provenance_record();
    record.value = f64::NAN;
    input.estimate_provenance = vec![record];
    assert!(validate(&input).is_err(), "non-finite value refused");
}

#[test]
fn empty_provenance_renders_byte_identical_sample() {
    // Existing reports carry no provenance records and must not
    // change by a byte.
    let with_empty = render_report(&sample()).expect("renders");
    let mut input = sample();
    input.estimate_provenance = Vec::new();
    let again = render_report(&input).expect("renders");
    assert_eq!(with_empty, again);
    assert!(!extract_text(&with_empty).contains("Estimate provenance"));
}

// --- Obligatory framework mapping + defence gate (Leo, 2026-12-19) ----

fn complete_mapping_and_defence(f: &mut mitred_pdf::Finding) {
    f.framework_ids.attack = vec!["T1499.003".to_string()];
    f.framework_ids.d3fend = vec!["D3-ISVA".to_string(), "D3-ITF".to_string()];
    f.framework_ids.capec = vec!["CAPEC-125".to_string()];
    f.framework_ids.cwe = vec!["CWE-400".to_string(), "CWE-770".to_string()];
    f.framework_ids.atlas = vec![];
    f.framework_ids.atlas_not_applicable_reason =
        Some("no AI/ML surface in the affected component".to_string());
    f.defence = Some(mitred_pdf::DefenceSection {
        detection: vec!["alert on concurrent schema-mutation volume".to_string()],
        prevention: vec!["bounded concurrency cap with backpressure".to_string()],
        mitigation: vec!["typed shedding instead of wedging".to_string()],
        recovery: vec!["wedge detection and controlled restart criteria".to_string()],
        validation: vec!["concurrent-creation stress gate in CI".to_string()],
    });
}

fn promoted_verified() -> mitred_pdf::ReportInput {
    let mut input = sample();
    let f = &mut input.findings[0];
    f.status = FindingStatus::Verified;
    f.verification_reference = Some("replicated stress protocol".to_string());
    f.posterior = Some(0.95);
    f.posterior_basis = Some("replication".to_string());
    input
}

#[test]
fn verified_finding_without_framework_mapping_is_refused() {
    let input = promoted_verified();
    let err = render_report(&input).expect_err("unmapped verified finding must refuse");
    let msg = err.to_string();
    assert!(msg.contains("framework_ids.d3fend"), "{msg}");
    assert!(msg.contains("defence"), "{msg}");
}

#[test]
fn verified_finding_with_mapping_and_defence_renders() {
    let mut input = promoted_verified();
    complete_mapping_and_defence(&mut input.findings[0]);
    assert!(render_report(&input).is_ok());
}

#[test]
fn atlas_not_applicable_with_reason_renders() {
    let mut input = promoted_verified();
    complete_mapping_and_defence(&mut input.findings[0]);
    assert!(input.findings[0].framework_ids.atlas.is_empty());
    assert!(render_report(&input).is_ok());
}

#[test]
fn atlas_not_applicable_without_reason_is_refused() {
    let mut input = promoted_verified();
    complete_mapping_and_defence(&mut input.findings[0]);
    input.findings[0].framework_ids.atlas_not_applicable_reason = Some("  ".to_string());
    let err = render_report(&input).expect_err("empty NA reason must refuse");
    assert!(err.to_string().contains("atlas"), "{err}");
    input.findings[0].framework_ids.atlas_not_applicable_reason = None;
    assert!(
        render_report(&input).is_err(),
        "missing ATLAS mapping and reason refuses"
    );
}

// --- Fail-closed uncalibrated numbers gate (Leo, 2026-12-19) ----------

#[test]
fn figure_without_interval_or_provenance_is_refused() {
    let mut input = sample();
    let fig = &mut input.exposure.as_mut().unwrap().headline;
    fig.interval = None;
    let err = render_report(&input).expect_err("missing interval must refuse");
    assert!(err.to_string().contains("interval"), "{err}");

    let mut input = sample();
    let fig = &mut input.exposure.as_mut().unwrap().headline;
    fig.provenance = None;
    let err = render_report(&input).expect_err("missing provenance must refuse");
    assert!(err.to_string().contains("provenance"), "{err}");
}

#[test]
fn blanket_uncalibrated_label_is_refused() {
    let mut input = sample();
    let fig = &mut input.exposure.as_mut().unwrap().headline;
    fig.calibration = CalibrationState::Uncalibrated {
        reason: "illustrative structured estimate, not fitted to deployment loss data".to_string(),
    };
    fig.assumptions = vec!["argued assumption".to_string()];
    let err = render_report(&input).expect_err("blanket label must refuse");
    assert!(err.to_string().contains("blanket"), "{err}");

    // Assumption-driven without named assumptions also refuses.
    let mut input = sample();
    let fig = &mut input.exposure.as_mut().unwrap().headline;
    fig.assumptions = Vec::new();
    let err = render_report(&input).expect_err("unnamed assumptions must refuse");
    assert!(err.to_string().contains("assumptions"), "{err}");
}

#[test]
fn per_quantity_calibration_state_renders() {
    // Sample figures carry per-quantity state + interval + provenance
    // + named assumptions and render.
    assert!(render_report(&sample()).is_ok());
}

#[test]
fn reporter_credit_and_github_handle_render() {
    let mut input = sample();
    input.reporter = Some(mitred_pdf::Reporter {
        credit: "Rayan Aliane, CTO @ DeGoyle, Quantitative Cybersecurity Risk Engineer".to_string(),
        github_handle: "RAliane-REBORN".to_string(),
    });
    let bytes = render_report(&input).expect("reporter credit renders");
    let text = extract_text(&bytes);
    assert!(text.contains("Rayan Aliane"), "{text}");
    assert!(text.contains("@RAliane-REBORN"), "{text}");
}

#[test]
fn invalid_github_handle_is_refused() {
    let mut input = sample();
    input.reporter = Some(mitred_pdf::Reporter {
        credit: "Rayan Aliane".to_string(),
        github_handle: "@RAliane-REBORN".to_string(),
    });
    let err = render_report(&input).expect_err("handle with @ must refuse");
    assert!(err.to_string().contains("github_handle"), "{err}");
}
