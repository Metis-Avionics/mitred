//! Named tests with hand-computed expectations. Every number below was
//! derived by hand (odds arithmetic) before being asserted, not copied
//! from the implementation's output.

use mitred_eval::{
    Confidence, EvalError, EvalLog, EvidenceItem, EvidenceKind, Hypothesis, IntelVerdict,
    PriorInputs, Probability, RecordOutcome, ResolutionOutcome, ScoringError, Severity, Thresholds,
    Verdict, VerificationVerdict, assess_prior, score, score_cases, suggested_llr, to_n_quads,
};

fn p(x: f64) -> Probability {
    Probability::new(x).unwrap()
}

fn approx(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-12,
        "expected {expected}, got {actual}"
    );
}

fn manual(id: &str, hyp: &str, llr: f64) -> EvidenceItem {
    EvidenceItem::new(
        id,
        hyp,
        EvidenceKind::Manual {
            note: "hand-computed test evidence".to_owned(),
        },
        llr,
        "test",
        "2026-12-18T00:00:00Z",
    )
    .unwrap()
}

fn log_with(prior: f64) -> EvalLog {
    let mut log = EvalLog::new();
    log.register(Hypothesis::new("h1", "finding is real", p(prior)).unwrap())
        .unwrap();
    log
}

#[test]
fn prior_half_plus_ln9_gives_posterior_point_nine() {
    // Hand computation: prior 0.5 = odds 1:1. LLR ln(9) multiplies odds by
    // 9 → odds 9:1 → posterior 9/10 = 0.9.
    let mut log = log_with(0.5);
    log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap();
    let record = log.state().record("h1").unwrap();
    approx(record.posterior().get(), 0.9);
    approx(record.posterior_log_odds(), 9f64.ln());
}

#[test]
fn sequential_updates_compose_in_log_odds() {
    // 0.5 + ln9 − ln3: odds 1 → 9 → 3 → posterior 3/4 = 0.75.
    let mut log = log_with(0.5);
    log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap();
    log.record_evidence(manual("e2", "h1", -3f64.ln())).unwrap();
    approx(log.state().record("h1").unwrap().posterior().get(), 0.75);

    // Prior 0.2 = odds 1:4. LLR ln4 multiplies odds by 4 → odds 1:1 → 0.5.
    let mut log = log_with(0.2);
    log.record_evidence(manual("e1", "h1", 4f64.ln())).unwrap();
    approx(log.state().record("h1").unwrap().posterior().get(), 0.5);
}

#[test]
fn identical_evidence_replay_is_recorded_and_applied_once() {
    let mut log = log_with(0.5);
    let ev = manual("e1", "h1", 9f64.ln());
    assert_eq!(
        log.record_evidence(ev.clone()).unwrap(),
        RecordOutcome::Applied
    );
    assert_eq!(
        log.record_evidence(ev.clone()).unwrap(),
        RecordOutcome::DuplicateIgnored
    );
    assert_eq!(
        log.record_evidence(ev).unwrap(),
        RecordOutcome::DuplicateIgnored
    );
    let record = log.state().record("h1").unwrap();
    // Still 0.9, not odds 9³.
    approx(record.posterior().get(), 0.9);
    assert_eq!(record.evidence().len(), 1);
    assert_eq!(record.duplicate_evidence_ids(), ["e1", "e1"]);
    // All three recordings are in the event record.
    assert_eq!(log.events().len(), 4);
}

#[test]
fn conflicting_evidence_id_replay_is_rejected_and_state_untouched() {
    let mut log = log_with(0.5);
    log.record_evidence(manual("e1", "h1", 1.0)).unwrap();
    let events_before = log.events().len();
    let posterior_before = log.state().record("h1").unwrap().posterior();
    // Same id, different LLR.
    let err = log.record_evidence(manual("e1", "h1", 2.0)).unwrap_err();
    assert_eq!(err, EvalError::ConflictingEvidenceId("e1".to_owned()));
    assert_eq!(log.events().len(), events_before);
    assert_eq!(
        log.state().record("h1").unwrap().posterior(),
        posterior_before
    );
}

#[test]
fn verdict_thresholds_are_inclusive_at_the_boundary() {
    let t = Thresholds::default();
    assert_eq!(t.verdict(p(0.95)), Verdict::Verified);
    assert_eq!(t.verdict(p(0.05)), Verdict::Refuted);
    assert_eq!(t.verdict(p(0.9499)), Verdict::Inconclusive);
    assert_eq!(t.verdict(p(0.0501)), Verdict::Inconclusive);
    assert_eq!(t.verdict(p(0.5)), Verdict::Inconclusive);
    // Configurable thresholds, same inclusivity.
    let custom = Thresholds::new(0.8, 0.2).unwrap();
    assert_eq!(custom.verdict(p(0.8)), Verdict::Verified);
    assert_eq!(custom.verdict(p(0.2)), Verdict::Refuted);
    assert_eq!(custom.verdict(p(0.5)), Verdict::Inconclusive);
}

#[test]
fn invalid_thresholds_are_rejected() {
    for (v, r) in [
        (0.5, 0.05),
        (0.95, 0.5),
        (1.0, 0.05),
        (0.95, 0.0),
        (0.4, 0.6),
    ] {
        assert!(
            matches!(
                Thresholds::new(v, r),
                Err(EvalError::InvalidThresholds { .. })
            ),
            "thresholds ({v}, {r}) must be rejected"
        );
    }
}

#[test]
fn suggested_verification_llrs_cross_thresholds_from_even_prior() {
    // sigmoid(3.0) = 0.9525741268224334 ≥ 0.95 → Verified.
    let mut log = log_with(0.5);
    log.record_evidence(
        EvidenceItem::with_suggested_llr(
            "e1",
            "h1",
            EvidenceKind::VerificationOutcome {
                verdict: VerificationVerdict::Verified,
            },
            "verification run",
            "2026-12-18T00:00:00Z",
        )
        .unwrap(),
    )
    .unwrap();
    let record = log.state().record("h1").unwrap();
    approx(record.posterior().get(), 0.9525741268224334);
    assert_eq!(record.verdict(), Verdict::Verified);

    // sigmoid(−3.0) = 0.04742587317756678 ≤ 0.05 → Refuted.
    let mut log = log_with(0.5);
    log.record_evidence(
        EvidenceItem::with_suggested_llr(
            "e1",
            "h1",
            EvidenceKind::VerificationOutcome {
                verdict: VerificationVerdict::Refuted,
            },
            "verification run",
            "2026-12-18T00:00:00Z",
        )
        .unwrap(),
    )
    .unwrap();
    let record = log.state().record("h1").unwrap();
    approx(record.posterior().get(), 0.04742587317756678);
    assert_eq!(record.verdict(), Verdict::Refuted);
}

#[test]
fn inconclusive_evidence_moves_nothing_and_is_never_coerced() {
    // Prior 0.9 is itself inconclusive (< 0.95); an inconclusive
    // verification must leave it exactly there — not nudged to Verified.
    let mut log = log_with(0.9);
    log.record_evidence(
        EvidenceItem::with_suggested_llr(
            "e1",
            "h1",
            EvidenceKind::VerificationOutcome {
                verdict: VerificationVerdict::Inconclusive,
            },
            "verification run",
            "2026-12-18T00:00:00Z",
        )
        .unwrap(),
    )
    .unwrap();
    let record = log.state().record("h1").unwrap();
    approx(record.posterior().get(), 0.9);
    assert_eq!(record.verdict(), Verdict::Inconclusive);
    assert_eq!(suggested_llr::VERIFICATION_INCONCLUSIVE, 0.0);

    // Inconclusive with a non-zero LLR is rejected at construction.
    let err = EvidenceItem::new(
        "e2",
        "h1",
        EvidenceKind::VerificationOutcome {
            verdict: VerificationVerdict::Inconclusive,
        },
        0.1,
        "test",
        "2026-12-18T00:00:00Z",
    )
    .unwrap_err();
    assert!(matches!(err, EvalError::InconsistentEvidence { .. }));
}

#[test]
fn invalid_priors_are_rejected_including_certainty() {
    for bad in [
        0.0,
        1.0,
        -0.1,
        1.1,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        assert!(
            matches!(Probability::new(bad), Err(EvalError::InvalidProbability(_))),
            "prior {bad} must be rejected"
        );
    }
    // Deserialization validates too: certainty cannot be smuggled in JSON.
    assert!(serde_json::from_str::<Probability>("1.0").is_err());
    assert!(serde_json::from_str::<Probability>("0.0").is_err());
    approx(
        serde_json::from_str::<Probability>("0.5").unwrap().get(),
        0.5,
    );
}

#[test]
fn invalid_llrs_are_rejected_and_bound_is_inclusive() {
    for bad in [f64::NAN, f64::INFINITY, 20.0001, -20.0001] {
        let err = EvidenceItem::new(
            "e1",
            "h1",
            EvidenceKind::Manual {
                note: "x".to_owned(),
            },
            bad,
            "test",
            "2026-12-18T00:00:00Z",
        )
        .unwrap_err();
        assert!(
            matches!(err, EvalError::InvalidLlr(_)),
            "LLR {bad} must be rejected"
        );
    }
    // Exactly at the bound is accepted.
    manual("e1", "h1", 20.0);
    manual("e2", "h1", -20.0);
}

#[test]
fn evidence_kind_and_llr_sign_must_agree() {
    let cases: Vec<(EvidenceKind, f64)> = vec![
        (
            EvidenceKind::VerificationOutcome {
                verdict: VerificationVerdict::Verified,
            },
            -1.0,
        ),
        (
            EvidenceKind::VerificationOutcome {
                verdict: VerificationVerdict::Refuted,
            },
            1.0,
        ),
        (
            EvidenceKind::OracleDiff {
                diverged: true,
                summary: "diff".to_owned(),
            },
            -1.0,
        ),
        (
            EvidenceKind::OracleDiff {
                diverged: false,
                summary: "parity".to_owned(),
            },
            1.0,
        ),
        (
            EvidenceKind::IntelVerdict {
                verdict: IntelVerdict::KnownExploited,
            },
            -1.0,
        ),
        (
            EvidenceKind::IntelVerdict {
                verdict: IntelVerdict::NoMatch,
            },
            1.0,
        ),
        (
            EvidenceKind::IntelVerdict {
                verdict: IntelVerdict::NotChecked,
            },
            0.5,
        ),
    ];
    for (kind, llr) in cases {
        let err =
            EvidenceItem::new("e1", "h1", kind, llr, "test", "2026-12-18T00:00:00Z").unwrap_err();
        assert!(
            matches!(err, EvalError::InconsistentEvidence { .. }),
            "sign contradiction must be rejected: {err}"
        );
    }
}

#[test]
fn unknown_duplicate_and_resolved_boundaries_fail_closed() {
    let mut log = log_with(0.5);
    // Evidence for unknown hypothesis.
    assert_eq!(
        log.record_evidence(manual("e1", "ghost", 1.0)).unwrap_err(),
        EvalError::UnknownHypothesis("ghost".to_owned())
    );
    // Duplicate registration.
    assert_eq!(
        log.register(Hypothesis::new("h1", "again", p(0.5)).unwrap())
            .unwrap_err(),
        EvalError::DuplicateHypothesis("h1".to_owned())
    );
    // Resolve unknown.
    assert_eq!(
        log.resolve("ghost", ResolutionOutcome::Confirmed, "t")
            .unwrap_err(),
        EvalError::UnknownHypothesis("ghost".to_owned())
    );
    // Resolve, then: new evidence rejected, re-resolve rejected, but an
    // identical replay of already-applied evidence stays replay-safe.
    log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap();
    let frozen = log
        .resolve("h1", ResolutionOutcome::Confirmed, "2026-12-18T01:00:00Z")
        .unwrap();
    approx(frozen.get(), 0.9);
    assert_eq!(
        log.record_evidence(manual("e2", "h1", 1.0)).unwrap_err(),
        EvalError::EvidenceAfterResolution("h1".to_owned())
    );
    assert_eq!(
        log.resolve("h1", ResolutionOutcome::Refuted, "t")
            .unwrap_err(),
        EvalError::AlreadyResolved("h1".to_owned())
    );
    assert_eq!(
        log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap(),
        RecordOutcome::DuplicateIgnored
    );
    let record = log.state().record("h1").unwrap();
    approx(
        record
            .hypothesis()
            .resolution()
            .unwrap()
            .posterior_at_resolution
            .get(),
        0.9,
    );
}

#[test]
fn empty_fields_and_bad_ids_are_rejected() {
    assert!(Hypothesis::new("", "claim", p(0.5)).is_err());
    assert!(Hypothesis::new("h1", "   ", p(0.5)).is_err());
    assert!(Hypothesis::new("h\n1", "claim", p(0.5)).is_err());
    let err = EvidenceItem::new(
        "e1",
        "h1",
        EvidenceKind::Manual {
            note: "x".to_owned(),
        },
        1.0,
        "  ",
        "2026-12-18T00:00:00Z",
    )
    .unwrap_err();
    assert_eq!(
        err,
        EvalError::EmptyField {
            field: "evidence provenance"
        }
    );
}

#[test]
fn neutral_prior_inputs_give_even_prior() {
    // Medium confidence base 0.50, medium severity +0, not-checked +0,
    // unmapped +0 → exactly 0.5, no novelty flag.
    let a = assess_prior(PriorInputs {
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        intel: IntelVerdict::NotChecked,
        framework_mapped: false,
    });
    approx(a.prior.get(), 0.5);
    assert!(!a.novelty_flag);
    assert!(a.rationale.iter().all(|r| !r.is_empty()));
}

#[test]
fn known_exploited_intel_raises_prior_hand_computed() {
    // High confidence base 0.70 → log-odds ln(7/3) ≈ 0.8473. KEV +1.5 →
    // log-odds 2.3473 → sigmoid = 0.9127192073278784 (hand-computed).
    let a = assess_prior(PriorInputs {
        severity: Severity::Medium,
        confidence: Confidence::High,
        intel: IntelVerdict::KnownExploited,
        framework_mapped: false,
    });
    approx(a.prior.get(), 0.9127192073278784);
    assert!(!a.novelty_flag);
    assert!(a.rationale.iter().any(|r| r.contains("KnownExploited")));
}

#[test]
fn intel_no_match_lowers_prior_and_raises_novelty() {
    // Even base, NoMatch −0.75 log-odds → sigmoid(−0.75) = 0.320821300824607.
    let a = assess_prior(PriorInputs {
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        intel: IntelVerdict::NoMatch,
        framework_mapped: false,
    });
    approx(a.prior.get(), 0.320821300824607);
    assert!(a.novelty_flag);
    assert!(a.rationale.iter().any(|r| r.contains("novelty")));

    // The flag propagates onto the hypothesis.
    let (h, _) = Hypothesis::from_prior_inputs(
        "h1",
        "claim",
        PriorInputs {
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            intel: IntelVerdict::NoMatch,
            framework_mapped: false,
        },
    )
    .unwrap();
    assert!(h.novelty_flag());
}

#[test]
fn extreme_prior_inputs_stay_inside_clamp() {
    // Strongest combination: ln(7/3) + 0.5 + 1.5 + 0.25 = 3.0973 log-odds
    // → 0.956781146739259, inside the [0.01, 0.99] clamp.
    let a = assess_prior(PriorInputs {
        severity: Severity::Critical,
        confidence: Confidence::High,
        intel: IntelVerdict::KnownExploited,
        framework_mapped: true,
    });
    approx(a.prior.get(), 0.956781146739259);
    // Weakest combination stays above the floor.
    let a = assess_prior(PriorInputs {
        severity: Severity::Info,
        confidence: Confidence::Low,
        intel: IntelVerdict::NoMatch,
        framework_mapped: false,
    });
    assert!(a.prior.get() >= 0.01 && a.prior.get() < 0.5);
}

#[test]
fn brier_and_log_loss_hand_computed() {
    use mitred_eval::ResolvedCase;
    let case = |id: &str, posterior: f64, outcome: bool| ResolvedCase {
        hypothesis_id: id.to_owned(),
        posterior_at_resolution: p(posterior),
        outcome,
    };
    // (0.9, true), (0.1, false): Brier = (0.01 + 0.01)/2 = 0.01.
    // Log-loss = −ln(0.9) = 0.10536051565782628.
    let report = score_cases(&[case("a", 0.9, true), case("b", 0.1, false)]).unwrap();
    assert_eq!(report.n, 2);
    approx(report.brier, 0.01);
    approx(report.log_loss, 0.10536051565782628);

    // (0.5, true), (0.5, false): Brier 0.25, log-loss ln 2.
    let report = score_cases(&[case("a", 0.5, true), case("b", 0.5, false)]).unwrap();
    approx(report.brier, 0.25);
    approx(report.log_loss, std::f64::consts::LN_2);

    // (0.8, true), (0.8, false): Brier = (0.04 + 0.64)/2 = 0.34.
    // Log-loss = −(ln 0.8 + ln 0.2)/2 = 0.916290731874155.
    let report = score_cases(&[case("a", 0.8, true), case("b", 0.8, false)]).unwrap();
    approx(report.brier, 0.34);
    approx(report.log_loss, 0.916290731874155);
}

#[test]
fn reliability_bins_hand_computed_with_empty_bins_none() {
    use mitred_eval::ResolvedCase;
    let case = |id: &str, posterior: f64, outcome: bool| ResolvedCase {
        hypothesis_id: id.to_owned(),
        posterior_at_resolution: p(posterior),
        outcome,
    };
    // 0.05 → bin 0, 0.10 → bin 1 (lower-inclusive), 0.95 → bin 9.
    let report = score_cases(&[
        case("a", 0.05, false),
        case("b", 0.10, true),
        case("c", 0.95, true),
    ])
    .unwrap();
    assert_eq!(report.bins.len(), 10);
    assert_eq!(report.bins[0].count, 1);
    approx(report.bins[0].mean_predicted.unwrap(), 0.05);
    approx(report.bins[0].observed_frequency.unwrap(), 0.0);
    assert_eq!(report.bins[1].count, 1);
    approx(report.bins[1].observed_frequency.unwrap(), 1.0);
    assert_eq!(report.bins[9].count, 1);
    approx(report.bins[9].lower, 0.9);
    approx(report.bins[9].upper, 1.0);
    // Empty bin: None, never NaN.
    assert_eq!(report.bins[5].count, 0);
    assert_eq!(report.bins[5].mean_predicted, None);
    assert_eq!(report.bins[5].observed_frequency, None);
}

#[test]
fn scoring_refuses_empty_and_unresolved() {
    assert_eq!(score_cases(&[]).unwrap_err(), ScoringError::Empty);
    assert_eq!(
        score(&EvalLog::new().state().clone()).unwrap_err(),
        ScoringError::Empty
    );

    let mut log = EvalLog::new();
    log.register(Hypothesis::new("b-open", "claim", p(0.5)).unwrap())
        .unwrap();
    log.register(Hypothesis::new("a-open", "claim", p(0.5)).unwrap())
        .unwrap();
    log.register(Hypothesis::new("c-done", "claim", p(0.5)).unwrap())
        .unwrap();
    log.resolve("c-done", ResolutionOutcome::Confirmed, "t")
        .unwrap();
    // Refuses rather than scoring only c-done; ids sorted.
    assert_eq!(
        score(log.state()).unwrap_err(),
        ScoringError::Unresolved {
            hypothesis_ids: vec!["a-open".to_owned(), "b-open".to_owned()]
        }
    );
    assert_eq!(
        mitred_eval::score_cases_with_bins(
            &[mitred_eval::ResolvedCase {
                hypothesis_id: "x".to_owned(),
                posterior_at_resolution: p(0.5),
                outcome: true,
            }],
            0,
        )
        .unwrap_err(),
        ScoringError::InvalidBinCount(0)
    );
}

#[test]
fn scoring_a_fully_resolved_state_end_to_end() {
    // h1: 0.5 + ln9 → 0.9, confirmed. h2: 0.5 − ln9 → 0.1, refuted.
    // Same hand values as the case-list test: Brier 0.01, LL −ln 0.9.
    let mut log = EvalLog::new();
    for id in ["h1", "h2"] {
        log.register(Hypothesis::new(id, "claim", p(0.5)).unwrap())
            .unwrap();
    }
    log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap();
    log.record_evidence(manual("e2", "h2", -9f64.ln())).unwrap();
    log.resolve("h1", ResolutionOutcome::Confirmed, "t")
        .unwrap();
    log.resolve("h2", ResolutionOutcome::Refuted, "t").unwrap();
    let report = score(log.state()).unwrap();
    approx(report.brier, 0.01);
    approx(report.log_loss, 0.10536051565782628);
}

#[test]
fn replay_rebuilds_identical_state_and_json_lines_roundtrip() {
    let mut log = EvalLog::new();
    let (h, _) = Hypothesis::from_prior_inputs(
        "grc2-create-gate",
        "non-entitled principals can write permission rows",
        PriorInputs {
            severity: Severity::High,
            confidence: Confidence::High,
            intel: IntelVerdict::NoMatch,
            framework_mapped: true,
        },
    )
    .unwrap();
    log.register(h).unwrap();
    log.register(Hypothesis::new("h2", "second claim", p(0.3)).unwrap())
        .unwrap();
    let ev = EvidenceItem::with_suggested_llr(
        "oracle-1",
        "grc2-create-gate",
        EvidenceKind::OracleDiff {
            diverged: true,
            summary: "Node 403, Rust 200 with row created".to_owned(),
        },
        "fork replay :8074",
        "2026-12-18T00:00:00Z",
    )
    .unwrap();
    log.record_evidence(ev.clone()).unwrap();
    log.record_evidence(ev).unwrap(); // duplicate, recorded
    log.record_evidence(manual("e2", "h2", -1.0)).unwrap();
    log.resolve("h2", ResolutionOutcome::Refuted, "2026-12-18T02:00:00Z")
        .unwrap();

    // Replay from events == live state, exactly.
    let replayed = EvalLog::replay(log.events()).unwrap();
    assert_eq!(replayed, *log.state());

    // JSON Lines roundtrip == original log, and serialization is stable.
    let text = log.to_json_lines();
    assert_eq!(text, log.to_json_lines());
    let restored = EvalLog::from_json_lines(&text).unwrap();
    assert_eq!(restored, log);
    assert_eq!(restored.to_json_lines(), text);
}

#[test]
fn json_lines_reject_blank_lines_and_invalid_events_with_line_numbers() {
    let mut log = log_with(0.5);
    log.record_evidence(manual("e1", "h1", 1.0)).unwrap();
    let text = log.to_json_lines();

    let with_blank = format!("{text}\n");
    assert!(matches!(
        EvalLog::from_json_lines(&with_blank),
        Err(EvalError::JsonLine { line: 3, .. })
    ));

    // Semantically invalid event (LLR 999) is blamed on its own line.
    let bad = format!(
        "{text}{{\"event\":\"evidence_recorded\",\"evidence\":{{\"id\":\"e9\",\"hypothesis_id\":\"h1\",\"kind\":{{\"kind\":\"manual\",\"note\":\"x\"}},\"log_likelihood_ratio\":999.0,\"provenance\":\"p\",\"recorded_at\":\"t\"}}}}\n"
    );
    assert!(matches!(
        EvalLog::from_json_lines(&bad),
        Err(EvalError::JsonLine { line: 3, .. })
    ));

    // A hypothesis smuggled in as already-resolved is rejected: resolution
    // only happens through a Resolved event.
    let smuggled = "{\"event\":\"hypothesis_registered\",\"hypothesis\":{\"id\":\"h\",\"claim\":\"c\",\"prior\":0.5,\"novelty_flag\":false,\"state\":{\"state\":\"resolved\",\"outcome\":\"confirmed\",\"posterior_at_resolution\":0.99,\"resolved_at\":\"t\"}}}\n";
    assert!(matches!(
        EvalLog::from_json_lines(smuggled),
        Err(EvalError::JsonLine { line: 1, .. })
    ));
}

#[test]
fn evidence_applies_in_recorded_order_not_timestamp_order() {
    let mut log = log_with(0.5);
    let late = EvidenceItem::new(
        "e-late-clock",
        "h1",
        EvidenceKind::Manual {
            note: "x".to_owned(),
        },
        1.0,
        "test",
        "2026-12-18T23:59:59Z",
    )
    .unwrap();
    let early = EvidenceItem::new(
        "e-early-clock",
        "h1",
        EvidenceKind::Manual {
            note: "x".to_owned(),
        },
        1.0,
        "test",
        "2026-12-18T00:00:01Z",
    )
    .unwrap();
    log.record_evidence(late).unwrap();
    log.record_evidence(early).unwrap();
    let ids: Vec<&str> = log
        .state()
        .record("h1")
        .unwrap()
        .evidence()
        .iter()
        .map(|e| e.id())
        .collect();
    assert_eq!(ids, ["e-late-clock", "e-early-clock"]);
}

#[test]
fn posterior_saturates_below_certainty_and_log_loss_stays_finite() {
    // Raw log-odds 60 would round sigmoid to exactly 1.0 in f64; the
    // projection saturates at sigmoid(36) < 1 instead.
    let mut log = log_with(0.5);
    for i in 0..3 {
        log.record_evidence(manual(&format!("e{i}"), "h1", 20.0))
            .unwrap();
    }
    let record = log.state().record("h1").unwrap();
    approx(record.posterior_log_odds(), 60.0);
    let posterior = record.posterior().get();
    assert!(posterior < 1.0 && posterior > 0.999999999999999);
    assert_eq!(record.verdict(), Verdict::Verified);
    // Even resolved against the loop, log-loss is finite: −ln(1−p) with
    // p = sigmoid(36) rounded to f64 spacing below 1.0 gives ≈36.04, not ∞.
    log.resolve("h1", ResolutionOutcome::Refuted, "t").unwrap();
    let report = score(log.state()).unwrap();
    assert!(report.log_loss.is_finite());
    assert!(report.log_loss > 36.0 && report.log_loss < 36.1);
}

#[test]
fn n_quads_are_sorted_escaped_and_in_findings_graph() {
    let mut log = EvalLog::new();
    log.register(
        Hypothesis::new(
            "a/b:c",
            "claim with \"quotes\", a \\ backslash\nand a newline",
            p(0.5),
        )
        .unwrap()
        .with_novelty_flag(true),
    )
    .unwrap();
    let quads = to_n_quads(log.state());
    assert_eq!(quads, to_n_quads(log.state()), "deterministic");
    let lines: Vec<&str> = quads.lines().collect();
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(lines, sorted, "lines sorted");
    assert!(
        lines
            .iter()
            .all(|l| l.ends_with("<urn:mitred:graph:findings> ."))
    );
    // Id percent-encoded into the subject IRI.
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("<urn:mitred:finding:a%2Fb%3Ac>"))
    );
    assert!(quads.contains("\"claim with \\\"quotes\\\", a \\\\ backslash\\nand a newline\""));
    assert!(quads.contains("<urn:mitred:eval:prior> \"0.500000000000\""));
    assert!(quads.contains("<urn:mitred:eval:posterior> \"0.500000000000\""));
    assert!(quads.contains("<urn:mitred:eval:verdict> \"inconclusive\""));
    assert!(quads.contains("<urn:mitred:eval:noveltyFlag> \"true\""));
    assert!(quads.contains("<urn:mitred:eval:state> \"open\""));
    // Empty state projects to empty output, not a stray newline.
    assert_eq!(to_n_quads(EvalLog::new().state()), "");
}

#[test]
fn n_quads_record_resolution_outcome_and_frozen_posterior() {
    let mut log = log_with(0.5);
    log.record_evidence(manual("e1", "h1", 9f64.ln())).unwrap();
    log.resolve("h1", ResolutionOutcome::Confirmed, "t")
        .unwrap();
    let quads = to_n_quads(log.state());
    assert!(quads.contains("<urn:mitred:eval:state> \"resolved\""));
    assert!(quads.contains("<urn:mitred:eval:resolutionOutcome> \"confirmed\""));
    assert!(quads.contains("<urn:mitred:eval:posteriorAtResolution> \"0.900000000000\""));
    assert!(quads.contains("<urn:mitred:eval:evidenceCount> \"1\""));
}
