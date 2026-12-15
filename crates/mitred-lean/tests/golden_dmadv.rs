//! The golden DMADV report — the self-dogfood pipeline onboarding project.
//!
//! The DMADV engine applied to a new-process design: the mitred CI
//! pipeline itself (the same self-referential posture the repository's
//! dogfood doctrine lives by). Byte-stable, two-run, committed fixture —
//! regenerate deliberately with MITRED_LEAN_WRITE_GOLDEN=1.

#![forbid(unsafe_code)]

use mitred_lean::capability;
use mitred_lean::dmadv::*;
use mitred_lean::dmaic::{GrcLinkage, MsaEvidence, MsaGate};
use mitred_lean::msa;
use mitred_lean::numeric::{MC_SEED, SplitMix64};
use mitred_lean::report;
use mitred_lean::state::DmadvPhase;

#[test]
fn golden_dmadv_report_is_byte_stable_and_matches_the_fixture() {
    let golden = include_str!("../../../fixtures/golden-dmadv.md");
    let rendered = build_project_and_render();
    let again = build_project_and_render();
    assert_eq!(
        rendered, again,
        "the DMADV golden report is byte-stable by contract"
    );
    if std::env::var("MITRED_LEAN_WRITE_GOLDEN").ok().as_deref() == Some("1") {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/golden-dmadv.md"
        );
        std::fs::write(path, &rendered).expect("writing the golden fixture");
        eprintln!("golden-dmadv.md regenerated at {path}");
        panic!(
            "REGENERATED — run the test again without MITRED_LEAN_WRITE_GOLDEN to verify byte-equality, then commit the new fixture"
        );
    }
    assert_eq!(
        rendered, golden,
        "the rendered report diverged from fixtures/golden-dmadv.md — regenerate deliberately (MITRED_LEAN_WRITE_GOLDEN=1) and review the diff"
    );
}

/// The whole five-phase DMADV walk, deterministically.
fn build_project_and_render() -> String {
    let mut project = DmadvProject::build("the mitred CI self-dogfood pipeline (DMADV onboarding)");
    project
        .record_define(DmadvDefine {
            opportunity: "the mitred repository CI (raw-git sha256 materialization + sibling pins) is the new process".to_string(),
            qfd: vec![
                QfdRow {
                    requirement: "the pipeline resolves byte-exactly everywhere".to_string(),
                    metric: "locked resolve".to_string(),
                    target: "cargo metadata --locked green on every run".to_string(),
                    traced_to: vec!["the pinned sibling clones".to_string(), "the sha256 raw materialization".to_string()],
                },
                QfdRow {
                    requirement: "the readout lands without rewriting history".to_string(),
                    metric: "rolling commit".to_string(),
                    target: "fast-forward-only, [skip ci]".to_string(),
                    traced_to: vec!["the retry loop".to_string()],
                },
            ],
            stakeholders: vec!["the wave runners".to_string(), "the consumer watch pipeline".to_string()],
            grc: GrcLinkage {
                client_id: "grc-client-mitred-self".to_string(),
                process_id: "grc-process-ci-onboarding".to_string(),
            },
        })
        .expect("define from the Define phase");
    project
        .advance(DmadvPhase::Measure)
        .expect("the Define gate holds");
    let mut rng = SplitMix64::new(MC_SEED);
    let baseline_values: Vec<f64> = (0..24)
        .map(|_| 22.0 + 1.6 * rng.next_standard_normal())
        .collect();
    project
        .record_measure(DmadvMeasure {
            baseline: BaselineSeries {
                metric: "pipeline cycle time".to_string(),
                unit: "minutes".to_string(),
                values: baseline_values,
            },
            msa: MsaGate {
                instrument: "the cycle-time measurement (two timing observers over three runbooks)"
                    .to_string(),
                evidence: MsaEvidence::GageRr(Box::new(
                    msa::gage_rr(&[
                        // part (runbook) x operator x replicate: the observers
                        // time the same three runbooks twice each; the runbooks
                        // dominate (a good gage).
                        vec![vec![21.0, 21.2], vec![21.4, 21.1]],
                        vec![vec![22.3, 22.1], vec![22.4, 22.2]],
                        vec![vec![24.1, 23.9], vec![24.2, 24.0]],
                    ])
                    .expect("the fixture gage parses"),
                )),
            },
        })
        .expect("measure from the Measure phase");
    project
        .advance(DmadvPhase::Analyze)
        .expect("the Measure gate holds (baseline + MSA pass)");
    project
        .record_analyze(DmadvAnalyze {
            concepts: vec![
                ("one materialization module shared by both jobs".to_string(), "the lowest residual risk: one doctrine, two callers".to_string()),
                ("per-job inline scripts".to_string(), "rejected: the doctrine drifts between jobs".to_string()),
            ],
            direction: "one materialization doctrine, inline but byte-identical, pinned per living.toml cadence".to_string(),
        })
        .expect("analyze from the Analyze phase");
    project
        .advance(DmadvPhase::Design)
        .expect("the Analyze gate holds");
    project
        .record_design(DmadvDesign {
            scorecard: vec![
                ScorecardRow {
                    criterion: "reproducibility".to_string(),
                    weight: 0.4,
                    score: 5.0,
                },
                ScorecardRow {
                    criterion: "loudness of failure".to_string(),
                    weight: 0.3,
                    score: 4.5,
                },
                ScorecardRow {
                    criterion: "bump cost (one commit)".to_string(),
                    weight: 0.3,
                    score: 4.0,
                },
            ],
            tolerances: vec![
                ToleranceAssignment {
                    component: "the mitred materialization".to_string(),
                    tolerance: "64-hex pin byte-equal assert".to_string(),
                    reason: "the pin is the identity of the run — zero tolerance".to_string(),
                },
                ToleranceAssignment {
                    component: "the sibling pins".to_string(),
                    tolerance: "40-hex + version-string asserts".to_string(),
                    reason: "the version strings carry the lock contract".to_string(),
                },
            ],
        })
        .expect("design from the Design phase");
    // Verify: capability on the new design's cycle time (the same series
    // family, post-design), against Cpk >= 1.0 on a 15-30 minute spec.
    let verify_values: Vec<f64> = (0..40)
        .map(|_| 22.5 + 1.0 * rng.next_standard_normal())
        .collect();
    let cap =
        capability::capability(&verify_values, 1.0, Some(15.0), Some(30.0)).expect("capability");
    project
        .advance(DmadvPhase::Verify)
        .expect("the Design gate holds");
    project
        .record_verify(DmadvVerify {
            capability: cap,
            criterion: VerifyCriterion::CpkAtLeast(1.0),
        })
        .expect("verify from the Verify phase");
    report::render_dmadv(&project)
}
