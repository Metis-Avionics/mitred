//! The phase-machine legality battery: illegal transitions refuse LOUDLY,
//! the honest Black Belt rule is machine-checked, and the MSA pass is
//! COMPUTED from evidence (never a stored flag).

#![forbid(unsafe_code)]

use mitred_lean::dmadv::*;
use mitred_lean::dmaic::*;
use mitred_lean::error::LeanError;
use mitred_lean::msa;
use mitred_lean::state::{DmadvPhase, DmaicPhase};

fn small_define() -> DefineArtifacts {
    DefineArtifacts {
        charter: Charter {
            problem: "the finding rate is too noisy".to_string(),
            goal: "halve the noise without losing findings".to_string(),
            in_scope: vec!["the ledger".to_string()],
            out_of_scope: vec!["the vendor".to_string()],
        },
        ctq_tree: CtqTree {
            root: "trustworthy triage".to_string(),
            branches: vec![CtqBranch {
                driver: "queue volume".to_string(),
                metric: "false positives per day".to_string(),
                target_value: 20.0,
                unit: "count/day".to_string(),
            }],
        },
        stakeholders: vec![Stakeholder {
            name: "the analyst".to_string(),
            role: "triage owner".to_string(),
            in_scope: true,
        }],
    }
}

fn passing_msa() -> MsaGate {
    // 10 items, two raters, full agreement -> almost-perfect kappa.
    let ratings: Vec<Vec<usize>> = (0..10).map(|i| vec![i % 3, i % 3]).collect();
    MsaGate {
        instrument: "the fixture rater pair".to_string(),
        evidence: MsaEvidence::AttributeAgreement(Box::new(
            msa::attribute_agreement(&ratings).expect("parses"),
        )),
    }
}

fn failing_msa() -> MsaGate {
    // Worst-case disagreement: the two raters disagree on every item.
    let ratings: Vec<Vec<usize>> = (0..10).map(|i| vec![i % 2, (i + 1) % 2]).collect();
    MsaGate {
        instrument: "the disagreeing fixture pair".to_string(),
        evidence: MsaEvidence::AttributeAgreement(Box::new(
            msa::attribute_agreement(&ratings).expect("parses"),
        )),
    }
}

fn measure_artifacts(msa_gate: MsaGate) -> MeasureArtifacts {
    let values: Vec<f64> = (0..25).map(|i| (i as f64 % 7.0 - 3.0) * 0.25).collect();
    MeasureArtifacts {
        spc_baseline: SpcBaseline {
            metric: "count/day".to_string(),
            unit: "count/day".to_string(),
            chart: BaselineChart::Imr(mitred_lean::spc::i_mr_chart(&values).expect("parses")),
        },
        msa: msa_gate,
        data_provenance: "fixture".to_string(),
    }
}

fn small_analyze() -> AnalyzeArtifacts {
    AnalyzeArtifacts {
        pareto: Pareto::new(vec![("noise".to_string(), 10.0)]),
        fishbone: Fishbone {
            categories: vec![("methods".to_string(), vec!["cadence".to_string()])],
        },
        hypothesis: None,
        root_causes: vec![RootCause {
            statement: "cadence".to_string(),
            evidence: "counts".to_string(),
            addresses: vec!["noise".to_string()],
        }],
    }
}

fn small_improve() -> ImproveArtifacts {
    ImproveArtifacts {
        candidates: vec![SolutionCandidate {
            name: "retune".to_string(),
            scores: vec![("impact".to_string(), 1.0, 5.0)],
        }],
        selection: WeightedDecision::decide(&[SolutionCandidate {
            name: "retune".to_string(),
            scores: vec![("impact".to_string(), 1.0, 5.0)],
        }]),
        pilot: None,
    }
}

fn small_control() -> ControlArtifacts {
    let values: Vec<f64> = (0..25).map(|i| (i as f64 % 5.0) * 0.25).collect();
    ControlArtifacts {
        control_plan: vec![ControlRow {
            metric: "count/day".to_string(),
            method: "p-chart".to_string(),
            reaction: "OCAP".to_string(),
            grc_task: "grc-task-1".to_string(),
        }],
        monitoring: SpcBaseline {
            metric: "count/day".to_string(),
            unit: "count/day".to_string(),
            chart: BaselineChart::Imr(mitred_lean::spc::i_mr_chart(&values).expect("parses")),
        },
        ocap: vec![OcapRule {
            trigger: "Nelson fires".to_string(),
            action: "freeze".to_string(),
        }],
    }
}

#[test]
fn illegal_transitions_refuse_loudly_by_name() {
    let mut project = DmaicProject::start(
        "probe",
        GrcLinkage {
            client_id: "c".to_string(),
            process_id: "p".to_string(),
        },
        small_define(),
    )
    .expect("define");
    // Skipping straight to Analyze is a named, loud refusal.
    let err = project.advance(DmaicPhase::Analyze).unwrap_err();
    match &err {
        LeanError::PhaseGateRefused { from, to, missing } => {
            assert_eq!(from.as_str(), "Define");
            assert_eq!(to.as_str(), "Analyze");
            assert!(
                missing.contains("SPC baseline"),
                "the refusal names the missing artifact: {missing}"
            );
        }
        other => panic!("expected a phase-gate refusal, got {other:?}"),
    }
    // Backwards is refused with the same loudness.
    project
        .advance(DmaicPhase::Measure)
        .expect("the first step is legal");
    project
        .record_measure(measure_artifacts(passing_msa()))
        .expect("record");
    let err = project.advance(DmaicPhase::Define).unwrap_err();
    assert!(matches!(err, LeanError::PhaseGateRefused { .. }));
}

#[test]
fn the_honest_black_belt_gate_refuses_a_failing_msa() {
    let mut project = DmaicProject::start(
        "probe-fail",
        GrcLinkage {
            client_id: "c".to_string(),
            process_id: "p".to_string(),
        },
        small_define(),
    )
    .expect("define");
    project.advance(DmaicPhase::Measure).expect("legal");
    project
        .record_measure(measure_artifacts(failing_msa()))
        .expect("record");
    let err = project.advance(DmaicPhase::Analyze).unwrap_err();
    match &err {
        LeanError::PhaseGateRefused { missing, .. } => {
            assert!(
                missing.contains("PASSING MSA"),
                "the honest Black Belt refusal names the MSA: {missing}"
            );
        }
        other => panic!("expected the MSA refusal, got {other:?}"),
    }
    // A passing MSA opens the same gate.
    let mut project = DmaicProject::start(
        "probe-pass",
        GrcLinkage {
            client_id: "c".to_string(),
            process_id: "p".to_string(),
        },
        small_define(),
    )
    .expect("define");
    project.advance(DmaicPhase::Measure).expect("legal");
    project
        .record_measure(measure_artifacts(passing_msa()))
        .expect("record");
    project
        .advance(DmaicPhase::Analyze)
        .expect("the passing MSA opens Analyze");
}

#[test]
fn improve_never_happens_without_the_whole_chain() {
    // Even with Improve artifacts IN HAND, the machine re-verifies the
    // chain: no Measure record -> no Improve phase, no exceptions.
    let mut project = DmaicProject::start(
        "probe-chain",
        GrcLinkage {
            client_id: "c".to_string(),
            process_id: "p".to_string(),
        },
        small_define(),
    )
    .expect("define");
    project.advance(DmaicPhase::Measure).expect("legal");
    // Deliberately skip recording Measure artifacts.
    let err = project.advance(DmaicPhase::Improve).unwrap_err();
    match &err {
        LeanError::PhaseGateRefused { missing, .. } => {
            assert!(
                missing.contains("SPC baseline"),
                "chain verified: {missing}"
            );
            assert!(
                missing.contains("Analyze"),
                "the refusal is exhaustive: {missing}"
            );
        }
        other => panic!("expected the chain refusal, got {other:?}"),
    }
    // The full happy walk closes.
    project
        .record_measure(measure_artifacts(passing_msa()))
        .expect("record");
    project.advance(DmaicPhase::Analyze).expect("gate");
    project.record_analyze(small_analyze()).expect("record");
    project.advance(DmaicPhase::Improve).expect("gate");
    project.record_improve(small_improve()).expect("record");
    project.advance(DmaicPhase::Control).expect("gate");
    let err = project.record_control(small_control());
    assert!(err.is_ok());
    project.close().expect("the control plan is complete");
    assert!(project.closed);
}

#[test]
fn artifacts_record_only_from_their_own_phase() {
    let mut project = DmaicProject::start(
        "probe-phase",
        GrcLinkage {
            client_id: "c".to_string(),
            process_id: "p".to_string(),
        },
        small_define(),
    )
    .expect("define");
    let err = project
        .record_measure(measure_artifacts(passing_msa()))
        .unwrap_err();
    assert!(
        matches!(err, LeanError::PhaseGateRefused { .. }),
        "recording Measure artifacts from Define refuses"
    );
}

#[test]
fn dmadv_legality_mirrors_dmaic() {
    let mut project = DmadvProject::build("new-process probe");
    // Skipping Define is a named refusal.
    let err = project.advance(DmadvPhase::Measure).unwrap_err();
    match &err {
        LeanError::PhaseGateRefused { missing, .. } => {
            assert!(missing.contains("Define"), "named: {missing}");
        }
        other => panic!("expected the Define refusal, got {other:?}"),
    }
    project
        .record_define(DmadvDefine {
            opportunity: "onboard the self-dogfood pipeline".to_string(),
            qfd: vec![QfdRow {
                requirement: "the pipeline is reproducible".to_string(),
                metric: "cycle time".to_string(),
                target: "under 30 minutes".to_string(),
                traced_to: vec!["the pinned materialization".to_string()],
            }],
            stakeholders: vec!["the CI".to_string()],
            grc: GrcLinkage {
                client_id: "c".to_string(),
                process_id: "p".to_string(),
            },
        })
        .expect("record define");
    let err = project.advance(DmadvPhase::Design).unwrap_err();
    assert!(
        matches!(err, LeanError::PhaseGateRefused { .. }),
        "two-step skips refuse"
    );
    // Backwards refuses.
    let err = project.advance(DmadvPhase::Define).unwrap_err();
    assert!(matches!(err, LeanError::PhaseGateRefused { .. }));
}
