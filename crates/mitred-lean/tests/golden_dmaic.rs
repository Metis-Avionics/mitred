//! The golden DMAIC report — the synthetic finding-rate-reduction project.
//!
//! The fixture project: the scanner false-positive rate on a cyber-ops
//! estate rides too high; the DMAIC project walks all five phases through
//! the machine-checked gate (including the honest Black Belt rule:
//! Measure's I-MR baseline + a PASSING attribute-agreement MSA — the
//! scanners themselves being the measurement system under study — before
//! Analyze/Improve are allowed to make claims).
//!
//! Data generation is deterministic (the crate's splitmix64, convention
//! seed 42), so the report is byte-stable across runs and machines — the
//! test renders it twice, asserts equality, and then compares against the
//! committed fixture. Regenerate deliberately:
//!   MITRED_LEAN_WRITE_GOLDEN=1 cargo test -p mitred-lean --test golden_dmaic
//! (a regeneration is a reviewed fixture change, never a side effect).

#![forbid(unsafe_code)]

use mitred_lean::dmaic::*;
use mitred_lean::doe;
use mitred_lean::msa;
use mitred_lean::numeric::MC_SEED;
use mitred_lean::numeric::SplitMix64;
use mitred_lean::report;
use mitred_lean::spc;
use mitred_lean::state::DmaicPhase;

/// The deterministic baseline: 30 days of false-positive counts per day
/// (the instrument's own daily readout pattern, seeded).
fn baseline_series() -> Vec<f64> {
    let mut rng = SplitMix64::new(MC_SEED);
    (0..30)
        .map(|_| {
            // 40 +/- ~3.8 per day (Poisson-ish count rendered as individuals)
            40.0 + 3.8 * rng.next_standard_normal()
        })
        .collect()
}

/// The fixture MSA: the scanner triage (scanners + the analyst as raters)
/// over 20 findings, three categories. The raters agree substantially —
/// the MSA PASSES.
fn fixture_attribute_msa() -> msa::AttributeAgreementReport {
    // 20 items x 3 raters; categories: 0=exploit, 1=false-positive, 2=undetermined.
    // Raters agree on 17 items (one rater wobbles on 3).
    let base = [
        0usize, 1, 1, 0, 2, 1, 1, 0, 1, 1, 0, 1, 2, 1, 1, 0, 1, 1, 0, 1,
    ];
    let ratings: Vec<Vec<usize>> = base
        .iter()
        .enumerate()
        .map(|(i, &truth)| {
            if matches!(i, 4 | 9 | 13) {
                vec![truth, truth, (truth + 2) % 3]
            } else {
                vec![truth, truth, truth]
            }
        })
        .collect();
    msa::attribute_agreement(&ratings).expect("the fixture MSA parses")
}

#[test]
fn golden_dmaic_report_is_byte_stable_and_matches_the_fixture() {
    let golden = include_str!("../../../fixtures/golden-dmaic.md");
    let rendered = build_project_and_render();
    // Two-run byte equality (the contract, asserted before the fixture).
    let again = build_project_and_render();
    assert_eq!(
        rendered, again,
        "the DMAIC golden report is byte-stable by contract"
    );
    if std::env::var("MITRED_LEAN_WRITE_GOLDEN").ok().as_deref() == Some("1") {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/golden-dmaic.md"
        );
        std::fs::write(path, &rendered).expect("writing the golden fixture");
        eprintln!("golden-dmaic.md regenerated at {path}");
        panic!(
            "REGENERATED — run the test again without MITRED_LEAN_WRITE_GOLDEN to verify the byte-equality, then commit the new fixture"
        );
    }
    assert_eq!(
        rendered, golden,
        "the rendered report diverged from fixtures/golden-dmaic.md — regenerate deliberately (MITRED_LEAN_WRITE_GOLDEN=1) and review the diff"
    );
}

/// The full five-phase walk (mirrored by the phase-machine tests). Returns
/// the rendered report.
fn build_project_and_render() -> String {
    let define = DefineArtifacts {
        charter: Charter {
            problem: "the scanner false-positive rate floods the triage queue (40+/day, ~6/10 judged junk by the analyst)".to_string(),
            goal: "cut the false-positive rate by 50% within one quarter without losing a true positive".to_string(),
            in_scope: vec![
                "the aggregate scanner ledger (zap/nuclei/sqlmap)".to_string(),
                "the triage verdict process".to_string(),
            ],
            out_of_scope: vec![
                "the scanning tools' own scoring engines (vendor)".to_string(),
                "the ingest pipeline's contract surface".to_string(),
            ],
        },
        ctq_tree: CtqTree {
            root: "the triage queue is trustworthy".to_string(),
            branches: vec![
                CtqBranch {
                    driver: "queue volume".to_string(),
                    metric: "false positives per day".to_string(),
                    target_value: 20.0,
                    unit: "count/day".to_string(),
                },
                CtqBranch {
                    driver: "detection fidelity".to_string(),
                    metric: "true-positive retention".to_string(),
                    target_value: 1.0,
                    unit: "fraction (no loss)".to_string(),
                },
            ],
        },
        stakeholders: vec![
            Stakeholder { name: "the analyst".to_string(), role: "triage owner".to_string(), in_scope: true },
            Stakeholder { name: "the scanner pipeline".to_string(), role: "measurement system".to_string(), in_scope: true },
            Stakeholder { name: "the client's SOC".to_string(), role: "consumer of the readout".to_string(), in_scope: true },
            Stakeholder { name: "the vendor's scanner team".to_string(), role: "out of scope (consulted)".to_string(), in_scope: false },
        ],
    };
    let grc = GrcLinkage {
        client_id: "grc-client-mitred-self".to_string(),
        process_id: "grc-process-triage-finding-rate".to_string(),
    };
    let mut project = DmaicProject::start(
        "finding-rate reduction (synthetic cyber-ops fixture)",
        grc,
        define,
    )
    .expect("the fixture Define record is complete");

    // Measure: I-MR baseline + attribute-agreement MSA (the scanner is the
    // measurement system).
    let baseline = baseline_series();
    let chart = spc::i_mr_chart(&baseline).expect("baseline I-MR");
    let msa_report = fixture_attribute_msa();
    let measure = MeasureArtifacts {
        spc_baseline: SpcBaseline {
            metric: "false positives per day".to_string(),
            unit: "count/day".to_string(),
            chart: BaselineChart::Imr(chart),
        },
        msa: MsaGate {
            instrument: "the scanner triage verdict (2 scanners + the analyst)".to_string(),
            evidence: MsaEvidence::AttributeAgreement(Box::new(msa_report)),
        },
        data_provenance: "deterministic synthetic fixture (splitmix64, seed 42): 30 daily counts; the MSA items are the fixture's 20 verdicts".to_string(),
    };
    project
        .advance(DmaicPhase::Measure)
        .expect("Define gate holds");
    project.record_measure(measure).expect("in Measure");

    // Analyze: the Pareto over the false-positive classes (the POT classes
    // of record), the fishbone, the hypothesis test (paired two-sample t
    // on the suppression batch), root causes.
    let pareto = Pareto::new(vec![
        ("cache-header noise".to_string(), 11.0),
        ("version banner noise".to_string(), 7.0),
        ("path-normalization noise".to_string(), 6.0),
        ("alert duplication".to_string(), 4.0),
        ("true positives (protect, not noise)".to_string(), 12.0),
    ]);
    let paired = mitred_lean::numeric::paired_t_test(
        &[40.1, 38.9, 41.2, 39.8, 40.5, 39.2, 40.9, 39.5],
        &[21.3, 20.8, 21.9, 20.1, 21.0, 20.4, 21.6, 20.7],
    )
    .expect("the paired test computes");
    let hypothesis = HypothesisResult {
        name: "paired t: pre-pilot vs post-batch daily false positives".to_string(),
        statistic: paired.t,
        p_value: paired.p_value,
        alpha: 0.05,
        reject_null: paired.p_value < 0.05,
    };
    let analyze = AnalyzeArtifacts {
        pareto,
        fishbone: Fishbone {
            categories: vec![
                (
                    "methods".to_string(),
                    vec![
                        "the scan cadence outruns the allowlist".to_string(),
                        "the suppression rules lack fingerprinting".to_string(),
                    ],
                ),
                (
                    "tools".to_string(),
                    vec!["the plugins ship defaults that scan static assets".to_string()],
                ),
                (
                    "data".to_string(),
                    vec!["the response cache-control headers were never curated".to_string()],
                ),
                (
                    "people".to_string(),
                    vec!["the analyst verdicts feed back too slowly".to_string()],
                ),
                (
                    "measurement".to_string(),
                    vec!["the scan posture treats passive as active on shared paths".to_string()],
                ),
                (
                    "environment".to_string(),
                    vec!["the test instance mirrors production headers".to_string()],
                ),
            ],
        },
        hypothesis: Some(hypothesis),
        root_causes: vec![
            RootCause {
                statement: "the cache-header class is scanner-native noise, not a finding"
                    .to_string(),
                evidence: "the Pareto: the largest noise class, confirmed by the analyst verdicts"
                    .to_string(),
                addresses: vec!["cache-header noise".to_string()],
            },
            RootCause {
                statement: "the version-banner class fires on every response with a server header"
                    .to_string(),
                evidence: "the fixture counts: 7/day at a stable pattern".to_string(),
                addresses: vec!["version banner noise".to_string()],
            },
        ],
    };
    project
        .advance(DmaicPhase::Analyze)
        .expect("the honest Black Belt gate holds (baseline + passing MSA)");
    project.record_analyze(analyze).expect("in Analyze");

    // Improve: the weighted decision + the pilot DOE (2^3 on the
    // suppression knobs, 2 replicates).
    let candidates = vec![
        SolutionCandidate {
            name: "fingerprinted suppression rules".to_string(),
            scores: vec![
                ("impact".to_string(), 0.4, 5.0),
                ("effort".to_string(), 0.3, 2.0),
                ("risk of lost findings".to_string(), 0.3, 1.5),
            ],
        },
        SolutionCandidate {
            name: "cadence + posture retune".to_string(),
            scores: vec![
                ("impact".to_string(), 0.4, 3.0),
                ("effort".to_string(), 0.3, 4.0),
                ("risk of lost findings".to_string(), 0.3, 4.5),
            ],
        },
        SolutionCandidate {
            name: "analyst-side auto-close".to_string(),
            scores: vec![
                ("impact".to_string(), 0.4, 3.5),
                ("effort".to_string(), 0.3, 4.5),
                ("risk of lost findings".to_string(), 0.3, 1.0),
            ],
        },
    ];
    let selection = WeightedDecision::decide(&candidates);
    let design = doe::full_factorial(
        vec![
            "threshold".to_string(),
            "allowlist".to_string(),
            "cadence".to_string(),
        ],
        2,
    )
    .expect("design");
    let responses: Vec<f64> = design
        .runs
        .iter()
        .enumerate()
        .flat_map(|(cell, row)| {
            (0..design.replicates).map(move |rep| {
                let mut g_noise =
                    11.0 + 2.0 * row[0] + 3.0 * row[1] + 1.0 * row[2] + 0.5 * row[0] * row[1];
                let mut jitter_seed = SplitMix64::new(MC_SEED + (cell as u64) * 7 + rep as u64 + 1);
                g_noise += 0.4 * jitter_seed.next_standard_normal();
                g_noise
            })
        })
        .collect();
    let anova = doe::factorial_anova(&design, &[10.5, 10.9, 10.2], &responses).expect("anova");
    let pilot = PilotDoe {
        design_label: anova.design_label.clone(),
        significant_terms: anova
            .effects
            .iter()
            .filter(|e| e.p.is_some_and(|p| p < 0.05))
            .map(|e| (e.term.clone(), e.estimate, e.p))
            .collect(),
        chosen_setting: "threshold +1 (tighten), allowlist +1 (fingerprint the cache-header class), cadence -1 (half rate on static assets)".to_string(),
    };
    let improve = ImproveArtifacts {
        candidates,
        selection,
        pilot: Some(pilot),
    };
    project
        .advance(DmaicPhase::Improve)
        .expect("Analyze artifacts verified");
    project.record_improve(improve).expect("in Improve");

    // Control: the p-chart monitoring (the post-pilot daily false-positive
    // proportion), the control plan, the OCAP.
    let post_defectives: Vec<f64> = vec![2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0];
    let post_ns: Vec<f64> = vec![40.0; 10];
    let monitoring = spc::attribute_chart(spc::AttributeChartKind::P, &post_defectives, &post_ns)
        .expect("p chart");
    let control = ControlArtifacts {
        control_plan: vec![
            ControlRow {
                metric: "false positives per day".to_string(),
                method: "p-chart on the daily ledger (post-pilot)".to_string(),
                reaction: "re-open the OCAP: check the allowlist fingerprints before touching the scanner posture".to_string(),
                grc_task: "grc-task-triage-spcontrol".to_string(),
            },
            ControlRow {
                metric: "true-positive retention".to_string(),
                method: "daily audit sample of closed findings".to_string(),
                reaction: "roll back the cadence change for the affected scanner only".to_string(),
                grc_task: "grc-task-tpretention-audit".to_string(),
            },
        ],
        monitoring: SpcBaseline {
            metric: "false-positive proportion (post-pilot)".to_string(),
            unit: "fraction".to_string(),
            chart: BaselineChart::Attribute(Box::new(monitoring)),
        },
        ocap: vec![
            OcapRule {
                trigger: "any Nelson rule fires on the p-chart".to_string(),
                action: "freeze the suppression rollout; re-fingerprint; resume only after two clean days".to_string(),
            },
            OcapRule {
                trigger: "two consecutive daily audits lose a true positive".to_string(),
                action: "revert the affected cadence change and re-run the pilot DOE branch".to_string(),
            },
        ],
    };
    project
        .advance(DmaicPhase::Control)
        .expect("Improve artifacts verified");
    project.record_control(control).expect("in Control");
    project.close().expect("the control plan is complete");
    report::render_dmaic(&project)
}
