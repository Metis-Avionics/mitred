//! catalogue-bench — one-session benchmark harness for the whole
//! theDAF catalogue (2026-12-30). Every shim is measured against its
//! direct-call equivalent IN THE SAME PROCESS, SAME SESSION, so the
//! pairs carry comparative weight. All numbers are sandbox-host,
//! single-run-median-of-repeats, prototype scope. See ../README.md.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use daf_application::DataAccessFactory;
use daf_core::generic::Subject;
use daf_core::{
    AuthorizationError, Authorizer, JsonValue, PostInfo, QueryInfo, Repository, ResourceId, UserId,
};
use daf_repository::MemoryRepository;
use daf_six::SixCache;
use serde_json::json;

fn emit(bench: &str, per_op_ns: f64, iters: u64, note: &str) {
    println!(
        "{}",
        json!({"bench": bench, "per_op_ns": per_op_ns, "iters": iters,
               "per_op_us": per_op_ns / 1_000.0, "note": note})
    );
}

/// Median per-op ns over `repeats` rounds of `iters` calls.
fn bench_sync<F: FnMut()>(name: &str, iters: u64, repeats: usize, note: &str, mut f: F) {
    let mut samples: Vec<f64> = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        samples.push(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    emit(name, samples[samples.len() / 2], iters, note);
}

struct DemoAuthorizer;

#[async_trait]
impl Authorizer for DemoAuthorizer {
    async fn authorize(
        &self,
        _operation: &str,
        _resource_id: Option<&ResourceId>,
        _user: Option<&UserId>,
        _data: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> Result<(), AuthorizationError> {
        Ok(())
    }
}

fn finding_record(i: usize) -> HashMap<String, JsonValue> {
    json!({"finding_id": format!("F-{i}"), "technique": "T1190", "severity": "high"})
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), String> {
    // ============ theDAF core: factory + DataAccess =================
    let authorizer: Arc<dyn Authorizer> = Arc::new(DemoAuthorizer);

    // SixCache construction (theSix in-memory ladder via daf-six).
    bench_sync("sixcache_in_memory_create", 20, 5, "daf-six: SixCache::in_memory (L0-L2 stub tiers)", || {
        let s = SixCache::in_memory(Subject::new("bench", "bench")).expect("sixcache");
        std::hint::black_box(&s);
    });

    // Factory create, Six inlet.
    {
        let repository: Arc<dyn Repository<JsonValue>> = Arc::new(MemoryRepository::new());
        let six = Arc::new(SixCache::in_memory(Subject::new("bench", "bench")).map_err(|e| e.0)?);
        bench_sync("factory_create_six_inlet", 200, 5, "DataAccessFactory::with_six_cache(...).create()", || {
            let f = DataAccessFactory::with_six_cache(
                repository.clone(),
                six.clone(),
                None,
                Some(authorizer.clone()),
            );
            std::hint::black_box(f.create().expect("create"));
        });
    }
    // Factory create, plain MemoryCache inlet (daf-cache, deprecated path).
    {
        let repository: Arc<dyn Repository<JsonValue>> = Arc::new(MemoryRepository::new());
        let cache: Arc<dyn daf_core::Cache> = Arc::new(daf_cache::MemoryCache::new(1024));
        bench_sync("factory_create_plain_cache", 200, 5, "DataAccessFactory::new(MemoryCache).create()", || {
            let f = DataAccessFactory::new(repository.clone(), cache.clone(), None, Some(authorizer.clone()));
            std::hint::black_box(f.create().expect("create"));
        });
    }

    // DataAccess post/query through both inlets.
    for inlet in ["six", "plain"] {
        let repository: Arc<dyn Repository<JsonValue>> = Arc::new(MemoryRepository::new());
        let access = if inlet == "six" {
            let six = Arc::new(SixCache::in_memory(Subject::new("bench", "bench")).map_err(|e| e.0)?);
            DataAccessFactory::with_six_cache(repository, six, None, Some(authorizer.clone()))
        } else {
            let cache: Arc<dyn daf_core::Cache> = Arc::new(daf_cache::MemoryCache::new(65536));
            DataAccessFactory::new(repository, cache, None, Some(authorizer.clone()))
        }
        .create()
        .map_err(|e| e.to_string())?;

        let n = 2_000u64;
        let t = Instant::now();
        let mut ids = Vec::new();
        for i in 0..n {
            let r = access
                .post(PostInfo { resource_type: "finding".to_string(), data: finding_record(i as usize) }, None)
                .await
                .map_err(|e| e.to_string())?;
            ids.push(r.resource_id.expect("id"));
        }
        emit(&format!("dataaccess_post_{inlet}"), t.elapsed().as_nanos() as f64 / n as f64, n, "post per op, MemoryRepository");
        let t = Instant::now();
        for rid in &ids {
            let r = access
                .query(QueryInfo { resource_id: rid.clone(), filters: None, algorithm: None }, None)
                .await
                .map_err(|e| e.to_string())?;
            std::hint::black_box(r.data);
        }
        emit(&format!("dataaccess_query_{inlet}"), t.elapsed().as_nanos() as f64 / n as f64, n, "query per op (cache-hot after post)");
    }

    // ============ daf-prv vs direct prv =============================
    {
        use daf_prv::{ShockScenario, regime_stress};
        let scenario = ShockScenario {
            name: "cyber-attack-q3".to_string(),
            seed: 42,
            horizon: 12,
            initial: [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.2, 1.0],
            cyber_amplitude: 0.35,
        };
        bench_sync("daf_prv_regime_stress_64paths", 20, 5, "SHIM: daf_prv::regime_stress, 64 paths x 12 steps", || {
            std::hint::black_box(regime_stress(&scenario, 64));
        });
        // Direct equivalent: identical reduction hand-written on prv crates.
        bench_sync("direct_prv_simulator_64paths", 20, 5, "DIRECT: prv_monte_carlo::Simulator loop, same reduction", || {
            use prv_core::State;
            use prv_monte_carlo::{ShockSpec, ShockType, Simulator};
            let v = scenario.initial;
            let initial = State::new(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
            let shocks = [ShockSpec { shock_type: ShockType::CyberAttack, amplitude: scenario.cyber_amplitude, persistence: 0.5, autocorrelation: 0.3 }];
            let mut sum = 0.0f64;
            let mut worst = f64::MIN;
            for i in 0..64u64 {
                let sim = Simulator::new(scenario.seed.wrapping_add(i));
                let path = sim.run_path(&initial, scenario.horizon, &shocks);
                let fp = path.last().map_or(v[6], |s| s.0[6]);
                sum += fp;
                worst = worst.max(fp);
            }
            std::hint::black_box((sum / 64.0, worst));
        });
    }

    // ============ daf-mitred vs direct mitred =======================
    {
        use mitred_quantify::{ControlEffect, Distribution, FindingQuantification, InputQuality, LossMagnitude, run_monte_carlo};
        let finding = FindingQuantification {
            finding_id: "F-1".to_string(),
            lef: Distribution::Lognormal { median: 1.0, sigma: 0.5 },
            lm: LossMagnitude {
                primary: Distribution::Lognormal { median: 20_000.0, sigma: 0.8 },
                secondary: Distribution::Point(0.0),
            },
            controls: vec![ControlEffect { control_id: "AC-2".to_string(), lef_multiplier: 0.5, lm_multiplier: 0.8 }],
            input_quality: InputQuality::Estimated,
        };
        // Million-path escalation (single run, labelled as such).
        let t = Instant::now();
        let risk = run_monte_carlo(&finding, 1_000_000, 7, &[50, 90, 95], "EUR");
        emit("mitred_mc_1m_paths", t.elapsed().as_nanos() as f64 / 1_000_000.0, 1_000_000, "single run; per-path ns; ALE eval via run_monte_carlo");
        std::hint::black_box(risk.expected_loss);

        bench_sync("daf_mitred_quantify_and_seal_5k", 10, 5, "SHIM: daf_mitred::quantify_and_seal, 5k MC runs + Merkle seal", || {
            let s = daf_mitred::quantify_and_seal(&finding, 5_000, 7, "tenant-1", "run-bench", daf_core::Generation::valid(3)).expect("seal");
            std::hint::black_box(s.evidence_root_hex);
        });
        bench_sync("direct_mitred_quantify_and_seal_5k", 10, 5, "DIRECT: run_monte_carlo + sha256 + EvidenceTree, same steps hand-written", || {
            use mitred_evidence::{EvidenceArtifact, EvidenceKind, EvidenceTree, Stage};
            use sha2::{Digest, Sha256};
            let risk = run_monte_carlo(&finding, 5_000, 7, &[50, 90, 95], "EUR");
            let risk_json = serde_json::to_string(&risk).unwrap();
            let digest = hex::encode(Sha256::digest(risk_json.as_bytes()));
            let artifact = EvidenceArtifact::new(
                format!("{}-risk-case", finding.finding_id), EvidenceKind::ReportSection,
                "tenant-1", Stage::Report, format!("reports/{}.json", finding.finding_id),
                digest, "direct:bench", "2026-12-30T00:00:00Z",
            ).unwrap().with_finding(finding.finding_id.clone());
            let tree = EvidenceTree::from_artifacts("tenant-1", "run-bench", &[artifact]).unwrap();
            std::hint::black_box(tree.root_hex());
        });

        let sealed = daf_mitred::quantify_and_seal(&finding, 5_000, 7, "tenant-1", "run-bench", daf_core::Generation::valid(3)).expect("seal");
        bench_sync("daf_mitred_verify_sealed", 50, 5, "SHIM: daf_mitred::verify_sealed (hash + tree rebuild + proof)", || {
            std::hint::black_box(daf_mitred::verify_sealed(&sealed, "tenant-1", "run-bench"));
        });
        bench_sync("direct_mitred_verify", 50, 5, "DIRECT: same verify steps hand-written on mitred-evidence", || {
            use mitred_evidence::{EvidenceArtifact, EvidenceKind, EvidenceTree, Stage};
            use sha2::{Digest, Sha256};
            let digest = hex::encode(Sha256::digest(sealed.risk_json.as_bytes()));
            let ok = if digest != sealed.risk_sha256 { false } else {
                let artifact = EvidenceArtifact::new(
                    format!("{}-risk-case", sealed.risk.finding_id), EvidenceKind::ReportSection,
                    "tenant-1", Stage::Report, format!("reports/{}.json", sealed.risk.finding_id),
                    sealed.risk_sha256.clone(), "daf-mitred:quantify_and_seal", "2026-12-30T00:00:00Z",
                ).unwrap().with_finding(sealed.risk.finding_id.clone());
                let tree = EvidenceTree::from_artifacts("tenant-1", "run-bench", &[artifact]).unwrap();
                tree.root_hex().as_deref() == Some(sealed.evidence_root_hex.as_str())
                    && tree.verify_proof(&tree.proof(&[sealed.leaf_index]), &[sealed.leaf_index])
            };
            std::hint::black_box(ok);
        });
    }

    // ============ daf-ligi vs direct theLiGI ========================
    {
        use daf_ligi::{GraphMapping, RelationSpec};
        let mapping = GraphMapping {
            entity_type: "finding".to_string(),
            id_field: "finding_id".to_string(),
            relations: vec![
                RelationSpec { field: "escalates_to".to_string(), relation: "escalates_to".to_string() },
                RelationSpec { field: "enables".to_string(), relation: "enables".to_string() },
            ],
            property_fields: vec!["technique".to_string(), "severity".to_string()],
        };
        for n in [100usize, 1_000, 5_000] {
            let records: Vec<JsonValue> = (0..n)
                .map(|i| {
                    let esc = if i + 1 < n { json!([format!("F-{}", i + 1)]) } else { json!([]) };
                    let en = if i + 2 < n { json!([format!("F-{}", i + 2)]) } else { json!([]) };
                    json!({"finding_id": format!("F-{i}"), "technique": "T1190", "severity": "high",
                           "escalates_to": esc, "enables": en})
                })
                .collect();
            let iters = if n >= 5_000 { 5 } else { 20 };
            bench_sync(&format!("daf_ligi_build_graph_{n}"), iters, 3, "SHIM: daf_ligi::build_graph per record", || {
                let g = daf_ligi::build_graph(&records, &mapping).expect("graph");
                std::hint::black_box(g.nodes.len());
            });
            // per-op here is per CALL; normalise below by emitting per-record too
            bench_sync(&format!("direct_ligi_build_graph_{n}"), iters, 3, "DIRECT: theligi_graph manual two-pass build per record", || {
                use theligi_graph::{Edge, EdgeKind, Graph, Node, NodeKind};
                let mut graph = Graph::new();
                let mut by_id: HashMap<String, theligi_graph::NodeId> = HashMap::new();
                for record in &records {
                    let rid = record["finding_id"].as_str().unwrap().to_string();
                    let mut node = Node::new(NodeKind::Custom("finding".to_string()));
                    node.properties.insert("finding_id".to_string(), JsonValue::String(rid.clone()));
                    node.properties.insert("technique".to_string(), record["technique"].clone());
                    node.properties.insert("severity".to_string(), record["severity"].clone());
                    let id = graph.add_node(node);
                    by_id.insert(rid, id);
                }
                for record in &records {
                    let src = by_id[record["finding_id"].as_str().unwrap()];
                    for field in ["escalates_to", "enables"] {
                        for tgt in record[field].as_array().unwrap() {
                            let t = by_id[tgt.as_str().unwrap()];
                            let mut e = Edge::new(src, t, EdgeKind::Custom);
                            e.properties.insert("relation".to_string(), JsonValue::String(field.to_string()));
                            graph.add_edge(e);
                        }
                    }
                }
                std::hint::black_box(graph.nodes.len());
            });
        }
        // Traversal at N=5000: shim forward vs direct traversal call.
        let n = 5_000usize;
        let records: Vec<JsonValue> = (0..n)
            .map(|i| {
                let esc = if i + 1 < n { json!([format!("F-{}", i + 1)]) } else { json!([]) };
                json!({"finding_id": format!("F-{i}"), "technique": "T1190", "severity": "high", "escalates_to": esc, "enables": []})
            })
            .collect();
        let graph = daf_ligi::build_graph(&records, &mapping).expect("graph");
        let start = daf_ligi::node_by_record_id(&graph, &mapping, "F-0").expect("node").id;
        bench_sync("daf_ligi_bfs_5000_chain", 10, 3, "SHIM: daf_ligi::reachable (BFS full chain, 5000 nodes)", || {
            std::hint::black_box(daf_ligi::reachable(&graph, &start).expect("bfs").len());
        });
        bench_sync("direct_ligi_bfs_5000_chain", 10, 3, "DIRECT: theligi_graph::traversal::bfs, same graph", || {
            std::hint::black_box(theligi_graph::traversal::bfs(&graph, &start).expect("bfs").len());
        });
    }

    // ============ daf-mql vs direct theMQL ==========================
    {
        use themql_estimation::{BarometerReading, Ekf, Estimator, GpsReading, ImuReading};
        use themql_gnc::{Controller, ControllerHealth, GncState, PidController, PidGains, Setpoint};
        let gains = PidGains { kp: [0.4, 0.4, 0.5], ki: [0.02, 0.02, 0.05], kd: [0.0, 0.0, 0.0] };
        let imu = ImuReading { accel: [0.05, 0.03, 9.81], gyro: [0.01, 0.0, 0.02] };
        let gps = GpsReading { position: [0.0, 0.0, 10.0], velocity: [0.0, 0.0, 0.0], clock_bias: 0.0 };
        let baro = BarometerReading { altitude: 10.0, altitude_bias: 0.0 };
        let setpoint = Setpoint::new();

        // Persistent-state benches (fresh-EKF-per-call would measure
        // construction, not the step).
        {
            let mut ekf = Ekf::new();
            let controller = PidController::new(gains);
            bench_sync("daf_mql_step_persistent", 20_000, 5, "SHIM: daf_mql::step on persistent EKF, gps+baro every call", || {
                let cmd = daf_mql::step(&mut ekf, &controller, 0.01, &imu, Some(&gps), Some(&baro), &setpoint).expect("step");
                std::hint::black_box(cmd.values[2]);
            });
        }
        {
            let mut ekf = Ekf::new();
            let controller = PidController::new(gains);
            bench_sync("direct_mql_step_persistent", 20_000, 5, "DIRECT: Ekf predict/update + hand translation + PidController + health", || {
                ekf.predict(0.01, &imu).expect("predict");
                ekf.update_gps(&gps).expect("gps");
                ekf.update_baro(&baro).expect("baro");
                let st = ekf.state();
                let x = &st.x;
                let state = GncState {
                    position: nalgebra::Vector3::new(x[0], x[1], x[2]),
                    velocity: nalgebra::Vector3::new(x[3], x[4], x[5]),
                    attitude: st.attitude(),
                    angular_velocity: nalgebra::Vector3::new(x[10], x[11], x[12]),
                    accelerometer_bias: nalgebra::Vector3::new(x[13], x[14], x[15]),
                    gyroscope_bias: nalgebra::Vector3::new(x[16], x[17], x[18]),
                    baro_altitude_bias: x[19],
                    gps_clock_bias: x[20],
                };
                let cmd = controller.step(&state, &setpoint, 0.01).expect("pid");
                ControllerHealth::new().check(&state, &cmd).expect("health");
                std::hint::black_box(cmd.values[2]);
            });
        }
        {
            let mut ekf = Ekf::new();
            bench_sync("direct_ekf_predict_only", 20_000, 5, "DIRECT: Ekf::predict alone (estimation-step floor)", || {
                ekf.predict(0.01, &imu).expect("predict");
                std::hint::black_box(ekf.state().x[2]);
            });
        }
        {
            let gate = daf_mql::AuthorityGate::default();
            let cmd = daf_mql::GroundSetpoint { target_altitude_m: 50.0, target_speed_mps: 5.0, issued_at_s: 100.0, safety_critical: false };
            bench_sync("daf_mql_gate_judge", 100_000, 5, "SHIM-ONLY: AuthorityGate::judge (no direct counterpart; new functionality)", || {
                std::hint::black_box(gate.judge(&cmd, daf_mql::LinkKind::Primary, 100.5));
            });
        }
    }

    Ok(())
}
