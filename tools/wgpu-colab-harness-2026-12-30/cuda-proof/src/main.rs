//! cuda-proof runner: CPU oracle first, CUDA attempt second,
//! verdict JSON always written. Exit codes: 0 PROVEN, 2 REFUTED,
//! 3 NO_GPU.
//!
//! On a host with no CUDA device or driver (like the authoring
//! sandbox) this binary prints a named NO_GPU error and writes a
//! NO_GPU verdict — it never substitutes the CPU result and calls
//! it a GPU result.
#![deny(warnings)]
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Instant;

use cuda_proof::cuda::{CudaAttempt, run_cuda};
use cuda_proof::{
    HYPER_SEEDS, HyperComparison, MC_TOLERANCE_REL, MC_TOTAL_PATHS, McComparison, ProofReport,
    Verdict, hyper_closure_oracle, hyper_fixture, mc_chunk_partials, mc_mean,
    mc_reduce_gpu_partials, mc_util_fixture,
};

fn main() {
    let mut out_dir = PathBuf::from("results");
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_dir = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            eprintln!("ERROR [BAD_ARGS]: unexpected argument {:?}", args[i]);
            std::process::exit(64);
        }
    }
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("ERROR [OUT_DIR]: cannot create {}: {e}", out_dir.display());
        std::process::exit(66);
    }

    // ---- CPU oracle ----
    let util = mc_util_fixture();
    let graph = hyper_fixture();
    let t0 = Instant::now();
    let cpu_mean = mc_mean(&util, MC_TOTAL_PATHS);
    let cpu_partials = mc_chunk_partials(&util, MC_TOTAL_PATHS);
    let cpu_mc_ms = t0.elapsed().as_secs_f64() * 1e3;
    let (cpu_reached, cpu_rounds) = hyper_closure_oracle(&graph, &HYPER_SEEDS);
    let cpu_reached_count = cpu_reached.iter().filter(|&&r| r).count();
    println!(
        "CPU oracle: mc_mean={cpu_mean:.10} over {MC_TOTAL_PATHS} paths ({} chunks), \
         hypergraph closure reached {cpu_reached_count}/{} nodes in {cpu_rounds} passes",
        cpu_partials.len(),
        graph.node_count
    );

    // ---- CUDA attempt ----
    let report = match run_cuda(&util, &graph, &HYPER_SEEDS) {
        CudaAttempt::NoGpu { reason } => {
            eprintln!("ERROR [NO_CUDA_DEVICE]: {reason}");
            eprintln!(
                "VERDICT: NO_GPU — the CUDA lane remains INCONCLUSIVE on this host. \
                 No CPU result has been substituted."
            );
            ProofReport {
                verdict: Verdict::NoGpu,
                adapters: Vec::new(),
                adapter_name: String::new(),
                adapter_backend: String::new(),
                adapter_device_type: String::new(),
                device: None,
                no_gpu_reason: Some(reason),
                mc: None,
                hyper: None,
                cpu_mc_ms,
                gpu_mc_ms: None,
                gpu_hyper_ms: None,
            }
        }
        CudaAttempt::Ran(gpu) => {
            println!(
                "CUDA device: {} (backend {}, type {}, compute capability {})",
                gpu.adapter_name,
                gpu.adapter_backend,
                gpu.adapter_device_type,
                gpu.device.compute_capability
            );
            let gpu_mean = mc_reduce_gpu_partials(&gpu.mc_partials);
            let rel_err = if cpu_mean != 0.0 {
                (gpu_mean - cpu_mean).abs() / cpu_mean.abs()
            } else {
                (gpu_mean - cpu_mean).abs()
            };
            let mc_pass = rel_err <= MC_TOLERANCE_REL;
            let mc = McComparison {
                cpu_mean,
                gpu_mean,
                rel_err,
                tolerance_rel: MC_TOLERANCE_REL,
                total_paths: MC_TOTAL_PATHS,
                chunks: gpu.mc_partials.len(),
                pass: mc_pass,
            };
            println!(
                "MC differential: cpu={cpu_mean:.10} gpu={gpu_mean:.10} \
                 rel_err={rel_err:.3e} tolerance={MC_TOLERANCE_REL:.1e} pass={mc_pass}"
            );
            let gpu_reached_count = gpu.hyper_reached.iter().filter(|&&r| r).count();
            let exact = gpu.hyper_reached == cpu_reached;
            let hyper = HyperComparison {
                nodes: graph.node_count,
                edges: graph.edge_count(),
                reached_cpu: cpu_reached_count,
                reached_gpu: gpu_reached_count,
                exact_match: exact,
                rounds_cpu: cpu_rounds,
                rounds_gpu: gpu.hyper_rounds,
                // Round counts legitimately differ (Gauss-Seidel
                // oracle vs Jacobi kernel); the reached SET is the
                // differential.
                pass: exact,
            };
            println!(
                "Hypergraph differential: reached cpu={cpu_reached_count} gpu={gpu_reached_count} \
                 exact_match={exact}"
            );
            let verdict = if mc_pass && exact {
                Verdict::Proven
            } else {
                Verdict::Refuted
            };
            println!("VERDICT: {}", verdict.as_str());
            ProofReport {
                verdict,
                adapters: gpu.adapters.clone(),
                adapter_name: gpu.adapter_name,
                adapter_backend: gpu.adapter_backend,
                adapter_device_type: gpu.adapter_device_type,
                device: Some(gpu.device),
                no_gpu_reason: None,
                mc: Some(mc),
                hyper: Some(hyper),
                cpu_mc_ms,
                gpu_mc_ms: Some(gpu.mc_ms),
                gpu_hyper_ms: Some(gpu.hyper_ms),
            }
        }
    };

    let verdict_path = out_dir.join("verdict.json");
    if let Err(e) = std::fs::write(&verdict_path, report.to_json()) {
        eprintln!(
            "ERROR [VERDICT_WRITE]: cannot write {}: {e}",
            verdict_path.display()
        );
        std::process::exit(66);
    }
    println!("verdict written to {}", verdict_path.display());
    std::process::exit(report.verdict.exit_code());
}
