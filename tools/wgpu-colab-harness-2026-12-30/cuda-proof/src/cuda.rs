//! CUDA runner for the two proof kernels, via `cudarc` (the driver
//! API and NVRTC runtime compilation — no nvcc build dependency;
//! cudarc's default `dynamic-loading` mode dlopens libcuda/libnvrtc
//! at runtime, so this crate builds and runs on hosts with no CUDA
//! toolkit, returning NO_GPU there).
//!
//! Honesty rules enforced here:
//! - No CUDA device, a missing driver library, or an NVRTC failure
//!   -> `CudaAttempt::NoGpu` with the reason named. (cudarc's
//!   dynamic loader *panics* when libcuda is absent instead of
//!   returning an error, so the whole attempt runs inside
//!   `catch_unwind` and a caught panic is reported as NO_GPU with
//!   that explanation — never as a proof result.)
//! - There is NO silent CPU fallback path in this module: the CPU
//!   oracle lives in the crate root and is only ever a comparison
//!   target, never a substitute result.
//!
//! Unsafe inventory (the crate's entire unsafe surface — cudarc's
//! launch API is unsafe by design because the caller vouches for
//! kernel argument types/order):
//! - three `LaunchArgs::launch` calls, each with a SAFETY comment;
//! - one `cuDriverGetVersion` call for the verdict's device record.
//!
//! Every kernel launched here is compiled from the NVRTC sources in
//! `src/kernels/` by this same module, so each signature vouch is
//! checked against source that ships in this crate.

use std::time::Instant;

use cudarc::driver::{CudaContext, LaunchConfig, PushKernelArg};
use cudarc::nvrtc::{CompileOptions, compile_ptx_with_opts};

use crate::{
    AdapterDiag, CudaDeviceInfo, Hypergraph, MC_CHUNK_PATHS, MC_SEED_BASE, MC_SEED_XOR,
    MC_TOTAL_PATHS,
};

const MC_KERNEL_SRC: &str = include_str!("kernels/mc.cu");
const HYPER_KERNEL_SRC: &str = include_str!("kernels/hypergraph.cu");

pub struct CudaResults {
    /// The one device that ran, in the wgpu lane's adapter-diagnostic
    /// shape (backend "Cuda", device_type "Gpu").
    pub adapters: Vec<AdapterDiag>,
    pub adapter_name: String,
    pub adapter_backend: String,
    pub adapter_device_type: String,
    pub device: CudaDeviceInfo,
    pub mc_partials: Vec<f32>,
    pub mc_ms: f64,
    pub hyper_reached: Vec<bool>,
    pub hyper_rounds: usize,
    pub hyper_ms: f64,
}

pub enum CudaAttempt {
    Ran(Box<CudaResults>),
    NoGpu { reason: String },
}

fn no_gpu(reason: String) -> CudaAttempt {
    CudaAttempt::NoGpu { reason }
}

/// Driver version integer (e.g. 12080 for CUDA 12.8) via
/// `cuDriverGetVersion`, or None if the call fails.
fn driver_version() -> Option<i32> {
    let mut v: std::ffi::c_int = 0;
    // SAFETY: cuDriverGetVersion writes exactly one c_int through
    // the pointer; `v` is valid, aligned stack storage that outlives
    // the call, and the call has no other observable effect. It is
    // only reached after the driver initialised successfully
    // (device_count returned Ok), so the symbol is loaded.
    let r = unsafe { cudarc::driver::sys::cuDriverGetVersion(&mut v) };
    if r == cudarc::driver::sys::CUresult::CUDA_SUCCESS {
        Some(v)
    } else {
        None
    }
}

/// Attempt the CUDA run. Never panics on device/driver absence;
/// every failure to obtain a real CUDA GPU result is a named
/// `NoGpu` outcome.
pub fn run_cuda(util: &[f64], graph: &Hypergraph, seeds: &[u32]) -> CudaAttempt {
    // cudarc's dynamic loader panics (rather than erroring) when
    // libcuda/libnvrtc cannot be found on the host — e.g. this
    // authoring sandbox, which has no CUDA at all. Contain that: a
    // panic anywhere in the attempt means no GPU result was
    // produced, which is exactly what NO_GPU records. The panic
    // message itself still reaches stderr via the default hook, so
    // the log keeps the underlying cause.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_cuda_inner(util, graph, seeds)
    })) {
        Ok(attempt) => attempt,
        Err(_) => no_gpu(
            "CUDA attempt aborted by a panic inside cudarc — on a host without \
             libcuda this is cudarc's dynamic loader reporting the missing \
             library (it panics instead of returning an error); no GPU result \
             was produced"
                .to_string(),
        ),
    }
}

fn run_cuda_inner(util: &[f64], graph: &Hypergraph, seeds: &[u32]) -> CudaAttempt {
    // ---- Device ----
    let count = match CudaContext::device_count() {
        Ok(n) => n,
        Err(e) => {
            return no_gpu(format!(
                "CUDA driver initialisation failed (no usable libcuda/driver): {e}"
            ));
        }
    };
    if count <= 0 {
        return no_gpu("CUDA driver present but device_count() == 0: no CUDA device".to_string());
    }
    let ctx = match CudaContext::new(0) {
        Ok(c) => c,
        Err(e) => return no_gpu(format!("CudaContext::new(0) failed: {e}")),
    };
    let name = ctx.name().unwrap_or_else(|_| "<unreadable>".to_string());
    let (cc_major, cc_minor) = match ctx.compute_capability() {
        Ok(cc) => cc,
        Err(e) => return no_gpu(format!("compute_capability query failed on {name}: {e}")),
    };
    let device = CudaDeviceInfo {
        name: name.clone(),
        compute_capability: format!("{cc_major}.{cc_minor}"),
        driver_version: driver_version(),
    };
    println!(
        "CUDA device: {} (compute capability {}.{}, driver version {:?})",
        device.name, cc_major, cc_minor, device.driver_version
    );
    let stream = ctx.default_stream();

    // ---- NVRTC: compile both kernels for this device's arch ----
    // CompileOptions.arch is a &'static str; the formatted arch
    // string is deliberately leaked (<= 16 bytes, once per process)
    // to satisfy that bound.
    let arch: &'static str = Box::leak(format!("compute_{cc_major}{cc_minor}").into_boxed_str());
    let opts = CompileOptions {
        arch: Some(arch),
        ..Default::default()
    };
    let mc_ptx = match compile_ptx_with_opts(MC_KERNEL_SRC, opts.clone()) {
        Ok(p) => p,
        Err(e) => {
            return no_gpu(format!(
                "NVRTC compilation of the MC kernel failed for {arch}: {e}"
            ));
        }
    };
    let hyper_ptx = match compile_ptx_with_opts(HYPER_KERNEL_SRC, opts) {
        Ok(p) => p,
        Err(e) => {
            return no_gpu(format!(
                "NVRTC compilation of the hypergraph kernel failed for {arch}: {e}"
            ));
        }
    };
    let mc_module = match ctx.load_module(mc_ptx) {
        Ok(m) => m,
        Err(e) => return no_gpu(format!("loading the MC module failed: {e}")),
    };
    let hyper_module = match ctx.load_module(hyper_ptx) {
        Ok(m) => m,
        Err(e) => return no_gpu(format!("loading the hypergraph module failed: {e}")),
    };
    let mc_fn = match mc_module.load_function("mc_chunk_kernel") {
        Ok(f) => f,
        Err(e) => return no_gpu(format!("mc_chunk_kernel not found in module: {e}")),
    };
    let nodes_fn = match hyper_module.load_function("propagate_nodes") {
        Ok(f) => f,
        Err(e) => return no_gpu(format!("propagate_nodes not found in module: {e}")),
    };
    let edges_fn = match hyper_module.load_function("propagate_edges") {
        Ok(f) => f,
        Err(e) => return no_gpu(format!("propagate_edges not found in module: {e}")),
    };

    // ---------------- Kernel 1: Monte Carlo ----------------
    let util_f32: Vec<f32> = util.iter().map(|&u| u as f32).collect();
    let n_chunks = MC_TOTAL_PATHS.div_ceil(MC_CHUNK_PATHS);
    // Same 8-word params block layout as the wgpu lane's buffer
    // (plus the chunk count the CUDA kernel bounds-checks against).
    let params: [u32; 8] = [
        MC_CHUNK_PATHS as u32,
        util.len() as u32,
        MC_SEED_BASE as u32,
        (MC_SEED_XOR >> 32) as u32,
        (MC_SEED_XOR & 0xFFFF_FFFF) as u32,
        n_chunks as u32,
        0,
        0,
    ];
    let util_dev = match stream.clone_htod(&util_f32) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("uploading MC util failed: {e}")),
    };
    let params_dev = match stream.clone_htod(&params) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("uploading MC params failed: {e}")),
    };
    let mut partials_dev = match stream.alloc_zeros::<f32>(n_chunks) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("allocating MC partials failed: {e}")),
    };
    let t0 = Instant::now();
    {
        let mut builder = stream.launch_builder(&mc_fn);
        builder
            .arg(&util_dev)
            .arg(&params_dev)
            .arg(&mut partials_dev);
        // SAFETY: mc_chunk_kernel is compiled from src/kernels/mc.cu
        // by this module; its signature is
        // (const float*, const McParams*, float*) and the three
        // arguments above match it in count, order, and type. The
        // slices are owned by this scope and the stream is
        // synchronised before any readback or drop-dependent reuse.
        if let Err(e) = unsafe {
            builder.launch(LaunchConfig {
                grid_dim: (n_chunks as u32, 1, 1),
                block_dim: (1, 1, 1),
                shared_mem_bytes: 0,
            })
        } {
            return no_gpu(format!("MC kernel launch failed: {e}"));
        }
    }
    if let Err(e) = stream.synchronize() {
        return no_gpu(format!("synchronising after the MC kernel failed: {e}"));
    }
    let mc_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mc_partials: Vec<f32> = match stream.clone_dtoh(&partials_dev) {
        Ok(v) => v,
        Err(e) => return no_gpu(format!("reading back MC partials failed: {e}")),
    };

    // ---------------- Kernel 2: hypergraph closure ----------------
    let offsets_dev = match stream.clone_htod(&graph.offsets) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("uploading hypergraph offsets failed: {e}")),
    };
    let members_dev = match stream.clone_htod(&graph.members) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("uploading hypergraph members failed: {e}")),
    };
    let mut seed_flags = vec![0u32; graph.node_count as usize];
    for &s in seeds {
        seed_flags[s as usize] = 1;
    }
    let mut buf_a = match stream.clone_htod(&seed_flags) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("uploading seed flags failed: {e}")),
    };
    let mut buf_b = match stream.alloc_zeros::<u32>(graph.node_count as usize) {
        Ok(d) => d,
        Err(e) => return no_gpu(format!("allocating reached buffer failed: {e}")),
    };
    let node_count = graph.node_count;
    let edge_count = graph.edge_count() as u32;
    let node_blocks = node_count.div_ceil(64);
    let edge_blocks = edge_count.div_ceil(64);
    let t1 = Instant::now();
    let mut prev_count: usize = seed_flags.iter().filter(|&&f| f == 1).count();
    let mut rounds = 0usize;
    // Fixed-point loop with the oracle's round semantics: one round =
    // one full propagation from the previous round's reached set.
    let final_flags: Vec<u32> = loop {
        {
            let mut builder = stream.launch_builder(&nodes_fn);
            builder.arg(&buf_a).arg(&mut buf_b).arg(&node_count);
            // SAFETY: propagate_nodes is compiled from
            // src/kernels/hypergraph.cu by this module; its
            // signature is (const unsigned int*, unsigned int*,
            // unsigned int) and the arguments match it in count,
            // order, and type. Buffers outlive the launch; the
            // stream is synchronised before readback.
            if let Err(e) = unsafe {
                builder.launch(LaunchConfig {
                    grid_dim: (node_blocks, 1, 1),
                    block_dim: (64, 1, 1),
                    shared_mem_bytes: 0,
                })
            } {
                return no_gpu(format!("propagate_nodes launch failed: {e}"));
            }
        }
        {
            let mut builder = stream.launch_builder(&edges_fn);
            builder
                .arg(&offsets_dev)
                .arg(&members_dev)
                .arg(&buf_a)
                .arg(&mut buf_b)
                .arg(&edge_count);
            // SAFETY: propagate_edges is compiled from
            // src/kernels/hypergraph.cu by this module; its
            // signature is (const unsigned int*, const unsigned
            // int*, const unsigned int*, unsigned int*,
            // unsigned int) and the arguments match it in count,
            // order, and type. Buffers outlive the launch; the
            // stream is synchronised before readback.
            if let Err(e) = unsafe {
                builder.launch(LaunchConfig {
                    grid_dim: (edge_blocks, 1, 1),
                    block_dim: (64, 1, 1),
                    shared_mem_bytes: 0,
                })
            } {
                return no_gpu(format!("propagate_edges launch failed: {e}"));
            }
        }
        if let Err(e) = stream.memcpy_dtod(&buf_b, &mut buf_a) {
            return no_gpu(format!("copying reached buffer failed: {e}"));
        }
        let flags: Vec<u32> = match stream.clone_dtoh(&buf_a) {
            Ok(v) => v,
            Err(e) => return no_gpu(format!("reading back reached flags failed: {e}")),
        };
        let count = flags.iter().filter(|&&f| f == 1).count();
        if count == prev_count {
            break flags;
        }
        prev_count = count;
        rounds += 1;
        if rounds > graph.node_count as usize {
            // Cannot happen for a monotone closure on a finite graph;
            // break defensively — the exact-match check will judge.
            break flags;
        }
    };
    let hyper_ms = t1.elapsed().as_secs_f64() * 1e3;
    let hyper_reached: Vec<bool> = final_flags.iter().map(|&f| f == 1).collect();

    CudaAttempt::Ran(Box::new(CudaResults {
        adapters: vec![AdapterDiag {
            name: device.name.clone(),
            backend: "Cuda".to_string(),
            device_type: "Gpu".to_string(),
        }],
        adapter_name: device.name.clone(),
        adapter_backend: "Cuda".to_string(),
        adapter_device_type: "Gpu".to_string(),
        device,
        mc_partials,
        mc_ms,
        hyper_reached,
        hyper_rounds: rounds,
        hyper_ms,
    }))
}
