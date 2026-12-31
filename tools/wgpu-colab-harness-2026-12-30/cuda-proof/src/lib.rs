//! CUDA kernel-vs-CPU-oracle proof for mitred's GPU lanes — the
//! CUDA lane of the wgpu Colab harness pack.
//!
//! WHY THIS LANE EXISTS: the wgpu lane is mitred's portable
//! production path, but its first two Colab runs (2026-12-30, pack
//! README runs 1–2) both returned NO_GPU: Colab's image is built for
//! CUDA and ships **no NVIDIA Vulkan ICD**, so wgpu's Vulkan backend
//! is blind to the Tesla T4 that `nvidia-smi` can see. This lane
//! answers the SAME question — do the GPU kernels agree with the CPU
//! oracle? — through the stack Colab actually supports (the CUDA
//! driver and NVRTC, via `cudarc`). It does NOT replace the wgpu
//! proof: the wgpu verdict on a host with a working Vulkan/GL path
//! is still owed, and a PROVEN here proves kernel correctness, not
//! the wgpu dispatch path.
//!
//! Two kernels, identical semantics to the wgpu lane (the CPU oracle
//! code below is copied verbatim from `wgpu-proof/src/lib.rs`, which
//! itself carries the estate kernel semantics from the matchgorithm
//! parallel crate; the CUDA C kernels in `src/kernels/` are line-for-
//! line twins of the WGSL shaders):
//!
//! 1. **Monte Carlo path batching** — antithetic paths, xorshift64
//!    RNG, fixed chunks of 8,192 paths, chunk partials reduced in
//!    chunk order. The CUDA kernel replays each chunk's exact RNG
//!    sequence in f32 (native u64 arithmetic — CUDA C has real 64-bit
//!    integers, unlike WGSL's two-lane emulation; the sequence is the
//!    same); the CPU oracle below is the f64 original. Determinism
//!    class: TOLERANCE (`MC_TOLERANCE_REL`, 5e-3 relative — the same
//!    recorded label as the wgpu lane), because of the f32
//!    conversion.
//! 2. **Hypergraph traversal closure** — mitred's centre: blast-
//!    radius reachability over hyperedges. Integer/boolean kernel:
//!    the GPU result must match the CPU oracle EXACTLY (bit-
//!    identical class, no tolerance).
//!
//! Verdict rules: a run is PROVEN only when a real CUDA device
//! executed both kernels and both differentials passed. No CUDA
//! device, a missing driver library, or an NVRTC failure produces
//! NO_GPU with the reason named. There is no code path that
//! substitutes a CPU result for a GPU result.
//!
//! Unsafe policy: unlike the wgpu crate (which is
//! `#![forbid(unsafe_code)]`), this crate cannot forbid unsafe —
//! `cudarc`'s kernel launch is unsafe by design (the caller vouches
//! for argument types/order against the kernel signature). Unsafe is
//! confined to `src/cuda.rs`: the launch sites and one
//! `cuDriverGetVersion` call, each with a SAFETY comment stating why
//! the vouch holds. Everything else in the crate is safe code, and
//! warnings are denied.
#![deny(warnings)]

pub mod cuda;

/// Base seed for MC chunk 0, as in the estate kernel (`mc_mean`).
pub const MC_SEED_BASE: u64 = 0xC0FFEE;
/// XOR constant applied to every chunk seed inside `mc_chunk`.
pub const MC_SEED_XOR: u64 = 0x2545_F491_4F6C_DD1D;
/// Fixed chunk partition (paths per chunk), shared by CPU and GPU.
pub const MC_CHUNK_PATHS: usize = 8192;
/// Total MC paths for the proof run: 128 chunks x 8,192 = 1,048,576 —
/// the 1M-path scale the estate's million-path rule escalates to.
pub const MC_TOTAL_PATHS: usize = 1_048_576;
/// Recorded proof tolerance for the f32-GPU vs f64-oracle MC mean.
/// The packs mandate a tolerance label but fix no figure; this figure
/// is chosen and recorded HERE (5e-3 relative) so the verdict is
/// checkable. f32 accumulation error over one chunk is expected
/// ~1e-5 relative; 5e-3 leaves two orders of headroom while staying
/// far below any decision-relevant difference in an ALE mean.
pub const MC_TOLERANCE_REL: f64 = 5e-3;
/// Length of the MC utility vector fixture.
pub const MC_UTIL_LEN: usize = 16;

/// Hypergraph fixture dimensions.
pub const HYPER_NODES: u32 = 4096;
pub const HYPER_EDGES: u32 = 1024;
pub const HYPER_SEEDS: [u32; 3] = [0, 137, 2048];

// ---------------------------------------------------------------------
// Deterministic RNG — the estate xorshift64, shared by fixtures and
// the MC kernel. The GPU shader emulates this exact sequence.
// ---------------------------------------------------------------------

pub struct XorShift64(pub u64);

impl XorShift64 {
    pub fn next_u64(&mut self) -> u64 {
        let mut s = self.0;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        self.0 = s;
        s
    }
    /// Uniform in [0, 1) from the top 53 bits, as in the estate kernel.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

// ---------------------------------------------------------------------
// Kernel 1 — Monte Carlo path batching (CPU oracle, f64, estate code
// semantics copied from the matchgorithm parallel crate).
// ---------------------------------------------------------------------

/// Sum over `paths` antithetic paths for one chunk. `paths` must be
/// even. Identical sequence to the estate `mc_chunk`.
pub fn mc_chunk(seed: u64, paths: usize, util: &[f64]) -> f64 {
    assert!(
        paths % 2 == 0,
        "antithetic chunking needs an even path count"
    );
    let mut rng = XorShift64(seed ^ MC_SEED_XOR);
    let mut total = 0.0;
    for _ in 0..paths / 2 {
        let mut acc = 0.0;
        let mut acc_anti = 0.0;
        for &u in util {
            let r = rng.next_f64();
            acc += u * r;
            acc_anti += u * (1.0 - r);
        }
        total += (acc + acc_anti) * 0.5;
    }
    total
}

/// Per-chunk partial sums in chunk order, chunk `ci` seeded
/// `MC_SEED_BASE + ci` — the exact inputs the GPU shader reproduces.
pub fn mc_chunk_partials(util: &[f64], total_paths: usize) -> Vec<f64> {
    let n_chunks = total_paths.div_ceil(MC_CHUNK_PATHS);
    (0..n_chunks)
        .map(|ci| mc_chunk(MC_SEED_BASE + ci as u64, MC_CHUNK_PATHS, util))
        .collect()
}

/// CPU oracle mean: ordered reduction of chunk partials, divided by
/// half the padded path count — identical to the estate `mc_mean`.
pub fn mc_mean(util: &[f64], total_paths: usize) -> f64 {
    let partials = mc_chunk_partials(util, total_paths);
    let mut sum = 0.0;
    for p in &partials {
        sum += p;
    }
    sum / (partials.len() * MC_CHUNK_PATHS / 2) as f64
}

/// Reduce GPU chunk partials (f32) with the same ordered reduction
/// and divisor as the CPU oracle.
pub fn mc_reduce_gpu_partials(partials: &[f32]) -> f64 {
    let mut sum = 0.0f64;
    for p in partials {
        sum += *p as f64;
    }
    sum / (partials.len() * MC_CHUNK_PATHS / 2) as f64
}

/// Deterministic MC utility fixture: `MC_UTIL_LEN` values in (0, 1].
pub fn mc_util_fixture() -> Vec<f64> {
    let mut rng = XorShift64(0xFA12_2026_1230);
    (0..MC_UTIL_LEN)
        .map(|_| 0.05 + 0.95 * rng.next_f64())
        .collect()
}

// ---------------------------------------------------------------------
// Kernel 2 — Hypergraph traversal closure (CPU oracle).
// ---------------------------------------------------------------------

/// Hypergraph in CSR form: hyperedge `e` covers
/// `members[offsets[e]..offsets[e + 1]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hypergraph {
    pub node_count: u32,
    pub offsets: Vec<u32>,
    pub members: Vec<u32>,
}

impl Hypergraph {
    pub fn edge_count(&self) -> usize {
        self.offsets.len() - 1
    }
}

/// Least-fixed-point reachability: seeds are reached; any hyperedge
/// containing a reached node reaches all its members; repeat to
/// closure. Returns the reached set plus the number of expansion
/// rounds the fixed point took. Note the round COUNTS are not part of
/// the differential: this oracle propagates sequentially within a
/// pass (Gauss-Seidel style, chains can advance several hops per
/// pass) while the GPU kernel propagates one hop per round (Jacobi
/// style), so the GPU may take more rounds. The fixed point — the
/// reached set — is identical by monotonicity, and that set is what
/// must match exactly.
pub fn hyper_closure_oracle(g: &Hypergraph, seeds: &[u32]) -> (Vec<bool>, usize) {
    let mut reached = vec![false; g.node_count as usize];
    for &s in seeds {
        reached[s as usize] = true;
    }
    let mut rounds = 0usize;
    loop {
        let mut changed = false;
        for e in 0..g.edge_count() {
            let (a, b) = (g.offsets[e] as usize, g.offsets[e + 1] as usize);
            if g.members[a..b].iter().any(|&m| reached[m as usize]) {
                for &m in &g.members[a..b] {
                    if !reached[m as usize] {
                        reached[m as usize] = true;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
        rounds += 1;
    }
    (reached, rounds)
}

/// Deterministic hypergraph fixture: `HYPER_NODES` nodes,
/// `HYPER_EDGES` hyperedges of size 2..=8, members drawn from the
/// estate xorshift. Duplicate members inside one edge are removed
/// (a hyperedge is a set).
pub fn hyper_fixture() -> Hypergraph {
    let mut rng = XorShift64(0xC0DE_2026_1230);
    let mut offsets = Vec::with_capacity(HYPER_EDGES as usize + 1);
    let mut members: Vec<u32> = Vec::new();
    offsets.push(0);
    for _ in 0..HYPER_EDGES {
        let size = 2 + (rng.next_u64() % 7) as usize; // 2..=8
        let mut edge: Vec<u32> = Vec::with_capacity(size);
        while edge.len() < size {
            let m = (rng.next_u64() % HYPER_NODES as u64) as u32;
            if !edge.contains(&m) {
                edge.push(m);
            }
        }
        edge.sort_unstable();
        members.extend_from_slice(&edge);
        offsets.push(members.len() as u32);
    }
    Hypergraph {
        node_count: HYPER_NODES,
        offsets,
        members,
    }
}

// ---------------------------------------------------------------------
// Verdict
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Real GPU ran both shaders; both differentials passed.
    Proven,
    /// Real GPU ran; a differential failed. The GPU lane is refuted
    /// as built, not silently fallen back from.
    Refuted,
    /// No real GPU adapter: nothing about the GPU lane is evidenced.
    NoGpu,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Proven => "PROVEN",
            Verdict::Refuted => "REFUTED",
            Verdict::NoGpu => "NO_GPU",
        }
    }
    /// Process exit code: 0 proven, 2 refuted, 3 no-GPU.
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Proven => 0,
            Verdict::Refuted => 2,
            Verdict::NoGpu => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct McComparison {
    pub cpu_mean: f64,
    pub gpu_mean: f64,
    pub rel_err: f64,
    pub tolerance_rel: f64,
    pub total_paths: usize,
    pub chunks: usize,
    pub pass: bool,
}

#[derive(Clone, Debug)]
pub struct HyperComparison {
    pub nodes: u32,
    pub edges: usize,
    pub reached_cpu: usize,
    pub reached_gpu: usize,
    pub exact_match: bool,
    pub rounds_cpu: usize,
    pub rounds_gpu: usize,
    pub pass: bool,
}

/// One enumerated adapter, as seen by the proof run. In the wgpu
/// lane this lists every wgpu adapter; in this CUDA lane there is at
/// most one entry — the CUDA device that ran (backend "Cuda",
/// device_type "Gpu") — or none, with the reason carried in
/// `no_gpu_reason`. The struct and JSON key names are kept identical
/// to the wgpu lane so verdict files from both lanes diff cleanly.
#[derive(Clone, Debug)]
pub struct AdapterDiag {
    pub name: String,
    pub backend: String,
    pub device_type: String,
}

/// The CUDA device that ran, as reported by the CUDA driver itself:
/// device name, compute capability, and the driver version integer
/// (e.g. 12080 = CUDA 12.8) from `cuDriverGetVersion`.
#[derive(Clone, Debug)]
pub struct CudaDeviceInfo {
    pub name: String,
    pub compute_capability: String,
    pub driver_version: Option<i32>,
}

#[derive(Clone, Debug)]
pub struct ProofReport {
    pub verdict: Verdict,
    /// Every adapter enumerated, in enumeration order (see
    /// `AdapterDiag` — in this lane: the one CUDA device, or empty).
    pub adapters: Vec<AdapterDiag>,
    pub adapter_name: String,
    pub adapter_backend: String,
    pub adapter_device_type: String,
    /// The CUDA device that ran, from the driver. None on NO_GPU.
    pub device: Option<CudaDeviceInfo>,
    pub no_gpu_reason: Option<String>,
    pub mc: Option<McComparison>,
    pub hyper: Option<HyperComparison>,
    pub cpu_mc_ms: f64,
    pub gpu_mc_ms: Option<f64>,
    pub gpu_hyper_ms: Option<f64>,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

impl ProofReport {
    /// Hand-rolled JSON (no serde dependency in the proof crate).
    /// Shape matches the wgpu lane's verdict.json, plus `"backend"`
    /// and a `"device"` object identifying the CUDA lane and the
    /// device the driver reported.
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"verdict\": \"{}\",\n", self.verdict.as_str()));
        s.push_str("  \"backend\": \"cuda\",\n");
        s.push_str("  \"adapters_enumerated\": [");
        for (i, a) in self.adapters.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push_str(&format!(
                "{{\"name\": \"{}\", \"backend\": \"{}\", \"device_type\": \"{}\"}}",
                json_escape(&a.name),
                json_escape(&a.backend),
                json_escape(&a.device_type)
            ));
        }
        s.push_str("],\n");
        s.push_str(&format!(
            "  \"adapter_name\": \"{}\",\n",
            json_escape(&self.adapter_name)
        ));
        s.push_str(&format!(
            "  \"adapter_backend\": \"{}\",\n",
            json_escape(&self.adapter_backend)
        ));
        s.push_str(&format!(
            "  \"adapter_device_type\": \"{}\",\n",
            json_escape(&self.adapter_device_type)
        ));
        match &self.device {
            Some(d) => {
                s.push_str("  \"device\": {\n");
                s.push_str(&format!("    \"name\": \"{}\",\n", json_escape(&d.name)));
                s.push_str(&format!(
                    "    \"compute_capability\": \"{}\",\n",
                    json_escape(&d.compute_capability)
                ));
                match d.driver_version {
                    Some(v) => s.push_str(&format!("    \"driver_version\": {v}\n")),
                    None => s.push_str("    \"driver_version\": null\n"),
                }
                s.push_str("  },\n");
            }
            None => s.push_str("  \"device\": null,\n"),
        }
        match &self.no_gpu_reason {
            Some(r) => s.push_str(&format!("  \"no_gpu_reason\": \"{}\",\n", json_escape(r))),
            None => s.push_str("  \"no_gpu_reason\": null,\n"),
        }
        s.push_str(&format!("  \"cpu_mc_ms\": {:.3},\n", self.cpu_mc_ms));
        match self.gpu_mc_ms {
            Some(v) => s.push_str(&format!("  \"gpu_mc_ms\": {:.3},\n", v)),
            None => s.push_str("  \"gpu_mc_ms\": null,\n"),
        }
        match self.gpu_hyper_ms {
            Some(v) => s.push_str(&format!("  \"gpu_hyper_ms\": {:.3},\n", v)),
            None => s.push_str("  \"gpu_hyper_ms\": null,\n"),
        }
        match &self.mc {
            Some(m) => {
                s.push_str("  \"mc\": {\n");
                s.push_str("    \"kernel\": \"monte-carlo-antithetic-chunked\",\n");
                s.push_str(&format!("    \"total_paths\": {},\n", m.total_paths));
                s.push_str(&format!("    \"chunks\": {},\n", m.chunks));
                s.push_str(&format!("    \"chunk_paths\": {},\n", MC_CHUNK_PATHS));
                s.push_str(&format!("    \"cpu_mean\": {:.17e},\n", m.cpu_mean));
                s.push_str(&format!("    \"gpu_mean\": {:.17e},\n", m.gpu_mean));
                s.push_str(&format!("    \"rel_err\": {:.6e},\n", m.rel_err));
                s.push_str(&format!(
                    "    \"tolerance_rel\": {:.6e},\n",
                    m.tolerance_rel
                ));
                s.push_str("    \"determinism_class\": \"tolerance (f32 GPU vs f64 oracle)\",\n");
                s.push_str(&format!("    \"pass\": {}\n", m.pass));
                s.push_str("  },\n");
            }
            None => s.push_str("  \"mc\": null,\n"),
        }
        match &self.hyper {
            Some(h) => {
                s.push_str("  \"hypergraph\": {\n");
                s.push_str("    \"kernel\": \"hyperedge-reachability-closure\",\n");
                s.push_str(&format!("    \"nodes\": {},\n", h.nodes));
                s.push_str(&format!("    \"edges\": {},\n", h.edges));
                s.push_str(&format!("    \"reached_cpu\": {},\n", h.reached_cpu));
                s.push_str(&format!("    \"reached_gpu\": {},\n", h.reached_gpu));
                s.push_str(&format!("    \"exact_match\": {},\n", h.exact_match));
                s.push_str(&format!("    \"rounds_cpu\": {},\n", h.rounds_cpu));
                s.push_str(&format!("    \"rounds_gpu\": {},\n", h.rounds_gpu));
                s.push_str("    \"determinism_class\": \"bit-identical (integer kernel)\",\n");
                s.push_str(&format!("    \"pass\": {}\n", h.pass));
                s.push_str("  },\n");
            }
            None => s.push_str("  \"hypergraph\": null,\n"),
        }
        s.push_str("  \"scope\": \"cuda-proof crate scope: two kernels, synthetic fixtures, UNCALIBRATED\"\n");
        s.push_str("}\n");
        s
    }
}
