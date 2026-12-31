//! Deterministic compute backend seam (Leo, 2026-12-25):
//! parallelise with Rayon; where a GPU is detected use wgpu.
//!
//! Invariants, fail-closed:
//! - Standalone core never requires a GPU. `gpu` is feature-gated
//!   off by default; absence of an adapter closes only the GPU lane.
//! - Rayon paths use ordered collection + a single ordered
//!   reduction, so serial and parallel results are bit-identical
//!   at any thread count (tested). Completion order cannot change
//!   a bit of any root, report or estimate built on this seam.
//! - GPU results, when that lane is proven on hardware, are
//!   tolerance-labelled, never silently bit-claimed: float
//!   reduction order on a GPU is not the CPU order. Until a shader
//!   runs against the CPU oracle on a real adapter, GPU compute is
//!   a recorded closure, not a claim.
//! - Proof is backend-labelled (2026-12-31): the CUDA kernels ran
//!   against the CPU oracle on a real Tesla T4 on 2026-12-30 and
//!   passed (record in `evidence/`, see [`GpuVerdict::Proven`]).
//!   That proof covers the CUDA backend only. The wgpu lane has
//!   still never run on a real adapter (two Colab attempts, both
//!   NO_GPU) and remains unproven; nothing in this crate lets a
//!   CUDA record promote a wgpu result.
//! - With Tokio/Apalis (daemonless design), this seam is invoked
//!   via `spawn_blocking`; Rayon pools never run on async workers.

#![forbid(unsafe_code)]

use std::fmt;

/// Which backend a compute lane ran (or would run) on. Recorded on
/// outputs so a number always carries its execution provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backend {
    Serial,
    Rayon {
        threads: usize,
    },
    /// Adapter detected. Compute dispatch is not yet proven; see
    /// [`GpuVerdict`]. Detection alone never promotes a result.
    WgpuDetected {
        adapter: String,
        backend: String,
    },
    /// GPU lane requested but unavailable: CPU fallback taken, lane
    /// labelled, core unaffected.
    CpuFallback {
        reason: String,
    },
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Backend::Serial => write!(f, "serial"),
            Backend::Rayon { threads } => write!(f, "rayon({threads} threads)"),
            Backend::WgpuDetected { adapter, backend } => {
                write!(f, "wgpu-detected({adapter}, {backend}; compute unproven)")
            }
            Backend::CpuFallback { reason } => write!(f, "cpu-fallback({reason})"),
        }
    }
}

/// Caller preference. `Auto` = Rayon where worthwhile, GPU only
/// where a proven lane exists. A proven lane now exists as an
/// evidence record for the CUDA kernels (2026-12-30); this seam's
/// own wgpu dispatch is still detection-only, so `PreferGpu`
/// resolution below is unchanged: it never dispatches on the
/// strength of another backend's proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preference {
    Serial,
    #[default]
    Auto,
    /// Ask for GPU; fall back to CPU labelled if unavailable.
    PreferGpu,
}

/// The GPU backend a verdict record belongs to. A proof is only
/// ever a proof of the backend that produced it: a CUDA record can
/// never stand in for a wgpu result, and vice versa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuBackend {
    Wgpu,
    Cuda,
}

impl fmt::Display for GpuBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GpuBackend::Wgpu => write!(f, "wgpu"),
            GpuBackend::Cuda => write!(f, "cuda"),
        }
    }
}

impl GpuBackend {
    /// Parse the `backend` label of a verdict record. An unknown or
    /// absent label is refused: an unlabelled proof is not a proof.
    fn from_record(label: &str) -> Option<Self> {
        match label {
            "wgpu" => Some(GpuBackend::Wgpu),
            "cuda" => Some(GpuBackend::Cuda),
            _ => None,
        }
    }
}

/// Evidence carried by a [`GpuVerdict::Proven`]: the numbers the
/// hardware run actually produced, plus the SHA-256 of the verdict
/// record they were read from. The hash is the integrity leg — the
/// fields are read out of a hash-verified record, and
/// [`GpuVerdict::proven_from_record`] refuses any record whose
/// bytes do not hash to the expected value.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvenEvidence {
    /// The backend that produced the proof. Never transferable.
    pub backend: GpuBackend,
    pub device: String,
    pub compute_capability: String,
    /// CUDA driver-API version integer as recorded (13000 = 13.0);
    /// 0 when a backend's record carries no such field.
    pub driver_version: u64,
    /// Monte Carlo GPU-vs-CPU-oracle relative error achieved.
    pub mc_rel_err: f64,
    /// The tolerance the run stated for itself.
    pub tolerance_rel: f64,
    /// Hypergraph closure: nodes reached by the CPU oracle.
    pub closure_cpu: u64,
    /// Hypergraph closure: nodes reached by the GPU kernel.
    pub closure_gpu: u64,
    /// SHA-256 (hex) of the verdict-record bytes.
    pub record_sha256: String,
}

/// GPU lane verdict.
///
/// The `Proven` variant exists since 2026-12-31 because the
/// condition its absence was waiting on has now been met — for one
/// backend: a kernel-vs-CPU-oracle run on a real adapter with a
/// stated tolerance, recorded as evidence. The CUDA kernels passed
/// on a Tesla T4 on 2026-12-30 (see `evidence/PROVENANCE.md`).
/// The wgpu lane has no such run: `detect_gpu` below can still
/// only return `Closed` or `DetectedUnproven`, and no code path in
/// this crate constructs a wgpu `Proven`.
#[derive(Debug, Clone, PartialEq)]
pub enum GpuVerdict {
    /// Feature off or no adapter: lane closed, CPU path taken.
    Closed { reason: String },
    /// Adapter present; dispatch unproven, CPU path still taken.
    DetectedUnproven { adapter: String, backend: String },
    /// Proven on real hardware against the CPU oracle — for the
    /// backend named in the evidence, and no other. Constructible
    /// only through [`GpuVerdict::proven_from_record`], which
    /// verifies the record's hash and re-checks its pass
    /// conditions; there is no other constructor.
    Proven { evidence: ProvenEvidence },
}

/// SHA-256 (hex) of the imported CUDA verdict record
/// (`evidence/cuda-verdict-2026-12-30.json`, byte-identical to the
/// `verdict.json` in the 2026-12-30 Colab results tarball; tarball
/// SHA-256 `bdfc9b7adf6f10b60f6f46088220b7a21de1126e1702951b7786dde884071c49`).
pub const CUDA_PROVEN_RECORD_SHA256: &str =
    "a195ed30f706316bf3d3ea69b643647ea067e26263bea3534323cf33a939d94f";

/// The imported CUDA verdict record itself, embedded so the proven
/// state can be reconstructed and re-verified anywhere this crate
/// is built, with no filesystem dependency.
pub const CUDA_PROVEN_RECORD: &[u8] = include_bytes!("../evidence/cuda-verdict-2026-12-30.json");

impl GpuVerdict {
    /// The one proven verdict on record: CUDA, Tesla T4,
    /// 2026-12-30. Rebuilt from the embedded evidence on every
    /// call, so it is verified as often as it is read.
    pub fn proven_cuda() -> Result<GpuVerdict, String> {
        Self::proven_from_record(CUDA_PROVEN_RECORD, CUDA_PROVEN_RECORD_SHA256)
    }

    /// Construct a proven verdict from a verdict record's bytes —
    /// the only way a `Proven` can come to exist. Fail-closed, in
    /// order:
    /// 1. the bytes must hash to `expected_sha256`;
    /// 2. the record's own `verdict` field must read `PROVEN`
    ///    (a NO_GPU record — e.g. every wgpu record on file —
    ///    stops here);
    /// 3. the record must carry a recognised `backend` label, and
    ///    that label is the only backend the proof speaks for;
    /// 4. the Monte Carlo relative error must sit inside the
    ///    tolerance the record states for itself;
    /// 5. the hypergraph closure must be an exact CPU/GPU match.
    pub fn proven_from_record(bytes: &[u8], expected_sha256: &str) -> Result<GpuVerdict, String> {
        let digest = sha256_hex(bytes);
        if digest != expected_sha256 {
            return Err(format!(
                "evidence hash mismatch: record hashes to {digest}, expected {expected_sha256}"
            ));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|e| format!("verdict record is not UTF-8: {e}"))?;
        let verdict = json_string(text, "verdict")
            .ok_or_else(|| "verdict record carries no verdict field".to_string())?;
        if verdict != "PROVEN" {
            return Err(format!(
                "record verdict is {verdict}, not PROVEN: no proven state can be constructed"
            ));
        }
        // The record's own backend label is the lowercase one; the
        // adapter enumeration inside the same record also carries a
        // "backend" key (an adapter-API spelling, e.g. "Cuda").
        // Take the first occurrence that is a recognised verdict
        // label; refuse if none is.
        let backend = json_strings(text, "backend")
            .iter()
            .find_map(|label| GpuBackend::from_record(label))
            .ok_or_else(|| {
                "verdict record carries no recognised backend label; \
                 an unlabelled proof is refused"
                    .to_string()
            })?;
        let mc_rel_err = json_f64(text, "rel_err")
            .ok_or_else(|| "verdict record carries no mc rel_err".to_string())?;
        let tolerance_rel = json_f64(text, "tolerance_rel")
            .ok_or_else(|| "verdict record carries no tolerance_rel".to_string())?;
        // partial_cmp, not `!(a <= b)`: a NaN error value is
        // incomparable and must fail closed, not slip through.
        if !matches!(
            mc_rel_err.partial_cmp(&tolerance_rel),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        ) {
            return Err(format!(
                "mc rel_err {mc_rel_err} exceeds the record's own tolerance {tolerance_rel}"
            ));
        }
        let closure_cpu = json_u64(text, "reached_cpu")
            .ok_or_else(|| "verdict record carries no reached_cpu".to_string())?;
        let closure_gpu = json_u64(text, "reached_gpu")
            .ok_or_else(|| "verdict record carries no reached_gpu".to_string())?;
        if closure_cpu != closure_gpu || !json_bool(text, "exact_match").unwrap_or(false) {
            return Err(format!(
                "hypergraph closure is not an exact match: cpu {closure_cpu}, gpu {closure_gpu}"
            ));
        }
        Ok(GpuVerdict::Proven {
            evidence: ProvenEvidence {
                backend,
                device: json_string(text, "adapter_name")
                    .ok_or_else(|| "verdict record carries no adapter_name".to_string())?,
                compute_capability: json_string(text, "compute_capability").unwrap_or_default(),
                driver_version: json_u64(text, "driver_version").unwrap_or(0),
                mc_rel_err,
                tolerance_rel,
                closure_cpu,
                closure_gpu,
                record_sha256: digest,
            },
        })
    }
}

impl fmt::Display for GpuVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GpuVerdict::Closed { reason } => write!(f, "gpu-closed({reason})"),
            GpuVerdict::DetectedUnproven { adapter, backend } => {
                write!(f, "gpu-detected-unproven({adapter}, {backend})")
            }
            GpuVerdict::Proven { evidence } => write!(
                f,
                "gpu-proven(backend={}, device={}, mc rel err {:.3e} <= tol {:.3e}, \
                 closure {}/{} exact; wgpu verdict unaffected)",
                evidence.backend,
                evidence.device,
                evidence.mc_rel_err,
                evidence.tolerance_rel,
                evidence.closure_cpu,
                evidence.closure_gpu,
            ),
        }
    }
}

/// Minimal field readers for the fixed verdict-record shape. These
/// are readers, not a JSON parser: record integrity is established
/// by the SHA-256 check before any field is read, and every field
/// the constructor relies on is re-validated against the record's
/// own pass conditions.
fn json_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let at = text.find(&needle)? + needle.len();
    let rest = text[at..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    Some(rest)
}

fn json_string(text: &str, key: &str) -> Option<String> {
    json_strings(text, key).into_iter().next()
}

/// All string values recorded under `key`, in document order.
fn json_strings(text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = text[from..].find(&needle) {
        let at = from + rel + needle.len();
        from = at;
        let rest = text[at..].trim_start();
        let Some(rest) = rest.strip_prefix(':').map(str::trim_start) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else { continue };
        out.push(rest[..end].to_string());
    }
    out
}

fn json_number(text: &str, key: &str) -> Option<f64> {
    let rest = json_value(text, key)?;
    let num: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E'))
        .collect();
    num.parse().ok()
}

fn json_f64(text: &str, key: &str) -> Option<f64> {
    json_number(text, key)
}

fn json_u64(text: &str, key: &str) -> Option<u64> {
    json_number(text, key).map(|v| v as u64)
}

fn json_bool(text: &str, key: &str) -> Option<bool> {
    let rest = json_value(text, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// SHA-256 (FIPS 180-4), std-only: this crate carries no crypto
/// dependency for the sake of one evidence hash. Verified against
/// the standard test vectors in the test suite.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    // Padding above guarantees the length is a multiple of 64, so
    // the as_chunks remainder is empty by construction.
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Detect a wgpu adapter. Without the `gpu` feature this is a
/// typed closure, not a fake. With it, a real adapter request is
/// made; no device is created and no shader runs in this slice.
pub fn detect_gpu() -> GpuVerdict {
    #[cfg(feature = "gpu")]
    {
        let instance = wgpu::Instance::default();
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
        }));
        match adapter {
            Some(a) => {
                let info = a.get_info();
                GpuVerdict::DetectedUnproven {
                    adapter: info.name,
                    backend: format!("{:?}", info.backend),
                }
            }
            None => GpuVerdict::Closed {
                reason: "no wgpu adapter present".into(),
            },
        }
    }
    #[cfg(not(feature = "gpu"))]
    {
        GpuVerdict::Closed {
            reason: "gpu feature off (standalone default)".into(),
        }
    }
}

/// Resolve preference + hardware into the backend that will run.
/// GPU preference can never fail the lane: it degrades to a
/// labelled CPU fallback (availability bought by shrinking the
/// claim, never weakening it).
pub fn resolve(pref: Preference) -> Backend {
    match pref {
        Preference::Serial => Backend::Serial,
        Preference::Auto => rayon_backend(),
        Preference::PreferGpu => match detect_gpu() {
            GpuVerdict::DetectedUnproven { adapter, backend } => {
                // Detection is not proof: until dispatch is proven
                // against the CPU oracle, compute stays on CPU and
                // the adapter is recorded for provenance.
                let _ = (adapter, backend);
                Backend::CpuFallback {
                    reason: "gpu detected but compute unproven; cpu oracle path".into(),
                }
            }
            GpuVerdict::Closed { reason } => Backend::CpuFallback { reason },
            GpuVerdict::Proven { .. } => Backend::CpuFallback {
                // Unreachable by construction: detect_gpu() returns
                // only Closed / DetectedUnproven, and this seam
                // never dispatches GPU compute on a verdict record.
                // The proven state on file is the CUDA evidence
                // record, which does not promote this wgpu lane.
                reason: "proven verdict on record is for another backend; \
                         this seam dispatches no GPU compute"
                    .into(),
            },
        },
    }
}

fn rayon_backend() -> Backend {
    #[cfg(feature = "rayon")]
    {
        Backend::Rayon {
            threads: rayon::current_num_threads(),
        }
    }
    #[cfg(not(feature = "rayon"))]
    {
        Backend::Serial
    }
}

/// Deterministic parallel map: ordered collection, so output order
/// is input order at any thread count. Serial fallback identical.
pub fn map_ordered<T, R, F>(items: &[T], pref: Preference, f: F) -> (Vec<R>, Backend)
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync + Send,
{
    let backend = resolve(pref);
    let out = match &backend {
        #[cfg(feature = "rayon")]
        Backend::Rayon { .. } => {
            use rayon::prelude::*;
            items.par_iter().map(&f).collect()
        }
        _ => items.iter().map(&f).collect(),
    };
    (out, backend)
}

/// Batch-means kernel: the Monte Carlo / hypergraph-scoring shape.
/// Paths are split into fixed batches; batch sums are computed
/// (possibly in parallel) as immutable results, then reduced once
/// in batch-index order. Serial and Rayon are bit-identical
/// because float addition order is fixed by construction, not by
/// completion order. This is the CPU oracle any future wgpu shader
/// must match within a stated tolerance.
pub fn batch_means(
    values: &[f64],
    batches: usize,
    pref: Preference,
) -> Result<(Vec<f64>, Backend), String> {
    if batches == 0 {
        return Err("batch_means: batches must be >= 1".into());
    }
    if values.is_empty() {
        return Err("batch_means: empty input is not evidence".into());
    }
    if values.iter().any(|v| !v.is_finite()) {
        return Err("batch_means: non-finite input refused".into());
    }
    let chunk = values.len().div_ceil(batches);
    let slices: Vec<&[f64]> = values.chunks(chunk).collect();
    let (sums, backend) = map_ordered(&slices, pref, |s| s.iter().sum::<f64>());
    let means = slices
        .iter()
        .zip(&sums)
        .map(|(s, sum)| sum / s.len() as f64)
        .collect();
    Ok((means, backend))
}

/// Ordered reduction: the only place parallel partials meet.
/// Fixed index order, always.
pub fn reduce_ordered(partials: &[f64]) -> f64 {
    partials.iter().sum()
}

/// WGSL for the future GPU batch-sum lane. Stored, not dispatched:
/// no adapter in the sandbox, so shader correctness is unproven
/// and labelled as such. The CPU oracle above defines semantics.
pub const BATCH_SUM_WGSL: &str = r#"
@group(0) @binding(0) var<storage, read> values: array<f32>;
@group(0) @binding(1) var<storage, read_write> partials: array<f32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    // One partial per workgroup; host reduces partials in index
    // order and compares against the CPU oracle within tolerance.
    // f32 on GPU vs f64 on CPU: tolerance-labelled, never bit-equal.
    let base = id.x * 64u;
    var acc: f32 = 0.0;
    for (var i: u32 = 0u; i < 64u; i++) {
        let idx = base + i;
        if (idx < arrayLength(&values)) { acc += values[idx]; }
    }
    if (id.x < arrayLength(&partials)) { partials[id.x] = acc; }
}
"#;

/// Tokio boundary (daemonless Apalis design): run a compute lane
/// on the blocking pool so Rayon/CPU work never stalls async
/// workers. Cancellation of the awaiting task does not cancel the
/// blocking work — callers must treat completion as at-least-once
/// and keep effects idempotent.
#[cfg(feature = "tokio-boundary")]
pub async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("compute task failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(n: usize) -> Vec<f64> {
        // Deterministic, non-trivial magnitudes (SplitMix64).
        let mut state = 0x2026_1225u64;
        (0..n)
            .map(|_| {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                ((z ^ (z >> 31)) % 200_001) as f64 / 1000.0 - 100.0
            })
            .collect()
    }

    #[test]
    fn serial_parallel_batch_means_bit_identical() {
        let values = fixture(100_003);
        let (serial, _) = batch_means(&values, 64, Preference::Serial).unwrap();
        let (parallel, backend) = batch_means(&values, 64, Preference::Auto).unwrap();
        assert_eq!(serial.len(), parallel.len());
        for (a, b) in serial.iter().zip(&parallel) {
            assert_eq!(a.to_bits(), b.to_bits(), "bit-identical required");
        }
        assert_eq!(
            reduce_ordered(&serial).to_bits(),
            reduce_ordered(&parallel).to_bits()
        );
        // Backend provenance is recorded, whatever the host has.
        assert!(!backend.to_string().is_empty());
    }

    #[test]
    fn map_ordered_preserves_order() {
        let items: Vec<u64> = (0..10_000).collect();
        let (out, _) = map_ordered(&items, Preference::Auto, |x| x * x);
        assert_eq!(out, items.iter().map(|x| x * x).collect::<Vec<_>>());
    }

    #[test]
    fn gpu_preference_falls_back_labelled_never_fails() {
        // Sandbox has no GPU; on a GPU host this still falls back
        // because dispatch is unproven. Either way: labelled CPU.
        match resolve(Preference::PreferGpu) {
            Backend::CpuFallback { reason } => assert!(!reason.is_empty()),
            other => panic!("expected labelled CPU fallback, got {other}"),
        }
        let (means, backend) = batch_means(&fixture(1_000), 8, Preference::PreferGpu).unwrap();
        assert_eq!(means.len(), 8);
        assert!(matches!(backend, Backend::CpuFallback { .. }));
    }

    #[test]
    fn unhappy_paths_refuse() {
        assert!(batch_means(&[], 4, Preference::Auto).is_err());
        assert!(batch_means(&[1.0], 0, Preference::Auto).is_err());
        assert!(batch_means(&[f64::NAN], 1, Preference::Auto).is_err());
        assert!(batch_means(&[f64::INFINITY], 1, Preference::Auto).is_err());
    }

    #[test]
    fn wgsl_oracle_shape_recorded() {
        assert!(BATCH_SUM_WGSL.contains("@compute"));
        // Detection verdict is honest on this host either way.
        match detect_gpu() {
            GpuVerdict::Closed { reason } => assert!(!reason.is_empty()),
            GpuVerdict::DetectedUnproven { adapter, .. } => assert!(!adapter.is_empty()),
            GpuVerdict::Proven { .. } => {
                panic!("wgpu detection must never construct a proven state")
            }
        }
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn proven_constructs_from_real_cuda_record() {
        // The fixture is the actual verdict.json from the
        // 2026-12-30 Colab T4 run, embedded byte-identical.
        let verdict = GpuVerdict::proven_cuda().expect("recorded CUDA proof must verify");
        let GpuVerdict::Proven { evidence } = &verdict else {
            panic!("expected Proven, got {verdict}");
        };
        assert_eq!(evidence.backend, GpuBackend::Cuda);
        assert_eq!(evidence.device, "Tesla T4");
        assert_eq!(evidence.compute_capability, "7.5");
        assert_eq!(evidence.driver_version, 13000);
        assert!((evidence.mc_rel_err - 8.523_603e-6).abs() < 1e-12);
        assert!(evidence.mc_rel_err <= evidence.tolerance_rel);
        assert_eq!(evidence.closure_cpu, 2888);
        assert_eq!(evidence.closure_gpu, 2888);
        assert_eq!(evidence.record_sha256, CUDA_PROVEN_RECORD_SHA256);
        // The label names the backend it proves — and no other.
        let label = verdict.to_string();
        assert!(label.starts_with("gpu-proven(backend=cuda"), "{label}");
    }

    #[test]
    fn wgpu_no_gpu_record_cannot_construct_proven() {
        // The real wgpu record from Colab run 2 (2026-12-30):
        // verdict NO_GPU, llvmpipe only. Its own correct hash is
        // supplied, so the refusal is on the verdict itself.
        const WGPU_RECORD: &[u8] =
            include_bytes!("../evidence/wgpu-verdict-colab-run-2-2026-12-30.json");
        let own_hash = sha256_hex(WGPU_RECORD);
        let err = GpuVerdict::proven_from_record(WGPU_RECORD, &own_hash)
            .expect_err("a NO_GPU record must never construct a proven state");
        assert!(err.contains("NO_GPU"), "{err}");
        // And a wgpu detection result stays visibly unproven.
        let detected = GpuVerdict::DetectedUnproven {
            adapter: "llvmpipe".into(),
            backend: "Gl".into(),
        };
        assert!(
            !detected.to_string().starts_with("gpu-proven"),
            "{detected}"
        );
    }

    #[test]
    fn tampered_evidence_fails_verification() {
        // Leg 1: flip the recorded rel_err digit in the bytes; the
        // recorded hash no longer matches, construction refused.
        let mut tampered = CUDA_PROVEN_RECORD.to_vec();
        let pos = tampered
            .windows(8)
            .position(|w| w == b"8.523603")
            .expect("fixture carries the recorded rel_err");
        tampered[pos] = b'9';
        let err = GpuVerdict::proven_from_record(&tampered, CUDA_PROVEN_RECORD_SHA256)
            .expect_err("tampered bytes must fail the hash check");
        assert!(err.contains("hash mismatch"), "{err}");

        // Leg 2: a self-consistent record (hash recomputed) whose
        // rel_err exceeds its own stated tolerance is still
        // refused — the pass conditions are re-checked, not taken
        // on the record's word.
        let inflated = String::from_utf8(CUDA_PROVEN_RECORD.to_vec())
            .unwrap()
            .replace("8.523603e-6", "9.523603e-3");
        let inflated_hash = sha256_hex(inflated.as_bytes());
        let err = GpuVerdict::proven_from_record(inflated.as_bytes(), &inflated_hash)
            .expect_err("an over-tolerance record must be refused");
        assert!(err.contains("exceeds"), "{err}");
    }
}
