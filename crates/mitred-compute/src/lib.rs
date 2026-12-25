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
/// where a proven lane exists (none yet — detection only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preference {
    Serial,
    #[default]
    Auto,
    /// Ask for GPU; fall back to CPU labelled if unavailable.
    PreferGpu,
}

/// GPU lane verdict. There is deliberately no `Proven` variant yet:
/// adding one requires a shader-vs-CPU-oracle run on a real adapter
/// with a stated tolerance, recorded in the compute pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuVerdict {
    /// Feature off or no adapter: lane closed, CPU path taken.
    Closed { reason: String },
    /// Adapter present; dispatch unproven, CPU path still taken.
    DetectedUnproven { adapter: String, backend: String },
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
    if batches > values.len() {
        // Silently returning fewer means than batches requested
        // shrinks the caller's claim without saying so.
        return Err("batch_means: batches exceeds input length refused".into());
    }
    let chunk = values.len().div_ceil(batches);
    let slices: Vec<&[f64]> = values.chunks(chunk).collect();
    let (sums, backend) = map_ordered(&slices, pref, |s| s.iter().sum::<f64>());
    let means: Vec<f64> = slices
        .iter()
        .zip(&sums)
        .map(|(s, sum)| sum / s.len() as f64)
        .collect();
    if means.iter().any(|m| !m.is_finite()) {
        // Finite inputs can still overflow to inf in the sum; a
        // non-finite mean is not an estimate.
        return Err("batch_means: non-finite output refused".into());
    }
    Ok((means, backend))
}

/// Ordered reduction: the only place parallel partials meet.
/// Fixed index order, always.
pub fn reduce_ordered(partials: &[f64]) -> f64 {
    partials.iter().sum()
}

/// Checked ordered reduction: empty input is not 0.0 evidence and a
/// non-finite partial/output refuses. Prefer this at claim boundaries.
pub fn reduce_ordered_checked(partials: &[f64]) -> Result<f64, String> {
    if partials.is_empty() {
        return Err("reduce_ordered: empty input is not evidence".into());
    }
    if partials.iter().any(|v| !v.is_finite()) {
        return Err("reduce_ordered: non-finite partial refused".into());
    }
    let total: f64 = partials.iter().sum();
    if !total.is_finite() {
        return Err("reduce_ordered: non-finite output refused".into());
    }
    Ok(total)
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
        }
    }
}
