# GPU verdict evidence — provenance

Imported 2026-12-31 when the `Proven` variant was added to
`mitred_compute::GpuVerdict`. The proof is **backend-labelled**: it
proves the **CUDA** backend's kernels. It says nothing about the
wgpu backend, whose verdict remains unproven (see the counter-record
below).

## The PROVEN record (CUDA)

- File: `cuda-verdict-2026-12-30.json` (the `verdict.json` from the
  run's results tarball, byte-identical).
- SHA-256 of this file: `a195ed30f706316bf3d3ea69b643647ea067e26263bea3534323cf33a939d94f`
- Source tarball: `cuda-proof-results.tar.gz`, downloaded from the
  Colab session via the browser on 2026-12-30 (~21:14 UTC,
  browser-downloads session `sess-4288968906`).
- SHA-256 of the tarball: `bdfc9b7adf6f10b60f6f46088220b7a21de1126e1702951b7786dde884071c49`
- Run: `cuda-proof` crate (cudarc, NVRTC) on Google Colab,
  2026-12-30. Pre-flight 21:11 UTC (`nvidia-smi` timestamp inside
  the tarball).
- Hardware: Tesla T4, compute capability 7.5, NVIDIA driver
  580.82.07, CUDA 13.0 (the record's `driver_version: 13000` is the
  CUDA driver-API version integer).
- Results: Monte Carlo (1,048,576 paths, antithetic, chunked)
  GPU mean vs f64 CPU oracle relative error **8.523603e-6** against
  a stated tolerance of **5.000000e-3** — pass. Hypergraph closure
  (4,096 nodes / 1,024 hyperedges): **2,888 reached on CPU and
  2,888 on GPU, exact match** — pass. Proof exit code 0.
- Scope, in the record's own words: "cuda-proof crate scope: two
  kernels, synthetic fixtures, UNCALIBRATED". This is a kernel
  correctness proof on one device, not a production-performance
  claim and not a claim about any other backend.

## The counter-record (wgpu) — verdict still unproven

- File: `wgpu-verdict-colab-run-2-2026-12-30.json` (byte-identical
  copy of the wgpu harness pack's `evidence/colab-run-2/verdict.json`).
- SHA-256: `d1d82a4becf0b0dd8226b81089721d6132d84e3962b2ddbf99b4f6ba6160ddca`
- Verdict: **NO_GPU** — Colab run 2 (2026-12-30) enumerated only
  llvmpipe (Gl, Cpu); no NVIDIA Vulkan device was exposed. Run 1
  ended the same way. No wgpu PROVEN run exists; the test suite
  pins this record as one that can never construct the proven
  state.
