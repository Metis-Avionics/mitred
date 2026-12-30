# wgpu Colab harness — the owed GPU proof, keyless — 2026-12-30

**Notebook version: v2** (v1 was the first shipped notebook; run 1
below is its result, and v2 exists because of it).

## KEYLESS — the answer to Leo's question, by construction

**This harness requires no API keys and no tokens, anywhere.** No cell,
file, or command in this pack asks for, reads, embeds, or transmits a
credential of any kind. Verified mechanically before shipping: a
credential-pattern scan of the notebook (token prefixes, key
assignments, private-key headers, AWS key shapes) returns zero hits;
the only occurrence of the word "secret" is in the keyless statement
itself. What Leo actually does:

1. Sign in to Google Colab with his own Google account, in his own
   browser (that is Colab's front door, not a credential in the
   harness).
2. One click: **Runtime > Change runtime type > T4 GPU**, Save.
3. **Runtime > Run all.**
4. Send back the `wgpu-proof-results.tar.gz` the last cell downloads.

Crate source reaches the notebook by one of two keyless paths:
uploading `wgpu-proof.tar.gz` from this pack into the session
(primary), or an anonymous read-only `git clone` of the public
`Metis-Avionics/mitred` repo (fallback; no token — public repo). The
results return as a browser download. Nothing is pushed, submitted,
or sent anywhere by the notebook.

## What this settles

mitred's wgpu lane has stood **INCONCLUSIVE** all December for one
reason: no GPU. The sandbox has none (`/dev/dri` absent; the only
adapter is llvmpipe, a CPU software rasteriser), GitHub's standard CI
runners have none, and the packs refused to model a verdict. The owed
bar, verbatim from `matchgorithm-parallel-benchmark-2026-12-26`:

> "Real bar: wgpu shader vs CPU oracle on Leo's Kali GPU,
> tolerance-labelled, per mitred-compute `GpuVerdict` rules; f32
> conversion would need its own calibration gate (determinism class
> changes from bit-identical to tolerance)."

And from `rayon-wgpu-compute-2026-12-25` (the `mitred-compute`
crate): `GpuVerdict` deliberately has **no `Proven` variant** —
"adding one requires a shader-vs-CPU-oracle run on a real adapter
with a stated tolerance, recorded in the compute pack". Its recorded
next step A: "Prove wgpu MC lane on Leo's Kali GPU vs CPU oracle,
tolerance stated". A Colab T4 is a real adapter; this harness is
that run. A PROVEN verdict here is the evidence that justifies adding
the `Proven` variant upstream; a REFUTED verdict kills the lane as
built. Either outcome closes the INCONCLUSIVE.

## The proof crate (`wgpu-proof/`)

Two kernels — exactly the stages the packs scope as GPU-credible
dense/map work. Boosting split-search and CP-SAT branch-and-bound
are excluded: the same pack calls GPU modelling there "fantasy", so
they are not ported and no claim touches them.

1. **Monte Carlo path batching.** The estate kernel from the
   matchgorithm parallel crate, unchanged in semantics: antithetic
   paths, xorshift64 RNG, fixed chunks of 8,192 paths, chunk
   partials reduced in chunk order, 1,048,576 paths total (the
   million-path scale). The WGSL shader replays each chunk's exact
   RNG sequence (u64 emulated as two u32 lanes) in f32; the CPU
   oracle in the same crate is the f64 original. Determinism class:
   **tolerance** — recorded tolerance **5e-3 relative** on the mean
   (chosen and recorded in `src/lib.rs`; the packs mandate a
   tolerance label but fix no figure; expected f32 accumulation
   error is ~1e-5, so 5e-3 is two orders of headroom and still far
   below any decision-relevant ALE difference).
2. **Hypergraph traversal closure** — mitred's centre: blast-radius
   reachability over hyperedges (a node is reached when it is a seed
   or shares a hyperedge with a reached node; least fixed point).
   Fixture: 4,096 nodes, 1,024 hyperedges of size 2–8, 3 seeds;
   CPU closure reaches 2,888/4,096 nodes. Integer kernel: the GPU
   reached set must match the oracle **exactly** (bit-identical
   class, no tolerance). Round counts legitimately differ
   (Gauss-Seidel oracle vs Jacobi kernel) and are recorded, not
   judged.

**Fail-loud honesty, enforced in code:** the runner enumerates ALL
adapters and selects only a real GPU (`device_type != Cpu`). No
adapter, or only software adapters (llvmpipe/SwiftShader), produces
a named `ERROR [NO_GPU_ADAPTER]`, a `NO_GPU` verdict JSON, and exit
code 3. There is no code path that substitutes a CPU result for a
GPU result. Exit codes: 0 PROVEN, 2 REFUTED, 3 NO_GPU.

Toolchain: Rust edition 2024, `#![deny(warnings)]`,
`#![forbid(unsafe_code)]`, fat LTO (Leo's speed-first publishing
ruling), deps `wgpu 24` + `pollster 0.4` only, `Cargo.lock` pinned.

## Run record

**Run 1 — first real Colab run (2026-12-30, notebook v1): NO_GPU,
exit 3, no substitution — the harness behaved correctly; the
environment was incomplete.** Adapter evidence from the run:
`nvidia-smi` saw the **Tesla T4**, but wgpu enumerated **only
llvmpipe (Gl, Cpu)**. Cause: the session had **no Vulkan ICD**
available (`vulkaninfo` missing), so wgpu's Vulkan backend could
not see the NVIDIA driver at all, and the only backend left was GL
over the CPU software rasteriser — which the proof correctly
refuses to count as GPU evidence. The v1 notebook's Vulkan cell was
best-effort diagnostics (`|| true`, output truncated to 40 lines,
nothing persisted), so it neither installed the ICD path nor
recorded why the GPU was invisible.

**Notebook v2 — the fix (this version).** Same kernels, same
tolerances, same exit codes, still keyless. Changes are environment
setup and diagnostics only:

1. The Vulkan cell is now a **setup cell** (still before the proof
   run): installs `vulkan-tools` + `libvulkan1` via apt, locates
   the NVIDIA Vulkan ICD (`/usr/share/vulkan/icd.d/nvidia_icd.json`,
   `/etc/vulkan/icd.d/`, the Colab driver mount paths, then a
   filesystem search), and exports `VK_ICD_FILENAMES`. Because each
   `%%bash` cell is a fresh shell, the export is also persisted to
   `results/vulkan-env.sh`, which the proof-run cell sources before
   invoking cargo. `vulkaninfo --summary` runs as a **hard
   diagnostic**: its full output lands in
   `results/vulkaninfo-summary.txt` and a one-line verdict in
   `results/vulkan-diagnostic.txt`, both inside the results
   tarball. If vulkaninfo still shows no NVIDIA device, the
   notebook says so in the results and the proof returns NO_GPU
   with the diagnostic attached — nothing is forced.
2. The proof binary now prints and records **adapter enumeration
   diagnostics**: every adapter wgpu sees (name, backend,
   device_type) is printed in the proof run output and carried in
   `verdict.json` as `adapters_enumerated`, so the next verdict
   file is self-explaining — a NO_GPU shows exactly what wgpu
   could and could not see.

## Verified in this sandbox (2026-12-30, rustc/cargo 1.101.0)

- `cargo build --release` — clean (evidence/build-final.log).
- `cargo clippy --release --all-targets` — clean, zero warnings
  (evidence/clippy-3.log).
- `cargo test --release` — **6/6 oracle tests passed, crate scope**
  (evidence/test-final.log): chunked-reduction identity, f32
  narrowing of CPU partials through the GPU reduction path
  (< 1e-6 relative), hand-computed closure on a small graph,
  fixture well-formedness and non-trivial closure, verdict exit
  codes. One test initially failed on the author's own wrong
  expectation (mean ≈ sum(u)/2, not sum(u)); the oracle was right,
  the test was fixed — recorded in evidence/test-1.log.
- Binary run on this host — **NO_GPU, exit 3**, exactly as designed:
  "no real GPU adapter among 1 enumerated adapter(s): [llvmpipe
  (LLVM 20.1.2, 256 bits) (Gl, Cpu)]" (evidence/sandbox-run-final/).
  CPU oracle side completed: mc_mean = 3.3808917687 over 1,048,576
  paths; closure 2,888/4,096 in 4 passes.
- Notebook: JSON validates (17 cells); its 5 bash cells are
  byte-identical to the shipped `colab-cells.sh` (extraction diff
  run), and `colab-cells.sh` passes `bash -n`; Python cells pass
  `py_compile`.
- **v2 re-verification (2026-12-30, after the adapter-diagnostics
  change):** `cargo build --release` clean, `cargo fmt --check`
  clean, `cargo clippy --release --all-targets` clean,
  `cargo test --release` **6/6 passed, crate scope**
  (evidence/test-v2.log). v2 binary run on this host —
  **NO_GPU, exit 3** (evidence/sandbox-run-v2/): the enumeration
  diagnostic printed "wgpu enumerated 0 adapter(s)" and
  `verdict.json` carries `"adapters_enumerated": []` — on this
  occasion the GL/llvmpipe adapter the v1 run saw did not even
  enumerate, and the verdict file now shows that plainly instead of
  hiding it in a reason string. CPU oracle numbers unchanged
  (mc_mean = 3.3808917687; closure 2,888/4,096 in 4 passes).
  Notebook v2: JSON validates (17 cells), all 5 bash cells
  byte-identical to the regenerated `colab-cells.sh` (extraction
  diff run), `bash -n` clean, Python cells pass `py_compile`. The
  Vulkan setup cell itself can only be exercised on Colab (this
  sandbox has neither the T4 nor the Colab driver mounts) — it is
  validated as shell + notebook structure, NOT as a proven Colab
  run. Run 2 on the T4 remains the test.
- **The GPU leg itself is NOT claimed.** No PROVEN or REFUTED
  verdict exists until Leo runs the notebook on the T4. Sandbox
  build times were contention-dominated (shared 1.5 vCPU); Colab's
  first build will also take some minutes — expected, not a fault.

## Running it (Leo, ~2 minutes of attention)

1. Open `wgpu-proof-colab.ipynb` in Google Colab (upload the file
   via colab.research.google.com > Upload).
2. Runtime > Change runtime type > **T4 GPU** > Save. *(The one
   manual click; cell 0 repeats it.)*
3. Optional primary path: drag `wgpu-proof.tar.gz` from this pack
   into the Colab Files panel. Skipping this is fine — the notebook
   falls back to anonymous clone of the public repo.
4. Runtime > Run all. Cells: GPU check (nvidia-smi) → rustup →
   crate acquisition → **Vulkan setup (NVIDIA ICD) + hard
   diagnostic** → CPU oracle tests → proof run → verdict →
   results packaging + download.
5. Return `wgpu-proof-results.tar.gz` (contains `results/verdict.json`,
   `proof-run.log`, `cpu-oracle-tests.log`, `proof-exit-code.txt`,
   and the Vulkan evidence: `vulkan-setup.log`,
   `vulkaninfo-summary.txt`, `vulkan-diagnostic.txt`,
   `vulkan-env.sh`).

Expected outcomes: on a T4, `verdict.json` should show
`"verdict": "PROVEN"` with the adapter named as the T4, an MC
`rel_err` at ~1e-5 scale against the 5e-3 tolerance, and
`exact_match: true` for the hypergraph. Anything else is a finding,
not a failure of the exercise: REFUTED refutes the lane as built,
and the logs say which differential failed and by how much.

## Files

- `wgpu-proof/` — the proof crate (src, shaders, tests, Cargo.lock)
- `wgpu-proof.tar.gz` — crate source tarball for the upload path
- `wgpu-proof-colab.ipynb` — the notebook (**v2**, 17 cells, Run-all)
- `colab-cells.sh` — the notebook's bash cells, concatenated for audit
- `evidence/` — sandbox build/clippy/test logs + the NO_GPU sandbox run

## Push record

Pushed per Leo's standing push rule (2026-12-30) as a lossy snapshot
to mitred PR #5 (branch `snapshot/finishing-2026-12-25`) under
`tools/wgpu-colab-harness-2026-12-30/` — see the sync record beside
the staging dir. Omissions, named: `wgpu-proof/target/` (361 MB of
build artefacts, regenerable) and the binary tarball's own listing
(the tarball is a binary and cannot ride the text snapshot route; it
is regenerated from the pushed crate source with the one command in
the staging record). PR #5 stays open/draft/unmerged for Leo's
judgment, per its own text.

**v2 push (2026-12-30):** the v2 notebook, regenerated
`colab-cells.sh`, the adapter-diagnostics source changes
(`src/lib.rs`, `src/gpu.rs`, `src/main.rs`), this README, and the
v2 evidence (`evidence/test-v2.log`, `evidence/sandbox-run-v2/`)
pushed on the same branch/PR as a second lossy snapshot — see the
newest entry in the sync record beside the staging dir.

Scope label: everything above is **wgpu-proof crate scope, synthetic
fixtures, UNCALIBRATED**. A PROVEN verdict proves these two shaders
match their CPU oracles on a T4 within the recorded tolerance /
exactly — it does not by itself prove a production mitred GPU lane,
which remains January wiring (mitred-compute `Proven` variant +
dispatch) gated on this result.
