# wgpu Colab harness — the owed GPU proof, keyless — 2026-12-30

**Notebook version: v3** (v1 was the first shipped notebook; runs 1
and 2 below are the v1/v2 results, and v3 exists because of them).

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

## The CUDA lane (`cuda-proof/`) — second lane, same question

**Relationship between the lanes, stated plainly.** The wgpu lane
is mitred's **portable production path** — it is the stack mitred
itself would dispatch through — and its verdict is **still owed**:
runs 1–2 (below) returned NO_GPU because Colab's image ships no
NVIDIA Vulkan ICD, so wgpu never saw the T4. The CUDA lane exists
to answer the **same underlying question** — do the GPU kernels
agree with the CPU oracle? — through the stack Colab actually
supports (its image is built for CUDA). A PROVEN from the CUDA lane
proves **kernel correctness** on a real T4; it does **not** prove
the wgpu dispatch path, and it does not close the wgpu lane's
INCONCLUSIVE. Conversely the wgpu v3 notebook remains the route to
the wgpu verdict on any host with a working Vulkan/GL path.

**What it is.** Crate `cuda-proof` (edition 2024, `#![deny(warnings)]`,
fat LTO) on **`cudarc =0.19.10`** (exact pin), using cudarc's NVRTC
support to compile the CUDA C kernels at runtime — **no nvcc build
dependency**. The two kernels are line-for-line twins of the WGSL
shaders (`src/kernels/mc.cu`, `src/kernels/hypergraph.cu`), with
**identical semantics**: MC path batching (antithetic, xorshift64 —
native u64 in CUDA C instead of WGSL's two-lane emulation, same
sequence — 8,192-path chunks, ordered reduction, 1,048,576 paths,
f32 GPU vs the f64 CPU oracle) and hypergraph closure (4,096 nodes
/ 1,024 hyperedges, exact match required). The CPU oracle and the
test suite are **copied verbatim from `wgpu-proof`** (the oracle
region of `src/lib.rs` is byte-identical; `tests/oracle.rs` differs
only in the import path), so both lanes judge against the same
target: mc_mean **3.3808917687**, closure **2,888/4,096**.

**Verdict discipline is the wgpu lane's:** PROVEN / REFUTED /
NO_GPU, exit codes **0 / 2 / 3**, MC tolerance **5e-3 relative**
(same recorded label), closure exact. `verdict.json` matches the
wgpu lane's shape, plus `"backend": "cuda"` and a `"device"` object
(name, compute capability, driver-version integer — all from the
CUDA driver itself). NO_GPU covers: no CUDA device, driver library
missing, NVRTC failure — each with the reason named; no CPU result
is ever substituted.

**Linking, stated accurately:** cudarc's default
`dynamic-loading` mode dlopens libcuda/libnvrtc at runtime (the
`cuda-12080` feature selects the binding set), so the crate **builds
with no CUDA toolkit present** — verified by the sandbox build
below. One cudarc behaviour worth recording: its dynamic loader
**panics** when libcuda is absent rather than returning an error,
so `src/cuda.rs` runs the attempt inside `catch_unwind` and
converts a caught panic into the named NO_GPU verdict (the panic
text itself stays in the run's stderr log as evidence).

**Unsafe:** the wgpu crate is `#![forbid(unsafe_code)]`; this crate
cannot be, because cudarc's kernel launch is unsafe by design (the
caller vouches for argument types/order). Unsafe is confined to
`src/cuda.rs` — three `LaunchArgs::launch` calls and one
`cuDriverGetVersion` call, each with a SAFETY comment; the kernels
vouched for are compiled from sources that ship in the crate.

**Verified in this sandbox (2026-12-30, rustc/cargo 1.101.0):**
`cargo build --release` clean; `cargo fmt --check` clean;
`cargo clippy --release --all-targets` clean, zero warnings;
`cargo test --release` **6/6 oracle tests passed, crate scope**
(the wgpu lane's suite verbatim). Sandbox binary run: **NO_GPU,
exit 3** — no libcuda on this host; the loader panic was caught and
named, and the CPU oracle completed with the wgpu lane's exact
numbers (evidence: `evidence/cuda-build-final.log`,
`evidence/cuda-clippy-2.log`, `evidence/cuda-test-1.log`,
`evidence/cuda-sandbox-run/`, `evidence/validation-cuda.log`).
**The GPU leg is NOT claimed** — the NVRTC compile path and the
kernel launches are exercised only on a CUDA device; the Colab T4
run of `cuda-proof-colab.ipynb` is the test.

**Running it (Leo, ~2 minutes of attention):** open
`cuda-proof-colab.ipynb` in Colab, set **T4 GPU**, optionally drag
`cuda-proof.tar.gz` into the Files panel (else the anonymous-clone
fallback fetches it from PR #5's branch), **Run all**. The notebook
is keyless, same as the wgpu one. Its pre-flight cell prints the
device + driver version from `nvidia-smi` and, if there is no CUDA
device, packages a diagnostics-only `cuda-proof-results.tar.gz` and
stops before any Rust build. Otherwise: rustup → crate → oracle
tests → proof run → verdict → results tarball download.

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

**Run 2 — first Colab run of v2 (2026-12-30): NO_GPU again, exit 3
— and the v2 diagnostics did their job: the failure is fully
explained from the returned tarball** (archived at
`evidence/colab-run-2/`). `verdict.json` shows wgpu enumerated only
llvmpipe (Gl, Cpu). The v2 setup cell's `apt-get update` was
poisoned by a **broken third-party apt source in the Colab image —
the CRAN mirror `r2u.stat.illinois.edu`, whose noble `InRelease`
does not validate**; the install limped through from cached lists
(`vulkan-tools` landed) but the driver hunt never stood a chance:
no NVIDIA ICD existed anywhere the v2 cell searched,
`VK_ICD_FILENAMES` stayed unset (empty `vulkan-env.sh`),
`vulkaninfo` failed at instance creation
(`ERROR_INCOMPATIBLE_DRIVER`), and the diagnostic correctly read
NO_NVIDIA_VULKAN_DEVICE. The full Rust build and oracle tests ran
*before* any of this could stop them — minutes spent proving a
session was hopeless only at the end.

**Notebook v3 — diagnostics-first (this version).** Same kernels,
same tolerance, same exit codes, still keyless. The v2 setup cell is
replaced by a **hard pre-flight gate** that runs before rustup,
before the crate is even fetched:

1. **Package step, hardened.** Any apt source mentioning the broken
   r2u mirror is disabled *before* `apt-get update` (original
   backed up into `results/`, renamed in place, never deleted).
   Packages (`libvulkan1`, `vulkan-tools`, `mesa-utils`) install
   one-by-one so one failure cannot mask another; if the apt route
   still leaves no working `vulkaninfo`, the cell downloads the
   exact `.deb`s from the Ubuntu archive, resolving pool paths from
   the noble package indexes at runtime (no hardcoded versions —
   pools prune superseded files). The route that worked is logged
   (`results/package-route.txt`: `apt` / `deb-fallback` / `FAILED`).
2. **Exhaustive NVIDIA hunt, before any conclusion.** Driver mounts
   (`/usr/lib64-nvidia`, `/usr/local/nvidia`, `/opt/nvidia`) listed;
   the **whole filesystem** searched for `*nvidia*icd*.json` and for
   `libGLX_nvidia` / `libEGL_nvidia` / `libVkLayer*` / the nvidia
   GL/EGL core libraries; glvnd EGL vendor jsons collected; all of
   it recorded in `results/icd-hunt.log`.
3. **Pre-flight verdict, inside the first minutes.** One of
   **VULKAN_NVIDIA_OK** (ICD selected, `vulkaninfo` shows an NVIDIA
   device), **GL_NVIDIA_OK** (no working Vulkan ICD, but NVIDIA
   EGL/GL libraries exist → the proof run uses wgpu's GL backend
   against the NVIDIA EGL vendor, `WGPU_BACKEND=gl` +
   `__EGL_VENDOR_LIBRARY_FILENAMES`; an NVIDIA adapter with
   `device_type != Cpu` is real GPU evidence, llvmpipe never
   counts), or **NO_GPU_PATH** — printed with its evidence lines in
   `results/preflight-verdict.txt`, with the chosen environment
   persisted to `results/gpu-env.sh` / `results/preflight.env`.
4. **The gate.** A following cell reads the verdict: on
   `NO_GPU_PATH` it packages the diagnostics, downloads the
   tarball, and **stops Run-all before any Rust build**. If the
   primary proof run still returns NO_GPU and pre-flight recorded
   NVIDIA GL evidence the primary did not use, a **labelled
   secondary GL attempt** runs into `results/gl-attempt/` (own
   verdict + exit code; never overwrites the primary).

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
- **v3 validation (2026-12-30, sandbox):** notebook JSON validates
  (18 cells); all 5 bash cells pass `bash -n` and are byte-identical
  to the regenerated `colab-cells.sh` (extraction diff); all 4
  Python cells pass `py_compile`; credential-pattern scan zero hits
  (evidence/validation-v3.log). The pre-flight's parsing logic was
  exercised locally: the `.deb` resolver's exact awk, run against
  the live noble/main package index, resolves
  `pool/main/v/vulkan-loader/libvulkan1_1.3.275.0-1build1_amd64.deb`,
  and the hunt-log extractions (ICD path, GL evidence flag, EGL
  vendor candidates) verified against a synthetic log. The crate is
  **unchanged** in v3, so the v2 build/test evidence above stands.
  The pre-flight cell itself can only be exercised on Colab — it is
  validated as shell + notebook structure + parsing simulations,
  NOT as a proven Colab run. Run 3 on the T4 is the test.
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
4. Runtime > Run all. Cells: GPU check (nvidia-smi) → **pre-flight
   gate (packages, NVIDIA hunt, verdict)** → gate check → rustup →
   crate acquisition → CPU oracle tests → proof run → verdict →
   results packaging + download. On a session with no real GPU
   path, Run-all stops at the gate check with the diagnostics
   tarball — that is the designed outcome, not an error to retry
   blindly.
5. Return `wgpu-proof-results.tar.gz` (contains `results/verdict.json`,
   `proof-run.log`, `cpu-oracle-tests.log`, `proof-exit-code.txt`,
   and the pre-flight evidence: `preflight.log`,
   `preflight-verdict.txt`, `preflight.env`, `gpu-env.sh`,
   `package-route.txt`, `icd-hunt.log`, `vulkaninfo-summary.txt`,
   `vulkan-diagnostic.txt`, any `apt-source-backup-*`, and
   `gl-attempt/` if the secondary GL attempt ran).

Expected outcomes: on a T4, `verdict.json` should show
`"verdict": "PROVEN"` with the adapter named as the T4, an MC
`rel_err` at ~1e-5 scale against the 5e-3 tolerance, and
`exact_match: true` for the hypergraph. Anything else is a finding,
not a failure of the exercise: REFUTED refutes the lane as built,
and the logs say which differential failed and by how much.

## Files

- `wgpu-proof/` — the wgpu proof crate (src, shaders, tests, Cargo.lock)
- `wgpu-proof.tar.gz` — wgpu crate source tarball for the upload path
- `wgpu-proof-colab.ipynb` — the wgpu notebook (**v3**, 18 cells, Run-all)
- `colab-cells.sh` — the wgpu notebook's bash cells, concatenated for audit
- `cuda-proof/` — the CUDA proof crate (src, CUDA C kernels, tests, Cargo.lock)
- `cuda-proof.tar.gz` — CUDA crate source tarball for the upload path
- `cuda-proof-colab.ipynb` — the CUDA notebook (16 cells, Run-all)
- `cuda-cells.sh` — the CUDA notebook's bash cells, concatenated for audit
- `evidence/` — sandbox build/clippy/test logs + the NO_GPU sandbox run
  + the returned Colab run tarballs' contents (`colab-run-2/`)
  + the CUDA lane's logs (`cuda-*`, `cuda-sandbox-run/`)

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

**v3 push (2026-12-30):** the v3 notebook, regenerated
`colab-cells.sh`, this README, the v3 validation log
(`evidence/validation-v3.log`), and the returned run-2 results
(`evidence/colab-run-2/`) pushed on the same branch/PR as a third
lossy snapshot, commit
`2c9ae9e6f3f4f66c57b885071af69aee04e85f66c37ae9c00681a22233dec0b8`
— PR #5 read back open/draft with matching head. The crate is
unchanged in v3, so `wgpu-proof.tar.gz` needs no regeneration.

**CUDA lane push (2026-12-30): ATTEMPTED, NOT LANDED.** The
snapshot push of the CUDA lane (crate, notebook, `cuda-cells.sh`,
this README, CUDA evidence) to PR #5's branch was attempted on
2026-12-30 and its approval card **expired unanswered** — the push
did not happen and nothing above should be read as pushed. The
staged snapshot and paths file sit in
`~/workspace/metis/push-staging-2026-12-30/` (`wgpu-colab-cuda.paths`)
ready to re-run the moment Leo answers the card or asks for the
retry. Until then the CUDA lane is **local only** — which also
means the CUDA notebook's anonymous-clone fallback path cannot
fetch it yet; the upload path (`cuda-proof.tar.gz`) is the working
route.

Scope label: everything above is **wgpu-proof crate scope, synthetic
fixtures, UNCALIBRATED**. A PROVEN verdict proves these two shaders
match their CPU oracles on a T4 within the recorded tolerance /
exactly — it does not by itself prove a production mitred GPU lane,
which remains January wiring (mitred-compute `Proven` variant +
dispatch) gated on this result.

## Verdict closure in mitred-compute (2026-12-31)

The January wiring named above is now done for the verdict half,
under Leo's 2026-12-31 directive to finish the GPU builds on all
ends, benchmarked:

- `mitred-compute` had never landed in the canonical tree (it
  existed only in the 2026-12-25 finishing worktrees — the
  designed-not-built pattern again). It is now lifted into
  `~/workspace/metis/mitred/crates/mitred-compute/`, standalone
  `[workspace]` root and listed in the root `exclude`, mirroring
  the mitred-agent lift; the canonical workspace build is
  unperturbed (`cargo metadata` verified).
- `GpuVerdict` now has a `Proven` variant — **backend-labelled**.
  It carries a `ProvenEvidence` (backend, device, compute
  capability, driver version, MC relative error, the record's own
  tolerance, closure counts, and the SHA-256 of the verdict
  record). The only constructor, `proven_from_record`, verifies
  the record's hash first, then re-checks the record's pass
  conditions (verdict field is PROVEN, recognised backend label,
  rel_err inside the stated tolerance, closure an exact match).
  The Display label reads `gpu-proven(backend=cuda, …; wgpu
  verdict unaffected)` so no reader can mistake the CUDA proof
  for a wgpu one.
- The evidence record is imported into the crate at
  `evidence/cuda-verdict-2026-12-30.json` (byte-identical to the
  Colab run's `verdict.json`; SHA-256
  `a195ed30f706316bf3d3ea69b643647ea067e26263bea3534323cf33a939d94f`;
  source tarball SHA-256
  `bdfc9b7adf6f10b60f6f46088220b7a21de1126e1702951b7786dde884071c49`)
  with `evidence/PROVENANCE.md` (Colab T4, driver 580.82.07 /
  CUDA 13.0, CC 7.5, 2026-12-30). The wgpu run-2 NO_GPU record is
  imported beside it as the counter-record.
- Tests, **crate scope (mitred-compute, default features):
  9 passed / 0 failed** — including proven construction from the
  real CUDA fixture, the wgpu NO_GPU record refused even with its
  own correct hash, and two tamper legs (hash mismatch; a
  self-consistent but over-tolerance record refused on re-check).
  Clippy clean, rustfmt clean. (A full `cargo test` invocation's
  doctest step failed on host disk-full, not on code; the lib
  suite is the gate quoted here.)
- **No wgpu verdict is claimed.** `detect_gpu` can still only
  return `Closed` / `DetectedUnproven`; `resolve(PreferGpu)` is
  unchanged and never dispatches on another backend's proof. GPU
  *dispatch* wiring on the strength of the CUDA record remains a
  separate, future step — what closed here is the verdict loop:
  a PROVEN run existed, and the type system now has an honest,
  backend-labelled place to put it.
