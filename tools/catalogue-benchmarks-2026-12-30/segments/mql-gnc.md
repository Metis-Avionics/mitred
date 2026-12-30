# daf-mql / theMQL — GNC step, estimation floor, gate, messaging

Scope: catalogue-bench harness, this session, two runs, sandbox VM.
The shim consumes the **published** crates `themql-gnc =0.2.0` /
`themql-estimation =0.2.0`; the direct side calls those same
published crates with the shim's translation hand-written — exactly
the comparison the published-crate route needs.

## Shim overhead — composed GNC step

| Operation (persistent EKF, GPS+baro every step) | Run 1 | Run 2 |
|---|---|---|
| SHIM `daf_mql::step` | 91.2 µs | 150.9 µs |
| DIRECT predict/update + hand translation + PID + health | 153.6 µs | 145.6 µs |

**Verdict: no shim overhead detected.** Run 1 favours the shim by
41%, run 2 is parity (within 4%) — the run-1 gap does not survive
repetition and is not claimed. Either way the composed step costs
~90–155 µs: at the demo's 100 Hz loop rate (10 ms period) the full
estimation+control step is **≤1.6% of the host-side budget**.

## Estimation-step cost and loop evidence

| Operation | Measured | Scope |
|---|---|---|
| `Ekf::predict` alone (direct) | 34.5 µs, both runs (±0.2%) | the estimation floor; updates + PID + health add ~55–120 µs |
| `AuthorityGate::judge` (shim-only, new functionality) | 4–9 ns | no direct counterpart exists; the gate is effectively free |
| GNC host loop (cited, reversal demo) | 400 ticks / 4.00 s, mean period 10.000 ms, max jitter 24.5 ms | embassy-executor/std, synthetic sensors — host demo, NOT flight |

## Message throughput / latency (theMQL proper)

**OWED** — no local theMQL clone exists (GitHub is frontier) and no
message-throughput bench exists in the tree at head. The shim-vs-
direct estimation numbers above are the measured proxy for the
published-crate route, not a messaging number. Exact commands, once
cloned:
- `cargo bench -p themql-cache -p themql-estimation -p themql-graphql` (in the theMQL clone)
- author a throughput harness against `themql-message` / `themql-runtime` (none exists): sustained send/parse loop at 256 B and 4 KiB payloads, report msg/s and p50/p99 — harness to be written, not estimated here.

## no_std note (from the reversal demo, unchanged)

themql-* are no_std-capable; daf-core is not. The embedded
(thumbv7em) build of this composition is **OWED**:
`cargo build --release --target thumbv7em-none-eabihf -p gnc-demo`
(expected to fail at daf-core until a no_std feature trim exists —
that failure, when run, is the measurement).
