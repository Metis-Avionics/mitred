# daf-mitred / mitred — Monte Carlo, evidence seal/verify, cycle, policy

Scope: catalogue-bench harness, this session, two runs, sandbox VM.
Shim pairs = `daf_mitred::*` vs the same steps hand-written directly
on `mitred-quantify` / `mitred-evidence`.

## Monte Carlo million-path escalation (refreshed in this harness)

| Operation | Run 1 | Run 2 |
|---|---|---|
| `run_monte_carlo`, 1,000,000 runs, serial | 0.790 s (1.27M paths/s) | 0.681 s (1.47M paths/s) |

Consistent with the scalability pack's serial figure (~999k paths/s)
and below its Rayon jobs=2 figure (~1.67M paths/s, cited) — the
escalation cost per finding-quantity stays ≈0.6–1.0 s on this host.

## Shim overhead — quantify_and_seal / verify

| Operation (5k MC runs) | Run 1 | Run 2 |
|---|---|---|
| SHIM `quantify_and_seal` | 915 µs | 831 µs |
| DIRECT MC + sha256 + EvidenceTree | 858 µs | 1,217 µs |
| SHIM `verify_sealed` | 7.5 µs | 12.9 µs |
| DIRECT verify (hash + rebuild + proof) | 13.8 µs | 11.8 µs |

**Verdict: no shim overhead detected.** The seal pair flips sign
between runs (+7% shim, then −32% shim); verify sits at parity.
Sealing a 5k-run assessment costs ~0.85–1.2 ms end-to-end either
way; verification ~8–14 µs. The earlier criterion comparison
(composed 2.53 ms vs glued 3.47 ms at 5k runs, composition pack)
points the same way at its own scope.

## Cycle stage timings

Per-stage timing inside `mitred.run_cycle` is not instrumented in
the prototype; the only honest stage-level numbers on record are
the 2026-12-27 directus-rs run's scope stage (603.9 s cold xtask+api
build inside `scope`, dag-directus-rs-run pack) — a build cost, not
a stage cost. **OWED:** instrument the Rust receipts crate's stage
boundaries and re-run one cycle:
`cargo run --release -p mitred-cli -- run_cycle --target <fixture> --stage-timings`
(flag does not exist yet — authoring it is the owed work; no stage
numbers are fabricated here).

## Policy check cost per repo (measured in this pack)

`policy_check.py` (policy-complexity pack checker) run on a copied
pack in /tmp against the live clones, 3 runs each, wall incl.
interpreter:

| Repo | Wall times | Median | Verdict (unchanged) |
|---|---|---|---|
| theSix | 5.50 / 2.61 / 3.99 s | **3.99 s** | REFUSED |
| theDAF | 4.52 / 3.79 / 1.83 s | **3.79 s** | REFUSED |

So a full-org (9-repo) policy re-verification is ~35 s of checker
wall time at this host's contention — the cost is the source-tree
scan, not the rule evaluation. Evidence: `evidence/policy-check.json`.
