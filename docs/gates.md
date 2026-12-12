# Gate definitions

Gates are the regression contract: a run fails when any gate fails.
Thresholds live in `mitred.toml` `[gates]`; baselines are recorded in
`gates/baseline.json` after the first run, so later runs can detect
regression. All gates are fail-closed — a gate that cannot run is
UNAVAILABLE, never a pass.

## Threat-graph gates

| Gate | Condition | PoC threshold |
|---|---|---|
| `surface_mapped` | fraction of enumerated entry points with an ATT&CK/CWE mapping | `min_surface_mapped = 1.0` |
| `surface_test_covered` | fraction of the surface covered by a test | baseline, raise as tests land |
| `unmapped_cwe_in_diff` | CWEs in changed code with no mapping | `max_unmapped_cwe_in_diff = 0` |

## Architecture gates (fan-in / fan-out)

| Gate | Condition | PoC threshold |
|---|---|---|
| `max_fan_in` | no module imported by more than N others (hub = blast radius) | 12 |
| `max_fan_out` | no module importing more than N others (over-coupled) | 10 |
| `max_cycle_length` | no dependency cycles | 0 (any cycle fails) |

## Scanner gates

| Gate | Fail condition |
|---|---|
| `security_sqlmap` | any injectable parameter |
| `security_zap` | any ZAP High/Medium finding (passive baseline + active) |
| `security_nuclei` | any Nuclei Critical/High finding |
| `security_headers` | missing CSP/HSTS/security headers on any response |
| `security_idor` | cross-tenant access succeeds in the IDOR check |

Low/Informational findings are listed and triaged, never silently
dropped.

## Proof gates

| Gate | Condition |
|---|---|
| `proof_checklist` | every PoC has a completed per-PoC checklist (see docs/guardrails.md) |
| `proof_cleanup` | every PoC has a recorded cleanup; artefacts removed |

## Reporting rule

A clean scan is reported as "no findings at [tool, version, date,
target, config]" — never as "provably secure".

## Status

**Ported to Rust — `crates/mitred-gates`, implemented.** The
thresholds are taken from the PoC config (`mitred.toml`
`[gates]`); the PoC runners live in
`~/workspace/metis/threat-graph/gates/` and
`~/workspace/metis/security-gates/` and are the reference
implementation. `mitred gate` is the CI gate: it reads the
pipeline artifacts, compares them with `gates/baseline.json`,
and writes `gates/last-run.json` (exit 0 pass, 1 fail; a
missing artifact is an error, never a pass).
