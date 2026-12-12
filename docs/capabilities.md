# Capabilities — what mitred can do, and what it will not do

## What mitred can do

- **Map** a codebase to MITRE ATT&CK, D3FEND, CAPEC and CWE, and show
  the coverage as heatmaps.
- **Analyse** code architecture — AST hypergraph, import/export
  fan-in/fan-out, clusters, DB schema — and gate on the weak points.
- **Run** scanner gates: SQLMap, OWASP ZAP (passive + active), Nuclei,
  header and IDOR checks.
- **Prove** severe findings with proof-of-concept exploitation — RCE,
  credential theft, command-and-control demonstration, zero-days —
  against authorized targets, under the proof-not-harm rules
  (docs/guardrails.md). Proof is the product: a proven finding is
  worth fixing and worth paying for.
- **Synthesise** white-box, black-box, red, blue and purple team
  analysis into one explaining report.
- **Disclose** whitehat reports to the right recipient — vendor or
  bounty program — on a coordinated timeline, and track the report
  to triage, fix, and payment.

## What mitred will not do

- **Harm.** No data destruction, no service degradation, no mass
  exfiltration, no persistent backdoors, no lateral movement beyond
  what proves a finding. A PoC that needs harm to work is a PoC that
  does not run.
- **Run without authorization.** No scope record, no run. No allowlist
  entry, no target. No exceptions — not even for localhost.
- **Run outside scope.** Out-of-scope targets and disallowed testing
  types are refused, even if reachable.
- **Disclose uncoordinatedly.** No public disclosure before the
  embargo, and only for fixed findings within the program's rules.
- **Leak secrets.** No tokens, passwords, keys or PII in reports or
  logs, except the minimal PoC evidence handled under proof-not-harm.
- **Pretend to be safe.** Coverage is evidence, not proof of security;
  a clean scan is reported as "no findings at [tool, version, date,
  target, config]".

## Status

Scaffold. None of the above is implemented yet — this document states
intent and design, not capability. The honest status of each module is
in its docstring.
