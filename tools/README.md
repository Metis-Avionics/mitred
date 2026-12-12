# tools/ — shell gate runners

Shell scripts that run the scanner gates. Nothing here yet — the
working runners live in the PoC and migrate in, unchanged, when
their worker reports done (see docs/migration.md):

| PoC script | Migrates to |
|---|---|
| `~/workspace/metis/security-gates/common.sh` | `tools/common.sh` |
| `~/workspace/metis/security-gates/run-sqlmap.sh` | `tools/run-sqlmap.sh` |
| `~/workspace/metis/security-gates/run-zap.sh` | `tools/run-zap.sh` |
| `~/workspace/metis/security-gates/run-nuclei.sh` | `tools/run-nuclei.sh` |
| `~/workspace/metis/security-gates/check-headers.sh` | `tools/check-headers.sh` |
| `~/workspace/metis/security-gates/check-idor.sh` | `tools/check-idor.sh` |

Gate thresholds: any SQLMap injectable parameter, any ZAP
High/Medium finding, any Nuclei Critical/High finding fails the run.
See docs/gates.md.

Guardrail: these runners must not start without a passing
`mitred.scope.validate_run` (see docs/guardrails.md) — that wiring
lands with the first real runner.
