# scripts/dogfood — the dogfood CI lane scripts

Companion to `.github/workflows/dogfood.yml`; full map, lane table,
local evidence and closures in `docs/dogfood-ci.md`.

- `normalize.py` — raw sqlmap/ZAP/Nuclei output → `mitred.findings/v1`.
  Mapping rules are NOT re-implemented here: it loads
  `scripts/security/normalize_findings.py` (the one implementation of
  `.scanning/findings-schema.json` `x-mitred-mapping`) and adds the
  fail-closed loopback assertion (target + every target named in the
  raw output; refusal = exit 2, no file), deterministic output, and
  `--fail-on` strict gates. Stdlib only.
- `orchestration_verify.py` — asserts the loop closed (findings v1
  schema via the security lane's validator, loopback targets, all five
  framework sections with ATLAS present/explicit-empty, sample-fixture
  labels, expected-lane presence) and renders the readout.
- `boot-fixture.sh` / `teardown-fixture.sh` — boot the mitred-serve
  loopback fixture (`http://127.0.0.1:8857`), health-wait, two-run
  determinism gate, stale-fixture refusal; teardown always.
- `fixtures/` — SYNTHETIC raw scanner outputs (labelled in-file) for
  the unit tests. Never real findings.
- `test_normalize.py`, `test_orchestration_verify.py` — run with
  `python3 -m unittest discover -s scripts/dogfood -v`.
