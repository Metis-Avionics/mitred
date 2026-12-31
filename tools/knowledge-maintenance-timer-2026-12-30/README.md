# Knowledge-maintenance timer — the estate maintains its own knowledge state

Leo's directive (2026-12-30): this should not wait for orders. A systemd
timer on this sandbox now maintains the estate's knowledge state every
6 hours: knowledge graph updated, win/loss ledger aggregated, derived
state refreshed — automatically.

## What runs

`knowledge-maintenance` (Rust binary, no Python — Leo's rule) at
`~/workspace/metis/knowledge-maintenance/bin/knowledge-maintenance`,
source in `src-app/` (and live at `knowledge-maintenance/src-app/`).

Each run:

1. **Ingests recorded evidence** into an RDF knowledge graph
   (base IRI `https://metis.local/insight#`, the insights model):
   - the canonical merged win/loss ledger
     (`research-validate-extend-2026-12-30/win_loss_ledger_merged.jsonl`)
     plus every per-pack `ledger-entries.jsonl` — entries are
     content-hash nodes, deduplicated across files, linked to their pack;
   - the mitred cycle medallion dataset (bronze 81 / receipts 81 / gold 9)
     with repo/stage structure and the stage DAG;
   - the policy-checker reports (11 repo reports: certificates, per-rule
     evals, spec rules);
   - a fingerprint of every finish pack (file count : bytes : max mtime
     over authored content — `target/`, `node_modules/`, `.git/` skipped
     as regenerable/VCS bulk), so any pack's change is detected and named
     per run — this is what keeps designed-not-built and every other
     pack's state current.
2. **Runs the SPARQL derived-state query set** over the graph:
   ledger entries by outcome, settled vs open-debt counts, nodes by type,
   certificates by status, ledger entries per pack, repos with gold,
   rules with no PASS anywhere. Results land in `aggregates.json`.
3. **Writes outputs** under `~/workspace/metis/knowledge-maintenance/`:
   `graph.nt` (sorted N-Triples snapshot), `aggregates.json`,
   `runs/<run-id>.json` (dated run report), and appends a **hash-chained
   receipt** to `receipts.jsonl` (each receipt binds the previous hash,
   the manifest hash and the graph hash).

### SPARQL executor — named honestly

The executor is the **Rust Oxigraph store** (`oxigraph` crate 0.5.14,
in-memory; same engine family the medallion-cycles-insights work used
via pyoxigraph). It is **not** theLiGI's SPARQL executor — that one is a
stub in the theLiGI clone. If theLiGI's executor is ever built out, this
job is where it would be swapped in.

## Guarantees, proven

- **Idempotent / incremental.** Inputs are content-hashed into a
  manifest; outputs are rewritten only when the manifest or graph hash
  moves. Frozen-fixture proof (`reports/fixture-noop-run.json`): run 2
  on unchanged inputs → `changed=false`, `packs_changed=[]`, and
  `graph.nt` / `aggregates.json` byte-identical
  (sha256 `7e6e6193…` / `1072eb98…` before and after).
- **Change detection is exact.** On the live estate, consecutive runs
  differed only in the `fingerprint` literals of packs that parallel
  lanes were actively writing (verified by diffing snapshots: 8 diff
  lines, all fingerprint literals of 2 named packs; aggregates
  byte-identical).
- **Fail-closed.** A malformed ledger line aborts the run: exit 2,
  `runs/<id>-FAILED.json` written, graph and receipt chain untouched
  (`reports/fixture-failclosed-run.json`). A ledger entry with
  `suppression_allowed=true` is likewise a hard failure — that invariant
  is never silently skipped. Missing recorded sources fail the run the
  same way (this fired for real on the first systemd attempt, when the
  unit lacked the HOME pin: journal shows the named missing source and
  exit 2 — the fix is `Environment=HOME=/home/hatch` in the unit).
- **Read-only on the estate.** The job never pushes, submits, merges, or
  mutates any repo or pack. It reads evidence and writes only its own
  state directory.

## First live results (2026-12-30)

- First run `20261230-195502` (`reports/first-run-…json`): 4,249 triples,
  364 unique ledger entries, 264 packs fingerprinted.
- Systemd-executed run `20261230-204550`
  (`reports/systemd-run-…json`): 20:45:50→21:06:48 UTC, exit 0,
  4,255 triples, 364 entries, 266 packs, 3 packs changed (named).
  Aggregates: certificates **11 REFUSED / 0 issued** (unchanged standing
  result), ledger settled=true 184, open debt (settled=false) **5**,
  repos with gold: all 9.
- Runtime on this VM: ~12 min wall direct, ~21 min for the first systemd
  run (41.8 s CPU — the run is I/O-wait-bound fingerprinting 743k files
  on the throttled shared filesystem; the unit's `IOSchedulingClass=idle`
  was removed after that run for this reason).

## systemd packaging

Units (canonical copies in `units/`, installed by `install.sh`):

- `knowledge-maintenance.service` — oneshot, runs the binary.
- `knowledge-maintenance.timer` — `OnCalendar=*-*-* 00,06,12,18:15:00`
  (UTC; 01:15/07:15/13:15/19:15 CET), `Persistent=true` (missed runs
  catch up at boot), `WantedBy=timers.target`.

Verified live 2026-12-30 (`reports/verification.txt`): timer **enabled,
active (waiting)**, next elapse 2026-12-31 00:15 UTC; linger **yes**;
one full service run executed under systemd and inspected (above).

### What survives a VM replacement — stated as observed

- **Persists:** everything under `/home/hatch` — the binary, source,
  state, graph snapshots, receipts, canonical units, `install.sh`.
- **Does not persist / not guaranteed:** running services. On this VM
  image, `dbus.service` and `systemd-logind.service` were **inactive**
  at first use, which blocks the root user manager (`user@0`) and hence
  `systemctl --user`; and the user manager reads units from the passwd
  home (`/root/.config/systemd/user`, not persisted), **not** from
  `/home/hatch/.config` — a symlinked unit dir there was tried and is
  not followed.
- **Recovery is one command** after any replacement:

  ```bash
  bash ~/workspace/metis/knowledge-maintenance/install.sh
  ```

  It idempotently starts dbus + logind, starts the user manager, enables
  linger, syncs the canonical units into the passwd-home unit dir,
  daemon-reloads, and enables + starts the timer.

## Baseline note

The insights graph baseline (338 nodes / 603 edges) was the networkx
property-graph view; its SPARQL store held 1,397 triples over the cycle
dataset + policy reports only. This job's graph is a superset — same
model and base IRI, plus ledger entries and pack fingerprints —
4,255 triples at the systemd run. Counts are not expected to match the
baseline; the model is continuous with it.
