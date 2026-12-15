# scripts/ — the shared battery + governance tooling

## The battery + hooks (one declaration, many lanes)

The mitred battery is declared ONCE in **`scripts/ci-battery.sh`** and every
entry point is a projection of that one list (the directus-rs `xtask`
GATE_FULL doctrine — no drift between hook and CI, see `PIPELINE_PARITY.md`):

```bash
bash scripts/ci-battery.sh fast    # pre-commit lane: fmt-check + clippy + compile
bash scripts/ci-battery.sh full    # pre-push lane AND ci.yml `gate`: the 8-step battery
```

The `full` scope's eight steps are **line-identical** to
`.github/workflows/ci.yml`'s `gate` job (the `--locked` sibling-triangle
discipline included): metadata, fmt, clippy -D, test --workspace, rustdoc -D,
deny, machete, `validated_use_case`.

## Git hooks — wiring

The hooks live in `.githooks/` (the directus-rs trio, ported):

- `.githooks/pre-commit` — fast battery + Power-of-Ten quick-greps on the
  staged diff + workflow-YAML parse gate,
- `.githooks/commit-msg` — the authorship gate (no `Co-Authored-By` /
  "generated with/by" / robot-marker trailers; theSix
  `[verification.attribution]` parity),
- `.githooks/pre-push` — the FULL battery (same eight steps as the ci.yml
  `gate` job, via the same script, so hook and CI cannot drift).

`core.hooksPath` is **repository-local config** and is NOT inherited by
fresh clones — run the one-liner after every clone/checkout:

```bash
git config core.hooksPath .githooks
```

(On CI no hooks are needed: the battery script itself is the wired lane.)

Hook support files ship in-repo so the hooks are self-contained:

- `.githooks/lib/tetanus_quick_greps.sh` — the rule 1/7 staged-diff greps,
  sourced by pre-commit and independently runnable
  (`source .githooks/lib/tetanus_quick_greps.sh && tetanus_quick_greps`).
- `.githooks/lib/power_of_ten_rust.py` — the full NASA/JPL Power-of-Ten
  checker (the quick-greps are its per-commit mirror; byte-identical to the
  theDAF doctrine copy): `python3 .githooks/lib/power_of_ten_rust.py PATHS…`

Emergency bypass is `--no-verify` on commit/push — bypassed runs are
escalated.
