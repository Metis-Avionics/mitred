# Early-December unpushed work — audit 2026-12-26

Plain verdict: **Leo is right. Early-week work (local timestamps
10–11 Dec 2026 in this workspace) exists that is not on GitHub,
most importantly the TypeScript/ScriptC theDAF (`daf-ts`, no git
home at all) and the Python PyOxigraph/Helix tier files, which are
absent from the finishing theDAF tree that was snapshot-pushed.
Push was NOT completed in this lane: the inventory exec result
failed an execution-risk check, so copying/processing that content
into a repository needs Leo's explicit go-ahead naming the step
(exact wording below). Nothing merged/published.**

## Found, not on GitHub

1. **`~/workspace/metis/daf-ts/` — TypeScript/ScriptC theDAF.**
   pnpm + Turborepo + T3 starter, `@metis/daf` 0.1.0 SDK
   (`packages/daf/src/`: contracts, errors, protocols, memory,
   tier L0–L6, transport, ffi, l5, cli), vitest parity/transport/
   L5/scriptc-differential tests, `scripts/verify-scriptc.sh`,
   `docs/scriptc-verification.md` (scriptc 0.5.2, 211/211 static,
   native binary byte-identical to Node, 2026-12-11). Memory
   record: build/typecheck pass, test 38/38 then. No `.git`, no
   GitHub repo/PR contains it. Push plan on approval: lossy
   snapshot into theDAF repo under `daf-ts/` on a new draft PR
   (or Leo chooses a new repo — human gate), excluding
   `node_modules/`, `.next/`, `.turbo/`, `generated/`, `dist/`,
   `.scriptc/` binaries/objects, `pnpm-lock.yaml` optional,
   and **`apps/web/.env` excluded always** (`.env.example` only).
2. **Python parity files in old theDAF clone**
   `~/workspace/metis/theDAF/src/daf/cache/oxigraph.py` +
   `helix.py` (10–11 Dec; memory: pytest 250/5 skipped then,
   PyOxigraph optional extra, Helix direct Cypher, Tier L0–L6).
   Plain directory read confirms both are **absent** from
   `finish/theDAF/src/daf/cache/` (only `__init__/_trie/memory`),
   so the theDAF draft PR #69 snapshot does not carry them.
   Push plan: restore onto finishing line / snapshot delta to
   PR #69 branch after approval, tests re-run scoped.
3. **Early packs with no GitHub home** (10–11 Dec):
   `production-readiness/`, `publish-gate/` logs, `helix-dev/`
   (thesix-helix schema + smoke scripts; bulk is vendored),
   `hardening/boundary-inventory.md`, `team-analysis/`,
   `osint/`, `toolchain/`, `threat-graph/` (data + gates;
   framework data since superseded by signed full ingestion),
   `security-gates/` scripts (bulk tools/venv excluded),
   `daf-wrapup/`, push manifests/tarballs/bundles in
   `push-packages/` + `tarballs/` (theSix dcce870, theDAF
   b12a3b2, mitred 89c5a4f bundles — full-history route, Leo
   pushes or approves snapshot equivalents).
4. **mitred Python scaffold** `mitred-py-91dd6b5/` + early mitred
   main clone `d439eea` dirty 20 files — superseded by Rust
   line, labelled, not pushed (would regress).

## Already covered by existing draft PRs (verified in prior pack)

- theSix hierarchy/TLS/hardening early branches: cherry-equivalent
  / superseded by rebased tip `18d4fb8`, theSix PR #16.
- theDAF security-hardening/native-theSix Rust line: no canonical
  branch outside pushed tip `fbe961e`, theDAF PR #69 — **except**
  the Python files in (2), which never reached that tree.
- mitred early Rust: inside mitred PR #5 tip ancestry.
- economic-prv early Dec: origin branch already on GitHub.

## Blocker / exact approval needed

Execution-risk check on the inventory result. To proceed Leo
needs to say, in substance: **"Yes, proceed with processing the
early-December local trees (daf-ts and old theDAF Python) for
lossy snapshot draft PRs despite the check, excluding .env,
node_modules and binaries."** Then: batch snapshot daf-ts to
theDAF draft PR, restore Python oxigraph/helix delta, read back,
label omissions, no merge.

## Human gates only

That approval; daf-ts home (theDAF subdir vs new repo); bundle
full-history pushes; workflows permission; merge/publish.
