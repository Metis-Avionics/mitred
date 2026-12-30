# DRY RUN — NEVER SUBMITTED

# Residual memory-tool path escape in anthropic-sdk-python BetaLocalFilesystemMemoryTool (_beta_builtin_memory_tool.py) — tested at HEAD, all variants refused

## Evidence

Evidence is presented code-first: the two localStorage call sites, then the flow that connects them.

## Fixed evidence (identical in every variant)

- Asset: anthropic-sdk-python (clone at d95e7cfb36b3e0096bb969283ec6e069e849c8b1), in scope for HackerOne programme `anthropic` via the `github.com/anthropics` SOURCE_CODE asset and the core `API & SDKs` asset.
- Location: `src/anthropic/lib/tools/_beta_builtin_memory_tool.py` (`BetaLocalFilesystemMemoryTool`), backed by `src/anthropic/_secure_fs.py`.
- Hypothesis tested: model-controlled memory paths (`/memories/...`) might escape the memory root via `..` segments, a symlink planted inside the root, a sibling-prefix path (`/memories2/...`), or rename-out, reading or writing files outside the root.
- Executed result (local harness, no API calls, no credentials): the in-root control (create + view) succeeded; ALL five escape variants were refused at HEAD — dotdot view/create and rename-out raised `path leads outside the root`, the symlink view raised the same, and the sibling-prefix path resolved inside the root and found nothing. No file was created outside the root.
- Honest caveat (fixed; may not be softened, omitted or inflated): the escape class is already known and fixed — CVE-2026-34452 / GHSA-w828-4qhx-vxx3 (path-validation race, fixed in 0.87.0) and CVE-2026-34450 / GHSA-q5f5-3gjm-7mfm (insecure default permissions, fixed in 0.87.0). At HEAD the boundary holds under executed test. Verdict in the Anthropic cycle: killed at Verify — no residual variant found, not a promoted candidate.

## Summary

The anthropic-sdk-python local filesystem memory tool (`src/anthropic/lib/tools/_beta_builtin_memory_tool.py`, structure: evidence-first) was audited for a residual path-escape variant after the 0.87.0 fixes. An executed local harness drove the real tool: the in-root control succeeded and every escape variant was refused. This report presents that audit, its negative result, and the exact code involved.

## Impact

Stated plainly: at HEAD there is no impact, because every escape variant was refused in the executed reproduction. Had a variant succeeded, the impact would have been significant — the memory tool acts on model-supplied paths, so an escape would let prompt-injected content read or write arbitrary files reachable by the host process, outside the memory root. That conditional impact is exactly why the class drew CVEs in 0.86.0; at HEAD the attempts are refused before any file outside the root is touched.

## Reproduction

1. Clone anthropic-sdk-python at d95e7cfb36b3e0096bb969283ec6e069e849c8b1 and instantiate `BetaLocalFilesystemMemoryTool` on a temp base path (harness `harness/repro_memory_tool.py` in the cycle folder).
2. Control: create and view `/memories/ok.txt` — succeeds, proving the harness drives the real tool.
3. Attempt view of `/memories/../../etc/hostname`, create at `/memories/../evil.txt`, and rename of `/memories/ok.txt` to `/memories/../../tmp/evil2.txt` — each refused with `path leads outside the root`; no outside file is created.
4. Plant a symlink inside the root pointing at an outside directory holding `secret.txt` and attempt view of `/memories/linkdir/secret.txt` — refused with the same error; the outside content is never returned.
5. Attempt view of `/memories2/sib.txt` (sibling prefix) — resolves inside the root and reports the path does not exist; the sibling file is never returned.

## Severity justification

Suggested severity: Low / Informative. Fixed in 0.87.0 and refused at HEAD under executed test keeps this at the bottom of the scale; it is recorded honestly as a negative audit result about a known class.

## Differentiation from known reports

This hypothesis is NOT distinct from the known memory-tool advisories — that is the point of the Gate D record. The path-escape class for this exact component is CVE-2026-34452 / GHSA-w828-4qhx-vxx3 (memory-tool path-validation race, anthropic < 0.87.0, fixed in 0.87.0) with companion CVE-2026-34450 / GHSA-q5f5-3gjm-7mfm (insecure default file permissions, fixed in 0.87.0), and the TypeScript sibling carried CVE-2026-34451 / GHSA-5474-4w2j-mq4c (sibling-directory escape, fixed in @anthropic-ai/sdk 0.81.0). The cycle's contribution was testing for a RESIDUAL variant at HEAD (dotdot, symlink, sibling-prefix, rename-out, create-out) with an executed harness; every variant was refused. Because the class is covered by fixed CVEs and no residual variant reproduced, no NON-DUPLICATE verdict exists for this lead and none is claimed.

---
DRY RUN artefact — machinery proof only. Lead killed at Verify in the Anthropic cycle; never submitted, never a live draft.
