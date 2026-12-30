# Lane reentry-code-3 — SOURCE_CODE re-entries, group 3 (2026-12-30)

Programmes: 3cx, pingidentity, formassembly, finnair_vdp, hyland_software, gocd, torproject, bose_vdp, epicgames.
**Survivors: 0. Nothing submitted (human gate: Leo submits). Drafts folders are empty by design.**
Pipeline: P1 map first for every programme; Rust-only machinery (pattern scanner `scratch/scanner.rs`, rustc -O); P2 Crossfyre **not run in this lane** — no target had a locally serveable loopback HTTP surface that did not require building/running a cloned tree (WP plugins need a WP stack, GoCD a full Java build), and a runtime execution-risk flag on the cloned trees mid-cycle barred clone execution/build/test in any case. No substitute tool was silently used; engine funnel is 0 leads / 0 survivors for every engine, recorded as not-run, not as coverage. P4/P5 apply only to survivors — none; no dry run performed in this lane (recorded, not skipped silently).
**execution_blocked note:** an execution-risk check fired on cloned third-party content mid-cycle. From that point: no builds, tests, git operations or execution inside clone trees; verification is code-traced only, and affected candidates are gated out as open debt rather than promoted. The check was not worked around.

## Funnel per programme
| Programme | Class | Assets (code) | Leads | Candidates | Gate kills | Survivors | State |
|---|---|---|---|---|---|---|---|
| 3cx | paid | 1 (WP plugin 10.0.19) | 3 file-hits | 0 | — | 0 | **cycled** — P1: 17 known vulns all fixed ≤9.4.3; CVE-2019-12498 class absent in current code |
| pingidentity | paid | 1 (profiles repo, 24 files) | 2 | 1 (P1 pf.jwk) | Gate C: fixture-by-design demo keys, engineering observation | 0 | **cycled** |
| formassembly | VDP-class | 1 (WP plugin 3.0.3) | 2 | 1 (F1 tfa_next) | Gate C: not confirmed (multiline-regex hypothesis vs WP sanitizer; execution_blocked) — open debt | 0 | **cycled** |
| finnair_vdp | VDP-class | 1 (FinnairOyj org) | 0 | 0 | — | 0 | **triage-only** — GitHub API: org has 0 public repos |
| hyland_software | VDP | 2 (Alfresco, Nuxeo) | 0 | 0 | — | 0 | **partial enumeration (tree level)** — 13,177 + 13,327 paths; P1 map complete; content scan blocked |
| gocd | VDP | 1 (gocd/gocd @6328e7a, 7,442 files) | 86 | 1 (G1 XXE-adjacent) | Gate C: not confirmed (SafeXmlFactories norm; execution_blocked) — open debt; G2 lead not promoted | 0 | **cycled** — P1: 32 GHSAs |
| torproject | paid | 1 (Tor Browser) | 0 | 0 | — | 0 | **triage-only (tree level)** — 486,878 paths, blobless no-checkout; duplicate-rich (53 local disclosed) |
| bose_vdp | VDP-class | 1 ("Bose Source Code") | 0 | 0 | — | 0 | **blocked-with-reason** — scope names no repo; not guessed |
| epicgames | paid | 1 (EOS C# SDK) | 0 | 0 | — | 0 | **merged** into epicgames-vdp candidate (same EOS SDK); that folder is an empty scaffold — cycle still owed there |

## Open debt
1. formassembly F1 + gocd G1: harness execution in a cleared environment (WP harness; GoCD XXE call-site factory routing + harness).
2. hyland_software: content-level enumeration of Alfresco/Nuxeo (steered by P1 map classes).
3. torproject: dedicated cycle with ESR-base MFSA map before any candidate work.
4. epicgames-vdp: the merged EOS SDK cycle has not run anywhere yet.
5. bose_vdp: programme scope clarification (which Bose code) is a human/coordinator step.
