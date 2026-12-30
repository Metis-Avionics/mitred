# Airtable — mitred bounty cycle, 2026-12-30 (bounty-max-coverage)

Programme: HackerOne `airtable`. HUMAN GATE: nothing submitted; Leo
submits. Local-harness, code-level verification only; no Airtable live APIs
called, no real API keys used, production never touched.

Standing prerequisites applied: P1 known-vuln map before enumeration
(`known-vuln-map.md`); P2 Crossfyre lead-gen (`crossfyre/RECORD.md` —
toolchain verified, engines NOT RUN, blocker named); P3 all pipeline
machinery in Rust (`harness/enumerate`, `dry-run/harness`); P4+P5 dry run
on a gated-out candidate (`dry-run/`).

## Verification honesty note

Verification in this cycle is **code-traced, not executed**. A runtime
execution-risk check in this session prohibited running/building/testing
the cloned code, so the Step-6 executed reproduction (node snippet with
stubbed transport) could not be run and no PoC is claimed or faked. All
kills below rest on full source reading of the relevant paths, which for
these leads is decisive (the surfaces are small and the hardening is
visible in the code). This is recorded as open debt, not papered over.

## Clones (Step 3, `clones/`, shallow)

| Repo / artefact | HEAD / version | Files scanned |
|---|---|---|
| Airtable/airtable.js (npm `airtable` 0.12.2) | `55cc755fa4f54e20927579a954c161ac2fe81135` | — |
| Airtable/airtable-mcp-cli (npm `@airtable/mcp-cli` 0.2.9) | `6847f24e318e366a2afac4967f72b1b976ea9654` | — |
| Total (both, source extensions) | | 79 |

The task allowed npm-pack for mcp-cli if no public repo existed; a public
repo does exist (repository.url in the npm metadata), so it was cloned
like airtable.js.

## Funnel

- Leads generated (Rust pattern scan, 10 classes, `enumerate.json`):
  **241** — api-key-handling 66, terminal-output-unsanitised 61,
  url-construction 50, credential-storage 26, env-access 11,
  formula-passthrough 9, prototype-pollution-sinks 9,
  path-interpolation-unencoded 7, command-exec-surface 2 (both in test
  files), tls-agent-config 0.
- Leads triaged by code reading: **241 / 241** (bulk triage for the
  generated bulk classes — stdout/stderr writes, header/env references —
  individual reading for every lead in the security-relevant classes).
- Candidates promoted: **0**
- Kills: 11 lead groups, all at Verify / Gate D-map stage — full records
  in `gate-records/kills.md` (K1–K11).
- Gate D: corpus pre-built (`known-vuln-map.md`, 2 entries, both fixed at
  HEAD; adjacent variants for both re-checked and closed, K3/K4).
- Gate C: reached only as classification for K1 → ENGINEERING_OBSERVATION.
- Survivors / drafts: **0** (`drafts/` empty). Nothing submitted.

## Why every lead died (summary; detail in gate-records/kills.md)

1. **The SDK's known sharp edge is a documented parameter, not a crossed
   boundary (K1).** `filterByFormula` is a raw string by design — the
   formula is authored by the developer, like SQL handed to a driver.
   The SDK indeed ships no escaping helper (real ergonomics gap), but
   harm needs a victim app interpolating untrusted input in its own
   code, under its own token, against its own base. Engineering
   observation; also the P4/P5 dry-run subject.
2. **Unencoded id interpolation is self-scope (K2).** Base/record ids in
   URL paths come from the app or the server; table names are encoded.
   No one gains privilege over anything they don't already hold.
3. **Both known CVEs are fixed at HEAD, variants closed (K3, K4).** TLS:
   no agent override anywhere. Build-script key bundling: envify purge
   verified present in both browserify targets in the cloned gruntfile.
4. **The MCP CLI is visibly security-hardened (K6–K9).** 0o700/0o600
   credential storage with masked display; endpoint allowlist with
   resolved-hostname revalidation and a pre-credential recheck;
   protocol-relative-path rejection; profile-name validation before
   path use; server metadata control-char-stripped before terminal
   display; no exec surface in shipped code. Residuals (creation-only
   file mode; unstripped tool-result text; unkeyed cache hash) all need
   a local attacker or a malicious MCP server — and the programme
   requires a full exploit chain for malicious-server assumptions,
   against endpoints allowlisted to Airtable's own hosts. No chain.
5. **No key leakage, no pollution sink (K5, K10).** Key goes only to the
   configured endpoint as a Bearer header; lodash use is reads and
   shallow header assigns.

## Crossfyre funnel (P2)

Toolchain v0.1.50 downloaded and hash-verified (tarball sha256
`e46935bc…05f7` matches release SHA256SUMS; sums-file sha256
`d72616d4…75e5` recorded as observed pin, org pin unset, none invented).
Engines **NOT RUN** — runtime execution-risk block on executing the
downloaded binaries; named per engine in `crossfyre/RECORD.md`, never
substituted. Per-engine funnel: 0 leads → 0 triaged → 0 survivors for
toolmark / plessor / voyage / doorward / ambulo. Target-mode honesty:
neither asset has a serveable HTTP surface, so a cleared run would be
fixture-mode (toolchain-contract exercise, zero programme leads) anyway.

## Matchgorithm error rates (P5, dry run)

Held-out error (n=9): **0.5556 before fitting → 0.0000 after gradient
descent → 0.0000 after boosting** (boosting did not decrease it further —
reported as the result). Candidate-level feasibility: K1 INFEASIBLE
(Gate D ✗, Gate C ✗) regardless of variant scores. 48 variants, 38
feasible, winner margin 0.0013 over #2 / 0.6815 over median. Detail:
`dry-run/README.md`, `dry-run/performance-model.md`, `dry-run/ranking.json`.

## Cycle verdict

**Settled, zero survivors.** Two small, well-maintained codebases: the
SDK is a thin typed client whose one classic sharp edge is a documented
parameter, and the MCP CLI reads like it was written against exactly
this audit checklist. No candidate met the promotion bar (concrete
attacker story + untrusted-input→sink path crossing a boundary +
minimum-privilege proof). Nothing is submission-ready; nothing was
submitted.

Open debt: (a) executed reproduction was blocked by the session
execution-risk check — verification is code-traced only; a future cycle
with execution cleared could run the stubbed-transport harness, though
no kill above depends on runtime behaviour; (b) Crossfyre engines not
run (same block) — fixture-mode contract exercise still owed if Leo
wants the lane closed; (c) HackerOne policy page was verified via
HackerOne's indexed policy text + two mirrors after the direct fetch
failed — a live re-check is cheap insurance before any future Airtable
submission; (d) staging URL assets (staging.api/mcp subdomains) were
out of this cycle's local-only constraint and remain untested surface.
