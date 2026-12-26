# Native scanners — feasibility, subset design, and the Rust-equivalents evaluation

Leo's direction (2026-12-18): port sqlmap, Nuclei templates and OWASP ZAP
(passive/active) to Rust, dependency-free, cut external orchestration —
"its a bad idea but its worth it" — and integrate feroxbuster so content
discovery logic is not reimplemented. Follow-up the same night: check
whether Rust equivalents are already built before building our own.

**Verdict up front.** Wholesale ports are a trap and are not attempted.
The worth-it version is a native subset of what mitred actually uses,
behind `mitred.findings/v1`-shaped observations, with the real tools
remaining the oracle and agreement measured by differential testing.
That subset is implemented in `crates/mitred-native` (workspace
member crate). The
equivalents check (§5) found exactly one mature adoptable Rust scanner
(Dalfox, XSS, as a pinned external binary/oracle), one credible young
template engine to evaluate as a subprocess (Crossfyre `plessor`), and
one embeddable detection library for a neighbouring problem
(zentinel-modsec). Nothing adoptable replaces the passive subset, the
SQLi detection subset, or content discovery embedding. Our template
executor therefore stands, explicitly as the deterministic
fallback/comparison engine — if `plessor` evaluation (§5.1) proves out,
the executor's role shrinks to that and the doc says so.

Status labels: licence/maintenance facts below were checked against
reachable sources on 2026-12-18 and carry their evidence. Marketing
claims that could not be verified in source are labelled unverified,
not repeated as fact. Nothing here is legal advice; licence
implications are engineering readings for Leo's decision.

## 1. What mitred actually uses today

The external orchestration being cut is one lane:
`.github/workflows/security.yml` (the directus-rs posture lineage),
targeting only the loopback serve seam `mitred-serve` at
`http://127.0.0.1:8857` (no database, no auth surface — `.zap/README.md`):

| Tool | Pin in lane | Posture | What it actually grades |
|---|---|---|---|
| ZAP baseline | image `ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1…`, `action-baseline v0.15.0` | passive, per push | header/cookie/cache posture of a JSON loopback fixture; five rules demoted to INFO in `.zap/baseline-rules.conf` (10015 cache, 10016 X-XSS, 10020 frame, 10021 XCTO, 10202 CSRF) because the surface cannot exhibit them |
| ZAP full | `action-full-scan v0.13.0` | active, weekly, strict vs `.zap/baseline-full.json` (currently empty observations) | active classes (40018 SQLi, 40012 reflected XSS, …) at default levels |
| Nuclei | binary 3.11.1 (sha256-pinned), curated `templates/nuclei` | weekly | 9 templates: 2 authored contract probes + 7 upstream pinned to `nuclei-templates @ c57c4bb23c52adb11b48acdd986c830d02aca771`; `-exclude-tags dos` |
| sqlmap | tag 1.10.12 → commit `0e3c1374…`, uv-bootstrapped, 10-min budget, `--level=2 --risk=2` (`scripts/security/run_sqlmap.sh`) | weekly | HTTP parameters of a no-database target; the honest outcome is no injection, recorded |

All output normalises through `scripts/security/normalize_findings.py`
into `mitred.findings/v1`, consumed by `crates/mitred-scanners::findings`
(tool enum `zap|nuclei|sqlmap|native|aggregate`, scan kinds
passive/active, observation = id/title/tool_id/severity/confidence/
cwe_id/capec_id/attack_ids/atlas_ids/template_id/request_excerpt/
remediation_ref).

Two consequences. First, the subset mitred needs is small: passive
header/cookie posture, 9 templates, SQLi *detection* on fixture-class
targets, two bounded active classes. Second, the directus-rs side is
the heavier consumer (authenticated API, seeded sqlite, bearer token) —
the subset is designed for fixture-class targets generally, not only
the serve seam, but it does not pretend to cover an authenticated
estate scan.

**Producer-attribution decision (settled 2026-12-18).** Under Leo's
outstanding-work directive ("finishing off standing on business"),
`tool: "native"` is adopted as the documented v1-compatible extension
(the `atlas_ids` precedent — deliberate extension, not silent
mutation, not a v2 bump). The crate does **not** impersonate an oracle
tool to fit the enum: observation ids carry the `native-` producer
prefix (`native-<check>`, `native-sqli-<technique>-<target+param>`,
`native-nuclei-<kebab(template-id)>`), `tool_id` keeps the oracle join
key of its lane (pluginid digits / `error-blind`|`boolean-blind` /
template-id duplicated in `template_id`), and every native artifact
pins `scan_meta.producer` (`mitred-native <version>`, emitted by
`mitred-native::FindingsArtifact`). Schema (both repos' identical
`.scanning/findings-schema.json`, `x-mitred-mapping.native`), consumer
(`mitred-scanners::findings::NativeAdapter`), serve mirror
(`mitred-serve`), ontology aggregate routing, and the aggregate
scripts all agree; unknown tool values, oracle-prefixed ids under
`tool: "native"`, out-of-vocabulary `tool_id`s, and a missing producer
pin are rejected fail-closed, each pinned by named tests. Native
output is now a claimable v1 artifact — calibration still explicit:
template matches stay confidence `medium` and native findings are
candidates until oracle agreement is measured (§4). Closure C1 (§7)
is resolved by this ruling.

## 2. Per-tool feasibility

### 2.1 sqlmap — detection subset only; full port refused

- **Nature/size.** Python, two decades of DBMS logic: 40+ database
  backends, six injection technique families (boolean/error/union/
  time/stacked/out-of-band), fingerprinting, WAF tamper scripts,
  extraction and OS takeover. mitred uses `--level=2 --risk=2`
  detection against fixture parameters and records the honest
  no-injection outcome; it has never needed extraction.
- **Licence (verified).** GPLv2-or-later with clarifications, dual
  licensed with a commercial embedding licence:
  <https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE> states
  redistribution/modification under GPL "Version 2 (or later)" and
  "If you wish to embed sqlmap technology into proprietary software, we
  sell alternative licenses"; the FAQ confirms derivative works must be
  distributed under GPLv2 (<https://github.com/sqlmapproject/sqlmap/wiki/FAQ>).
- **Implication.** Porting sqlmap code, payload databases or
  fingerprint corpora into MIT-licensed mitred would make the result a
  GPL derivative — incompatible with Leo's MIT IP posture for Metis
  Avionics. Subprocess orchestration (current lane) is mere aggregation
  and stays legal; a **clean-room detection subset** (textbook probes,
  generic error substrings, no copied corpus) is the only native route
  short of buying the commercial licence. That is what was built.
- **Subset chosen** (`sqli` module): error-based (4 quote-break
  payloads, 14 generic DBMS error signatures) + boolean-differential
  (numeric/string/string-paren true/false pairs, double-baseline
  stability check → `Inconclusive` on unstable fixtures). ≤12
  requests, verdict `InjectedLikely / NotObserved / Inconclusive`,
  findings-v1 technique vocabulary (`error-blind`, `boolean-blind`),
  CWE-89 / CAPEC-66 / ATT&CK T1190. Detection only: no extraction,
  dump, UNION enumeration, stacked or time-delay payloads.
- **Closures.** DBMS dialect fingerprinting beyond generic signatures,
  union/time/stacked/OOB techniques, WAF evasion, second-order,
  authenticated/session handling, POST-body parameter discovery.
  sqlmap remains oracle for all of it.

### 2.2 ZAP — passive subset + bounded active; platform refused

- **Nature/size.** Java intercepting-proxy platform (spider, AJAX
  spider, active/passive rule add-ons, auth/session handling, OAST,
  automation framework, GUI). mitred uses two packaged scans against a
  loopback fixture. Rebuilding the platform in Rust is a multi-year
  programme; §5.4 confirms no mature open Rust replacement exists.
- **Licence (verified).** Apache-2.0: core repo and add-ons list
  Apache License 2.0 (<https://github.com/orgs/owasp-zap/repositories>);
  Maven Central metadata for `org.zaproxy:zap` likewise
  (<https://central.sonatype.com/artifact/org.zaproxy/zap/2.13.0>).
  Note governance: ZAP left OWASP in 2023 and is now "ZAP by
  Checkmarx", still Apache-2.0 open source. Apache-2.0 would permit
  porting rule logic with attribution/NOTICE — the blocker is size and
  maintenance, not licence. The subset is still written clean-room
  from the check *classes* (pluginids retained as oracle join keys),
  which keeps provenance trivial.
- **Subset chosen** (`passive` + `active` modules): 10 passive checks
  as a pure function over a captured response — CSP missing (10038),
  CSP weak (10055), HSTS missing/weak (10035), XCTO (10021), frame
  protection (10020), cookie Secure/HttpOnly/SameSite
  (10011/10010/10054), server banner (10036), cache-control on
  sensitive (10015) — each with CWE/CAPEC/ATT&CK mapping in the
  catalogue (ATT&CK = nearest enabled technique, not an observed
  execution). Context honesty mirrors `.zap/baseline-rules.conf`:
  CSP/frame graded only on HTML, HSTS/Secure only on https captures,
  cache only when the caller asserts sensitivity — a JSON loopback
  fixture is not graded for browser posture it cannot exhibit, and
  the resulting divergence from ZAP defaults is exactly what the
  differential register records. Active: reflected-marker (40012
  class; reflection observed, script execution explicitly not
  claimed) and open-redirect (20019 class, CWE-601), loopback only,
  redirect never followed.
- **Closures.** Spider/crawl, auth, session management, the other
  ~100 passive rules and active rule families (SSTI, XXE, SSRF,
  smuggling, …), OAST/blind, browser/DOM verification, TLS targets
  (no TLS stack in the dependency-free subset — https captures can be
  *graded* passively, not fetched).

### 2.3 Nuclei — templates stay data; subset executor built

- **Nature/size.** Go engine + community template corpus (~12,000+
  templates across HTTP/network/DNS/cloud/code/headless; templates
  ship far faster than the binary, no LTS). The value is the corpus
  and its freshness, not the engine. mitred pins a curated 9.
- **Licence (verified).** MIT for engine and templates:
  <https://github.com/projectdiscovery/nuclei-templates> lists MIT;
  ProjectDiscovery docs state "Nuclei is an open-source project
  distributed under the MIT License"
  (<https://docs.projectdiscovery.io/opensource/nuclei/faq>), and the
  templates repo licence is likewise MIT. Copying pinned templates
  into the repo (already done, byte-faithful with source table) and
  executing them natively is licence-clean with attribution retained.
- **Subset chosen** (`nuclei` module): parse pinned YAML via
  `serde_yaml =0.9.34` (cached pin; upstream deprecated — closure C4),
  walk `serde_yaml::Value` so unknown structure is *seen*. Supported:
  `id`, `info` (name/severity/tags/classification cwe/capec), http
  requests (method, `{{BaseURL}}` paths, headers, body),
  word/regex/status matchers (part body/header/all, and/or, negative,
  case-insensitive), matchers-condition, stop-at-first-match,
  ≤64 requests/template. Everything else — DSL/binary/size matchers,
  extractors, `raw`, `payloads`, `flow`, non-HTTP protocols,
  variables/helpers, redirect following, and regex patterns the
  adopted engine cannot compile — is recorded `Unsupported` with
  sorted reasons and issues **zero** requests.
- **Regex dependency (adopted 2026-12-18).** Evaluation under Leo's
  outstanding-work directive, adopt-vs-build ("Dont build if its not
  worth it"): hand-rolling a regex engine is refused (correctness/
  ReDoS risk for zero gain); `fancy-regex` is refused (backtracking
  engine — ReDoS surface on template/response pairs); `regex-lite`
  is viable but a smaller syntax surface than the Go-RE2-flavoured
  template corpus expects; **`regex =1.13.2` is adopted**,
  exact-pinned — MIT OR Apache-2.0, maintained (BurntSushi),
  linear-time finite-automata matching (no backtracking, so no ReDoS
  surface), and already resolved in the workspace lockfile via
  `spareval`, so the direct pin adds no new supply-chain node.
  Patterns compile at parse time under explicit bounds (≤64 patterns
  per matcher, ≤4096 chars per pattern, 1 MiB compiled-size limit);
  an uncompilable pattern makes the template Unsupported-with-reason.
- **Honest coverage.** Of the 9 pinned curated templates, **3/9** are
  in-subset (was 2/9 before the regex adoption): the two authored
  word-matcher contract probes plus `crlf-injection-generic`, whose
  only matcher is regex (header part). The other 6 upstream templates
  each need more than regex — `basic-auth-detect` and
  `error-based-sql-injection` also carry extractors, `generic-env`
  payloads, `git-config` a DSL matcher + extractor,
  `directory-listing` flow/redirects/DSL/xpath, `cors-misconfig`
  raw+payloads+DSL — and record Unsupported with those reasons. A
  regression test pins this number
  (`pinned_curated_corpus_subset_coverage_is_three_of_nine`) so corpus
  or executor changes move it loudly. Against the full upstream
  corpus, coverage would be a minority of HTTP templates and zero
  non-HTTP — the executor is a curated-corpus engine, not a Nuclei
  replacement; regex matchers widen the curated subset by exactly
  one template today and remove the matcher-type blocker for future
  curated additions whose only gap was regex.
- **Closures.** Corpus freshness (pin bumps stay reviewed copies,
  never hand edits — existing doctrine), regex/DSL/flow semantics,
  extractor chaining, interactsh/OOB, headless, signed-template
  verification (the `# digest:` lines are not checked by the subset).

### 2.4 feroxbuster — integrate as pinned subprocess, do not embed

- **Licence (verified).** MIT: crates.io/docs.rs manifest for
  feroxbuster 2.14.0 shows `license = "MIT"`
  (<https://docs.rs/crate/feroxbuster/latest/source/Cargo.toml>);
  Homebrew formula likewise (<https://formulae.brew.sh/formula/feroxbuster>).
- **Embeddability (verified shape, unverified API stability).** It is
  on crates.io and the manifest declares both `[lib] src/lib.rs` and
  `[[bin]] src/main.rs` — so a library target exists. But the
  dependency tree is the opposite of dependency-free: tokio (full),
  reqwest (socks, native-tls), openssl **vendored**, clap, crossterm,
  indicatif, scraper, self_update, regex, gaoya, leaky-bucket, …
  (~30 direct deps). Embedding imports a TLS stack, a terminal UI
  stack and a self-updater into mitred, and the lib API is
  CLI-shaped (config/scan-manager internals; no evidenced semver
  stability commitment for library consumers). Determinism also
  fights embedding: default 50 threads, auto-tune, recursion — the
  opposite of mitred's ordered, reproducible readouts unless heavily
  constrained, at which point the logic is being reimplemented anyway.
- **Coverage it brings** (why integrate at all): recursive forced
  browsing from a wordlist, auto wildcard/soft-404 filtering,
  extension collection, link/word extraction, backup detection,
  status/size/word/line/regex filtering, rate limiting, JSON-lines
  output. mitred has no content-discovery lane today
  (`mitred-enumerate` is scaffold); this is the enumerate-stage
  surface feroxbuster covers and the native subset deliberately does
  not reimplement.
- **Recommendation.** Pinned **subprocess** integration, same pattern
  as nuclei/sqlmap today: exact version + sha256, loopback/scope
  guard at the mitred boundary (target must pass the same
  loopback-or-authorised-scope check before spawn), constrained flags
  (`--json`, bounded depth/threads/rate, `--dont-filter` off,
  explicit wordlist pin), JSON-lines normalised into findings-v1
  (under the settled `tool: "native"` producer value, §1; discovery results are enumeration
  evidence, arguably `info` observations or enumerate-stage input,
  not vulnerabilities). Vendor/fork only if upstream dies; embed
  only if a slim library split appears upstream. **Update
  2026-12-19:** Leo approved the lane; it ran against loopback
  fixtures and is adopted as pinned subprocess (prebuilt binary pin;
  source compile stopped >13 min unfinished in sandbox). Evidence:
  `docs/scanner-lanes-2026-12-19.md`. Nothing vendored/embedded.

## 3. The implemented subset (`crates/mitred-native`)

Workspace-member crate, edition 2024, `#![forbid(unsafe_code)]`,
deps exactly `serde =1.0.228`, `serde_json =1.0.157`,
`serde_yaml =0.9.34`, `regex =1.13.2` (adopted 2026-12-18, §2.3), no
sibling deps, no clock/RNG (tokens and timestamps caller-supplied),
deterministic ordering everywhere.

| Module | Contents |
|---|---|
| `http` | std-only loopback client (mitred-verify pattern): loopback IP literals only, hostnames incl. `localhost` refused typed, no TLS, no redirect following, 1 MiB cap, timeouts, header-injection and client-owned-header refusal |
| `passive` | 10 ZAP-class checks, pure function, catalogue with pluginid/CWE/CAPEC/ATT&CK |
| `nuclei` | template-subset executor, Unsupported-with-reason, zero requests when unsupported |
| `sqli` | error + boolean detection heuristics, ≤12 requests, minimal evidence |
| `active` | reflected-marker + open-redirect probes |
| `differential` | oracle agreement: TP/FP/FN/TN + divergence register, precision/recall/agreement with `None` on empty denominators |

Verification (crate scope only — not a workspace claim):
`cargo test --manifest-path crates/mitred-native/Cargo.toml` →
**40 passed, 0 failed** (crate scope, 2026-12-18 lane B); `cargo clippy --all-targets -- -D warnings`
clean; `cargo fmt` applied. Tests are named per check and include
in-test `TcpListener` fixtures (vulnerable vs safe SQLi fixture,
error-suppressed boolean fixture, unstable-baseline inconclusive,
raw vs encoded reflection, redirect honoured vs refused, contract
template match/no-match, regex matcher match/negative, uncompilable-regex/flow/payload/extractor templates unsupported,
curated-corpus 3/9 coverage).

## 4. Oracle-differential verification design

The real tools stay the oracle (directus-rs pattern: candidate =
hypothesis, oracle settles, divergence recorded). Sequencing: the
dogfood CI worker is recording oracle behaviour concurrently
(`scripts/dogfood`, `docs/dogfood-ci.md` — not present in this tree at
writing time, not edited here); native-vs-oracle comparison consumes
those recordings once they land, rather than inventing a second
recording path.

Design:

1. **Fixtures.** Loopback fixture set with known posture: mitred-serve
   boot (the security.yml target), a deliberately weak HTML fixture
   (missing headers, flagless cookies, banner), a hardened fixture,
   vulnerable + safe SQLi fixtures, reflection/redirect fixtures.
   Each fixture boots per-runner like security.yml does today.
2. **Oracle runs.** Pinned ZAP/Nuclei/sqlmap (existing pins) against
   the same fixtures; output normalised to findings-v1 as today.
3. **Native runs.** `mitred-native` against the same fixtures/captures.
4. **Join keys.** Passive: ZAP pluginid. Templates: template-id.
   SQLi: technique+parameter. Active: pluginid class. The evaluated
   universe (every key both sides were run on) is explicit — without
   it TN/precision/recall would be fabricated.
5. **Metrics.** `differential::compare` → TP/FP/FN/TN, agreement rate,
   precision, recall (all `None` on empty denominators), feeding the
   complexity engine's confusion-matrix calibration. Unsupported
   templates count as FN only if the oracle fired; unsupportedness
   itself is reported as coverage, never as agreement.
6. **Divergence register.** One row per FP/FN/outside-universe key:
   key, kind, fixture, oracle pin, native detail, triage
   (accepted-posture / native-bug / oracle-noise / corpus-drift),
   revisit trigger. Register rows are reviewed commits, like
   `.zap/baseline-full.json` extensions — never silently deleted.
   Expected day-one divergences: ZAP INFO-demoted classes vs native
   context-gating (§2.2), regex-template FNs (coverage, §2.3),
   sqlmap technique breadth.
7. **Gate.** No lane replaces its oracle until agreement on the
   fixture set is measured and the register is triaged; the weekly
   oracle lane keeps running as the check on the native lane, not
   vice versa. Cutting orchestration is earned per lane, not declared.

## 5. Rust equivalents — adopt-vs-build, per lane

Checked 2026-12-18 against reachable sources. "Embeddable" means a
library crate with a plausible stable API, not merely a binary that
exists. Young projects are labelled with their age; several snippets
Leo was given were vendor marketing and are corrected below.

### 5.1 Template execution (Nuclei-compatible)

| Candidate | Evidence | Verdict |
|---|---|---|
| Crossfyre `plessor` (`clickswave/crossfyre-toolchain`) | Apache-2.0 verified (repo licence + Kali packaging request: "Apache License 2.0, every crate", <https://bugs.kali.org/view.php?id=9974>); five Rust engines, plessor "tests for vulnerabilities with nuclei-compatible templates… confirms each finding" (<https://github.com/clickswave/crossfyre-toolchain>). Public since **September 2026**, v0.1.42 by 2026-11-11 — ~3 months old. Caveats in source: scan state needs a **Postgres container**; open build lacks first-party features (auth checks, egress isolation, pacing, browser-fingerprint transport are paid-build); install is `cargo install --git`, no evidenced crates.io library API. Template-compat depth (regex/DSL/flow coverage %) unverified. | **Evaluate as pinned subprocess oracle candidate** after dogfood CI: run plessor vs nuclei vs mitred-native on the curated 9 + a sampled upstream subset, measure agreement with §4 harness. Do not embed, do not adopt yet — age, Postgres state, and open/paid feature split are exactly the risks. If it proves out, mitred-native's executor becomes fallback/comparison (its deterministic, zero-dep, unsupported-honest niche remains). |
| gulpsuite (`Aryma-f4/gulpsuite`) | MIT, v0.3.0, ~73 stars, last pushed 2026-12-01 (<https://github.com/Aryma-f4/gulpsuite>); egui GUI workbench + MITM proxy + "native Nuclei YAML engine" + CVE/OSV auditor. No library crate evidenced; template engine is a GUI feature. | **Not adoptable** as engine or library. Watch only. |
| mitred-native executor (built) | §2.3; 3/9 curated, Unsupported-honest. | **Build stands** as fallback/comparison regardless of plessor outcome. |

### 5.2 XSS

| Candidate | Evidence | Verdict |
|---|---|---|
| Dalfox v3 (`hahwul/dalfox`) | MIT verified (<https://formulae.brew.sh/formula/dalfox>, repo); Rust rewrite of the mature Go v2, v3.3.0 current, on crates.io (`cargo install dalfox`), prebuilt binaries, JSON/SARIF, REST + MCP modes, parameter analysis, DOM/AST verification claims in docs (<https://github.com/hahwul/dalfox>). Most mature single-class Rust scanner found; ~5.4k stars, active releases through late 2026. Library API stability unverified — treat as binary. | **Adopt as pinned external binary/oracle** for the XSS lane (subprocess, loopback/scope-guarded, SARIF/JSON normalised to findings-v1). Native reflected-marker stays the cheap candidate generator; Dalfox settles execution claims. Embedding not recommended without an API audit. |
| ppfuzz (`dwisiswant0/ppfuzz`) | MIT (<https://github.com/dwisiswant0/ppfuzz>), prototype-pollution via chromiumoxide (requires installed Chrome/Chromium), crates.io 0.0.1, last updated 2025-08 — stale. | **Not adoptable** now; prototype pollution is a closure until a maintained lane exists. |

### 5.3 SQLi detection / exploitation

| Candidate | Evidence | Verdict |
|---|---|---|
| zentinel-modsec (`zentinelproxy/zentinel-modsec`) | Apache-2.0, library crate on docs.rs (<https://docs.rs/zentinel-modsec/latest/zentinel_modsec/>), pure-Rust ModSecurity/SecLang + OWASP CRS, `#![deny(unsafe_code)]`. Honest upstream post-mortem: pre-0.8 `@detectSQLi` was **not** libinjection (regex approximation); 0.8.0 is a line-by-line port of libinjection v4.0.2; `@detectXSS` still an approximation (<https://zentinelproxy.io/blog/zero-cost-until-you-clone/>). | **Evaluate as library for the neighbouring problem**: classifying payload *strings* (WAF-style detection, CRS conformance) — useful as a second opinion on probe payloads / request classification in mitred-serve or theDAF, not a target-probing sqlmap replacement. Small, young (22 stars at check); pin exact, audit before depend. |
| libinjectionrs (`saarw/libinjectionrs`) | BSD-3-Clause, 0.1.1 (2025-09), self-described "vibe port (AI translation without manually reviewing much of the code)" (<https://github.com/saarw/libinjectionrs>). Independent audit by the parapet project: 1,631/162,963 inputs tokenise differently from C, verdict "do not adopt yet" (<https://github.com/barbacane-dev/parapet>). | **Do not adopt.** Recorded refusal; revisit only if upstream merges the audit fixes and re-audits clean. |
| (exploitation) | No mature Rust sqlmap equivalent found; Lancer toolkit claims a Rust sqlmap reimplementation among 30 companion repos — early, unverified, no release (§5.4). | **Build subset (done) + sqlmap-as-oracle.** Exploitation/extraction stays out of mitred by design (proof, not harm), not merely by missing tooling. |

### 5.4 Passive/active scanning (ZAP/Burp class)

| Candidate | Evidence | Verdict |
|---|---|---|
| Lancer (`NHTanvir/lancer`) | 41-crate workspace, passive+active, LLM/MCP crates; author's own page: "no tagged release yet", "early development… not ready to carry an engagement", MIT-or-Apache-2.0 claimed (<https://naymul.com/lancer/>). Licence file not independently verified in source at check time. | **Watch, do not adopt.** Re-evaluate at first tagged release. |
| Hugin | Proprietary single binary; only the installer crate is MIT ("The Hugin application is proprietary software", community hub repo holds no source); 64+ active / 46–47 passive checks are vendor claims, unverifiable in source; Pro €10/mo (<https://docs.rs/crate/hugincyber/0.6.3>). | **Not adoptable** into an open IP stack. Check-count claims not repeated as fact. |
| Caido | Rust proxy, **not open source** (own FAQ via comparison sources), scanner via plugins/paid tiers, account/cloud revalidation reported. | **Not adoptable** as scanner engine; manual-testing tool, different lane. |
| mitred-native passive/active (built) | §2.2. | **Build stands**; ZAP remains oracle. No mature open Rust ZAP replacement exists — closure recorded, not papered over. |

### 5.5 Content discovery / recon

| Candidate | Evidence | Verdict |
|---|---|---|
| feroxbuster | §2.4: MIT, 2.14.0, lib+bin, heavy deps. | **Pinned subprocess** integration design; do not embed/vendor. |
| Crossfyre `ambulo` | Same toolchain as §5.1 (Apache-2.0, Sep 2026, Postgres state). | Evaluate alongside plessor; feroxbuster is the mature default until then. |
| RustScan (`bee-san/RustScan`) | **GPL-3.0** (not MIT — corrected: <https://github.com/bee-san/RustScan> lists GPL-3.0; latest release 2.4.1, 2025-02, main active since). Port scanning + nmap hand-off. | Subprocess-only if a port lane is ever scoped (GPL aggregation); never embed. Out of current scope — mitred targets are known loopback fixtures. |

### 5.6 Vuln-intel

| Candidate | Evidence | Verdict |
|---|---|---|
| cvedeck (`HACKER2025998/cvedeck`) | MIT, created **2026-12-05** (13 days old at check), Tauri desktop app, ~1.5 GB local SQLite (NVD/KEV/EPSS/Exploit-DB/Metasploit/nuclei/ATT&CK/Vulhub) (<https://github.com/HACKER2025998/cvedeck>). Data licences mixed (Exploit-DB GPLv2 content inside). No library API evidenced. | **Do not adopt.** `mitred-intel` already covers KEV/NVD/OSV/Exploit-DB/VulnHub-fixtures as a deterministic, provenance-carrying library feeding priors/quads — the shape mitred needs. cvedeck is a desktop browser for the same data; borrow its source list as a checklist only. Age alone disqualifies it as infrastructure. |

### 5.7 Lane summary

| Lane | Verdict |
|---|---|
| Template execution | Build subset (done, fallback/comparison); plessor evaluated 2026-12-19 (9/9 curated executed, positive controls agree) — evaluate further on larger corpus before adoption |
| XSS | Dalfox pinned binary oracle (**adopted 2026-12-19**, DOM-verified TP + clean TN measured); native marker = candidate generator |
| SQLi detection (strings) | Evaluate zentinel-modsec library; refuse libinjectionrs |
| SQLi probing/exploitation | Build detection subset (done); sqlmap oracle; exploitation out by design |
| Passive/active | Build subset (done); ZAP oracle; Lancer watch; Hugin/Caido not adoptable |
| Content discovery | feroxbuster pinned subprocess (**adopted 2026-12-19**, fixture-measured); ambulo evaluate later |
| Port recon | RustScan GPL subprocess only if scoped; currently closure |
| Vuln-intel | Keep mitred-intel; cvedeck not adoptable |

## 6. Dependency-free prize vs cost

Prize: one Rust binary path with no JVM (ZAP), no Python env (sqlmap),
no Go binary + template bundle drift (Nuclei), no Docker image pins;
deterministic, loopback-fail-closed by construction; findings shaped
for the ontology from birth; supply chain = 3 pinned crates
(serde/serde_json/serde_yaml) instead of three ecosystems. For a
multi-tenant compliance platform, "the scanner is our code, auditable
end to end" is also an evidence story.

Cost, honestly: coverage is a subset forever unless maintained like a
product — template corpus freshness, DBMS dialects, ZAP rule families
and browser verification are other communities' full-time work.
Every native check is a maintenance liability and a false-negative
risk that the oracle lane currently absorbs. The regex decision was
the sharpest example and was taken explicitly on 2026-12-18 (§2.3):
`regex =1.13.2` adopted — linear-time matching removes the ReDoS
surface the backtracking alternative would have carried, the pin was
already in the workspace lockfile, and the honest curated-corpus
gain is exactly one template (2/9 → 3/9), not "most upstream HTTP
templates" — the other six each need DSL/flow/payloads/extractors
too. The dependency-free claim is correspondingly narrowed: three
pinned crates became four, recorded, not drifted into.
Recommendation stands: keep the oracle lane weekly and grow the
native subset only where differential agreement is measured.

## 7. Closures (fail-closed, recorded)

- **C1** Findings-v1 producer attribution: **resolved 2026-12-18** —
  `tool: "native"` adopted as the documented v1-compatible extension
  with `native-` id prefix, oracle join keys, and required
  `scan_meta.producer` pin (§1). Native output is a claimable v1
  artifact; calibration (candidate until oracle agreement measured)
  is unchanged.
- **C2** TLS targets: native client is http-loopback only; https
  captures grade passively, never fetched. Authenticated scanning:
  out of subset (no session handling).
- **C3** Template subset: DSL/flow/payloads/extractors/non-HTTP
  unsupported-with-reason; regex matchers supported since 2026-12-18
  (`regex =1.13.2`, §2.3); 3/9 curated coverage; digest verification
  not performed.
- **C4** `serde_yaml 0.9.34` is deprecated upstream; replacement
  (maintained YAML crate or hand subset parser) is a future reviewed
  swap — the `Value`-walk design localises it.
- **C5** SQLi: detection only; union/time/stacked/OOB/extraction/
  tamper/second-order closed; sqlmap oracle.
- **C6** XSS execution/DOM, prototype pollution, SSTI/XXE/SSRF/
  smuggling active families: closed in native subset; Dalfox oracle
  adopted for XSS 2026-12-19 (fixture-measured), rest ZAP oracle.
- **C7** feroxbuster: **resolved 2026-12-19** — Leo approved, lane
  built (`mitred-native::external`), run and adopted as pinned
  subprocess; nothing vendored/embedded. Podman container route
  closed in sandbox only (fuse/netavark/crun), re-prove on Kali/CI.
- **C8** No mature open Rust ZAP/Burp replacement; passive/active
  subset + ZAP oracle is the posture until Lancer-class projects
  release and prove out.

## 8. Sequencing

1. Dogfood CI recordings land (concurrent worker) — oracle behaviour
   on fixtures, recorded once.
2. Differential harness (§4) runs native vs recorded oracle on the
   fixture set; divergence register opened; agreement numbers are
   the first honest coverage claim.
3. Leo decisions: ~~C1 producer extension~~ and ~~regex dependency~~
   (both settled 2026-12-18, §1/§2.3); Dalfox + feroxbuster
   pinned-subprocess lanes; plessor evaluation spike.
4. Per-lane orchestration cut only where agreement + register triage
   earn it; oracle lane remains the weekly check on native, in that
   order.
