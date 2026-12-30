# Notion (HackerOne handle: notion) — P1 Known-Vulnerability Map

Corpus pull: 2026-12-30. Disclosed-report count in local corpus: **0**.

## Scope basis
Re-entry evidence: asset "Github Repositories or other public artifacts owned by makenotion" (OTHER, eligible_for_bounty=true, empty instructions). Public subset only is attackable. The makenotion org listing (GitHub API, 2026-12-30, resolved) shows ~40+ public repos, the majority **forks of upstream projects** (better-sqlite3, kafkajs, luxon, memjs, moment-timezone, react-native-webview…). Findings in forked upstream code would be upstream issues — Gate D duplicates by construction and not Notion-specific. First-party code enumerated: **notion-sdk-js** (official API client), **notion-mcp-server**, notion-cookbook (examples), notion-sdk-typescript-starter.

## Corpus-pull record
| Source | Query | Result |
|---|---|---|
| OSV API | npm `@notionhq/client`, npm `@notionhq/notion-mcp-server` | **0 vulns each** (`{}`) |
| GitHub Advisory API | makenotion/notion-sdk-js, makenotion/notion-mcp-server security-advisories | **200, 0 advisories each** (resolved) |
| Web corpus (browser.search 2026-12-30) | "@notionhq/client CVE GHSA notion-mcp-server" | No CVE/GHSA for either project (corroborated by two independent MCP-security review pages, checked 2026-11-23 / 2026-12-05: "no published CVE or security advisory"). One security-relevant changelog entry — below |
| Notion developer changelog (via search) | @notionhq/client 5.35.2, 2026-12-14 | **Security hardening:** `notion.request()` now throws `InvalidPathParameterError` if a request path contains raw `?` or `#` — "stops an id from changing which endpoint receives the request". This is the fixed form of the path-injection class; cloned HEAD is exactly 5.35.2 (see verification.md, candidate N1) |

## Map
| ID / ref | Component | Class | Status |
|---|---|---|---|
| Changelog 2026-12-14 (no CVE assigned) | @notionhq/client < 5.35.2 | Path/endpoint injection via unencoded `?`/`#` in request path (CWE-74-adjacent) | **Fixed at cloned HEAD 5.35.2** — `validateRequestPath(path)` called in Client.ts request paths; endpoint builders use `encodeURIComponent` on ids. Any candidate in this class is a Gate D duplicate-of-fixed-class kill |
| README-documented | notion-mcp-server `--unsafe-disable-auth` | DNS-rebinding exposure when auth explicitly disabled (CWE-862 by operator opt-in) | Documented with explicit WARNING in README; by-design operator choice (candidate N2, Gate C) |
| Genre | MCP servers generally | Prompt injection via tool-returned content; excessive agency | Architectural genre, not a code defect in this repo; no candidate raised |

## Clone HEADs (shallow, /tmp/rc2-clones)
makenotion/notion-sdk-js `ed3fc7e80108357e3f8cb07ff4d1fff663a53259` (package version 5.35.2) · makenotion/notion-mcp-server `9508ae7c1b19baff04e247d864cf82cf42e53072` · makenotion/notion-cookbook `fcdc0558704597b921d9f1daf64dc533fb1ceaaf`. Note: makenotion/notion-sdk-py and notion-sdk-rb do **not** exist (clone refused — community SDKs live under other orgs and are out of scope).
