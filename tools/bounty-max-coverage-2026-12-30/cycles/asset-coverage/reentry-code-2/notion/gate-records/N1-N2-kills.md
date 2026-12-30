# Notion — gate records

## N1 — @notionhq/client request-path injection via `?`/`#` — Gate D kill (known, fixed class)
Candidate class: an id or path containing raw `?` or `#` passed to `notion.request()` could change which endpoint receives the request (endpoint confusion / path injection). Gate D match against the P1 map: Notion's developer changelog (2026-12-14) records exactly this class **fixed in @notionhq/client 5.35.2**. The cloned HEAD *is* 5.35.2 (`package.json` version; HEAD `ed3fc7e80108357e3f8cb07ff4d1fff663a53259`): `src/Client.ts` calls `validateRequestPath(path)` in both the request and streaming paths before `buildRequestUrl`, and endpoint builders encode ids with `encodeURIComponent`. Kill reason: **Gate D — candidate matches a known, fixed vulnerability class; fix verified present at HEAD.** No CVE was assigned to the class; the changelog entry is the logged identifier.

## N2 — notion-mcp-server `--unsafe-disable-auth` / DNS rebinding — Gate C kill (documented operator opt-in)
The HTTP transport can be run with `--unsafe-disable-auth`, which the README itself flags verbatim: "WARNING: `--unsafe-disable-auth` is unsafe. The server may be reachable to pages you visit via DNS rebinding. Only use it on an isolated network." Default behaviour keeps auth on. An explicitly named, explicitly warned, opt-in unsafe flag chosen by the operator is a documented design surface, not a defect: no boundary is crossed by the code against its own documented contract. Gate C classification: **engineering/documentation observation — not a CONFIRMED security issue**. Killed.

## Also noted (no candidate raised)
- makenotion org forks (better-sqlite3, kafkajs, luxon, memjs, …): upstream code; any finding would be an upstream Gate D duplicate and not Notion-specific. Recorded triage-only in the lane ledger.
- notion-cookbook: example code; no candidate raised at triage depth.
