# .zap/ — OWASP ZAP configuration for the mitred security-scanning lane

`security.yml` (.github/workflows) runs ZAP against the serve seam
(`mitred-serve` → `http://127.0.0.1:8857`): the standalone NON-member crate
(`crates/mitred-serve`) — a loopback-only, in-memory surface with NO SQL
database, booted fresh per scan job (one server per runner, none shared).

| file | role |
|------|------|
| `baseline-rules.conf` | the committed rule configuration — BOTH ZAP jobs use it ("same target/config"); posture decisions documented line-by-line |
| `baseline-full.json` | the committed baseline for the weekly STRICT gate: fingerprints of accepted alerts; a NEW high-risk alert fails the job (`scripts/security/baseline_diff.py`); extend by reviewed commit only |

## The auth decision (recorded, honest path)

**The serve seam has NO auth surface — there is nothing to authenticate
to, and the lane must not pretend otherwise.** `mitred-serve` is a
purpose-built scan fixture: it binds `127.0.0.1` only (loopback by
construction, `crates/mitred-serve/src/lib.rs`), carries no login route,
no cookies, no tokens, and its POST `/ingest/findings` accepts only
findings artifacts that name the loopback target of record. The honest
posture is unauthenticated scanning of an unauthenticated surface.

Compare the directus-rs decision (fixture-seeded bearer token because its
API does authenticate): not applicable here — inventing a token for a
server with no auth would fabricate a credential. The runner-locality
posture carries the rest: each scan job boots its OWN serve seam (same
committed crate checkout ⇒ same posture N times, not a weaker guarantee).

Findings never echo credentials (none exist) and never name a
shared/production instance — the workspace findings contract enforces the
loopback-only `target_ref` (`crates/mitred-scanners::findings`), and the
serve seam's own POST route rejects any artifact whose target is not
`http://127.0.0.1:8857`.
