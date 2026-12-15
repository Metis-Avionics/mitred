# Finding — create-gate privilege-escalation bug (fixed in directus-rs)

**Severity**: HIGH (privilege escalation) · **Discovered**: 2026-12-15 (GRC control-test wave 1)

The directus-rs `run_gate` passed action `"read"` on the create path — any
principal with read rows could create/write every collection. The GRC pack's
auditor persona (read-only, field-level masked) exposed it: the auditor
attempted to create a findings record and received a 200 instead of a 403.

**Root cause**: `gate.rs::run_gate` passed `action = "read"` for all requests,
not just read-method HTTP verbs. The fork (`services/items.ts:123`) passes
`"create"` from `createByQuery`/`createOne`.

**Fix**: gate passes the fork's action per operation (`"read"` for GET,
`"create"` for POST). The GRC pack's 3-persona × 7-collection matrix
asserts the fix through the live router gate (47 permission rows, all
byte-asserted).

**The ontology's contribution**: the D3FEND mapping (`d3f:AccessControl`,
`d3f:Authorization`) flagged the permission surface as a defense-critical area
needing a strict-permission persona test — without that signal, the test
would likely have only exercised admin access (which passes trivially).

## Mitred catalog cross-references

- Technique: T1078 (Valid Accounts) — mapped to the users surface
- Weakness: CWE-916 (weak access control) — mapped to the users surface
- Defense: d3f:MultiFactorAuthentication (and d3f:AccessControl) — mapped, no TESTED_BY evidence at finding time
- Heatmap: col:users showed 0.50 (mitigated, no evidence) — the GRC test
  provided the scan evidence that closes this to 1.00
