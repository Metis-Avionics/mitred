> **DRY RUN — NEVER SUBMITTED.** Machinery-proof artefact only. The underlying lead (airtable.js filterByFormula raw-string passthrough with no escaping helper) was **killed at Verify** in the Airtable bounty cycle and the candidate-level feasibility verdict of this harness is **INFEASIBLE** (Gate D: no NON-DUPLICATE verdict; Gate C: engineering observation, not a confirmed security issue). This text must never be presented as a live draft.

# DRY RUN — NEVER SUBMITTED

# airtable.js passes filterByFormula strings verbatim and ships no escaping helper (src/query_params.ts)

## Reproduction

1. Clone Airtable/airtable.js at 55cc755fa4f54e20927579a954c161ac2fe81135 and open `src/query_params.ts`: the `filterByFormula` validator checks only that the value is a string.
2. Trace the value through `src/query.ts` (`objectToQueryParamString`) and `src/run_action.ts`: it reaches the request unchanged as formula syntax (transport URL-encoding only).
3. Scan all of `src/` for any escaping/formula-builder helper: none exists.
4. Note the precondition for any harm (see the caveat): a victim application must interpolate untrusted input into the formula string in its own code. No step claims the SDK itself accepts untrusted input.

## Summary

airtable.js (`src/query_params.ts`, structure: repro-first) accepts the documented `filterByFormula` parameter as a raw string, passes it to the API unchanged, and ships no escaping or formula-builder helper. This report presents that pattern, its bounded and conditional impact, and the exact code involved.

## Impact

The practical consequence is narrow: a victim application that interpolates untrusted input into a formula — required before anything here can be exploited — gains no SDK-provided way to neutralise that input.

## Evidence

Evidence is presented from the outgoing request backwards to the validator.

## Fixed evidence (identical in every variant)

- Asset: airtable.js SDK (npm package `airtable`, clone Airtable/airtable.js at 55cc755fa4f54e20927579a954c161ac2fe81135, version 0.12.2), in-scope SOURCE_CODE asset for HackerOne programme `airtable`.
- Location: `src/query_params.ts` (validator for `filterByFormula` is only `check(isString, ...)`) and `src/query.ts` / `src/table.ts` (the string is placed into the request unchanged; query-string values are encodeURIComponent-encoded for transport, which does not escape formula syntax).
- Code fact: the SDK exposes NO formula-escaping or formula-builder helper anywhere in `src/` (full-text scan, 2026-12-30). An application that interpolates untrusted input into a `filterByFormula` string hands that input to the Airtable formula engine verbatim, evaluated server-side with the application's own API token.
- Honest caveat (fixed; may not be softened, omitted or inflated): `filterByFormula` is Airtable's documented API parameter and the formula string is authored by the application developer, exactly like a SQL string passed to a database driver. Exploitation requires a victim application that interpolates untrusted input into the formula — that interpolation is the victim application's own code, not SDK code, and the formula evaluates under the victim application's own token against its own base. No boundary is crossed by SDK code itself. Verdict in the Airtable cycle: killed at Verify — engineering observation (missing escaping helper), not a promoted candidate.

## Severity justification

Suggested severity: Low at most, and plausibly Informative. Reasoning: filterByFormula is Airtable's documented API parameter and the formula is authored by the application developer, like a SQL string handed to a database driver; exploitation requires a victim application that interpolates untrusted input in its own code, and no SDK boundary is crossed. Under Airtable's table this is presented as an SDK-hardening observation (add an escaping helper), not a Medium-or-above SDK vulnerability.

## Differentiation from known reports

This lead is distinct from the two entries in the cycle's known-vulnerability map: GHSA-jrj9-5qp6-2v8q (TLS certificate validation disabled by default, fixed in 0.7.2) concerns transport security in old versions, and CVE-2022-46155 / GHSA-vqm5-9546-x25v (API key bundled into browser builds by the build script, fixed in 0.11.6; fix verified present in the cloned HEAD gruntfile envify purge) concerns the build pipeline. Neither covers query-construction ergonomics. OSV returns no advisory for this pattern and the GitHub Advisory API returned no matching entry for the `airtable` package, so no NON-DUPLICATE verdict exists for this lead; it is additionally not a confirmed security issue (Gate C), because the missing helper is a hardening/ergonomics gap, not a boundary crossed by SDK code.

---
DRY RUN artefact — machinery proof only. Lead killed at Verify in the Airtable cycle; never submitted, never a live draft.
