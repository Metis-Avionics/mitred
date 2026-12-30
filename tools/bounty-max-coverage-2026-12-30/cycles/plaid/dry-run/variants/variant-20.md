# DRY RUN — NEVER SUBMITTED

# Stored token in browser storage

## Reproduction

1. Clone react-plaid-link at 88a7c656a865979ddfa80b304efb73c19f15366d and open `examples/oauth.tsx`.
2. On a non-OAuth load, observe the effect calling `/api/create_link_token` and then `localStorage.setItem('link_token', link_token)`.
3. Simulate the OAuth redirect return (URL containing `?oauth_state_id=`) and observe `setToken(localStorage.getItem('link_token'))` re-initialising Link with the stored token.
4. From any script running in the same origin (the precondition — see the caveat), `localStorage.getItem('link_token')` returns the stored token. No step requires or claims access beyond the page's own origin.

## Summary

The react-plaid-link OAuth example (`examples/oauth.tsx`, structure: repro-first) stores the link_token in localStorage so Link can be re-initialised after the OAuth redirect return. This report presents that pattern, its bounded and conditional impact, and the exact code involved.

## Impact

Precondition first: this matters only if an integrator copies the example and their page later gains a cross-site scripting flaw. In that case the stored link_token — a short-lived, single-user token used to re-initialise Link after the OAuth redirect — is readable by the attacker's script for as long as it sits in localStorage, extending what that XSS can reach to the victim's in-progress Link session. Absent that pre-existing XSS, there is no impact: same-origin script access is the precondition, not a consequence.

## Evidence

Evidence is presented from the storage call site forwards through the redirect to retrieval.

## Fixed evidence (identical in every variant)

- Asset: react-plaid-link (clone at 88a7c656a865979ddfa80b304efb73c19f15366d), in-scope SOURCE_CODE asset for HackerOne programme `plaid`.
- Location: `examples/oauth.tsx`, component `PlaidLinkWithOAuth`.
- Code: on a non-OAuth load the example fetches a `link_token` from `/api/create_link_token` and executes `localStorage.setItem('link_token', link_token)`; on an OAuth redirect return (`window.location.href.includes('?oauth_state_id=')`) it executes `setToken(localStorage.getItem('link_token'))` to re-initialise Link, per the in-code reference https://plaid.com/docs/link/oauth/#reinitializing-link
- Honest caveat (fixed; may not be softened, omitted or inflated): this is Plaid's own documented OAuth-return pattern in example code; exploitation presupposes a pre-existing XSS (or equivalent script access) in the integrator's own page, because any script that can read this `localStorage` entry could already act within that page's origin. No boundary is crossed by SDK code itself. Verdict in the Plaid cycle: killed at Verify — engineering observation at best, not a promoted candidate.

## Severity justification

Suggested severity: Low at most, and plausibly Informative. Reasoning: the affected code is an example implementing Plaid's documented OAuth-return pattern; exploitation requires a pre-existing XSS in the integrator's own page; the token is short-lived and single-user. Under Plaid's table (Low $150 covers information leakage), this is presented as an example-hardening observation, not a Medium-or-above SDK vulnerability.

## Differentiation from known reports

This lead is distinct from the iOS demo findings in the same cycle (demo `onSuccess` handlers printing the public_token, a token designed to be handed to the integrator's own server): the value here is a link_token, and the storage mechanism is persistent browser storage rather than a console log. It is also distinct from the react-plaid-link script-loading surface: the wrapper loads a fixed first-party script URL over HTTPS and all iframe/postMessage handling lives in that CDN script, not in this repository. No CVE or GHSA covers this pattern in the cycle's known-vulnerability map (OSV: 0 for react-plaid-link; NVD's single 'plaid' hit, CVE-2023-3672, is an unrelated project); the GitHub Advisory source was rate-limited and remains UNRESOLVED, so no NON-DUPLICATE verdict exists for this lead.

---
DRY RUN artefact — machinery proof only. Lead killed at Verify in the Plaid cycle; never submitted, never a live draft.
