# Agentic submission automation — design (2026-12-19)

Leo: Rig-core integration to HackerOne, platform-tailored reporting so
selections/entries are automated, Chromium/Ladybird drivers for demo
recording and staying on top of submissions. Goal: submission stops
eating time; mitred becomes easy to use end to end.

## Architecture (plain English)

```
promoted Finding ──► render(platform) ──► PlatformPayload (fields+body)
   (pipeline law)     fail-closed           │ route decision
                                            ├─ API lane (token from vault)
Rig agent ──signed──► gateway ──approval──► ├─ browser lane (CDP/Ladybird plan)
  mitred.submit     ML-DSA, allowlist,      └─ email draft
                    replay, audit                 │
                                            ledger: fingerprint, submission id,
                                            outcome ──► calibration corpus
```

- **Rig core**: `mitred.submit` is the sixth signed tool in
  `mitred-agent` (daf-agents/Rig adapter `SubmitTool`). Draft mode
  renders locally ungated; submit mode requires the human approval
  token bound to agent+tool+exact args, single-use, audited. The agent
  never holds credentials: executor injects vault token / browser
  session at call time. No free-form body in tool args — rendering is
  derived from the promoted finding record, so injected finding text
  cannot alter selections.
- **Pipeline law precondition**: `render()` takes a `Finding`, which
  exists only if `promote()` passed verification+cross-check+fix.
  Rendering additionally refuses: stale policy check (must be same-day),
  missing asset/CWE/CVSS, unhashed attachments, duplicate fingerprint
  already in the ledger. Approval cannot waive any of it.
- **Platform tailoring**: one `SubmissionDetails` record → per-platform
  field names/selections (HackerOne team_handle/weakness/severity
  rating; Intigriti asset/endpoint/type/severity + AI-disclosure
  warning; Bugcrowd engagement/target/VRT/P1–P5; YesWeHack CVSS vector
  + KYC/credits warning; GitHub PVR repo/CWE/severity; email subject/
  credit/confidentiality). Severity band and Bugcrowd priority derived
  from integer CVSS tenths — no re-typing, no float drift.

## API vs browser, honestly (public docs checked 2026-12-19)

| Platform | Researcher API | Route |
|---|---|---|
| HackerOne | Yes — Hacker API, token Basic auth, create-report, scopes/weaknesses endpoints, published rate limits (read 600/min, write 25/20s) | API; attachments on create-report doubtful per secondary reports → API-then-browser-attach when evidence attached |
| Intigriti | Token reportedly exists, may need support to enable; not verified in official docs | Browser default; API only once token confirmed in-account |
| Bugcrowd | Hacker API v1 (Dec 2026) read-only: engagements/scope/own submissions; draft creation "coming soon" | Browser |
| YesWeHack | No researcher submission API found; KYC required, submission credits | Browser + human takeover |
| GitHub PVR | Reporter flow is web form | Browser |
| Email | n/a | Draft, send approval-gated |

Sources: api.hackerone.com getting-started; docs.bugcrowd.com
hacker-api getting-started; kb.intigriti.com report guide;
helpcenter.yeswehack.io submit-a-report. Secondary claims labelled.

## Browser drivers

`browser_plan()` emits a deterministic step list: navigate → human
takeover (login/2FA/KYC, never automated) → fill derived fields →
attach hashed evidence → capture pre-submit evidence → approval-gated
submit click → capture confirmation/submission id. Chromium/CDP is the
primary driver (form fill, screenshot, demo recording); Ladybird is the
differential second capture (same plan, viewport capture, hash compare)
so a rendering/driver artefact is visible, not trusted. One report per
plan, human-paced — RoE/rate bound by construction; platform caps
(e.g. Intigriti 10 req/s testing cap) remain scope-record law upstream.

## Ledger + calibration

Every submission records fingerprint (platform+program+asset+CWE+
title), finding id, submission id, date, outcome. Duplicate render is
refused before any network action. Settlement (accepted/paid = TP,
duplicate/N-A = non-TP) feeds the Bayesian calibration corpus — bounty
outcomes are settled evidence, exactly the flywheel.

## Prototype proof (this branch)

- `crates/mitred-verify/src/submission.rs`: platforms, routes, render,
  browser plan, ledger; 5 named tests (H1 attachment routing, Bugcrowd
  browser+P2, stale-policy/duplicate refusal, plan gating, settlement).
- `mitred-agent`: `mitred.submit` tool + Rig `SubmitTool` adapter,
  approval-gated submit mode, allowlisted platform enum validation.
- Tests: mitred-agent + mitred-verify suites pass (scoped, see commit).

## Closures / next

- No live executor yet: API client + CDP/Ladybird drivers are the next
  build; this lane submitted/contacted nothing.
- HackerOne attachment-on-create-report unverified (secondary source);
  confirm in-account or via sandbox program before relying on API-only.
- Intigriti API access unconfirmed; YesWeHack/Bugcrowd submission APIs
  absent/read-only as of check date — re-verify before building on them.
- Vault injection seam: executor-side, designed not built.
- Demo recording: capture steps planned; video pipeline not built.
