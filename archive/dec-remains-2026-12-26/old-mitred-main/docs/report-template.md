# Report template (REPORT.md)

This is the structure every mitred report follows. Repo-agnostic:
theSix/theDAF is the first instance; any repo fills the same sections.
Sections marked [INSTANCE] change per repo; the rest is generic.

---

# Security report — [REPO] ([DATE])

## 1. System in one page [INSTANCE]

What the system is, its components, its trust boundaries, its data
flows. One page, no more.

## 2. Threat model

Who attacks, how — mapped to ATT&CK tactics/techniques, CAPEC
patterns, CWE weaknesses. Heatmap summary (Navigator layer linked,
not pasted): covered / mitigated / uncovered counts, counted from
the graph.

## 3. White-box view

Attack paths with full knowledge of the source: entry point, data
flow, trust boundaries crossed, authz check (or its absence),
ATT&CK/CAPEC/CWE. Anything unverified is marked UNVERIFIED.

## 4. Black-box view

What an external attacker sees: scanner outputs (SQLMap, ZAP,
Nuclei), unauthenticated probing — headers, errors, version
disclosure, open routes, rate limiting.

## 5. Red team

Scenarios run (each: objective, ATT&CK technique, steps, result
blocked/succeeded, evidence link, severity). Severe findings include
their PoC record (steps, minimal evidence, cleanup record) and a
screenshot showing where the vulnerability occurs (see
docs/screenshots.md) — referenced by path + SHA-256 hash. A finding
without a screenshot is marked screenshot-absent, never given a
stock image.

## 6. Blue team

Defence per scenario: D3FEND countermeasure implemented or not,
authz/RLS/header controls, and what would actually *detect* it.
"No detection" is a finding.

## 7. Purple team — findings register

One row per finding: id, scenario, ATT&CK/CWE, severity, evidence
link, fix required, regression test required, status
(OPEN/FIXED/RETESTED). Open risks stay listed as open.

Each row also carries its **risk case** (see docs/quantification.md):
expected loss + P50/P90/P95 percentiles + residual risk after
remediation, with the input-quality statement. A finding without a
risk case is marked as unquantified, never silently given a number.

Each row also carries its **screenshot evidence** (see
docs/screenshots.md): `screenshots` — a list of path + SHA-256 hash
+ engine + mode + selector, or empty, in which case the row reads
"screenshot: absent". Differential captures (Chromium + Ladybird)
list both screenshots plus the verdict (Same / Divergent /
Inconclusive) and the triage state; a divergent verdict without
triage is not a vulnerability finding.

## 8. Disclosure

Recipient, channel, embargo, status (draft → sent → triaged →
fixed → paid). Bounty tracking where applicable.

## 9. What remains open

Everything not yet proven, not yet fixed, or not yet re-tested —
named, not implied.

## 10. C-suite executive summary — economics

One block per supply-chain risk (see docs/economics.md): the risk
in money (expected loss + P95, with input quality), the optimal
mitigation timing from the Almgren-Chriss governor, the NPV of
acting on that schedule, the three-statement effects in one line
each (balance sheet, P&L, cashflow), and the controls satisfied
per framework and market — plus a recommendation ("mitigate in
window X", "accept and monitor", "transfer") with the timing
rationale in plain language. The governor's trade-off and its
assumptions travel with the summary; a simulated optimum is
presented as a hypothesis with a confidence interval, never as a
proven optimum (falsifiability discipline — see
docs/economics.md).

---

## Findings register (`findings.json`)

One JSON object per finding: `id`, `scenario`, `attack_ids`
(ATT&CK/CAPEC/CWE), `severity`, `evidence` (links + redacted
excerpts), `screenshots` (list of path + `sha256` + engine + mode +
selector + `captured_by` + tenant + timestamp + redaction record;
empty means screenshot-absent — never a fabricated entry), `fix`,
`regression_test`, `status`, `disclosure`
(recipient, sent date, embargo, payout — payout is a recorded
fact, never a promise), and `risk_case` (see
docs/quantification.md: `expected_loss`, `percentiles`, `residual`
per control, `risk_reduction` per control, `input_quality`,
`assumptions`). A finding without a `risk_case` is unquantified —
the field is absent, never a fabricated number. Per supply-chain
risk, the register also carries an `executive_summary` (see
docs/economics.md: expected loss, P95, optimal window, NPV,
three-statement effects, controls satisfied, recommendation,
timing rationale, assumptions).

## Status

Scaffold — template only. The first filled instance is being written
by the team-analysis worker in `~/workspace/metis/team-analysis/`.
