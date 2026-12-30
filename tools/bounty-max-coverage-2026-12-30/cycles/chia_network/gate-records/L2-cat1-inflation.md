# Lead L2 — CAT token inflation (chia-blockchain puzzles)

## Gate D — DUPLICATE (killed before verify; known-vuln map match)
- CVE-2022-36447 = GHSA-pvjg-jwp3-mrj5 = PYSEC-2022-43072: CAT1 standard tokens inflatable to an
  arbitrary extent by any holder. CVSS 7.5.
- Clone CHANGELOG.md records the fix; ecosystem moved to CAT2. Any CAT1-inflation candidate is this CVE.
- Adjacent-variant check: no new mint/melt accounting defect was identified in CAT2/primitive code
  during this cycle's triage (no concrete source→sink story) — nothing promoted.
**Verdict: DUPLICATE. KILLED. suppression_allowed: false.**
