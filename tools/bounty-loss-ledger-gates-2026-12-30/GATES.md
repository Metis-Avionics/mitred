# Gate D and Gate C — as written into pipeline law (2026-12-30)

Verbatim from `~/workspace/custom-skills/mitred/references/gates-and-evidence.md`,
"Promotion gates (pipeline law)", items 10–11:

> 10. **Gate D — duplicate check, ahead of time (AOT).** Before any
>    submission, enumerate the candidate's possibility space (mitred
>    rerun over the target surface), then cross-check each candidate
>    against the programme's already-disclosed reports, the target's
>    known-issue tracker, CVE databases, and the target's public
>    changelog/advisories. A candidate is submittable only with a
>    recorded **NON-DUPLICATE** verdict with its search evidence
>    attached (sources queried, queries run, nearest prior report and
>    why it differs). No evidence, no submission. A duplicate found
>    AOT is a settled loss recorded in the win/loss ledger, never a
>    submission. Origin: HackerOne #4329581 and #4329599 (2026-12-19),
>    both verified vulnerabilities, both closed same-day as duplicates
>    of reports filed months earlier — the pipeline verified the bugs
>    and never checked whether they were already known.
> 11. **Gate C — classification.** A candidate posts only as a
>    CONFIRMED security issue. Gates 3 and 4 (minimum-privilege
>    reachability; server-side completion/recovery) feed an explicit
>    classification step that separates: security vulnerability /
>    performance optimisation / engineering observation /
>    version-specific behaviour. Each class carries its own label and
>    lifecycle (per FindingPolicy's three-label discipline); only the
>    security-vulnerability class may be submitted as a security
>    report. The Directus collections-create case is the worked
>    example: SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION +
>    VERSION_SPECIFIC_BEHAVIOUR, `suppression_allowed=false` — real
>    evidence, wrong submission class.

And in `~/workspace/custom-skills/mitred/references/pipeline.md` §7
(Submit / disclose), as the stage's precondition:

> - Pre-submission gates (2026-12-30, pipeline law): **Gate D**
>   (duplicate check AOT — recorded NON-DUPLICATE verdict with search
>   evidence, per gates reference #10) and **Gate C** (classification —
>   confirmed security issue only, per gates reference #11) must both
>   pass before this stage is entered. The executor's `duplicate` step
>   below is the platform-side re-check, not a substitute for Gate D.

## Gate record format (for parked lanes)

A Gate D record for a candidate contains: candidate id; possibility-
space enumeration reference (mitred run id); sources queried (each of:
programme disclosed reports, target issue tracker, CVE databases,
changelog/advisories — or an explicit not-available with reason);
queries run; nearest prior report and the stated difference; verdict
NON-DUPLICATE / DUPLICATE / UNRESOLVED (UNRESOLVED = not submittable).

A Gate C record contains: candidate id; gate 3 evidence (minimum
privilege reaching the surface); gate 4 evidence (server-side
completion/recovery, where a wedge/DoS is claimed); classification
(one of the four classes) with the deciding evidence; label/lifecycle
assigned. Only class = security vulnerability proceeds.
