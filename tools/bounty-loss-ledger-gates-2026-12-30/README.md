# Bounty loss ledger + Gates D and C (2026-12-30)

Leo's directive, in his words: "Duplicates should be checked AOT
otherwise we are wasting our time if we don't check for this type of
thing and we log it. We rerun mitred to find all possibilities,
crosscheck and verify as nonduplicate, then we post only if it is a
confirmed security issue and not a performance optimization or
something else I fail to classify."

## Plain verdict

Both HackerOne submissions of 2026-12-19 were **real vulnerabilities
and wasted submissions**: each was already reported months earlier.
The pipeline's verification worked; its already-known check did not
exist, and classification discipline was advice, not a gate. Two
losses are now in the ledger, and two pre-submission gates — **Gate D
(duplicate, AOT)** and **Gate C (classification)** — are written into
pipeline law. Retrospective application shows all three historical
cases (the two duplicates and Directus) would have been stopped
before submission.

## The losses (verified on HackerOne, 2026-12-30)

| Report | Finding | Closed as | Original | Bounty |
|---|---|---|---|---|
| #4329581 (Next.js) | Image optimizer cache-key ambiguity/poisoning | Duplicate, same day (2026-12-19) | #3884838, filed July 2026, Informative | None |
| #4329599 (Turborepo) | Strict Mode credential passthrough | Duplicate, same day (2026-12-19) | #3750161, filed May 2026, Informative | None |

No programme activity on either report since 2026-12-19. Root cause,
stated honestly: the pipeline verified the vulnerabilities
(reproduction, cross-check) but **never checked whether they were
already known**. The originals predated the submissions by ~5 and ~7
months and were findable in the programme's disclosed-report record.

## Ledger entries

Appended to the canonical merged win/loss ledger
(`research-validate-extend-2026-12-30/win_loss_ledger_merged.jsonl`,
now 50 rows, JSON-validated, `suppression_allowed=false` on all
three; also in `ledger-entries.jsonl` in this pack):

1. `bounty-hackerone-nextjs-4329581` — `loss_duplicate_closed_no_bounty`, settled.
2. `bounty-hackerone-turborepo-4329599` — `loss_duplicate_closed_no_bounty`, settled.
3. `bounty-pipeline-gates-d-c` — `systemic_lesson_gates_added`, settled.

## The gates (pipeline law, as written)

Written into the documents where the existing gates live, in their
own format:

- `~/workspace/custom-skills/mitred/references/gates-and-evidence.md`
  — promotion gates **10 (Gate D)** and **11 (Gate C)** added to the
  numbered pipeline-law list.
- `~/workspace/custom-skills/mitred/references/pipeline.md` §7
  (Submit / disclose) — Gate D + Gate C named as preconditions for
  entering the submit stage; the executor's existing `duplicate`
  step is the platform-side re-check, explicitly not a substitute
  for Gate D.

Full text: `GATES.md` in this pack.

### Gate D — duplicate check, ahead of time

1. Enumerate the possibility space: mitred rerun over the target
   surface, so the candidate set is complete, not anecdotal.
2. Cross-check each candidate against: the programme's
   already-disclosed reports; the target's known-issue tracker; CVE
   databases; the target's public changelog/advisories.
3. Submittable only with a recorded **NON-DUPLICATE** verdict with
   search evidence attached: sources queried, queries run, nearest
   prior report identified and the difference stated.
4. No evidence, no submission. A duplicate found AOT is a settled
   ledger loss, recorded — never submitted "to see".

### Gate C — classification

1. The Directus gates run first (promotion gates 3 and 4:
   minimum-privilege reachability; server-side completion/recovery).
2. Explicit classification step, one of: **security vulnerability** /
   **performance optimisation** / **engineering observation** /
   **version-specific behaviour** — each with its own label and
   lifecycle under FindingPolicy's three-label discipline.
3. Only the security-vulnerability class may be submitted as a
   security report. The other classes are recorded as evidence
   (engineering value, corpus value) and never posted as security
   findings.

## Retrospective application (on paper, 2026-12-30)

Labelled retrospective: this validates the gates against known
outcomes; it is not new evidence about the findings.

| Case | Gate D | Gate C | Result under new law |
|---|---|---|---|
| #4329581 Next.js | **FAIL** — #3884838 disclosed July 2026, same cache-key collision; AOT cross-check finds it | Pass (genuine security issue) | **Stopped at Gate D.** Ledger loss recorded AOT; no submission. |
| #4329599 Turborepo | **FAIL** — #3750161 disclosed May 2026, same credential-passthrough; AOT cross-check finds it | Pass (genuine security issue) | **Stopped at Gate D.** Ledger loss recorded AOT; no submission. |
| Directus collections-create (2026-12-19) | Pass (no prior report of the pressure point) | **FAIL** — admin-only, no boundary crossed (gate 3); measurements show SQLite queueing, not a server-side wedge (gate 4). Class: SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION + VERSION_SPECIFIC_BEHAVIOUR | **Stopped at Gate C.** Stays an engineering observation; never submitted as a CVSS 7.1 security report; no vendor correction cycle needed. |

3/3 historical cases stopped before submission by the gate that
matches their actual failure mode.

## What changes for the parked lanes

- **BA-01** (better-auth SAML — Leo/Kali execution lane): before
  Leo's human submission gate, the lane must produce a Gate D record
  (NON-DUPLICATE verdict + search evidence across disclosed reports,
  better-auth issue tracker, CVE DBs, changelog) and a Gate C record
  (classification with gates 3/4 evidence). No records, no submission
  request.
- **AN-02** (CLI test lane): same requirement — Gate D + Gate C
  records are prerequisites to surfacing the lane for submission at
  all.
- **GitLab GDK**: same requirement, applied at candidate promotion,
  before any draft is prepared for Leo.

Operationally: the human gate at submission is unchanged and still
Leo's alone; Gates D and C sit **before** it in the pipeline and
cannot be waived by it (consistent with existing pipeline law: the
human gate cannot waive the rules).

## Scope and honesty notes

- The retrospective is paper application against settled outcomes,
  labelled as such everywhere it appears.
- Gate D's AOT search is only as good as the disclosed record:
  programmes that disclose little shrink Gate D's evidence base; the
  gate records what was searched, so a weak search is visible as a
  weak record, not hidden.
- Nothing was submitted, commented on, or withdrawn on HackerOne by
  this work. The two reports stay closed; the confirmation-email
  thread on the originals is untouched.
