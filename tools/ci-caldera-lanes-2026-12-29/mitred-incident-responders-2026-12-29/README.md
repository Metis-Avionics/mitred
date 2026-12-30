# mitred for incident responders (2026-12-29)

Local design + prototype only. Nothing pushed, merged, published, sent or
submitted. Fixture/synthetic scope throughout; no live incident, customer
telemetry, or SOC system was touched.

## Plain verdict

**Yes — strong fit as the decision, evidence and quantification layer above
an IR team; no as a replacement for the responders or their tooling.**
mitred's existing spine maps onto incident response unusually well because IR
is where its disciplines stop being differentiators and start being
requirements: authorised scope declared before action, evidence preserved
before it is interpreted, containment as a human decision that cannot waive
missing preservation, every number carrying interval and calibration, and a
board report written while the clock is running. What mitred must never
become is the thing that isolates hosts, disables accounts, or notifies a
regulator by itself — those stay human-gated decisions executed through the
customer's own EDR/IdP/case tooling, recorded with signed receipts.

Positioning line: **responders keep the hands; mitred keeps the chain of
custody, the blast radius, the price, and the clock.**

## How the existing spine maps to IR

| IR need | mitred asset (state) | Fit |
|---|---|---|
| Declared authority/scope before action | Fail-closed authorised scope; signed FindingPolicy; approval cannot waive gates | Direct |
| Forced stage order under pressure | Unified DAG, one tool `mitred.run_cycle`, signed stage receipts, bypass refused 7/7 prototype scope | Direct — IR DAG below |
| Evidence custody | Hash-chained intake, Merkle post-redaction roots, ML-DSA signing design | Direct; admissibility unproven |
| Timeline across EDR/SIEM/IdP/NDR | Canonical schema, medallion bronze→silver→gold, clock-skew/late-event handling (prototype here) | Partial |
| Blast radius | Hypergraph coupling: identity→host→service→ERP process | Direct — the differentiator |
| "What does an hour cost?" | ERP aggregates, FAIR ALE/MC, Sharpe companion panel, per-quantity calibration | Direct |
| Board/regulator reporting | Board-altitude report, annex for technique, deterministic render | Direct |
| Lessons → calibration | Corpus discipline, `suppression_allowed=false`, disposition→posterior loop | Direct |
| Collection (memory/disk/triage) | None — adopt Velociraptor/osquery-class tooling as adapters | Gap, adopt-don't-build |
| Containment execution | None by design — create-only case/ticket, approved tasks | Deliberate boundary |
| 24/7 staffing, legal privilege, comms | Not software | Commercial/operating gap |

Framework alignment: NIST SP 800-61 Rev. 3 recasts IR onto CSF 2.0
(Govern/Identify/Protect as preparation; Detect/Respond/Recover as the
response; improvement continuous) — mitred's pre-incident enumeration/
assessment is Govern–Protect evidence, the DAG below is Detect–Recover, and
lessons feed calibration continuously rather than at post-incident only.
NIS2 Article 23 clocks run from awareness of a significant incident: early
warning within 24 hours, incident notification within 72 hours, final report
one month after notification (general information, not legal advice;
national transposition governs). Source extracts:
https://nis2.digiphile.law/article/article-23.html and
https://www.rekvira.com/eu/nis2/article-23

## Prototype built here

`src/mitred_ir.py`, tests **10/10 prototype-package scope**
(`evidence/run.txt`):

- **IR DAG, one cycle:** declare → {preserve ∥ triage} → scope_blast →
  contain_decision (human gate) → eradicate_verify → quantify →
  notify_clock → report (human gate) → lessons. Stage order forced;
  approval tokens single-use and bound to predecessor receipts; approval
  cannot waive missing preservation (test-proven).
- **Custody chain:** event intake deduped by (source, event_id),
  hash-chained, tamper detected, late arrivals flagged, source clock-offset
  correction applied before timeline ordering (fixture: EDR clock +120s).
- **Blast radius:** identity/host/service/process reachability priced per
  hour from ERP aggregates (fixture: orders process €40,000/hour at risk).
- **Quantification:** downtime + response + exposure as intervals, labelled
  `UNCALIBRATED_SYNTHETIC`; no point estimate is ever emitted alone.
- **NIS2 clocks** computed from awareness timestamp; notification remains a
  human decision the DAG tracks, never sends.
- **Board report** generated board-altitude first: containment state,
  processes at risk, €/hour, impact interval with calibration label, clock
  status; technique detail belongs in the annex.

## SOC integration shape (from 2026-12-20 design, unchanged)

Decision layer above the SOC, never system of record. Inbound read-only:
EDR/XDR alerts, SIEM events, IdP auth, NDR flows, DFIR artefact inventory,
CMDB/ERP declared strata (never silently merged with observed). Outbound:
create-only case with evidence bundle (DFIR-IRIS oracle), create-only
idempotent tickets, Sigma-shaped coverage-gap export human-approved and
never deployed by mitred, opt-in STIX sightings. Closing loop:
incident → disposition → calibration update; no SOC feed, no calibration
upgrade. Conformance proven against OSS oracles first (OpenSearch, Wazuh,
Velociraptor, DFIR-IRIS, MISP, NetBox, Keycloak), proprietary adapters second.

## Gaps and honest limits

1. **No collection/forensics depth.** Memory, disk, mailbox, cloud-log
   acquisition is adopted tooling behind adapters, with custody hashing at
   the boundary. Building a Velociraptor clone would violate don't-build.
2. **Evidence admissibility unproven.** Hash chains prove integrity since
   capture, not truth at capture, and not legal admissibility. Privilege,
   retention, and disclosure are counsel decisions, recorded not automated.
3. **Latency unmeasured.** Prototype is fixture-scale Python; live IR needs
   streaming intake (SSE/GraphQL-WS), backpressure, and degraded-mode
   behaviour when the SIEM is the thing that's down. CAP posture: custody
   and gates CP, timeline/blast views AP-labelled with freshness.
4. **Containment authority is organisational.** Who may isolate the payment
   host at 03:00 must be pre-declared per tenant; the DAG enforces the
   declaration, it cannot create the authority.
5. **Calibration is synthetic.** Downtime/exposure intervals need settled
   incident outcomes; until then every figure is argued, labelled, and
   companion-only beside the operational facts.
6. **Commercial shape unvalidated.** Plausible offers: IR-readiness pilot
   (pre-incident hypergraph + tabletop evidence pack), retainer decision
   layer beside an existing IR firm, post-incident quantification/report
   product. Willingness to pay is a hypothesis, same gate as the pilot.

## Recommended first slice (January, after P0 consolidation)

Recorded-fixture IR cycle end-to-end in Rust on the DAG spine: synthetic
EDR/SIEM/IdP event batch → custody chain → timeline → blast radius priced
from synthetic ERP → containment decision gate → board + NIS2-clock annex →
lessons into corpus. Then DFIR-IRIS create-only case against the OSS oracle.
No live containment, no regulator submission, no customer data until Leo
gates clear.

## Files

- `src/mitred_ir.py` — prototype
- `tests/test_mitred_ir.py` — 10/10 prototype-package scope
- `evidence/run.txt` — test output
