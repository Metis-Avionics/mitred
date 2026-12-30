# mitred vs MITRE Caldera — mapping (2026-12-29)

Local research only. Nothing pushed, run against a target, or submitted.
Caldera facts from official project sources (apache/caldera README,
caldera.readthedocs.io plugin library), checked 2026-12-29. Note the
governance move: originally MITRE, now Apache Caldera (Incubating)
under Apache-2.0; plugins still largely from the mitre GitHub org.

## Plain verdict

**Caldera is an adversary-emulation engine; mitred is a decision,
evidence and quantification layer. They are complements, not
competitors — and Caldera is the strongest candidate yet for an
adopt-don't-build execution adapter inside mitred's DAG.** Caldera
answers "did the technique run, and did anything see it?" mitred
answers "is it real, what does it cost, which defence layer failed,
and what should the board fund by when?" Neither answer substitutes
for the other. Do not build a Caldera clone; do not let Caldera's
operation report become mitred's verdict.

## What Caldera is (official sources)

- Core: asynchronous C2 server, REST API, web interface; plugins
  expand capability (agents, reporting, TTP collections).
- Purpose stated by the project: automate adversary emulation, assist
  manual red teams, automate incident response.
- Agents: Sandcat (default, Go, cross-platform), Manx (reverse shell),
  Ragdoll (Python). Agents beacon/pull instructions.
- Abilities: atomic ATT&CK technique implementations (commands,
  platforms/executors, payloads, parsers, cleanup), each mapped to a
  technique ID. Stockpile is the technique/profile storehouse; Atomic
  imports Atomic Red Team TTPs; Emu brings CTID emulation plans.
- Adversary profiles: grouped abilities representing a threat actor,
  optional objective. Operations run a profile against an agent group.
- Planners decide ability order (atomic, batch, buckets, look-ahead);
  facts (enumerated hosts, credentials, tokens) flow between abilities
  via templating.
- Blue/purple surface: Debrief (operation insights), Compass (ATT&CK
  Navigator visualisation), GameBoard (red/blue joint view), Response
  (autonomous incident-response actions on a compromised host),
  Human (simulated user noise), Caldera for OT.
- Safety posture is operator's responsibility: it is a real C2 running
  real techniques; deploy on isolated/secure networks, remove agents
  after exercises, destructive abilities need snapshots/isolation.

## Capability map

| Dimension | Caldera | mitred | Relationship |
|---|---|---|---|
| Primary question | Did technique execute / was it detected? | Is it verified, priced, board-decidable? | Complementary |
| Execution | Agents on endpoints, real commands, C2 | Bounded probes, external engines as inputs; no endpoint agent fleet | Caldera stronger; adopt as adapter |
| Technique library | Stockpile + Atomic + Emu, large, ATT&CK-mapped | Framework DB (ATT&CK/ATLAS/D3FEND/CAPEC/CWE) + own probes; thin execution library | Caldera stronger on breadth |
| Adversary modelling | Profiles + objectives + planners + facts | Hypergraph coupling, matchgorithm selection, CP-SAT constraints | Different: actor TTP chain vs system coupling |
| AI/ATLAS | No ATLAS-native modelling evidenced | ATLAS alongside ATT&CK, AI-system defence holes | mitred differentiator |
| Defence mapping | Detection pass/fail per technique (via SIEM/EDR correlation) | D3FEND + Swiss-cheese layer alignment, hole identification | mitred deeper; Caldera supplies ground truth |
| Verification | Operation success/failure per ability | Reproduction + control, min-privilege and server-completion gates, signed FindingPolicy, suppression=false | mitred stronger; Caldera output is candidate evidence |
| Evidence | Operation report, Debrief insights | Hash-chained custody, signed stage receipts, Merkle/ML-DSA transparency, deterministic re-fold | mitred stronger |
| Quantification | None evidenced (no ALE/VaR/CVaR) | FAIR ALE, Monte Carlo, BCRS/CRRR companion, per-quantity calibration | mitred only |
| IR | Response plugin: autonomous actions on host | Decision/evidence layer, human-gated containment, NIS2 clocks, replay room | Opposite philosophies: automate action vs gate decision |
| Replay | Operation timeline/report | Graph+vector replay, counterfactual branches priced, board cursor | mitred stronger |
| Orchestration | Planners order abilities within operation | One-tool forced DAG, stage receipts, human gates, cycle reiteration | mitred governs; Caldera executes a stage |
| Deployment | Python server + agents, plugin ecosystem | Standalone Rust binary, daemonless Tokio/Apalis, optional adapters | Caldera heavier; adapter must not become core dependency |
| Maturity | Mature, large community, Apache-2.0 | Research-grade composition, prototype-grade fusion, pre-revenue | Caldera proven; mitred claims scoped |

## Overlap (real, manage it)

1. **ATT&CK-mapped testing** — both organise work by technique. Overlap
   is taxonomy, not verdict: Caldera technique executed ≠ mitred
   finding validated.
2. **Purple-team loop** — GameBoard/Debrief vs mitred lessons→corpus.
   Same loop, mitred adds calibration settlement.
3. **IR automation claim** — Response plugin vs mitred IR DAG. Direct
   philosophical divergence: autonomous host action is exactly what
   mitred refuses (containment stays human-gated, executed in customer
   tooling). Name this in sales material; do not blur it.
4. **Adversary profiles vs scenarios** — Emu plans vs mitred tabletop
   replay. Caldera profiles are executable; mitred scenarios are
   priced. Feed one into the other.

## Gaps each way

**mitred gaps Caldera fills:** endpoint agent execution breadth,
technique library scale, actor-profile realism, planner-driven
chaining with fact flow, OT abilities, mature operation UX.

**Caldera gaps mitred fills:** verification arbitration (false
positive discipline), defence-layer (Swiss cheese) analysis, D3FEND/
ATLAS mapping, economic quantification and tail risk, board-altitude
reporting, signed evidence/custody, calibration and corpus learning,
counterfactual replay, regulatory clock management.

**Neither has:** settled commercial validation for mitred's layer;
Caldera has adoption, mitred has a thesis. Do not claim Caldera
adoption validates mitred pricing.

## Integration adapter design (adopt, don't build)

Caldera as an optional external engine inside the forced DAG, same
contract as Crossfyre lanes: input, never verdict.

1. **Stage placement:** `scan`/emulation stage only. DAG scope receipt
   (authorised targets, agent group, profile, ability allowlist,
   destructive-ability ban list) is a precondition; no scope receipt,
   no operation creation.
2. **Transport:** REST API v2 from mitred adapter; Caldera server on
   isolated network, credentials via secure vault, never in payloads.
   Adapter absent/unreachable ⇒ lane closes by name, core unaffected
   (standalone ruling).
3. **Ability allowlist:** explicit per-engagement list; Impact/
   destructive abilities refused by default, snapshot precondition
   recorded where Leo/customer authorises exceptions. Cleanup
   abilities mandatory in profile or operation refused.
4. **Evidence intake:** operation report + per-ability results hashed
   at boundary, ingested bronze→silver→gold; facts treated as
   sensitive (credentials/tokens redacted before gold, custody chain
   records redaction).
5. **Verification bridge:** each executed technique becomes a
   candidate, not a finding: reproduction/control, detection
   correlation from SIEM/EDR, min-privilege gate, framework mapping
   (ATT&CK + D3FEND + ATLAS where AI), then FindingPolicy promotion.
   Caldera "success" with no detection is a defence-hole candidate;
   Caldera "failure" is inconclusive-debt, never clean.
6. **Quantification:** validated holes feed hypergraph blast radius
   and ALE/CVaR; operation coverage feeds BCRS reference context only
   as companion, never headline.
7. **IR replay:** operation timeline imports as hash-chained events;
   replay room shows factual chain, counterfactual containment
   branches priced. Response plugin autonomous actions disabled in
   mitred-governed engagements, or imported as external actions with
   actor attribution — never silently mitred's decision.
8. **Agent lifecycle:** deployment and removal are receipted stages;
   post-operation agent inventory check is a DAG exit gate (leftover
   agent = failed cycle, named).

## Risks and honest limits

- Caldera is a real C2: adapter increases mitred's blast radius.
  Scope fencing, allowlists and agent-removal gates are not optional
  polish; they are the product's safety claim.
- Ability breadth invites coverage theatre: techniques run ≠ risk
  reduced. mitred's verification/quantification layer exists to
  refuse that inference; keep it that way in reporting.
- Plugin/version drift (Apache incubation, mitre-org plugins): pin
  versions/digests, differential-test adapter against Mock plugin
  operations in CI before any live range use.
- Licence Apache-2.0 is clean for adapter use; ability content
  licences (Atomic/Emu) need per-plugin check before commercial
  redistribution — adapter calls API, ships no ability content.
- No Caldera instance was run for this mapping; capability claims are
  documentation-evidenced, integration is design. January proof:
  Mock-plugin operation through DAG adapter in lab, evidence hashed,
  candidate bridge exercised, agent-removal gate proven.

## Recommendation

Adopt Caldera as the emulation execution adapter (evaluate Mock →
Stockpile subset in lab), position mitred above it as verification,
defence-hole, quantification and board-decision layer. Sales line:
"Caldera proves the technique ran; mitred proves what it means,
what it costs, and what to fund." That is honest, and it turns the
strongest open-source incumbent into a feeder instead of a rival.

## Sources

- apache/caldera README (official): core C2 + REST + web UI, plugin
  list incl. Sandcat, Stockpile, Atomic, Emu, Debrief, Compass,
  GameBoard, Response, Human, Caldera for OT.
  https://github.com/apache/caldera
- Caldera documentation, plugin library: Sandcat default agent, Mock
  simulated agents, Stockpile components, Response autonomous IR,
  Compass/Navigator, Atomic import, GameBoard red/blue.
  https://caldera.readthedocs.io/en/2.7.0/Plugin-library.html
- Secondary guide used only for governance-move context (Apache
  Incubator, Dec 2025), cross-checked against official README
  naming "Apache Caldera (Incubating)".
