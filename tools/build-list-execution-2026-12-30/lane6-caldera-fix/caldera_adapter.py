"""Caldera adapter prototype for mitred — prototype-package scope.

Python stdlib only. No network, no real Caldera instance, no real target:
the client below is an in-memory MOCK.

Design (from mitred-caldera-map-2026-12-29):
 1. DAG stage: emulation/scan only. Scope receipt is a precondition —
    no scope receipt, no operation creation, refused by name.
 2. Ability allowlist explicit per engagement; Impact/destructive
    abilities refused by default; cleanup abilities mandatory in the
    profile or the operation is refused.
 3. Evidence intake: operation report + per-ability results hashed at
    the boundary (sha256), ingested as bronze records, then passed
    through a real SILVER stage (canonicalisation + validation/
    quarantine gate) and only then to gold (facts redacted,
    credentials/tokens). Medallion flow is bronze -> silver -> gold,
    full stop (Leo ruling 2026-12-30; Lane 5 defect D4): gold is
    constructed ONLY from a silver record and names its silver parent
    hash. There is no bronze -> gold code path.
 4. Verification bridge: each executed technique becomes a CANDIDATE,
    never a finding. Promotion requires reproduction/control,
    min-privilege gate, and framework mapping (ATT&CK + D3FEND, ATLAS
    where AI). Caldera "success" with no detection = defence-hole
    candidate; Caldera "failure" = inconclusive-debt, never clean.
    suppression_allowed=False everywhere.
 5. Agent lifecycle: deployment and removal receipted; post-operation
    agent inventory check is an exit gate — leftover agent = failed
    cycle, named.
 6. Adapter absent/unreachable => lane closes by name, core unaffected.
 7. Response-plugin autonomous actions: refused as mitred decisions;
    imported only as external, attributed actions.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

LANE_NAME = "caldera"
DAG_STAGE = "emulation/scan"  # the only stage this adapter may serve


# ---------------------------------------------------------------- errors
class AdapterError(Exception):
    """Base class; every refusal names itself so DAG receipts are legible."""


class LaneClosedError(AdapterError):
    """Adapter absent/unreachable: lane `caldera` closes, core unaffected."""


class ScopeReceiptMissingError(AdapterError):
    """Refused by name: no scope receipt, no operation creation."""


class ScopeViolationError(AdapterError):
    """Requested work falls outside the scope receipt."""


class AbilityNotAllowlistedError(AdapterError):
    pass


class DestructiveAbilityRefusedError(AdapterError):
    """Impact/destructive abilities are refused by default."""


class CleanupMissingError(AdapterError):
    """Cleanup abilities are mandatory in a profile."""


class AgentLeftoverError(AdapterError):
    """Exit gate failed: an agent survived post-operation inventory."""


class PromotionGateError(AdapterError):
    """A candidate failed a verification gate and stays a candidate."""


class GoldLineageError(AdapterError):
    """Gold was requested without a valid silver parent — refused by name.

    Raised when gold is requested from anything that is not a
    SilverEvidence record, or when the silver record's stored hash no
    longer matches its canonical payload (tampered silver blocks gold).
    """


# ---------------------------------------------------------------- helpers
def _sha256(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_SENSITIVE_KEY = re.compile(r"(cred|token|secret|password|passwd|api[_-]?key|auth|session)", re.I)
REDACTED = "[REDACTED]"


def redact_facts(facts: Any) -> Any:
    """Return a deep copy with credential/token facts redacted (for gold)."""
    if isinstance(facts, dict):
        return {
            k: (REDACTED if _SENSITIVE_KEY.search(str(k)) else redact_facts(v))
            for k, v in facts.items()
        }
    if isinstance(facts, list):
        return [redact_facts(v) for v in facts]
    return facts


# ---------------------------------------------------------------- domain
@dataclass(frozen=True)
class Ability:
    ability_id: str
    name: str
    technique_id: str  # ATT&CK technique, e.g. "T1059.001"
    tactic: str = ""
    destructive: bool = False  # Impact / destructive class
    is_cleanup: bool = False
    is_ai: bool = False  # AI-system technique -> ATLAS mapping required

    @property
    def impact_or_destructive(self) -> bool:
        return self.destructive or self.tactic.lower() == "impact"


@dataclass(frozen=True)
class ScopeReceipt:
    """DAG precondition: authorised scope for one engagement."""

    receipt_id: str
    authorised_targets: tuple[str, ...]
    agent_group: str
    profile: str
    ability_allowlist: tuple[str, ...]  # ability_ids, explicit per engagement
    destructive_ban: tuple[str, ...] = ()
    stage: str = DAG_STAGE

    def validate(self) -> None:
        if self.stage != DAG_STAGE:
            raise ScopeViolationError(
                f"scope receipt stage {self.stage!r} != adapter stage {DAG_STAGE!r}"
            )
        if not self.authorised_targets:
            raise ScopeViolationError("scope receipt names no authorised targets")
        if not self.ability_allowlist:
            raise ScopeViolationError("scope receipt has an empty ability allowlist")


@dataclass
class Agent:
    agent_id: str
    target: str
    group: str
    alive: bool = True


@dataclass
class AbilityResult:
    ability_id: str
    technique_id: str
    status: str  # "success" | "failure"
    detected: Optional[bool] = None  # SIEM/EDR correlation, if known
    facts: dict = field(default_factory=dict)
    is_ai: bool = False


@dataclass
class OperationReport:
    operation_id: str
    results: list[AbilityResult]
    facts: dict = field(default_factory=dict)


# ---------------------------------------------------------------- silver
# Medallion silver stage (Lane 6 fix for Lane 5 defect D4, 2026-12-30).
# Shape follows thedaf-medallion's medallion.py (canonicalise + validate
# + quality, failures quarantined with reasons, never dropped) and
# Lane 1's rebuilt run_cycles.py (gold only from silver, gold names its
# silver_parent_hash). Silver does substantive work: it is NOT a copy
# of bronze — keys are normalised, strings whitespace-canonicalised,
# the payload is validated against the per-kind contract, and a quality
# block is computed. A payload that fails validation is quarantined:
# no silver record, and therefore no gold, is produced for it.
TRANSFORM_VERSION = "caldera-medallion/v1"


def _canonicalise(node: Any) -> Any:
    """Canonical form: normalised keys, whitespace-collapsed strings."""
    if isinstance(node, dict):
        return {
            str(k).strip().lower().replace(" ", "_"): _canonicalise(v)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_canonicalise(v) for v in node]
    if isinstance(node, str):
        return re.sub(r"\s+", " ", node).strip()
    return node


@dataclass
class SilverEvidence:
    """Silver record: the ONLY admissible parent of a gold record."""

    silver_id: str
    kind: str  # "operation_report" | "ability_result"
    canonical_payload: dict
    silver_hash: str  # content hash of the canonical payload
    lineage: dict  # {"bronze_hash": ..., "transform": ..., "schema_version": 1}
    quality: dict  # {"completeness": float, "validity": 1.0}


def silver_from_bronze(kind: str, bronze_payload: dict,
                       bronze_hash: str) -> tuple[Optional[SilverEvidence], list[str]]:
    """Bronze -> silver: canonicalise + validate.

    Returns (silver, []) on success, (None, reasons) when the record is
    quarantined by the validation gate. Quarantine is named, never a
    silent drop, and a quarantined record can never reach gold.
    """
    if not isinstance(bronze_payload, dict):
        return None, ["payload_not_object"]
    canonical = _canonicalise(copy.deepcopy(bronze_payload))
    reasons: list[str] = []
    if not str(canonical.get("operation_id", "")).strip():
        reasons.append("missing_operation_id")
    if kind == "ability_result":
        if not str(canonical.get("ability_id", "")).strip():
            reasons.append("missing_ability_id")
        if not str(canonical.get("technique_id", "")).strip():
            reasons.append("missing_technique_id")
        if canonical.get("status") not in ("success", "failure"):
            reasons.append("bad_status")
        if canonical.get("detected") not in (True, False, None):
            reasons.append("bad_detected")
    elif kind == "operation_report":
        if not isinstance(canonical.get("facts", {}), dict):
            reasons.append("facts_not_object")
    else:
        reasons.append(f"unknown_kind:{kind}")
    if reasons:
        return None, reasons
    silver_hash = _sha256(canonical)
    expected = ["operation_id"] + (
        ["ability_id", "technique_id", "status", "detected", "facts"]
        if kind == "ability_result" else ["facts"])
    quality = {
        "completeness": round(
            sum(1 for f in expected if canonical.get(f) not in (None, ""))
            / len(expected), 3),
        "validity": 1.0,
    }
    silver_id = "slv-" + _sha256(
        {"bronze_hash": bronze_hash, "silver_hash": silver_hash})[:12]
    return SilverEvidence(
        silver_id=silver_id, kind=kind, canonical_payload=canonical,
        silver_hash=silver_hash,
        lineage={"bronze_hash": bronze_hash, "transform": TRANSFORM_VERSION,
                 "schema_version": 1},
        quality=quality), []


def gold_from_silver(silver: SilverEvidence) -> dict:
    """Silver -> gold: the ONLY gold constructor in this module.

    Gold is the credential-redacted form of the SILVER canonical
    payload. Anything that is not a SilverEvidence record is refused
    by name, and a silver record whose stored hash no longer matches
    its canonical payload (tampered silver) blocks gold.
    """
    if not isinstance(silver, SilverEvidence):
        raise GoldLineageError(
            "refused: gold requires a SilverEvidence parent — bronze or "
            "raw payloads cannot mint gold (bronze -> silver -> gold)"
        )
    if _sha256(silver.canonical_payload) != silver.silver_hash:
        raise GoldLineageError(
            f"refused: silver record {silver.silver_id} hash mismatch — "
            "tampered silver blocks gold"
        )
    return redact_facts(silver.canonical_payload)


@dataclass
class EvidenceRecord:
    """One evidence intake: bronze (raw), silver (canonical), gold (redacted).

    `gold` is built only by gold_from_silver() from this record's silver
    stage and names its parent via `silver_parent_hash`. A record whose
    bronze payload fails the silver validation gate is quarantined
    (silver/gold None, reasons named) — never promoted, never dropped.
    """

    record_id: str
    kind: str  # "operation_report" | "ability_result"
    sha256: str  # bronze content hash, hashed at the boundary
    bronze: dict
    silver: Optional[dict] = None  # canonical silver payload
    silver_parent_hash: Optional[str] = None  # hash of the silver parent
    gold: Optional[dict] = None  # redacted copy of silver; None if quarantined
    quarantined: bool = False
    quarantine_reasons: list = field(default_factory=list)
    suppression_allowed: bool = False


@dataclass
class Candidate:
    """A Caldera execution is a CANDIDATE, never a finding."""

    candidate_id: str
    technique_id: str
    ability_id: str
    classification: str  # "defence-hole-candidate" | "candidate" | "inconclusive-debt"
    status: str = "CANDIDATE"  # never auto-promoted to FINDING
    suppression_allowed: bool = False
    evidence_sha256: str = ""
    # verification-bridge gate state
    reproduced: bool = False
    control_passed: bool = False
    min_privilege_proven: bool = False
    framework_mapping: dict = field(default_factory=dict)  # attack/d3fend[/atlas]

    @property
    def is_clean(self) -> bool:
        # A failure is inconclusive-debt, never clean; a candidate is not clean.
        return False

    def missing_gates(self) -> list[str]:
        missing = []
        if not self.reproduced:
            missing.append("reproduction")
        if not self.control_passed:
            missing.append("control")
        if not self.min_privilege_proven:
            missing.append("min-privilege")
        if not self.framework_mapping.get("attack"):
            missing.append("framework:ATT&CK")
        if not self.framework_mapping.get("d3fend"):
            missing.append("framework:D3FEND")
        return missing

    def attempt_promotion(self) -> str:
        """Return 'FINDING' only if every gate passes; otherwise raise by name."""
        missing = self.missing_gates()
        if missing:
            raise PromotionGateError(
                f"candidate {self.candidate_id} not promotable; missing gates: "
                + ", ".join(missing)
            )
        self.status = "FINDING"
        return self.status


@dataclass
class Receipt:
    kind: str  # "agent-deploy" | "agent-remove" | "operation" | "exit-gate"
    subject: str
    sha256: str


@dataclass
class ExternalAction:
    """Response-plugin action imported as external, never mitred's decision."""

    action: str
    actor: str = "caldera:response-plugin"
    is_mitred_decision: bool = False
    suppression_allowed: bool = False


# ---------------------------------------------------------------- mock
class MockCalderaClient:
    """In-memory mock of a Caldera server. No sockets, no subprocesses."""

    def __init__(self, reachable: bool = True, linger_agent: bool = False):
        self.reachable = reachable
        self.linger_agent = linger_agent  # test hook: simulate a leftover agent
        self.agents: dict[str, Agent] = {}
        self.operations: dict[str, OperationReport] = {}
        # Scripted outcomes per ability_id: (status, detected, facts)
        self.script: dict[str, tuple[str, Optional[bool], dict]] = {}

    def ping(self) -> bool:
        return self.reachable

    def deploy_agent(self, target: str, group: str) -> Agent:
        agent = Agent(agent_id=f"mock-agent-{uuid.uuid4().hex[:8]}",
                      target=target, group=group)
        self.agents[agent.agent_id] = agent
        return agent

    def remove_agent(self, agent_id: str) -> bool:
        agent = self.agents.get(agent_id)
        if agent is None:
            return False
        if self.linger_agent:
            return False  # removal silently fails -> leftover for exit gate
        agent.alive = False
        del self.agents[agent_id]
        return True

    def list_agents(self) -> list[Agent]:
        return [a for a in self.agents.values() if a.alive]

    def create_operation(self, profile_abilities: list[Ability],
                         agent_group: str) -> OperationReport:
        op_id = f"mock-op-{uuid.uuid4().hex[:8]}"
        results = []
        for ab in profile_abilities:
            status, detected, facts = self.script.get(
                ab.ability_id, ("success", True, {}))
            results.append(AbilityResult(
                ability_id=ab.ability_id, technique_id=ab.technique_id,
                status=status, detected=detected, facts=copy.deepcopy(facts),
                is_ai=ab.is_ai))
        report = OperationReport(operation_id=op_id, results=results)
        self.operations[op_id] = report
        return report


# ---------------------------------------------------------------- adapter
class CalderaAdapter:
    """mitred-side adapter. Input from Caldera is evidence, never verdict."""

    def __init__(self, client: Optional[MockCalderaClient]):
        self.client = client
        self.receipts: list[Receipt] = []
        self.evidence: list[EvidenceRecord] = []
        self.silver: list[SilverEvidence] = []
        self.quarantine: list[dict] = []
        self.candidates: list[Candidate] = []
        self.external_actions: list[ExternalAction] = []
        self._deployed: list[Agent] = []

    # -- lane availability (design point 6)
    def _require_lane(self) -> MockCalderaClient:
        if self.client is None or not self.client.ping():
            raise LaneClosedError(
                f"lane '{LANE_NAME}' closed: adapter absent/unreachable; "
                "core unaffected"
            )
        return self.client

    @property
    def lane_status(self) -> str:
        try:
            self._require_lane()
            return "open"
        except LaneClosedError:
            return f"closed:{LANE_NAME}"

    # -- operation lifecycle (design points 1, 2, 5)
    def run_operation(self, scope_receipt: Optional[ScopeReceipt],
                      profile_abilities: list[Ability],
                      targets: list[str]) -> OperationReport:
        client = self._require_lane()

        # 1. Scope receipt precondition — refused by name.
        if scope_receipt is None:
            raise ScopeReceiptMissingError(
                "refused: no scope receipt — no operation creation "
                f"(lane '{LANE_NAME}', stage '{DAG_STAGE}')"
            )
        scope_receipt.validate()
        for t in targets:
            if t not in scope_receipt.authorised_targets:
                raise ScopeViolationError(f"target {t!r} not in scope receipt")

        # 2. Allowlist / destructive ban / cleanup mandate.
        allow = set(scope_receipt.ability_allowlist)
        ban = set(scope_receipt.destructive_ban)
        for ab in profile_abilities:
            if ab.ability_id in ban or ab.impact_or_destructive:
                raise DestructiveAbilityRefusedError(
                    f"refused: ability {ab.ability_id!r} is Impact/destructive "
                    "and refused by default"
                )
            if ab.ability_id not in allow:
                raise AbilityNotAllowlistedError(
                    f"refused: ability {ab.ability_id!r} not on the explicit "
                    "per-engagement allowlist"
                )
        if not any(ab.is_cleanup for ab in profile_abilities):
            raise CleanupMissingError(
                "refused: profile has no cleanup ability — cleanup is mandatory"
            )

        # 5a. Agent deployment, receipted.
        for t in targets:
            agent = client.deploy_agent(t, scope_receipt.agent_group)
            self._deployed.append(agent)
            self.receipts.append(Receipt(
                "agent-deploy", agent.agent_id,
                _sha256({"agent": agent.agent_id, "target": t,
                         "group": scope_receipt.agent_group})))

        report = client.create_operation(profile_abilities,
                                         scope_receipt.agent_group)
        self.receipts.append(Receipt("operation", report.operation_id,
                                     _sha256({"op": report.operation_id})))
        self.ingest_evidence(report)
        self.bridge_to_candidates(report)
        return report

    def close_operation(self) -> None:
        """Remove agents (receipted) and run the exit gate (design point 5)."""
        client = self._require_lane()
        for agent in self._deployed:
            if client.remove_agent(agent.agent_id):
                self.receipts.append(Receipt(
                    "agent-remove", agent.agent_id,
                    _sha256({"removed": agent.agent_id})))
        self.exit_gate()

    def exit_gate(self) -> bool:
        client = self._require_lane()
        leftover = client.list_agents()
        self.receipts.append(Receipt(
            "exit-gate", "agent-inventory",
            _sha256({"leftover": [a.agent_id for a in leftover]})))
        if leftover:
            names = ", ".join(a.agent_id for a in leftover)
            raise AgentLeftoverError(
                f"exit gate failed: leftover agent(s) after operation: {names} "
                "— cycle failed"
            )
        return True

    # -- evidence intake (design point 3)
    def ingest_evidence(self, report: OperationReport) -> list[EvidenceRecord]:
        records = []
        payloads: list[tuple[str, dict]] = [
            ("operation_report",
             {"operation_id": report.operation_id, "facts": report.facts}),
        ] + [
            ("ability_result",
             {"operation_id": report.operation_id, "ability_id": r.ability_id,
              "technique_id": r.technique_id, "status": r.status,
              "detected": r.detected, "facts": r.facts})
            for r in report.results
        ]
        for kind, payload in payloads:
            bronze_hash = _sha256(payload)
            # bronze -> silver (canonicalise + validation/quarantine gate)
            silver, reasons = silver_from_bronze(kind, payload, bronze_hash)
            if silver is None:
                # Quarantined at the silver gate: bronze is retained and
                # the refusal is named; no silver, therefore no gold.
                rec = EvidenceRecord(
                    record_id=f"ev-{uuid.uuid4().hex[:8]}", kind=kind,
                    sha256=bronze_hash, bronze=copy.deepcopy(payload),
                    silver=None, silver_parent_hash=None, gold=None,
                    quarantined=True, quarantine_reasons=reasons,
                    suppression_allowed=False)
                self.quarantine.append({
                    "record_id": rec.record_id, "kind": kind,
                    "bronze_hash": bronze_hash, "reasons": reasons,
                    "suppression_allowed": False})
                self.evidence.append(rec)
                records.append(rec)
                continue
            self.silver.append(silver)
            # silver -> gold (the only gold path; names its silver parent)
            rec = EvidenceRecord(
                record_id=f"ev-{uuid.uuid4().hex[:8]}", kind=kind,
                sha256=bronze_hash, bronze=copy.deepcopy(payload),
                silver=copy.deepcopy(silver.canonical_payload),
                silver_parent_hash=silver.silver_hash,
                gold=gold_from_silver(silver), suppression_allowed=False)
            self.evidence.append(rec)
            records.append(rec)
        return records

    # -- verification bridge (design point 4)
    def bridge_to_candidates(self, report: OperationReport) -> list[Candidate]:
        out = []
        for r in report.results:
            payload = {"operation_id": report.operation_id,
                       "ability_id": r.ability_id,
                       "technique_id": r.technique_id, "status": r.status,
                       "detected": r.detected, "facts": r.facts}
            if r.status == "failure":
                classification = "inconclusive-debt"  # never "clean"
            elif r.status == "success" and r.detected is False:
                classification = "defence-hole-candidate"
            else:
                classification = "candidate"
            mapping: dict[str, str] = {"attack": r.technique_id}
            if r.is_ai:
                mapping["atlas"] = r.technique_id  # ATLAS where AI; D3FEND still owed
            cand = Candidate(
                candidate_id=f"cand-{uuid.uuid4().hex[:8]}",
                technique_id=r.technique_id, ability_id=r.ability_id,
                classification=classification,
                evidence_sha256=_sha256(payload),
                framework_mapping=mapping,
                suppression_allowed=False)
            self.candidates.append(cand)
            out.append(cand)
        return out

    # -- response plugin (design point 7)
    def import_response_action(self, action: str) -> ExternalAction:
        """Autonomous Response-plugin actions are never mitred's decision."""
        ext = ExternalAction(action=action, actor="caldera:response-plugin",
                             is_mitred_decision=False,
                             suppression_allowed=False)
        self.external_actions.append(ext)
        return ext

    def execute_response_action_as_mitred(self, action: str) -> None:
        raise AdapterError(
            f"refused: Response-plugin action {action!r} may only be imported "
            "as an external attributed action, never executed as mitred's decision"
        )
