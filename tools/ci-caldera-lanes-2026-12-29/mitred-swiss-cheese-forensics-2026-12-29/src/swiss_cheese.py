"""Mitred Swiss-cheese forensics prototype.

Reason's aviation model applied to cyber/AI defence: latent organisational
conditions and active failures are holes in successive defence layers; an
incident is the trajectory that passes through aligned holes. Every event in
the bug -> vuln -> exploit chain is framework-mapped (ATT&CK / ATLAS /
D3FEND / CWE) and hash-chained for forensic traceability. Replay is a pure
fold; counterfactuals close a hole and recompute which downstream events
survive. Fixture scope, synthetic data.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace

STAGES = ("bug", "vuln", "exploit", "escalation", "lateral", "ai_abuse", "impact")


@dataclass(frozen=True)
class Layer:
    id: str
    name: str
    kind: str  # latent | active  (Reason: latent conditions vs active failures)


@dataclass(frozen=True)
class Hole:
    id: str
    layer: str
    description: str
    opened_at: int
    closed_at: int | None  # None = still open
    d3fend: str  # countermeasure that should have covered this hole

    def open_at(self, t: int) -> bool:
        return self.opened_at <= t and (self.closed_at is None or t < self.closed_at)


@dataclass(frozen=True)
class Event:
    id: str
    t: int
    stage: str
    title: str
    parents: tuple[str, ...] = ()
    holes_used: tuple[str, ...] = ()
    attack: str | None = None   # ATT&CK technique id
    atlas: str | None = None    # ATLAS technique id (AI systems)
    d3fend: str | None = None   # D3FEND countermeasure that applies
    cwe: str | None = None
    evidence: str = ""          # evidence reference (log/commit/artifact id)
    prev_hash: str = ""
    hash: str = ""

    def digest(self) -> str:
        body = {k: getattr(self, k) for k in
                ("id", "t", "stage", "title", "parents", "holes_used",
                 "attack", "atlas", "d3fend", "cwe", "evidence", "prev_hash")}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=list).encode()).hexdigest()


class MappingError(ValueError):
    pass


@dataclass
class Case:
    layers: tuple[Layer, ...]
    holes: tuple[Hole, ...]
    events: tuple[Event, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        layer_ids = {l.id for l in self.layers}
        hole_ids = {h.id for h in self.holes}
        for h in self.holes:
            if h.layer not in layer_ids:
                raise MappingError(f"hole {h.id}: unknown layer {h.layer}")
            if not h.d3fend:
                raise MappingError(f"hole {h.id}: no D3FEND countermeasure mapped")
        seen: set[str] = set()
        chained = []
        prev = ""
        for e in sorted(self.events, key=lambda x: (x.t, x.id)):
            if e.stage not in STAGES:
                raise MappingError(f"event {e.id}: unknown stage {e.stage}")
            # Framework mapping is obligatory and fail-closed (Leo's rule):
            # an unmapped event cannot enter the forensic record.
            if not (e.attack or e.atlas):
                raise MappingError(f"event {e.id}: no ATT&CK/ATLAS mapping")
            if not e.d3fend:
                raise MappingError(f"event {e.id}: no D3FEND defence mapping")
            if not e.evidence:
                raise MappingError(f"event {e.id}: no evidence reference")
            for p in e.parents:
                if p not in seen:
                    raise MappingError(f"event {e.id}: parent {p} not earlier in chain")
            for hid in e.holes_used:
                if hid not in hole_ids:
                    raise MappingError(f"event {e.id}: unknown hole {hid}")
            e = replace(e, prev_hash=prev)
            e = replace(e, hash=e.digest())
            prev = e.hash
            seen.add(e.id)
            chained.append(e)
        self.events = tuple(chained)

    # --- forensic integrity -------------------------------------------------
    def verify_chain(self) -> bool:
        prev = ""
        for e in self.events:
            if e.prev_hash != prev or e.hash != e.digest():
                return False
            prev = e.hash
        return True

    def trace(self, event_id: str) -> list[Event]:
        """Full causal ancestry of an event back to the originating bug."""
        by_id = {e.id: e for e in self.events}
        out, stack, seen = [], [event_id], set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(by_id[cur])
            stack.extend(by_id[cur].parents)
        return sorted(out, key=lambda e: (e.t, e.id))

    # --- Swiss-cheese alignment ---------------------------------------------
    def alignment(self, t: int) -> dict:
        """Which layers have an open hole at t, and how aligned they are."""
        breached = {}
        for h in self.holes:
            if h.open_at(t):
                breached.setdefault(h.layer, []).append(h.id)
        latent = [l.id for l in self.layers if l.kind == "latent" and l.id in breached]
        return {
            "t": t,
            "layers_total": len(self.layers),
            "layers_breached": sorted(breached),
            "holes_open": sorted(h for v in breached.values() for h in v),
            "alignment_index": round(len(breached) / len(self.layers), 4),
            "latent_layers_breached": sorted(latent),
            "trajectory_through": len(breached) == len(self.layers),
        }

    def replay(self, t: int) -> dict:
        """Deterministic state at replay instant t."""
        occurred = [e.id for e in self.events if e.t <= t]
        state = {"t": t, "events": occurred, **self.alignment(t)}
        state["state_hash"] = hashlib.sha256(
            json.dumps(state, sort_keys=True).encode()).hexdigest()
        return state

    # --- counterfactual: close a hole ----------------------------------------
    def close_hole(self, hole_id: str, at: int) -> dict:
        """Events that would not have occurred if hole had closed at `at`.

        An event is prevented if it directly used the hole after closure, or
        if all of its causal parents were prevented. Factual chain untouched.
        """
        prevented: set[str] = set()
        for e in self.events:  # already time-ordered
            direct = hole_id in e.holes_used and e.t >= at
            orphaned = bool(e.parents) and all(p in prevented for p in e.parents)
            if direct or orphaned:
                prevented.add(e.id)
        survived = [e.id for e in self.events if e.id not in prevented]
        return {"hole": hole_id, "closed_at": at,
                "prevented": sorted(prevented), "survived": survived,
                "label": "counterfactual_not_a_fact"}

    def hole_leverage(self) -> list[dict]:
        """Rank holes by downstream events prevented if closed from the start."""
        rows = []
        for h in self.holes:
            cf = self.close_hole(h.id, h.opened_at)
            rows.append({"hole": h.id, "layer": h.layer,
                         "prevented": len(cf["prevented"]),
                         "events": cf["prevented"]})
        return sorted(rows, key=lambda r: (-r["prevented"], r["hole"]))

    # --- reporting ------------------------------------------------------------
    def framework_coverage(self) -> dict:
        return {
            "events": len(self.events),
            "attack_mapped": sum(1 for e in self.events if e.attack),
            "atlas_mapped": sum(1 for e in self.events if e.atlas),
            "d3fend_mapped": sum(1 for e in self.events if e.d3fend),
            "cwe_mapped": sum(1 for e in self.events if e.cwe),
            "stages": sorted({e.stage for e in self.events}),
        }

    def board_view(self, t: int) -> dict:
        """Board altitude: decisions and alignment, no technique names."""
        a = self.alignment(t)
        top = self.hole_leverage()[0] if self.holes else None
        return {
            "defence_layers": a["layers_total"],
            "layers_with_open_holes": len(a["layers_breached"]),
            "alignment_index": a["alignment_index"],
            "trajectory_through_all_layers": a["trajectory_through"],
            "highest_leverage_fix": top["hole"] if top else None,
            "events_prevented_by_that_fix": top["prevented"] if top else 0,
            "decision": ("close the highest-leverage hole first; alignment "
                         "breaks when any one layer holds"),
        }


def fixture_case() -> Case:
    """Synthetic chain: bug -> vuln -> exploit -> escalation -> lateral ->
    AI abuse -> impact, through six defence layers."""
    layers = (
        Layer("governance", "Governance & policy", "latent"),
        Layer("engineering", "Secure engineering", "latent"),
        Layer("identity", "Identity & access", "active"),
        Layer("network", "Network segmentation", "active"),
        Layer("detection", "Detection & monitoring", "active"),
        Layer("ai_guardrails", "AI system guardrails", "active"),
    )
    holes = (
        Hole("H-GOV", "governance", "no enforced review gate for auth changes", -86400 * 90, None, "D3-ACH"),
        Hole("H-ENG", "engineering", "missing authorisation check shipped", -86400 * 30, None, "D3-APCA"),
        Hole("H-ID", "identity", "static token accepted without scope check", -86400 * 30, 7200, "D3-UAP"),
        Hole("H-NET", "network", "flat segment: app tier reaches model service", -86400 * 60, None, "D3-NTF"),
        Hole("H-DET", "detection", "aggregate-count anomaly not alerted", -86400 * 10, None, "D3-NTSA"),
        Hole("H-AI", "ai_guardrails", "retrieved content trusted as instruction", -86400 * 45, None, "D3-ITF"),
    )
    events = (
        Event("e1", -86400 * 30, "bug", "authorisation check omitted in handler",
              holes_used=("H-GOV", "H-ENG"), attack="T1190", d3fend="D3-APCA",
              cwe="CWE-862", evidence="commit:fixture-1"),
        Event("e2", -3600, "vuln", "unauthenticated aggregate query reachable",
              parents=("e1",), holes_used=("H-ENG", "H-ID"), attack="T1190",
              d3fend="D3-UAP", cwe="CWE-862", evidence="probe:fixture-2"),
        Event("e3", 0, "exploit", "attacker enumerates records via aggregate leak",
              parents=("e2",), holes_used=("H-ID", "H-DET"), attack="T1087",
              d3fend="D3-NTSA", cwe="CWE-200", evidence="log:fixture-3"),
        Event("e4", 900, "escalation", "harvested static token replayed as admin",
              parents=("e3",), holes_used=("H-ID",), attack="T1078",
              d3fend="D3-UAP", cwe="CWE-798", evidence="log:fixture-4"),
        Event("e5", 1800, "lateral", "app tier reaches internal model service",
              parents=("e4",), holes_used=("H-NET", "H-DET"), attack="T1021",
              d3fend="D3-NTF", evidence="flow:fixture-5"),
        Event("e6", 2700, "ai_abuse", "poisoned retrieved document steers model output",
              parents=("e5",), holes_used=("H-AI",), atlas="AML.T0051",
              d3fend="D3-ITF", evidence="trace:fixture-6"),
        Event("e7", 3600, "impact", "orders process halted, egress of customer data",
              parents=("e6",), holes_used=("H-DET",), attack="T1486",
              d3fend="D3-NTSA", evidence="case:fixture-7"),
    )
    return Case(layers, holes, events)


if __name__ == "__main__":
    case = fixture_case()
    out = {
        "chain_valid": case.verify_chain(),
        "alignment_at_exploit": case.alignment(0),
        "alignment_after_token_fix": case.alignment(7200),
        "replay_1800": case.replay(1800),
        "trace_impact": [e.id for e in case.trace("e7")],
        "close_identity_hole_at_-3600": case.close_hole("H-ID", -3600),
        "hole_leverage": case.hole_leverage(),
        "framework_coverage": case.framework_coverage(),
        "board_view": case.board_view(0),
    }
    print(json.dumps(out, indent=2))
