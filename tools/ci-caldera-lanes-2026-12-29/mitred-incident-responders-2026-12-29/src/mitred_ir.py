"""mitred for incident responders — prototype.

One tool, mitred.run_incident_cycle, forces an IR DAG:
declare -> {preserve || triage} -> scope_blast -> contain_decision (human gate)
-> eradicate_verify -> quantify -> notify_clock -> report (human gate) -> lessons

mitred is the decision/evidence layer above the SOC. It never isolates a host,
disables an account, or sends a regulator notification itself: containment and
notification are human-gated decisions recorded with signed receipts, executed
by the customer's own tooling. External severity is an input, never a verdict.
"""
from __future__ import annotations
import hashlib, hmac, json, statistics
from collections import deque
from dataclasses import dataclass, field

def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()

@dataclass
class Event:
    source: str; event_id: str; ts: float; kind: str; asset: str
    identity: str = ""; detail: str = ""; confidence: float = 0.8
    clock_offset_s: float = 0.0  # source clock minus true clock, if known

    @property
    def corrected_ts(self): return self.ts - self.clock_offset_s
    def canonical(self):
        return {"source": self.source, "event_id": self.event_id, "ts": self.ts,
                "corrected_ts": self.corrected_ts, "kind": self.kind,
                "asset": self.asset, "identity": self.identity,
                "detail": self.detail, "confidence": self.confidence}

class CustodyChain:
    """Hash-chained evidence intake: dedupe, late/out-of-order flags, tamper-evident."""
    def __init__(self): self.entries = []; self._seen = set(); self.duplicates = 0
    def ingest(self, ev: Event) -> dict | None:
        key = (ev.source, ev.event_id)
        if key in self._seen:
            self.duplicates += 1; return None
        self._seen.add(key)
        prev = self.entries[-1]["hash"] if self.entries else "GENESIS"
        late = bool(self.entries) and ev.corrected_ts < max(
            e["event"]["corrected_ts"] for e in self.entries)
        entry = {"event": ev.canonical(), "prev": prev, "late_arrival": late}
        entry["hash"] = _h(entry); self.entries.append(entry); return entry
    def verify(self) -> bool:
        prev = "GENESIS"
        for e in self.entries:
            if e["prev"] != prev: return False
            body = {k: e[k] for k in ("event", "prev", "late_arrival")}
            if _h(body) != e["hash"]: return False
            prev = e["hash"]
        return True
    def timeline(self):
        return sorted((e["event"] for e in self.entries), key=lambda x: x["corrected_ts"])

def blast_radius(edges: dict[str, list[str]], seeds: list[str],
                 process_cost_per_hour: dict[str, float]) -> dict:
    """Hypergraph-lite reachability: asset/identity/process nodes, declared edges.
    Declared vs observed strata are never silently merged by callers; this only
    traverses the graph it is handed and names the seeds it started from."""
    seen, q = set(seeds), deque(seeds)
    while q:
        n = q.popleft()
        for m in edges.get(n, []):
            if m not in seen: seen.add(m); q.append(m)
    processes = sorted(n for n in seen if n in process_cost_per_hour)
    return {"reachable": sorted(seen), "processes_at_risk": processes,
            "cost_per_hour_at_risk": sum(process_cost_per_hour[p] for p in processes)}

def quantify(downtime_h: tuple[float, float, float], cost_per_hour: float,
             response_cost: float, records: tuple[int, int, int],
             per_record: tuple[float, float]) -> dict:
    """Interval-first quantification. Every quantity carries calibration state;
    synthetic inputs stay UNCALIBRATED_SYNTHETIC, never upgraded by arithmetic."""
    lo_h, mid_h, hi_h = downtime_h
    down = (lo_h * cost_per_hour, mid_h * cost_per_hour, hi_h * cost_per_hour)
    rec_lo, rec_mid, rec_hi = records
    exposure = (rec_lo * per_record[0], rec_mid * statistics.mean(per_record),
                rec_hi * per_record[1])
    total = tuple(d + response_cost + e for d, e in zip(down, exposure))
    return {"downtime_cost_eur": down, "exposure_cost_eur": exposure,
            "response_cost_eur": response_cost, "total_eur": total,
            "calibration": "UNCALIBRATED_SYNTHETIC",
            "note": "interval, not point; per-quantity provenance required in production"}

def nis2_clocks(aware_ts: float) -> dict:
    """NIS2 Art. 23 clocks from awareness (general information, not legal advice;
    national transposition and sector thresholds govern)."""
    return {"early_warning_by": aware_ts + 24 * 3600,
            "incident_notification_by": aware_ts + 72 * 3600,
            "final_report": "one month after incident notification (calendar month)",
            "basis": "awareness of significant incident, not root-cause completion"}

STAGES = ["declare", "preserve", "triage", "scope_blast", "contain_decision",
          "eradicate_verify", "quantify", "notify_clock", "report", "lessons"]
PREDS = {"declare": [], "preserve": ["declare"], "triage": ["declare"],
         "scope_blast": ["preserve", "triage"],
         "contain_decision": ["scope_blast"],
         "eradicate_verify": ["contain_decision"],
         "quantify": ["scope_blast"], "notify_clock": ["triage"],
         "report": ["eradicate_verify", "quantify", "notify_clock"],
         "lessons": ["report"]}
HUMAN_GATES = {"contain_decision", "report"}

class Refusal(Exception): pass

@dataclass
class IncidentCycle:
    incident_id: str; tenant: str; authority: str  # who authorised response scope
    _key: bytes = field(default=b"prototype-ephemeral", repr=False)
    receipts: dict = field(default_factory=dict)
    approvals: dict = field(default_factory=dict)
    custody: CustodyChain = field(default_factory=CustodyChain)

    def _sign(self, body): return hmac.new(self._key, _h(body).encode(), hashlib.sha256).hexdigest()

    def run_stage(self, stage: str, evidence: dict, approval: str | None = None) -> dict:
        if stage not in STAGES: raise Refusal(f"unknown_stage:{stage}")
        missing = [p for p in PREDS[stage] if p not in self.receipts]
        if missing: raise Refusal(f"missing_predecessors:{stage}:{','.join(missing)}")
        if stage == "declare" and not self.authority:
            raise Refusal("no_response_authority_declared")
        if stage in HUMAN_GATES:
            token = self.approvals.get(stage)
            if approval is None or token is None or not hmac.compare_digest(approval, token):
                raise Refusal(f"human_gate_not_approved:{stage}")
            del self.approvals[stage]  # single-use
        body = {"incident": self.incident_id, "tenant": self.tenant, "stage": stage,
                "pred_hashes": [self.receipts[p]["hash"] for p in PREDS[stage]],
                "evidence_hash": _h(evidence)}
        receipt = {**body, "hash": _h(body)}; receipt["sig"] = self._sign(body)
        self.receipts[stage] = receipt; return receipt

    def issue_approval(self, stage: str) -> str:
        if stage not in HUMAN_GATES: raise Refusal(f"not_a_human_gate:{stage}")
        missing = [p for p in PREDS[stage] if p not in self.receipts]
        if missing: raise Refusal(f"approval_cannot_waive:{stage}:{','.join(missing)}")
        token = _h({"gate": stage, "incident": self.incident_id,
                    "preds": [self.receipts[p]["hash"] for p in PREDS[stage]]})[:32]
        self.approvals[stage] = token; return token

    def verify_chain(self) -> bool:
        for stage, r in self.receipts.items():
            body = {k: r[k] for k in ("incident", "tenant", "stage", "pred_hashes", "evidence_hash")}
            if _h(body) != r["hash"] or self._sign(body) != r["sig"]: return False
            if r["pred_hashes"] != [self.receipts[p]["hash"] for p in PREDS[stage]
                                     if p in self.receipts]: return False
        return self.custody.verify()

def board_report(incident_id: str, blast: dict, quant: dict, clocks: dict,
                 contained: bool) -> str:
    """Board altitude first: decision, cost, clock. Technique names annex-only."""
    lo, mid, hi = quant["total_eur"]
    return (f"Incident {incident_id}: {'contained by approved decision' if contained else 'containment decision pending'}. "
            f"Processes at risk: {', '.join(blast['processes_at_risk']) or 'none identified'} "
            f"(€{blast['cost_per_hour_at_risk']:,.0f}/hour at risk). "
            f"Estimated total impact €{lo:,.0f}–€{hi:,.0f} (mid €{mid:,.0f}, "
            f"{quant['calibration']}). Regulatory clocks run from awareness: "
            f"early warning and notification deadlines are tracked in the annex; "
            f"notification itself is a human decision, never automated.")
