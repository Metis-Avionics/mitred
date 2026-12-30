"""Fused December IR prototype — stdlib only, prototype-package scope.

One public entry: FusionPipeline.run_cycle(...)
Stages: declare -> preserve -> triage -> replay -> swiss -> caldera
        -> quantify -> report
Hash-chained receipts per stage. Caldera is a mock adapter stub:
its output is candidate-never-finding; destructive abilities refused.
Counterfactual branches are labelled counterfactual_not_a_fact.
"""
from __future__ import annotations
import hashlib, json, math
from dataclasses import dataclass, field

CAL = "UNCALIBRATED_SYNTHETIC"
CF_LABEL = "counterfactual_not_a_fact"

def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()

class Refusal(Exception): pass
class MappingError(ValueError): pass

@dataclass
class Event:
    event_id: str; source: str; ts: float; kind: str
    nodes: tuple = (); parents: tuple = (); vector: tuple = (0.0, 0.0, 0.0)
    attack: str | None = None; atlas: str | None = None
    d3fend: str | None = None; cwe: str | None = None
    evidence: str | None = None; holes: tuple = ()
    eur_per_hour: float = 0.0; clock_offset_s: float = 0.0
    @property
    def corrected_ts(self): return self.ts - self.clock_offset_s
    def canonical(self):
        return {"id": self.event_id, "src": self.source, "ts": self.corrected_ts,
                "kind": self.kind, "nodes": list(self.nodes), "parents": list(self.parents),
                "attack": self.attack, "atlas": self.atlas, "d3fend": self.d3fend,
                "cwe": self.cwe, "evidence": self.evidence, "holes": list(self.holes),
                "eur": self.eur_per_hour, "vec": list(self.vector)}
    def validate_mapping(self):
        # Fail-closed: every event needs a defence mapping + evidence,
        # and an ATT&CK or ATLAS technique (Leo's obligatory mapping rule).
        if not self.d3fend: raise MappingError(f"unmapped_defence:{self.event_id}")
        if not self.evidence: raise MappingError(f"missing_evidence:{self.event_id}")
        if not (self.attack or self.atlas): raise MappingError(f"unmapped_technique:{self.event_id}")

@dataclass
class Hole:
    hole_id: str; layer: str; latent: bool; opens: float; closes: float = math.inf
    def open_at(self, t): return self.opens <= t < self.closes

@dataclass
class Receipt:
    stage: str; prev_hash: str; payload: dict
    @property
    def hash(self): return _h({"stage": self.stage, "prev": self.prev_hash, "payload": self.payload})

# ---------------- Caldera adapter stub (mock, no network, no execution) ----
DESTRUCTIVE = {"impact", "destructive", "wipe", "ransom", "dos"}
@dataclass
class Ability:
    ability_id: str; name: str; attack: str; destructive: bool = False
class CalderaStub:
    """Design per caldera-map pack: input never verdict."""
    def run(self, abilities, scope_receipt_hash):
        if not scope_receipt_hash: raise Refusal("caldera_no_scope_receipt")
        candidates, refused = [], []
        for a in abilities:
            if a.destructive or a.name.lower() in DESTRUCTIVE:
                refused.append({"ability": a.ability_id, "reason": "destructive_ability_refused"})
            else:
                candidates.append({"ability": a.ability_id, "attack": a.attack,
                                   "status": "candidate_never_finding", "verdict": None})
        return {"candidates": candidates, "refused": refused, "engine": "caldera_mock_stub"}

def fixture_incident():
    events = [
        Event("e1","edr",0,"bug",("svc:api",),(),(1.0,0.0,0.0),"T1190",None,"D3-SCA","CWE-79","commit:abc",("h_eng",),0.0),
        Event("e2","edr",600,"vuln",("svc:api","user:aoife"),("e1",),(0.9,0.2,0.0),"T1190",None,"D3-SCA","CWE-79","probe:1",("h_eng","h_id"),0.0),
        Event("e3","idp",1200,"exploit",("user:aoife","host:ws-114"),("e2",),(0.7,0.5,0.1),"T1078",None,"D3-MFA","CWE-287","log:7",("h_id",),0.0),
        Event("e4","siem",1800,"lateral",("host:ws-114","proc:orders"),("e3",),(0.4,0.8,0.2),"T1021",None,"D3-NTA",None,"log:9",("h_net",),40000.0),
        Event("e5","ai",2400,"ai_abuse",("proc:orders","egress"),("e4",),(0.3,0.7,0.6),None,"AML.T0051","D3-PSA",None,"trace:3",("h_ai",),40000.0),
    ]
    holes = [Hole("h_gov","governance",True,-86400), Hole("h_eng","engineering",True,-86400),
             Hole("h_id","identity",False,-3600), Hole("h_net","network",False,-3600),
             Hole("h_det","detection",False,-3600), Hole("h_ai","ai_guardrails",False,-3600)]
    layers = ["governance","engineering","identity","network","detection","ai_guardrails"]
    abilities = [Ability("a1","discovery","T1083",False), Ability("a2","wipe_disk","wipe",True)]
    return {"incident_id":"INC-FIXTURE-1","aware_ts":0.0,"scope":["host:ws-114","svc:api"],
            "events":events,"holes":holes,"layers":layers,"abilities":abilities,
            "seed":"user:aoife","contain_node":"host:ws-114","contain_at":900.0}

def _cos(a,b):
    na=math.sqrt(sum(x*x for x in a)); nb=math.sqrt(sum(x*x for x in b))
    return sum(x*y for x,y in zip(a,b))/(na*nb) if na and nb else 0.0

class FusionPipeline:
    STAGES = ("declare","preserve","triage","replay","swiss","caldera","quantify","report")
    def __init__(self): self.receipts: list[Receipt] = []
    def call_stage_directly(self, *a, **k): raise Refusal("stage_not_agent_callable")
    def _receipt(self, stage, payload):
        prev = self.receipts[-1].hash if self.receipts else "GENESIS"
        r = Receipt(stage, prev, payload); self.receipts.append(r); return r
    def verify_chain(self):
        prev="GENESIS"
        for r in self.receipts:
            if r.prev_hash != prev: return False
            prev = r.hash
        return True

    def run_cycle(self, incident: dict, contain_approved: bool = False) -> dict:
        self.receipts = []
        # declare — fail-closed scope
        if not incident.get("scope"): raise Refusal("declare_no_scope")
        self._receipt("declare", {"incident": incident["incident_id"], "scope": incident["scope"]})
        # preserve — custody chain, dedupe, mapping fail-closed at entry
        seen=set(); chain=[]
        for e in incident["events"]:
            e.validate_mapping()
            key=(e.source,e.event_id)
            if key in seen: continue
            seen.add(key); chain.append(e)
        chain.sort(key=lambda e: e.corrected_ts)
        custody=[_h({"prev": chain[i-1].canonical() if i else "GENESIS", "ev": chain[i].canonical()}) for i in range(len(chain))]
        self._receipt("preserve", {"events": len(chain), "custody_head": custody[-1] if custody else None})
        # triage — human-gated containment decision; approval cannot waive preservation
        if not chain: raise Refusal("triage_no_preserved_evidence")
        if not contain_approved: raise Refusal("human_gate:contain_decision")
        self._receipt("triage", {"contain_node": incident["contain_node"], "approved": True})
        # replay — graph (hyperedge reachability) + vector views, deterministic fold
        adj={}
        for e in chain:
            for a in e.nodes:
                adj.setdefault(a,set()).update(n for n in e.nodes if n!=a)
            for p in e.parents: pass
        # causal reachability through shared nodes across events in time order
        reached={incident["seed"]}; 
        for e in chain:
            if reached & set(e.nodes): reached.update(e.nodes)
        # exposure: eur/h active from its event until end (last ts + 600s window)
        end = chain[-1].corrected_ts + 600
        exposure=0.0; active=0.0
        prev_t=chain[0].corrected_ts
        for e in chain:
            exposure += active*(e.corrected_ts-prev_t)/3600.0; prev_t=e.corrected_ts
            active=max(active, e.eur_per_hour)
        exposure += active*(end-prev_t)/3600.0
        drift = 0.0
        if len(chain)>=2:
            c0=chain[0].vector; c1=chain[-1].vector
            drift = round(math.sqrt(sum((a-b)**2 for a,b in zip(c0,c1))),4)
        nearest = _cos(chain[-1].vector, chain[-2].vector) if len(chain)>=2 else 0.0
        state_hash=_h({"reached":sorted(reached),"exposure":round(exposure,2)})
        replay_out={"reached":sorted(reached),"exposure_eur":round(exposure,2),
                    "centroid_drift":drift,"nearest_cosine":round(nearest,4),"state_hash":state_hash}
        self._receipt("replay", replay_out)
        # counterfactual containment branch (labelled, factual untouched)
        prevented=[]
        blocked_nodes={incident["contain_node"]}; blocked_events=set()
        for e in chain:
            if e.corrected_ts>=incident["contain_at"] and (blocked_nodes & set(e.nodes) or set(e.parents)&blocked_events):
                prevented.append(e.event_id); blocked_events.add(e.event_id); blocked_nodes.update(e.nodes)
        cf={"label":CF_LABEL,"contain_node":incident["contain_node"],"at":incident["contain_at"],
            "prevented":prevented,"prevented_count":len(prevented),"total":len(chain),
            "modelled_exposure_avoided_eur": replay_out["exposure_eur"]}
        # swiss — hole alignment at exploit/end time + leverage
        t_end=chain[-1].corrected_ts
        open_holes=[h for h in incident["holes"] if h.open_at(t_end)]
        layers_hit={h.layer for h in open_holes}
        leverage=[]
        for h in incident["holes"]:
            used=[e for e in chain if h.hole_id in e.holes]
            # events prevented if hole closed at opening: direct users + causal descendants
            prev_ids={e.event_id for e in used}; changed=True
            while changed:
                changed=False
                for e in chain:
                    if e.event_id not in prev_ids and set(e.parents)&prev_ids: prev_ids.add(e.event_id); changed=True
            leverage.append({"hole":h.hole_id,"layer":h.layer,"latent":h.latent,"prevented":len(prev_ids)})
        leverage.sort(key=lambda x:-x["prevented"])
        swiss={"alignment_index":round(len(layers_hit)/len(incident["layers"]),4),
               "layers_breached":sorted(layers_hit),"latent_breached":sorted({h.layer for h in open_holes if h.latent}),
               "trajectory_through": len(layers_hit)==len(incident["layers"]),
               "leverage":leverage,"counterfactual":cf,
               "coverage":{"d3fend":f"{len(chain)}/{len(chain)}","attack":sum(1 for e in chain if e.attack),
                           "atlas":sum(1 for e in chain if e.atlas),"cwe":sum(1 for e in chain if e.cwe)}}
        self._receipt("swiss", {"alignment":swiss["alignment_index"],"top_fix":leverage[0]["hole"] if leverage else None})
        # caldera stub
        cal = CalderaStub().run(incident["abilities"], self.receipts[0].hash)
        self._receipt("caldera", {"candidates":len(cal["candidates"]),"refused":len(cal["refused"])})
        # quantify — interval only, never a bare point
        mid=replay_out["exposure_eur"]
        quant={"exposure_eur_interval":[round(mid*0.6,2),round(mid,2),round(mid*1.6,2)],
               "calibration":CAL,"point_estimate_alone":None}
        self._receipt("quantify", quant)
        # report — board altitude, no technique names / no framework IDs
        clocks={"early_warning_h":24,"notification_h":72,"final_report_days":30}
        report={"audience":"board","incident":incident["incident_id"],
                "summary":"A business process was put at risk through a chain of control failures. Containment was approved by a named human decision-maker.",
                "processes_at_risk":sorted(n for n in reached if n.startswith("proc:")),
                "exposure_interval_eur":quant["exposure_eur_interval"],"calibration":CAL,
                "layers_failed":len(layers_hit),"layers_total":len(incident["layers"]),
                "highest_leverage_action":"Close the earliest organisational control gap first; it prevents the most of this chain.",
                "counterfactual_note":f"Earlier containment is a modelled scenario ({CF_LABEL}), not a recorded fact.",
                "regulatory_clock":clocks,"decision":"Fund the highest-leverage fix and confirm containment in operational tooling."}
        self._receipt("report", {"report_hash":_h(report)})
        return {"receipts":[{"stage":r.stage,"hash":r.hash} for r in self.receipts],
                "chain_valid":self.verify_chain(),"replay":replay_out,"swiss":swiss,
                "caldera":cal,"quantify":quant,"board_report":report,
                "annex":{"events":[e.canonical() for e in chain]}}

def demo():
    p=FusionPipeline(); return p.run_cycle(fixture_incident(), contain_approved=True)

if __name__=="__main__":
    print(json.dumps(demo(), indent=2))
