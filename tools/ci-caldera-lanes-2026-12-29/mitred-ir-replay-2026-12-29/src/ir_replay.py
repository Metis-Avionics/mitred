"""mitred IR attack-chain replay: hypergraph + vector + quaternion frame.

Prototype, stdlib only, synthetic fixture scope. Local only.

Idea (Leo, 2026-12-29): an IR team and its exec team replay the entire
attack chain together from a graph and vector perspective. The same
hash-chained event log drives three synchronised views at any replay
instant:

  1. Hypergraph view  - which identities/hosts/services/processes are
     coupled by each event (a hyperedge), blast radius by reachability,
     exposure priced per hour from declared ERP process cost.
  2. Vector view      - each event carries an embedding; replay shows
     centroid drift and nearest prior events (similarity is a lead,
     never a verdict).
  3. Frame view       - each source presents its (graph, vector,
     relational) triad in its own oriented frame; a quaternion EKF-lite
     tracks frame orientation singularity-free (no Euler gimbal lock)
     and canonicalises observations into one frame before comparison.

Replay is deterministic: state at time t is a pure fold of events <= t.
Rewind = fold to an earlier t. Counterfactual branch = fold with an
intervention (contain a node at time t); downstream events causally
dependent on that node are marked prevented. Counterfactuals are
labelled as such and never merged back into the factual chain.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field

Vec = tuple[float, float, float]
Quat = tuple[float, float, float, float]  # w, x, y, z


# ---------------------------------------------------------------- quaternions
def q_norm(q: Quat) -> Quat:
    n = math.sqrt(sum(c * c for c in q)) or 1.0
    return tuple(c / n for c in q)  # type: ignore[return-value]


def q_canonical(q: Quat) -> Quat:
    """Resolve double cover q ~ -q deterministically (hemisphere)."""
    q = q_norm(q)
    for c in q:
        if abs(c) > 1e-12:
            return q if c > 0 else tuple(-x for x in q)  # type: ignore[return-value]
    return q


def q_mul(a: Quat, b: Quat) -> Quat:
    aw, ax, ay, az = a
    bw, bx, by, bz = b
    return (
        aw * bw - ax * bx - ay * by - az * bz,
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
    )


def q_conj(q: Quat) -> Quat:
    return (q[0], -q[1], -q[2], -q[3])


def q_rotate(q: Quat, v: Vec) -> Vec:
    r = q_mul(q_mul(q, (0.0, *v)), q_conj(q))
    return (r[1], r[2], r[3])


def q_axis_angle(axis: Vec, angle: float) -> Quat:
    n = math.sqrt(sum(c * c for c in axis)) or 1.0
    s = math.sin(angle / 2.0)
    return q_canonical((math.cos(angle / 2.0), *(c / n * s for c in axis)))


def q_angle_between(a: Quat, b: Quat) -> float:
    d = abs(sum(x * y for x, y in zip(q_norm(a), q_norm(b))))
    return 2.0 * math.acos(min(1.0, d))


class FrameEKF:
    """Error-state-lite orientation tracker for one source frame.

    Nominal unit quaternion + scalar error variance. Predict integrates
    a measured angular rate; update nudges toward an anchor observation
    (shared reference record) with gain from the variance. Quaternion
    state has no gimbal singularity at pitch 90 degrees, unlike Euler.
    """

    def __init__(self, q0: Quat = (1.0, 0.0, 0.0, 0.0), var: float = 0.04):
        self.q = q_canonical(q0)
        self.var = var
        self.updates = 0

    def predict(self, omega: Vec, dt: float, process_var: float = 1e-4) -> None:
        w = math.sqrt(sum(c * c for c in omega))
        if w > 1e-12 and dt > 0:
            dq = q_axis_angle(omega, w * dt)
            self.q = q_canonical(q_mul(dq, self.q))
        self.var += process_var * max(dt, 0.0)

    def update(self, observed: Quat, obs_var: float = 0.0025) -> float:
        """Fuse anchor observation; return innovation angle (rad)."""
        observed = q_canonical(observed)
        # shortest-arc error quaternion
        err = q_canonical(q_mul(observed, q_conj(self.q)))
        innovation = q_angle_between(self.q, observed)
        gain = self.var / (self.var + obs_var)
        # apply fractional rotation err**gain via axis-angle scaling
        angle = 2.0 * math.acos(min(1.0, abs(err[0])))
        if angle > 1e-12:
            s = math.sin(angle / 2.0)
            axis = (err[1] / s, err[2] / s, err[3] / s) if abs(s) > 1e-12 else (1.0, 0.0, 0.0)
            step = q_axis_angle(axis, angle * gain)
            self.q = q_canonical(q_mul(step, self.q))
        self.var = (1.0 - gain) * self.var
        self.updates += 1
        return innovation

    def canonicalise(self, v: Vec) -> Vec:
        """Rotate a source-frame triad observation into canonical frame."""
        return q_rotate(q_conj(self.q), v)


# ---------------------------------------------------------------- events
@dataclass(frozen=True)
class Event:
    event_id: str
    t: float                 # seconds from incident awareness (may be <0)
    source: str              # edr / idp / siem / ndr / erp / human
    kind: str                # annex-only technique label; board view omits
    nodes: tuple[str, ...]   # hyperedge: coupled identity/host/service/process
    embedding: Vec           # vector-view coordinates (fixture 3-d)
    parents: tuple[str, ...] = ()   # causal predecessor event ids
    process: str | None = None      # ERP process put at risk, if any
    eur_per_hour: float = 0.0       # declared process cost while exposed
    confidence: float = 1.0

    def digest(self, prev: str) -> str:
        body = json.dumps(
            [self.event_id, self.t, self.source, self.kind, list(self.nodes),
             list(self.embedding), list(self.parents), self.process,
             self.eur_per_hour, self.confidence, prev],
            sort_keys=True).encode()
        return hashlib.sha256(body).hexdigest()


class CustodyChain:
    """Append-only hash-chained intake; dedupe, tamper detection."""

    def __init__(self) -> None:
        self.events: list[Event] = []
        self.hashes: list[str] = []
        self._seen: set[tuple[str, str]] = set()

    def append(self, e: Event) -> bool:
        key = (e.source, e.event_id)
        if key in self._seen:
            return False
        self._seen.add(key)
        prev = self.hashes[-1] if self.hashes else "GENESIS"
        self.events.append(e)
        self.hashes.append(e.digest(prev))
        return True

    def verify(self) -> bool:
        prev = "GENESIS"
        for e, h in zip(self.events, self.hashes):
            if e.digest(prev) != h:
                return False
            prev = h
        return True

    def sorted_events(self) -> list[Event]:
        return sorted(self.events, key=lambda e: (e.t, e.event_id))


# ---------------------------------------------------------------- replay
@dataclass
class ReplayState:
    t: float
    applied: list[str] = field(default_factory=list)
    prevented: list[str] = field(default_factory=list)
    active_nodes: set[str] = field(default_factory=set)
    hyperedges: list[tuple[str, ...]] = field(default_factory=list)
    exposed_processes: dict[str, float] = field(default_factory=dict)
    centroid: Vec = (0.0, 0.0, 0.0)
    exposure_eur: float = 0.0     # integrated eur/hour over replay window
    counterfactual: bool = False

    @property
    def eur_per_hour(self) -> float:
        return sum(self.exposed_processes.values())

    def state_hash(self) -> str:
        body = json.dumps(
            [self.t, self.applied, self.prevented, sorted(self.active_nodes),
             sorted(self.exposed_processes.items()),
             [round(c, 9) for c in self.centroid],
             round(self.exposure_eur, 6), self.counterfactual],
            sort_keys=True).encode()
        return hashlib.sha256(body).hexdigest()


def blast_radius(state: ReplayState, seed: str) -> set[str]:
    """Reachability through hyperedges applied so far."""
    reached = {seed}
    changed = True
    while changed:
        changed = False
        for edge in state.hyperedges:
            if reached.intersection(edge) and not set(edge) <= reached:
                reached.update(edge)
                changed = True
    return reached


def replay(chain: CustodyChain, until: float,
           contain: tuple[str, float] | None = None) -> ReplayState:
    """Pure fold of events <= until. Optional counterfactual containment
    of (node, at_time): later events touching that node, or causally
    descended from a prevented event, are prevented, not applied."""
    st = ReplayState(t=until, counterfactual=contain is not None)
    events = [e for e in chain.sorted_events() if e.t <= until]
    prevented_ids: set[str] = set()
    last_t: float | None = None
    vec_sum = [0.0, 0.0, 0.0]
    for e in events:
        if last_t is not None and e.t > last_t:
            st.exposure_eur += st.eur_per_hour * (e.t - last_t) / 3600.0
        last_t = e.t
        blocked = False
        if contain is not None:
            node, at = contain
            if e.t >= at and node in e.nodes:
                blocked = True
            if any(p in prevented_ids for p in e.parents):
                blocked = True
        if blocked:
            prevented_ids.add(e.event_id)
            st.prevented.append(e.event_id)
            continue
        st.applied.append(e.event_id)
        st.active_nodes.update(e.nodes)
        st.hyperedges.append(e.nodes)
        if e.process:
            st.exposed_processes[e.process] = max(
                st.exposed_processes.get(e.process, 0.0), e.eur_per_hour)
        for i in range(3):
            vec_sum[i] += e.embedding[i] * e.confidence
    if last_t is not None and until > last_t:
        st.exposure_eur += st.eur_per_hour * (until - last_t) / 3600.0
    n = max(len(st.applied), 1)
    st.centroid = tuple(c / n for c in vec_sum)  # type: ignore[assignment]
    return st


def nearest_prior(chain: CustodyChain, target: Event, k: int = 3) -> list[tuple[str, float]]:
    """Vector view: cosine-nearest earlier events. Lead, never verdict."""
    def cos(a: Vec, b: Vec) -> float:
        da = math.sqrt(sum(c * c for c in a)) or 1.0
        db = math.sqrt(sum(c * c for c in b)) or 1.0
        return sum(x * y for x, y in zip(a, b)) / (da * db)
    scored = [(e.event_id, cos(target.embedding, e.embedding))
              for e in chain.sorted_events() if e.t < target.t]
    return sorted(scored, key=lambda x: -x[1])[:k]


def centroid_drift(chain: CustodyChain, t0: float, t1: float) -> float:
    a, b = replay(chain, t0).centroid, replay(chain, t1).centroid
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


# ---------------------------------------------------------------- board view
def board_view(chain: CustodyChain, until: float,
               contain: tuple[str, float] | None = None) -> str:
    """Exec-altitude replay frame: decision, money, clock. No technique
    names; those live in the annex (event kinds)."""
    factual = replay(chain, until)
    lines = [
        f"REPLAY t={until:.0f}s  events applied={len(factual.applied)}  "
        f"coupled assets={len(factual.active_nodes)}",
        f"Processes at risk: {sorted(factual.exposed_processes) or 'none'}  "
        f"exposure rate €{factual.eur_per_hour:,.0f}/hour",
        f"Integrated exposure to replay point: €{factual.exposure_eur:,.0f} "
        f"(UNCALIBRATED_SYNTHETIC interval required before board use)",
        f"State hash {factual.state_hash()[:16]}… chain verified={chain.verify()}",
    ]
    if contain is not None:
        cf = replay(chain, until, contain=contain)
        saved = factual.exposure_eur - cf.exposure_eur
        lines.append(
            f"COUNTERFACTUAL contain {contain[0]} at t={contain[1]:.0f}s: "
            f"{len(cf.prevented)} downstream events prevented, "
            f"modelled exposure avoided €{saved:,.0f} "
            f"(counterfactual, not a fact; calibration UNCALIBRATED_SYNTHETIC)")
    return "\n".join(lines)


# ---------------------------------------------------------------- fixture
def fixture_chain() -> CustodyChain:
    """Synthetic attack chain: phish -> identity -> host -> service ->
    ERP orders process -> exfil staging. Awareness at t=0 (EDR alert);
    chain starts before awareness, which is the replay point."""
    c = CustodyChain()
    rows = [
        Event("e1", -3600, "idp", "phishing-delivery",
              ("user:aoife", "mailbox"), (0.9, 0.1, 0.0)),
        Event("e2", -3300, "idp", "credential-use",
              ("user:aoife", "vpn", "host:ws-114"), (0.8, 0.3, 0.1),
              parents=("e1",)),
        Event("e3", -2400, "edr", "host-execution",
              ("host:ws-114", "svc:erp-api"), (0.4, 0.8, 0.2),
              parents=("e2",)),
        Event("e4", -1200, "siem", "service-abuse",
              ("svc:erp-api", "db:orders", "process:orders"), (0.2, 0.6, 0.7),
              parents=("e3",), process="orders", eur_per_hour=40_000),
        Event("e5", 0, "edr", "detection-alert",
              ("host:ws-114", "soc"), (0.3, 0.9, 0.3), parents=("e3",)),
        Event("e6", 900, "ndr", "exfil-staging",
              ("db:orders", "host:ws-114", "egress"), (0.1, 0.4, 0.95),
              parents=("e4",), process="orders", eur_per_hour=40_000),
        Event("e7", 1800, "human", "containment-decision",
              ("soc", "host:ws-114", "user:aoife"), (0.0, 0.2, 0.1),
              parents=("e5",)),
    ]
    for e in rows:
        assert c.append(e)
    return c


if __name__ == "__main__":
    chain = fixture_chain()
    for t in (-3600, -1200, 0, 1800):
        print(board_view(chain, t))
        print()
    print(board_view(chain, 1800, contain=("host:ws-114", -2400)))
    print()
    print("blast radius from user:aoife at t=1800:",
          sorted(blast_radius(replay(chain, 1800), "user:aoife")))
    print("centroid drift t=-3600 -> t=1800:",
          round(centroid_drift(chain, -3600, 1800), 4))
    print("nearest prior to e6:",
          [(i, round(s, 3)) for i, s in nearest_prior(chain, chain.events[5])])
