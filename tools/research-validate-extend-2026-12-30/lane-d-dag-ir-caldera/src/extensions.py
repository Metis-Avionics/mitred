"""Lane D extensions — one per passing sub-lane, stdlib only.

1. DAG:      ReiterationLedger — receipt-chain verification ACROSS cycle
             reiteration (the prototype validates the terminal receipt
             before cycle N+1, but keeps no cross-cycle chain a third
             party can audit; this adds one: hash-linked ledger entries
             per completed cycle, contiguity + head checks).
2. Replay:   intake-order invariance certificate — the same events
             appended in any arrival order must fold to the identical
             replay state hash, or the difference is reported.
3. Swiss:    next_best_trajectory — rerouting adversary. After the top
             hole is closed, do NOT claim prevention: recompute which
             events survive and whether a root-to-impact trajectory
             still exists through surviving causal paths, plus the
             next leverage ranking restricted to survivors.
4. Caldera:  diff_allowlist — diff a scope receipt's ability allowlist
             against a changed upstream ability list. New upstream
             abilities are default-deny: the diff never extends the
             allowlist, it only reports drift.
5. Fusion:   verify_exported_chain — standalone verifier for an exported
             fusion receipt list (stage, prev_hash, payload, hash), so a
             grafted receipt from another incident is detectable outside
             the pipeline object.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

FIN = os.path.expanduser("~/workspace/metis/finish")
sys.path.insert(0, os.path.join(FIN, "mitred-ir-replay-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "mitred-swiss-cheese-forensics-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "dec-streams-ir-fusion-2026-12-29", "src"))

import ir_replay as ir  # noqa: E402
import swiss_cheese as sc  # noqa: E402
from fusion import _h as _fusion_h  # noqa: E402


def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


# ---------------------------------------------------------- 1. DAG ledger
class ReiterationLedger:
    """Hash-linked record of terminal receipts across cycle reiteration."""

    def __init__(self, ctx):
        self.ctx = tuple(ctx)
        self.entries: list[dict] = []  # {cycle, terminal_hash, link}

    def observe(self, gateway) -> dict:
        term = gateway.terminal[self.ctx]
        prev_link = self.entries[-1]["link"] if self.entries else "GENESIS"
        entry = {"cycle": term.cycle, "terminal_hash": term.hash}
        entry["link"] = _h({"prev": prev_link, **entry})
        self.entries.append(entry)
        return entry

    def verify(self, gateway) -> dict:
        """Recompute the chain; check contiguity and that the head is the
        gateway's current terminal receipt for this context."""
        prev_link = "GENESIS"
        for i, e in enumerate(self.entries):
            if e["cycle"] != i + 1:
                return {"valid": False, "reason": f"cycle_gap_at_index:{i}"}
            if _h({"prev": prev_link, "cycle": e["cycle"],
                   "terminal_hash": e["terminal_hash"]}) != e["link"]:
                return {"valid": False, "reason": f"link_mismatch:cycle_{e['cycle']}"}
            prev_link = e["link"]
        term = gateway.terminal.get(self.ctx)
        if term is None or not self.entries or \
                term.hash != self.entries[-1]["terminal_hash"] or \
                term.cycle != self.entries[-1]["cycle"]:
            return {"valid": False, "reason": "head_mismatch:gateway_terminal"}
        return {"valid": True, "cycles": len(self.entries), "head_link": prev_link}


# ------------------------------------------------- 2. Replay invariance
def intake_order_invariance(events, until, orders) -> dict:
    """Fold the same events appended in each given arrival order; all
    state hashes must agree and every chain must verify."""
    hashes, verified = [], []
    for order in orders:
        chain = ir.CustodyChain()
        for idx in order:
            chain.append(events[idx])
        verified.append(chain.verify())
        hashes.append(ir.replay(chain, until).state_hash())
    return {"orders_tested": len(orders), "all_chains_verify": all(verified),
            "all_state_hashes_equal": len(set(hashes)) == 1,
            "state_hash": hashes[0] if hashes else None}


# --------------------------------------------- 3. Swiss rerouting adversary
def next_best_trajectory(case: sc.Case, hole_id: str, at: int) -> dict:
    """Close `hole_id` at `at`; then ask what the adversary still has.

    Survivors are the factual events NOT prevented by the closure
    (original close_hole semantics: an event falls only if it directly
    used the hole after closure, or ALL its parents fell — so a
    redundant parent is an alternate route). A trajectory is any
    root-to-impact path lying entirely in survivors. Returns the
    longest surviving trajectory (next-best for the adversary), the
    next leverage ranking computed on survivors only, and an explicit
    `prevention_claim_allowed` flag that is True only when no
    trajectory and no impact event survives.
    """
    cf = case.close_hole(hole_id, at)
    survivors = [e for e in case.events if e.id not in set(cf["prevented"])]
    surv_ids = {e.id for e in survivors}
    by_id = {e.id: e for e in survivors}

    # All root->impact paths within survivors (DFS over parents).
    paths: list[list[str]] = []

    def walk(eid, trail):
        e = by_id[eid]
        live_parents = [p for p in e.parents if p in surv_ids]
        if not live_parents:
            if e.stage == "impact" or any(by_id[t].stage == "impact" for t in trail):
                paths.append(list(reversed(trail)))
            return
        for p in live_parents:
            walk(p, trail + [p])

    for e in survivors:
        if e.stage == "impact":
            walk(e.id, [e.id])
    best = max(paths, key=len) if paths else []

    # Next leverage: prevented-among-survivors if each remaining hole
    # were closed at its own opening, survivor-graph semantics.
    rows = []
    for h in case.holes:
        if h.id == hole_id:
            continue
        prevented: set[str] = set()
        for e in survivors:
            direct = h.id in e.holes_used and e.t >= h.opened_at
            live_parents = [p for p in e.parents if p in surv_ids]
            orphaned = bool(live_parents) and all(p in prevented for p in live_parents)
            if direct or orphaned:
                prevented.add(e.id)
        rows.append({"hole": h.id, "layer": h.layer,
                     "prevented_among_survivors": len(prevented),
                     "events": sorted(prevented)})
    rows.sort(key=lambda r: (-r["prevented_among_survivors"], r["hole"]))

    impact_survives = any(e.stage == "impact" for e in survivors)
    return {
        "closed_hole": hole_id, "closed_at": at,
        "label": "counterfactual_not_a_fact",
        "prevented": cf["prevented"], "survived": [e.id for e in survivors],
        "impact_survives": impact_survives,
        "trajectory_still_exists": bool(best),
        "next_best_trajectory": best,
        "next_leverage": rows,
        "prevention_claim_allowed": not impact_survives and not best,
    }


# ------------------------------------------------- 4. Caldera allowlist diff
def diff_allowlist(scope_receipt, upstream_abilities) -> dict:
    """Diff receipt allowlist vs a changed upstream ability list.

    upstream_abilities: iterable of Ability-like objects (ability_id,
    impact_or_destructive). Policy: additions upstream are NEVER
    auto-allowlisted (default-deny); removals upstream make allowlist
    entries stale and are reported, not silently kept.
    """
    allow = set(scope_receipt.ability_allowlist)
    upstream = {a.ability_id: a for a in upstream_abilities}
    new_upstream = sorted(set(upstream) - allow)
    return {
        "unchanged_allowlisted": sorted(allow & set(upstream)),
        "new_upstream_not_allowlisted": new_upstream,
        "new_upstream_destructive_not_allowlisted": sorted(
            a for a in new_upstream if upstream[a].impact_or_destructive),
        "stale_allowlisted_missing_upstream": sorted(allow - set(upstream)),
        "allowlist_extended": False,  # default-deny: diffing never grants
        "effective_allowlist_after_diff": sorted(allow & set(upstream)),
        "suppression_allowed": False,
    }


# ------------------------------------------------ 5. Fusion exported chain
def verify_exported_chain(receipt_dicts) -> dict:
    """Verify an exported fusion receipt chain without the pipeline:
    linkage (prev_hash) and recomputed hash per receipt."""
    prev = "GENESIS"
    for r in receipt_dicts:
        if r["prev_hash"] != prev:
            return {"valid": False, "reason": f"linkage_break:{r['stage']}"}
        expect = _fusion_h({"stage": r["stage"], "prev": r["prev_hash"],
                            "payload": r["payload"]})
        if expect != r["hash"]:
            return {"valid": False, "reason": f"hash_mismatch:{r['stage']}"}
        prev = r["hash"]
    return {"valid": True, "receipts": len(receipt_dicts), "head": prev}
