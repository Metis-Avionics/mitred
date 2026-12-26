"""mitred benefits from daf-medallion: gold context, consumed end-to-end.

Join (imports the proven prototypes, copies none):
  medallion-gold-wiring   bronze->silver->gold -> hybrid index + living.toml
  this module             gold hits -> Rig focus set + evidence-report annex

Contract, fail-closed:
- Gold is AP-labelled context input, never a mitred verdict. Promotion to
  a finding still requires the signed FindingPolicy gate downstream.
- Only `report_ready` gold (framework-mapped, quality-gated) may be cited
  in the evidence annex. Unmapped gold is named as excluded, never cited.
- Quarantined/held records are named with reasons, never silently dropped
  and never reach index, living history, or the annex citations.
- Tenant mismatch anywhere refuses the whole run by name.
- The annex is deterministic: same gold + same focus query -> byte-identical
  markdown and the same annex hash.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

FINISH = Path.home() / "workspace/metis/finish"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


wiring = _load("gold_wiring",
               FINISH / "medallion-gold-wiring-2026-12-25/src/gold_wiring.py")


class BenefitError(Exception):
    """Named, fail-closed refusal at the mitred/medallion join."""


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


# ---------------------------------------------------------- evidence annex
def evidence_annex(result: dict, hits: list[dict], tenant: str,
                   focus_query: str) -> dict:
    """Deterministic evidence-report annex section from gold context.

    Citations are report-ready gold only, each carrying bronze->silver->gold
    lineage and framework refs. Everything else is accounted for by name:
    excluded unmapped gold, held below the quality gate, quarantined.
    """
    if result["tenant"] != tenant:
        raise BenefitError(f"tenant_mismatch_annex:{result['tenant']}!={tenant}")
    gold_by_id = {g["gold_id"]: g for g in result["gold"]}
    citations, excluded = [], []
    for hit in hits:
        gold = gold_by_id.get(hit["gold_id"])
        if gold is None:
            raise BenefitError(f"hit_without_gold:{hit['gold_id']}")
        if gold["tenant"] != tenant:
            raise BenefitError(f"tenant_mismatch_gold:{gold['tenant']}!={tenant}")
        entry = {
            "gold_id": gold["gold_id"], "entity": gold["entity"],
            "kind": gold["kind"], "observed_at": gold["observed_at"],
            "framework_refs": gold["framework_refs"],
            "completeness": gold["features"]["completeness"],
            "lineage": gold["lineage"],
        }
        (citations if gold["report_ready"] else excluded).append(entry)
    citations.sort(key=lambda e: e["gold_id"])
    excluded.sort(key=lambda e: e["gold_id"])
    annex = {
        "section": "medallion-gold-context",
        "tenant": tenant, "focus_query": focus_query,
        "calibration": "AP-labelled context; not a verdict; "
                       "signed FindingPolicy gate arbitrates promotion",
        "gold_hash": result["gold_hash"],
        "accounting": {
            "bronze": result["bronze"], "silver": result["silver"],
            "gold": len(result["gold"]), "cited": len(citations),
            "excluded_unmapped": len(excluded),
            "held_quality_gate": len(result["held"]),
            "quarantined": len(result["quarantine"]),
        },
        "citations": citations,
        "excluded_unmapped": excluded,
        "held": result["held"], "quarantine": result["quarantine"],
    }
    annex["annex_hash"] = hashlib.sha256(_canonical(annex).encode()).hexdigest()
    return annex


def annex_markdown(annex: dict) -> str:
    """Report-ready markdown; annex altitude (framework names allowed here,
    never at board altitude). Deterministic byte-for-byte."""
    lines = [
        "## Annex: medallion gold context (daf-medallion)",
        "",
        f"- Tenant: `{annex['tenant']}` · focus: `{annex['focus_query']}`",
        f"- Calibration: {annex['calibration']}",
        f"- Gold hash: `{annex['gold_hash']}` · annex hash: `{annex['annex_hash']}`",
        f"- Accounting: bronze {annex['accounting']['bronze']}, "
        f"silver {annex['accounting']['silver']}, "
        f"gold {annex['accounting']['gold']}, "
        f"cited {annex['accounting']['cited']}, "
        f"excluded-unmapped {annex['accounting']['excluded_unmapped']}, "
        f"held {annex['accounting']['held_quality_gate']}, "
        f"quarantined {annex['accounting']['quarantined']}",
        "",
    ]
    for c in annex["citations"]:
        refs = ", ".join(f"{k}={v}" for k, v in sorted(c["framework_refs"].items()))
        lin = c["lineage"]
        lines += [
            f"- `{c['gold_id']}` {c['entity']} ({c['kind']}, {c['observed_at']}) "
            f"[{refs}] completeness {c['completeness']}",
            f"  lineage bronze `{lin['bronze_id']}` -> silver "
            f"`{lin['silver_id']}` -> gold `{c['gold_id']}`; "
            f"content `{lin['content_hash']}`",
        ]
    if annex["excluded_unmapped"]:
        lines += ["", "Excluded from citation (not framework-mapped): "
                  + ", ".join(f"`{e['gold_id']}`" for e in annex["excluded_unmapped"])]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------- Rig loop
def benefit_run(records: list[dict], tenant: str, base_living: str,
                store_path: Path, focus_query: str, focus_top: int = 3,
                upto_decision: str | None = None) -> dict:
    """One Rig-loop pass: medallion gold in, focus set + annex out.

    The agent's working set is the top gold hits for the focus query;
    the rest of gold stays externalised in the hybrid index / living
    history and is counted, not loaded. Replay proves the gold arrival
    is in decision history; re-running identical inputs is a no-op.
    """
    if focus_top < 1:
        raise BenefitError("focus_top_must_be_positive")
    result = wiring.run_pipeline(records, tenant, base_living, store_path)
    hits = wiring.query_gold(result["index"], focus_query, tenant,
                             top=max(focus_top, len(result["gold"])))
    annex = evidence_annex(result, hits, tenant, focus_query)
    replay = result["store"].replay(upto_decision=upto_decision)
    sync_logs = [log["id"] for log in replay["logs"]
                 if log["id"].startswith("sync-")]
    return {
        "tenant": tenant, "applied": result["applied"],
        "gold_hash": result["gold_hash"],
        "focus_working_set": [h["gold_id"] for h in hits[:focus_top]],
        "externalised_gold": max(0, len(result["gold"]) - focus_top),
        "hits": hits, "annex": annex,
        "annex_markdown": annex_markdown(annex),
        "living_sync_logs": sync_logs,
        "replay_head_hash": replay["head_hash"],
        "accounting": annex["accounting"],
    }
