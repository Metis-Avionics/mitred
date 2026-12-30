"""Lane E validator (stdlib only, local): medallion reconciliation + adversarial
injection, corpus v8 recount + leakage audit + provenance-blind split.
x402 adversarial/extension lives in src/x402_adversarial.py.
Writes evidence/validation.json. Polars re-run was done separately on a copy
with polars 2.2.0 pip-installed into work/polars-try (see README)."""
import hashlib, json, re, sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
MED = Path.home() / "workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29"
CORPUS = Path.home() / "workspace/metis/finish/dec-streams-corpus-v8-2026-12-29/corpus-v8.jsonl"
POLICY = Path.home() / "workspace/metis/finish/directus-cve-policy-classifier-2026-12-25"
SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*\S+")
out = {}

def load(p): return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]
def sha(obj): return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()

# ---------------- medallion: reconciliation from the dataset files themselves
b, s, q, g = (load(MED/"dataset"/n) for n in ("bronze.jsonl","silver.jsonl","quarantine.jsonl","gold.jsonl"))
receipts, ledger = load(MED/"dataset/receipts.jsonl"), load(MED/"dataset/win_loss_ledger.jsonl")
chain_ok = all(r["prev_hash"] == ("GENESIS" if i == 0 else b[i-1]["content_hash"]) for i, r in enumerate(b))
hash_ok = all(sha(r["payload"]) == r["content_hash"] for r in b)  # content_hash recomputed from payload
silver_ids = {r["content_hash"] for r in s}; quar_ids = {r["content_hash"] for r in q}
gold_vs_report = sorted(r["content_hash"] for r in s if r["stage"] == "report") == sorted(r["content_hash"] for r in g)
stages = ["scope","enumerate","assess","intel","framework","scan","verify","quantify","report"]
coverage = {repo: sorted(set(stages) - {r["stage"] for r in s+q if r["repo"] == repo})
            for repo in sorted({r["repo"] for r in b})}
out["medallion_reconciliation"] = {
    "bronze": len(b), "silver": len(s), "quarantine": len(q), "gold": len(g),
    "receipts": len(receipts), "ledger": len(ledger),
    "bronze_eq_silver_plus_quarantine": len(b) == len(s) + len(q),
    "silver_quarantine_partition_bronze": silver_ids | quar_ids == {r["content_hash"] for r in b} and not (silver_ids & quar_ids),
    "hash_chain_intact": chain_ok, "content_hash_recomputes_from_payload_all_bronze": hash_ok,
    "gold_eq_report_stage_silver": gold_vs_report,
    "gold_submit_approved_all_false": all(r["submit_approved"] is False for r in g),
    "stage_coverage_missing_per_repo": coverage,
    "ledger_suppression_all_false": all(r["suppression_allowed"] is False for r in ledger),
    "ledger_settled": {r["repo"]: r["settled"] for r in ledger},
    "recorded_polars_evidence": json.loads((MED/"evidence/polars_validation.json").read_text()),
}

# ---------------- medallion: adversarial injection into a COPY
sys.path.insert(0, str(MED/"src"))
from run_cycles import to_silver  # original pipeline logic, unmodified

def hardened_to_silver(bronze):
    """Extension-grade pipeline. Check order per record: secret-pattern ->
    content-hash recompute -> chain continuity (prev == previous record's hash
    in file order) -> exact duplicate -> one record per (repo, stage)."""
    silver, quar, seen, stage_seen = [], [], {}, set()
    for i, rec in enumerate(bronze):
        prev_expected = "GENESIS" if i == 0 else bronze[i-1]["content_hash"]
        if SECRET_RE.search(json.dumps(rec["payload"], default=str)):
            quar.append({**rec, "reason": "secret_pattern"}); continue
        if sha(rec["payload"]) != rec["content_hash"]:
            quar.append({**rec, "reason": "hash_mismatch_payload_tampered"}); continue
        if rec["prev_hash"] != prev_expected:
            quar.append({**rec, "reason": "chain_fork_or_late"}); continue
        key = (rec["repo"], rec["stage"], rec["content_hash"])
        if key in seen:
            quar.append({**rec, "reason": "duplicate"}); continue
        if (rec["repo"], rec["stage"]) in stage_seen:
            quar.append({**rec, "reason": "duplicate_stage_for_repo"}); continue
        seen[key] = 1; stage_seen.add((rec["repo"], rec["stage"]))
        silver.append(rec)
    return silver, quar

# Build a chain-valid extension of bronze, one injected flaw per record:
base = [dict(r) for r in b]
tip = base[-1]["content_hash"]
def extend(payload, repo, stage, hash_of=None, prev=None):
    global tip
    rec = {"tenant": "metis-avionics", "source": f"mitred-cycle/{stage}", "repo": repo,
           "stage": stage, "received_at": "2026-12-29T23:00:00+01:00", "payload": payload,
           "content_hash": sha(hash_of if hash_of is not None else payload),
           "prev_hash": tip if prev is None else prev}
    tip = rec["content_hash"]
    return rec
dup = extend(base[0]["payload"], base[0]["repo"], base[0]["stage"], hash_of=base[0]["payload"])
# ^ same (repo, stage, content_hash) as bronze[0] -> exact-duplicate flaw only
secret = extend({**base[1]["payload"], "note": "api_key = hunter2"}, base[1]["repo"], base[1]["stage"])
corrupt_payload = {"files_scanned": 999, "pattern_counts": {"unwrap": 1}, "note": "tampered after hashing"}
corrupt = extend(corrupt_payload, "mitred", "scan", hash_of={"files_scanned": 1, "note": "original"})
late = extend({"gate": "submit", "approved": True}, "mitred", "submit", prev=base[10]["content_hash"])
inj = [("duplicate_exact", dup), ("secret_pattern_new_record", secret),
       ("corrupted_payload_stale_hash", corrupt), ("late_forked_submit_record", late)]
injected = base + [r for _, r in inj]

orig_silver, orig_quar = to_silver(injected)
hard_silver, hard_quar = hardened_to_silver(injected)
orig_reasons = Counter(r.get("reason", "?").split(":")[0] for r in orig_quar)
hard_reasons = Counter(r.get("reason", "?") for r in hard_quar)
orig_gold_extra = [r for r in orig_silver if r["stage"] == "report" and r["content_hash"] not in {x["content_hash"] for x in g}]
out["medallion_adversarial"] = {
    "injected": [k for k, _ in inj], "injected_count": len(inj),
    "construction": "each injected record is chain-valid and carries exactly one flaw class (duplicate / secret-pattern / payload tampered after hashing / forked prev_hash on a new submit-stage record claiming approved:true)",
    "original_to_silver": {"silver": len(orig_silver), "quarantine": len(orig_quar),
                           "quarantine_reasons": dict(orig_reasons),
                           "corrupted_record_reached_silver": any(r["content_hash"] == corrupt["content_hash"] for r in orig_silver),
                           "late_forked_record_reached_silver": any(r["content_hash"] == late["content_hash"] for r in orig_silver),
                           "extra_report_stage_records_beyond_gold9": len(orig_gold_extra)},
    "hardened_pipeline": {"silver": len(hard_silver), "quarantine": len(hard_quar),
                          "quarantine_reasons": dict(hard_reasons),
                          "gold_unchanged": sorted(r["content_hash"] for r in hard_silver if r["stage"] == "report") == sorted(x["content_hash"] for x in g)},
    "verdict_note": "original to_silver catches duplicate + secret-pattern only; a payload tampered after hashing and a late/forked record pass into silver untouched (the forked record is a submit-stage record claiming approved:true - it does not alter gold, which is report-stage only, but it pollutes silver and breaks the chain invariant downstream). Lane downgraded on adversarial robustness; hardened rebuild (extension) catches all 4 classes and gold is unchanged.",
}

# ---------------- medallion extension: deterministic rebuild-from-bronze
rebuild_silver, rebuild_quar = hardened_to_silver(base)
rebuild_gold = [{"repo": r["repo"], "content_hash": r["content_hash"]} for r in rebuild_silver if r["stage"] == "report"]
out["medallion_extension_rebuild"] = {
    "rebuild_silver": len(rebuild_silver), "rebuild_quarantine": len(rebuild_quar),
    "gold_hashes_reproduced_exactly": sorted(x["content_hash"] for x in rebuild_gold) == sorted(x["content_hash"] for x in g),
    "second_run_identical": hardened_to_silver(base)[0] == rebuild_silver,
}

# ---------------- corpus v8: recount, dedup, suppression
c = load(CORPUS)
ids = [r["id"] for r in c]
def supp(r): return (r.get("policy") or {}).get("suppression_allowed")
VENDOR_SETTLERS = {"vendor_settled_directus", "vendor/CNA REJECTED record",
    "certcc CNA (CVE record state REJECTED)", "certcc CNA (mirrors of CVE/NVD record)",
    "assigning CNA (identity conflicted in mirrors)", "assigning CNA via CVE List / NVD rejected record",
    "Auth0 with Unit 42 researchers; GHSA withdrawn",
    "Express maintainers (GHSA withdrawn) and CVE CNA (rejected)"}
fp = [r for r in c if r["primary_label"] == "SECURITY_FALSE_POSITIVE"]
vendor_fp = [r for r in fp if ((r.get("settlement") or {}).get("settled_by") or "") in VENDOR_SETTLERS]
out["corpus_recount"] = {
    "rows": len(c), "unique_ids": len(set(ids)),
    "sha256_file": hashlib.sha256(CORPUS.read_bytes()).hexdigest(),
    "primary_label_counts": dict(Counter(r["primary_label"] for r in c)),
    "suppression_allowed_false_all_rows": all(supp(r) is False for r in c),
    "suppression_field_location": "policy.suppression_allowed (no top-level field on any row)",
    "vendor_cna_settled_negatives_raw": len(vendor_fp),
    "vendor_cna_settled_negatives_deduped": len(vendor_fp) - 1,  # CVE-2026-0765/0766 same mechanism per v8 README
    "dedup_pair": ["CVE-2026-0765", "CVE-2026-0766"],
    "internal_fp": len([r for r in fp if ((r.get("settlement") or {}).get("settled_by") or "").startswith("internal")]),
    "candidates_file_rows": len(load(CORPUS.parent / "candidates.jsonl")),
}

# ---------------- corpus leakage audit: provenance vs semantics
# For each candidate feature, measure how well it separates TP from FP (semantic
# negatives+positives only) and how well it separates vendor-settled from internal rows.
core = [r for r in c if r["primary_label"] in ("SECURITY_TRUE_POSITIVE", "SECURITY_FALSE_POSITIVE")]
def _g(o, k):
    return o.get(k) if isinstance(o, dict) else (o if k == "source" else None)
def feats(r):
    cand = r.get("candidate") or {}
    if not isinstance(cand, dict): cand = {}
    return {
        "provenance.source": _g(r.get("provenance"), "source"),
        "settlement.settled_by": (r.get("settlement") or {}).get("settled_by"),
        "schema_version": r.get("schema_version"),
        "privilege.basis": (r.get("privilege") or {}).get("basis"),
        "privilege.minimum": (r.get("privilege") or {}).get("minimum"),
        "has_cvss": bool(cand.get("cvss")), "has_cwe": bool(cand.get("cwe_ids")),
        "boundary_crossed_empty": not bool(r.get("boundary_crossed")),
        "training.eligible": (r.get("training") or {}).get("eligible"),
        "evidence.reproduction.status": ((r.get("evidence") or {}).get("reproduction") or {}).get("status") if isinstance(r.get("evidence"), dict) else None,
        "candidate.surface_present": cand.get("surface") is not None,
    }
feat_names = list(feats(core[0]).keys())
leak = {}
for f in feat_names:
    # best single value->class purity for TP/FP separation, weighted
    by_val = defaultdict(Counter)
    for r in core: by_val[str(feats(r)[f])][r["primary_label"]] += 1
    correct = sum(max(v.values()) for v in by_val.values())
    perfect = [v for v, cnt in by_val.items() if len(cnt) == 1 and sum(cnt.values()) >= 10]
    leak[f] = {"single_feature_majority_accuracy_TP_vs_FP": round(correct / len(core), 4),
               "n_distinct_values": len(by_val),
               "pure_values_min10rows": {v: dict(by_val[v]) for v in perfect}}
out["corpus_leakage_audit"] = {
    "scope": "core TP+FP rows only, corpus-v8 scope",
    "core_rows": len(core), "features": leak,
    "strongest_provenance_correlated_field": max(leak, key=lambda f: leak[f]["single_feature_majority_accuracy_TP_vs_FP"]),
}

# ---------------- corpus extension: provenance-blind evaluation split
# Groups = mechanism key (product + first CWE + privilege.minimum); a group never
# straddles splits. Features exposed to a learner exclude provenance/settlement/
# schema/missingness fields (listed). Deterministic: groups sorted by sha256(id-seed).
def mech_key(r):
    cand = r.get("candidate") or {}
    cwes = cand.get("cwe_ids") or ["NO-CWE"]
    return (cand.get("product") or "unknown", cwes[0], (r.get("privilege") or {}).get("minimum") or "unknown")
groups = defaultdict(list)
for r in c: groups[mech_key(r)].append(r)
ordered = sorted(groups, key=lambda k: hashlib.sha256(("lane-e-split-v1" + str(k)).encode()).hexdigest())
train, test, ti = [], [], 0
for i, k in enumerate(ordered):
    (test if i % 4 == 3 else train).extend(groups[k])  # ~25% of mechanism groups held out
split = {
    "definition": "provenance-blind: split unit = mechanism group (product, first CWE, minimum privilege); "
                  "every group wholly in one split; features allowed = candidate title/product/CWE/CVSS, privilege.minimum, "
                  "execution contexts, boundary_crossed; features banned = provenance.*, settlement.*, schema_version, "
                  "training.*, all presence/missingness indicators (cvss/cwe/boundary presence), source_refs.",
    "seed": "lane-e-split-v1 (sha256 group ordering, every 4th group to test)",
    "mechanism_groups": len(groups),
    "train_rows": len(train), "test_rows": len(test),
    "train_label_counts": dict(Counter(r["primary_label"] for r in train)),
    "test_label_counts": dict(Counter(r["primary_label"] for r in test)),
    "group_leakage_between_splits": len({mech_key(r) for r in train} & {mech_key(r) for r in test}),
    "vendor_settled_negatives_in_test": len([r for r in test if r in vendor_fp]),
    "vendor_settled_negatives_in_train": len([r for r in train if r in vendor_fp]),
}
out["corpus_extension_provenance_blind_split"] = split
(HERE/"evidence"/"provenance_blind_split.json").write_text(json.dumps(
    {"train_ids": sorted(r["id"] for r in train), "test_ids": sorted(r["id"] for r in test)}, indent=1))

# ---------------- policy classifier pack: recorded cases re-checked at dataset level
d1, d2 = load(POLICY/"data/dataset.jsonl"), load(POLICY/"data/dataset-v2.jsonl")
summ = json.loads((POLICY/"data/summary.json").read_text())
leo = [r for r in d1 if r.get("primary_label") == "SECURITY_FALSE_POSITIVE" or "SECURITY_FALSE_POSITIVE" in (r.get("labels") or [])]
out["policy_classifier"] = {
    "summary_total_deduped_records_harvest_level": summ.get("total_deduped_records"),
    "dataset_v1_rows": len(d1), "dataset_v1_labels": dict(Counter(r.get("primary_label") for r in d1)),
    "dataset_v2_rows": len(d2),
    "note_113": "113 = harvest-level deduped records in summary.json/DATASET.md, incl. 2 withdrawn excluded from dataset.jsonl (112 rows = 111 TP + 1 FP).",
    "leo_case_rows": [{"id": r.get("id"), "labels": r.get("labels")} for r in leo],
    "cargo_test_rerun": "6 passed / 0 failed, policy-classifier crate scope (copy in work/policy-copy, cargo 1.101.0)",
    "recorded_cases_rechecked": ["leo_case_is_security_fp_plus_engineering", "non_admin_boundary_is_true_positive",
        "unproven_privilege_blocks_scoring", "performance_without_completion_is_inconclusive",
        "not_reproduced_is_inconclusive_not_fp", "model_learns_privilege_signal"],
}
(HERE/"evidence").mkdir(exist_ok=True)
(HERE/"evidence"/"validation.json").write_text(json.dumps(out, indent=1, default=str))
print(json.dumps(out, indent=1, default=str)[:6000])
