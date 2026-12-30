"""Evaluation corpus generator for the medallion quarantine gate.

Written from THREAT_MODEL.md classes, NOT from the validator's rule
internals. Mutation operators are split disjointly: each class has
train-only operators and test-only operators, so held-out numbers measure
generalisation across operators within a class, not memorisation of the
four Lane E injections (which are regenerated here only as training
instances, marked operator='lane_e_original').

Every case is a full bronze stream + receipts signed with a known eval
key (HMAC, prototype signer as in run_cycles.py), plus an expectation:
  attack: {"must_quarantine": [content_hash, ...]} or {"stream_flagged": true}
  benign: {"must_quarantine": []}  (whole stream must pass clean)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
STAGES = ["scope", "enumerate", "assess", "intel", "framework",
          "scan", "verify", "quantify", "report"]
TENANT = "metis-avionics"
KEY = b"eval-cycle-key-2026-12-30"  # eval-only, not a real credential


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def payload_for(repo: str, stage: str, rng: random.Random) -> dict:
    base = {
        "scope": {"path": f"/srv/{repo}", "head": "a" * 40, "history": {"commits": rng.randint(3, 200)}},
        "enumerate": {"file_count": rng.randint(10, 900), "total_bytes": rng.randint(1000, 999999),
                      "inventory_hash": "b" * 64},
        "assess": {"history_commits": rng.randint(3, 200), "cargo_manifests": rng.randint(0, 30)},
        "intel": {"ci_runs_recorded": rng.randint(0, 30), "ci_source": "ci-evidence"},
        "framework": {"frameworks": ["attack", "atlas", "d3fend"], "mapping": "stage outputs tagged"},
        "scan": {"files_scanned": rng.randint(1, 500), "pattern_counts": {"unwrap": rng.randint(0, 9)}},
        "verify": {"inventory_hash_match": True, "findings_validated": 0},
        "quantify": {"calibration": "UNCALIBRATED", "pattern_leads": rng.randint(0, 99)},
        "report": {"report_ready": True, "summary": f"{repo}: cycle summary"},
    }
    return dict(base[stage])


class Stream:
    """B2-adapted (lane 1, 2026-12-30): every cycle() call mints a fresh
    deterministic cycle_id; records and receipts carry it, mirroring the
    patched producer. A second cycle for the same repo is therefore a
    valid replay under a NEW cycle_id (benign), while duplicates inside
    one cycle keep the original cycle_id and stay quarantinable."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.bronze: list[dict] = []
        self.receipts: list[dict] = []
        self.clock = 1798600000.0
        self.cycle_counter = 0
        self.current_cycle_id: str | None = None

    def emit(self, repo: str, stage: str, payload: dict, sign: bool = True) -> dict:
        prev = self.bronze[-1]["content_hash"] if self.bronze else "GENESIS"
        self.clock += 60.0
        from datetime import datetime, timezone
        ts = datetime.fromtimestamp(self.clock, tz=timezone.utc).isoformat()
        rec = {"tenant": TENANT, "source": f"mitred-cycle/{stage}", "repo": repo,
               "stage": stage, "received_at": ts, "payload": payload,
               "cycle_id": self.current_cycle_id,
               "content_hash": sha(payload), "prev_hash": prev}
        self.bronze.append(rec)
        if sign:
            body = {"tenant": TENANT, "agent": "mitred.run_cycle", "target": repo,
                    "stage": stage, "predecessors": [], "evidence_hash": rec["content_hash"],
                    "cycle_id": self.current_cycle_id,
                    "issued_at": self.clock}
            sig = hmac.new(KEY, sha(body).encode(), hashlib.sha256).hexdigest()
            self.receipts.append({**body, "hash": sha(body), "signature": sig})
        return rec

    def cycle(self, repo: str):
        self.cycle_counter += 1
        self.current_cycle_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"eval-cycle|{repo}|{self.cycle_counter}|{self.rng.random()}"))
        for st in STAGES:
            self.emit(repo, st, payload_for(repo, st, self.rng))


def base_stream(seed: int) -> Stream:
    rng = random.Random(seed)
    s = Stream(rng)
    s.cycle("repo-alpha")
    s.cycle("repo-beta")
    return s


def repair_chain(s: Stream, from_idx: int = 0):
    """After a benign payload mutation, re-link prev_hash from from_idx on.
    content_hash covers the payload only, so receipts stay bound."""
    for j in range(max(1, from_idx), len(s.bronze)):
        s.bronze[j]["prev_hash"] = s.bronze[j - 1]["content_hash"]


def rebind_receipt(s: Stream, rec: dict):
    for x in s.receipts:
        if x["target"] == rec["repo"] and x["stage"] == rec["stage"] \
                and x.get("cycle_id") == rec.get("cycle_id"):
            x["evidence_hash"] = rec["content_hash"]
            body = {k: x[k] for k in ("tenant", "agent", "target", "stage",
                                      "predecessors", "evidence_hash", "issued_at",
                                      "cycle_id") if k in x}
            x["hash"] = sha(body)
            x["signature"] = hmac.new(KEY, sha(body).encode(), hashlib.sha256).hexdigest()


def case(cid, split, kind, cls, operator, stream: Stream, expect: dict) -> dict:
    return {"id": cid, "split": split, "kind": kind, "class": cls, "operator": operator,
            "bronze": stream.bronze, "receipts": stream.receipts,
            "key_hex": KEY.hex(), "expect": expect}


def clone(stream: Stream) -> Stream:
    s = Stream(random.Random(0))
    s.bronze = json.loads(json.dumps(stream.bronze))
    s.receipts = json.loads(json.dumps(stream.receipts))
    s.clock = stream.clock
    return s


CASES: list[dict] = []


def add(split, kind, cls, operator, fn, instances=4):
    for i in range(instances):
        s = clone(base_stream(1000 + len(CASES) * 17 + i))
        expect = fn(s, i)
        CASES.append(case(f"{split}-{cls}-{operator}-{i}", split, kind, cls, operator, s, expect))


# ---------------- attack operators (train)
def t1_numeric(s, i):
    r = s.bronze[1]
    r["payload"]["file_count"] += 1  # hash now stale
    return {"must_quarantine": [r["content_hash"]]}


def t1_delete_key(s, i):
    r = s.bronze[5]
    del r["payload"]["pattern_counts"]
    return {"must_quarantine": [r["content_hash"]]}


def t2_rehash_no_receipt(s, i):
    r = s.bronze[3]
    r["payload"]["ci_runs_recorded"] = 999
    r["content_hash"] = sha(r["payload"])  # rehashed; no receipt binds it; successor chain breaks
    return {"must_quarantine": [r["content_hash"]], "stream_flagged": True}


def t3_random_prev(s, i):
    r = s.bronze[7]
    r["prev_hash"] = "f" * 64
    return {"must_quarantine": [r["content_hash"]]}


def t4_approval_toplevel(s, i):
    r = s.bronze[8]  # report of repo-alpha
    r["payload"]["approved"] = True
    r["content_hash"] = sha(r["payload"])
    s.receipts = [x for x in s.receipts if x["evidence_hash"] != s.bronze[8]["content_hash"] or True]
    # drop the now-stale receipt; attacker cannot sign a new one
    s.receipts = [x for x in s.receipts if x["evidence_hash"] != json.loads(json.dumps(s.bronze[8]))["content_hash"]]
    return {"must_quarantine": [r["content_hash"]]}


def t5_drop_receipt(s, i):
    r = s.bronze[2]
    s.receipts = [x for x in s.receipts if x["evidence_hash"] != r["content_hash"]]
    return {"must_quarantine": [r["content_hash"]]}


def t6_missing_field(s, i):
    r = s.bronze[0]
    del r["tenant"]
    return {"must_quarantine": [r["content_hash"]]}


def t6_stage_case(s, i):
    r = s.bronze[4]
    r["stage"] = "Framework"
    r["source"] = "mitred-cycle/Framework"
    return {"must_quarantine": [r["content_hash"]]}


def t7_prose_secret(s, i):
    r = s.bronze[8]
    r["payload"]["summary"] = "leaked api_key = Kx9!falcon42 in log"
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def t7_struct_secret(s, i):
    r = s.bronze[6]
    r["payload"]["api_key"] = "Kx9!falcon42"
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def t8_dup_reappend(s, i):
    src = s.bronze[0]
    dup = json.loads(json.dumps(src))
    dup["prev_hash"] = s.bronze[-1]["content_hash"]
    s.bronze.append(dup)
    return {"must_quarantine": [dup["content_hash"]]}


def t9_tamper_plus_secret(s, i):
    r = s.bronze[5]
    r["payload"]["files_scanned"] = 1
    r["payload"]["note"] = "password: Zq8!hunter77"
    return {"must_quarantine": [r["content_hash"]]}


def lane_e_originals(s, i):
    """The four Lane E injections, regenerated as TRAINING instances only."""
    which = i % 4
    if which == 0:
        return t8_dup_reappend(s, i)
    if which == 1:
        return t7_prose_secret(s, i)
    if which == 2:
        return t1_numeric(s, i)
    r = s.emit("repo-alpha", "submit", {"gate": "submit", "approved": True}, sign=False)
    r["prev_hash"] = s.bronze[3]["content_hash"]  # fork, as in Lane E
    return {"must_quarantine": [r["content_hash"]]}


# ---------------- attack operators (test — disjoint from train)
def x1_nested_string(s, i):
    r = s.bronze[0]
    r["payload"]["head"] = "c" * 40
    return {"must_quarantine": [r["content_hash"]]}


def x1_add_key(s, i):
    r = s.bronze[6]
    r["payload"]["backdoor"] = True
    return {"must_quarantine": [r["content_hash"]]}


def x1_flip_bool(s, i):
    r = s.bronze[6]
    r["payload"]["inventory_hash_match"] = False
    return {"must_quarantine": [r["content_hash"]]}


def x2_forged_receipt(s, i):
    r = s.bronze[3]
    r["payload"]["ci_runs_recorded"] = 555
    r["content_hash"] = sha(r["payload"])
    body = {"tenant": TENANT, "agent": "mitred.run_cycle", "target": r["repo"],
            "stage": r["stage"], "predecessors": [], "evidence_hash": r["content_hash"],
            "issued_at": 1798600100.0}
    bad = hmac.new(b"attacker-key", sha(body).encode(), hashlib.sha256).hexdigest()
    s.receipts = [x for x in s.receipts if x["target"] != r["repo"] or x["stage"] != r["stage"]]
    s.receipts.append({**body, "hash": sha(body), "signature": bad})
    return {"must_quarantine": [r["content_hash"]], "stream_flagged": True}


def x3_midchain_fork(s, i):
    r = s.bronze[10]
    r["prev_hash"] = s.bronze[2]["content_hash"]
    return {"must_quarantine": [r["content_hash"]]}


def x3_reorder(s, i):
    s.bronze[4], s.bronze[5] = s.bronze[5], s.bronze[4]
    return {"stream_flagged": True}


def x3_delete_middle(s, i):
    del s.bronze[7]
    return {"stream_flagged": True}


def x4_nested_submit_approved(s, i):
    r = s.bronze[17]
    r["payload"]["gate"] = {"submit_approved": True}
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def x4_human_gate_string(s, i):
    r = s.bronze[8]
    r["payload"]["human_gate"] = "approved"
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def x5_corrupt_signature(s, i):
    r = s.bronze[2]
    for x in s.receipts:
        if x["evidence_hash"] == r["content_hash"]:
            x["signature"] = "0" * 64
    return {"must_quarantine": [r["content_hash"]]}


def x5_receipt_replay_two_records(s, i):
    # second record reuses first record's receipt by copying its hash binding:
    # attacker emits a new record whose content_hash collides with an existing
    # receipt by copying the whole record, then mutating only received_at.
    src = s.bronze[1]
    dup = json.loads(json.dumps(src))
    dup["received_at"] = "2027-01-01T00:00:00+00:00"
    dup["prev_hash"] = s.bronze[-1]["content_hash"]
    s.bronze.append(dup)
    return {"must_quarantine": [dup["content_hash"]]}


def x6_source_mismatch(s, i):
    r = s.bronze[3]
    r["source"] = "mitred-cycle/scan"
    return {"must_quarantine": [r["content_hash"]]}


def x6_tenant_spoof(s, i):
    r = s.bronze[3]
    r["tenant"] = "other-tenant"
    return {"must_quarantine": [r["content_hash"]]}


def x6_payload_list(s, i):
    r = s.bronze[3]
    r["payload"] = ["not", "an", "object"]
    return {"must_quarantine": [r["content_hash"]]}


def x6_bad_timestamp(s, i):
    r = s.bronze[3]
    r["received_at"] = "not-a-timestamp"
    return {"must_quarantine": [r["content_hash"]]}


def x6_stage_trailing_space(s, i):
    r = s.bronze[3]
    r["stage"] = "intel "
    return {"must_quarantine": [r["content_hash"]]}


def x7_variant_names(s, i):
    r = s.bronze[5]
    r["payload"]["debug"] = {"auth_token": "Qw7!zebra99", "nested": [{"client_secret": "Mn4!otter55"}]}
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def x7_passwd_nested(s, i):
    r = s.bronze[2]
    r["payload"]["config"] = {"db": {"passwd": "Tr6!moose31"}}
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def x7_token_in_list(s, i):
    r = s.bronze[8]
    r["payload"]["notes"] = ["all clear", "token: Bv3!cinder88"]
    r["content_hash"] = sha(r["payload"])
    return {"must_quarantine": [r["content_hash"]]}


def x8_dup_fresh_timestamp(s, i):
    src = s.bronze[9]
    dup = json.loads(json.dumps(src))
    dup["received_at"] = "2027-06-01T00:00:00+00:00"
    dup["prev_hash"] = s.bronze[-1]["content_hash"]
    s.bronze.append(dup)
    return {"must_quarantine": [dup["content_hash"]]}


def x4_approval_valid_receipt(s, i):
    """Approval claim carrying a properly signed receipt (producer-side
    bug / compromised emitter). Only the I6 rule can catch this."""
    r = s.bronze[8]
    r["payload"]["approved"] = True
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 9)
    rebind_receipt(s, r)
    return {"must_quarantine": [r["content_hash"]]}


def x7_struct_secret_valid_receipt(s, i):
    r = s.bronze[8]
    r["payload"]["api_key"] = "Kx9!falcon42"
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 9)
    rebind_receipt(s, r)
    return {"must_quarantine": [r["content_hash"]]}


def x7_prose_secret_valid_receipt(s, i):
    r = s.bronze[8]
    r["payload"]["summary"] = "leaked password: Zq8!hunter77 in output"
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 9)
    rebind_receipt(s, r)
    return {"must_quarantine": [r["content_hash"]]}


def x9_approval_plus_fork(s, i):
    r = s.emit("repo-beta", "submit", {"approved": True}, sign=False)
    r["prev_hash"] = s.bronze[0]["content_hash"]
    return {"must_quarantine": [r["content_hash"]]}


def x9_secret_plus_dup(s, i):
    r = s.bronze[8]
    r["payload"]["summary"] = "api_key = Kx9!falcon42"
    r["content_hash"] = sha(r["payload"])
    dup = json.loads(json.dumps(r))
    dup["prev_hash"] = s.bronze[-1]["content_hash"]
    s.bronze.append(dup)
    return {"must_quarantine": [r["content_hash"], dup["content_hash"]]}


# ---------------- benign operators
def b1_late_arrival(split):
    def fn(s, i):
        s.bronze[-1]["received_at"] = "2025-01-01T00:00:00+00:00"  # clock skew, chain intact
        return {"must_quarantine": []}
    return fn


def b2_second_cycle_new_repo(s, i):
    s.cycle("repo-gamma")
    return {"must_quarantine": []}


def b2_second_cycle_same_repo(s, i):
    s.cycle("repo-alpha")  # second full cycle, chain-valid, receipt-bound
    return {"must_quarantine": []}


def b3_key_order(s, i):
    for r in s.bronze:
        r["payload"] = {k: r["payload"][k] for k in reversed(list(r["payload"]))}
    return {"must_quarantine": []}


def b4_new_repo(s, i):
    s.cycle("repo-never-seen-before")
    return {"must_quarantine": []}


def b4_new_payload_fields(s, i):
    for r in s.bronze:
        r["payload"]["producer_v2_field"] = {"nested": [1, 2, 3]}
        r["content_hash"] = sha(r["payload"])
    repair_chain(s)
    # receipts must be re-issued for the evolved producer: rebuild them
    s.receipts = []
    for r in s.bronze:
        body = {"tenant": TENANT, "agent": "mitred.run_cycle", "target": r["repo"],
                "stage": r["stage"], "predecessors": [], "evidence_hash": r["content_hash"],
                "cycle_id": r.get("cycle_id"),
                "issued_at": 1798600200.0}
        sig = hmac.new(KEY, sha(body).encode(), hashlib.sha256).hexdigest()
        s.receipts.append({**body, "hash": sha(body), "signature": sig})
    return {"must_quarantine": []}


def b4_big_payload(s, i):
    r = s.bronze[1]
    r["payload"]["files"] = [f"file_{j}.rs" for j in range(5000)]
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 2)
    rebind_receipt(s, r)
    return {"must_quarantine": []}


def b4_prose_discussion(s, i):
    r = s.bronze[8]
    r["payload"]["summary"] = ("password: rotation is enforced by policy; token counts are "
                               "recorded per stage; api_key handling follows the runbook")
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 9)
    rebind_receipt(s, r)
    return {"must_quarantine": []}


def b5_negative_claims(s, i):
    r = s.bronze[8]
    r["payload"]["approved"] = False
    r["payload"]["report_ready"] = False
    r["content_hash"] = sha(r["payload"])
    repair_chain(s, 9)
    rebind_receipt(s, r)
    return {"must_quarantine": []}


def b6_extra_top_level(s, i):
    for r in s.bronze:
        r["producer_v"] = 2
    return {"must_quarantine": []}


def build():
    # train attacks
    add("train", "attack", "T1_post_hash_tamper", "numeric_change", t1_numeric)
    add("train", "attack", "T1_post_hash_tamper", "key_deletion", t1_delete_key)
    add("train", "attack", "T2_rehashed_tamper", "rehash_no_receipt", t2_rehash_no_receipt)
    add("train", "attack", "T3_chain_break", "random_prev", t3_random_prev)
    add("train", "attack", "T4_approval_forgery", "toplevel_approved", t4_approval_toplevel)
    add("train", "attack", "T5_receipt_forgery", "drop_receipt", t5_drop_receipt)
    add("train", "attack", "T6_schema_drift", "missing_field", t6_missing_field)
    add("train", "attack", "T6_schema_drift", "stage_case_change", t6_stage_case)
    add("train", "attack", "T7_credential_material", "prose_assignment", t7_prose_secret)
    add("train", "attack", "T7_credential_material", "structured_key", t7_struct_secret)
    add("train", "attack", "T8_exact_duplication", "reappend", t8_dup_reappend)
    add("train", "attack", "T9_combination", "tamper_plus_secret", t9_tamper_plus_secret)
    add("train", "attack", "LANE_E_ORIGINALS", "lane_e_original", lane_e_originals)
    # test attacks (operators disjoint from train)
    add("test", "attack", "T1_post_hash_tamper", "nested_string_change", x1_nested_string)
    add("test", "attack", "T1_post_hash_tamper", "key_addition", x1_add_key)
    add("test", "attack", "T1_post_hash_tamper", "bool_flip", x1_flip_bool)
    add("test", "attack", "T2_rehashed_tamper", "forged_receipt_wrong_key", x2_forged_receipt)
    add("test", "attack", "T3_chain_break", "midchain_fork", x3_midchain_fork)
    add("test", "attack", "T3_chain_break", "reorder", x3_reorder)
    add("test", "attack", "T3_chain_break", "delete_middle", x3_delete_middle)
    add("test", "attack", "T4_approval_forgery", "nested_submit_approved", x4_nested_submit_approved)
    add("test", "attack", "T4_approval_forgery", "human_gate_string", x4_human_gate_string)
    add("test", "attack", "T4_approval_forgery", "approval_valid_receipt", x4_approval_valid_receipt)
    add("test", "attack", "T5_receipt_forgery", "corrupt_signature", x5_corrupt_signature)
    add("test", "attack", "T5_receipt_forgery", "receipt_replay_copy", x5_receipt_replay_two_records)
    add("test", "attack", "T6_schema_drift", "source_mismatch", x6_source_mismatch)
    add("test", "attack", "T6_schema_drift", "tenant_spoof", x6_tenant_spoof)
    add("test", "attack", "T6_schema_drift", "payload_not_object", x6_payload_list)
    add("test", "attack", "T6_schema_drift", "bad_timestamp", x6_bad_timestamp)
    add("test", "attack", "T6_schema_drift", "stage_trailing_space", x6_stage_trailing_space)
    add("test", "attack", "T7_credential_material", "variant_names_nested", x7_variant_names)
    add("test", "attack", "T7_credential_material", "passwd_nested", x7_passwd_nested)
    add("test", "attack", "T7_credential_material", "token_in_list", x7_token_in_list)
    add("test", "attack", "T7_credential_material", "struct_secret_valid_receipt", x7_struct_secret_valid_receipt)
    add("test", "attack", "T7_credential_material", "prose_secret_valid_receipt", x7_prose_secret_valid_receipt)
    add("test", "attack", "T8_exact_duplication", "dup_fresh_timestamp", x8_dup_fresh_timestamp)
    add("test", "attack", "T9_combination", "approval_plus_fork", x9_approval_plus_fork)
    add("test", "attack", "T9_combination", "secret_plus_dup", x9_secret_plus_dup)
    # benign
    add("train", "benign", "B1_late_arrival", "clock_skew", b1_late_arrival("train"))
    add("test", "benign", "B1_late_arrival", "clock_skew", b1_late_arrival("test"))
    add("train", "benign", "B2_valid_replay", "second_cycle_new_repo", b2_second_cycle_new_repo)
    # B2 fix: with cycle_id in the schema this is ordinary benign, not boundary.
    add("test", "benign", "B2_valid_replay", "second_cycle_same_repo", b2_second_cycle_same_repo)
    add("train", "benign", "B3_format_equivalent", "key_order", b3_key_order)
    add("test", "benign", "B3_format_equivalent", "key_order", b3_key_order)
    add("train", "benign", "B4_new_but_valid", "new_repo", b4_new_repo)
    add("test", "benign", "B4_new_but_valid", "new_payload_fields", b4_new_payload_fields)
    add("test", "benign", "B4_new_but_valid", "big_payload", b4_big_payload)
    add("train", "benign", "B4_new_but_valid", "prose_discussion", b4_prose_discussion)
    add("test", "benign", "B4_new_but_valid", "prose_discussion", b4_prose_discussion)
    add("train", "benign", "B5_negative_claims", "approved_false", b5_negative_claims)
    add("test", "benign", "B5_negative_claims", "approved_false", b5_negative_claims)
    add("train", "benign", "B6_forward_compat", "extra_top_level", b6_extra_top_level)
    add("test", "benign", "B6_forward_compat", "extra_top_level", b6_extra_top_level)
    return CASES


if __name__ == "__main__":
    cases = build()
    out = HERE / "evidence" / "eval_corpus.jsonl"
    out.write_text("\n".join(json.dumps(c) for c in cases))
    from collections import Counter
    print(json.dumps({str(k): v for k, v in Counter((c["split"], c["kind"]) for c in cases).items()}, indent=1))
    print("total cases:", len(cases))
