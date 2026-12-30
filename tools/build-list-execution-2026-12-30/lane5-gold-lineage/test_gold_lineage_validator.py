"""Named tests for gold_lineage_validator (stdlib unittest).

Run: python3 -m unittest test_gold_lineage_validator -v
"""
import hashlib
import json
import unittest

from gold_lineage_validator import sha, validate


def rec(payload, **kw):
    r = {"tenant": "metis-avionics", "payload": payload,
         "content_hash": sha(payload)}
    r.update(kw)
    return r


def silver_of(bronze_rec, **kw):
    s = {"repo": bronze_rec.get("repo", "r1"),
         "stage": bronze_rec.get("stage", "report"),
         "content_hash": bronze_rec["content_hash"],
         "payload": bronze_rec["payload"],
         "lineage": {"bronze_hash": bronze_rec["content_hash"]}}
    s.update(kw)
    return s


def chain(report_payload=None, silver_kw=None, gold_kw=None):
    """A legitimate bronze -> silver -> gold chain (modern shape)."""
    payload = report_payload or {"report_ready": True, "summary": "x"}
    b = rec(payload, repo="r1", stage="report")
    s = silver_of(b, **(silver_kw or {}))
    g = {"repo": "r1", "silver_parent_hash": s["content_hash"],
         "content_hash": s["content_hash"],
         "lineage": {"bronze_hash": b["content_hash"],
                     "silver_hash": s["content_hash"]}}
    g.update(gold_kw or {})
    return [b], [s], [g]


class GoldLineageTests(unittest.TestCase):
    def test_legitimate_chain_passes(self):
        b, s, g = chain()
        res = validate(b, s, g)
        self.assertEqual(res["quarantine"], [])
        self.assertEqual(len(res["accepted_gold"]), 1)

    def test_orphan_gold_refused(self):
        b, s, _ = chain()
        orphan = {"repo": "r1",
                  "silver_parent_hash": hashlib.sha256(b"ghost").hexdigest(),
                  "content_hash": hashlib.sha256(b"ghost").hexdigest(),
                  "lineage": {}}
        res = validate(b, s, [orphan])
        self.assertEqual(res["accepted_gold"], [])
        self.assertEqual(len(res["quarantine"]), 1)
        self.assertIn("silver_parent_absent", res["quarantine"][0]["_reason"])

    def test_bronze_to_gold_direct_refused(self):
        # Gold whose named parent is a BRONZE hash for a record that
        # never reached silver (e.g. quarantined at the silver gate).
        payload = {"report_ready": True}
        b = rec(payload, repo="r1", stage="report")
        direct = {"repo": "r1", "silver_parent_hash": b["content_hash"],
                  "content_hash": b["content_hash"],
                  "lineage": {"bronze_hash": b["content_hash"]}}
        res = validate([b], [], [direct])  # silver empty: direct bypass
        self.assertEqual(res["accepted_gold"], [])
        self.assertEqual(res["quarantine"][0]["_reason"],
                         "bronze_to_gold_direct_parent_is_bronze_not_silver")

    def test_tampered_parent_hash_refused(self):
        b, s, g = chain()
        g[0]["silver_parent_hash"] = g[0]["silver_parent_hash"][:-1] + (
            "0" if g[0]["silver_parent_hash"][-1] != "0" else "1")
        res = validate(b, s, g)
        self.assertEqual(res["accepted_gold"], [])
        self.assertIn("silver_parent_absent", res["quarantine"][0]["_reason"])

    def test_no_parent_named_refused(self):
        b, s, _ = chain()
        g = {"repo": "r1", "content_hash": sha({"x": 1}), "lineage": {}}
        res = validate(b, s, [g])
        self.assertEqual(res["quarantine"][0]["_reason"],
                         "no_silver_parent_named")

    def test_silver_without_bronze_parent_quarantined(self):
        b, s, g = chain()
        s[0]["lineage"] = {"bronze_hash": hashlib.sha256(b"nope").hexdigest()}
        res = validate(b, s, g)
        legs = {(q["_leg"], q["_reason"].split(":")[0]) for q in res["quarantine"]}
        self.assertIn(("silver", "bronze_parent_absent"), legs)

    def test_ci_evidence_chain_passes_only_when_silver_distinctly_typed(self):
        payload = {"report_ready": True, "mode": "ci_evidence_summary"}
        # Untyped silver (2026-12-29 archived shape): REFUSED.
        b, s, g = chain(report_payload=payload,
                        gold_kw={"mode": "ci_evidence_only"})
        res = validate(b, s, g)
        self.assertEqual(res["accepted_gold"], [])
        self.assertEqual(res["quarantine"][0]["_reason"],
                         "ci_evidence_gold_silver_parent_not_distinctly_typed")
        # Distinctly typed silver (record-level mode="ci_evidence"): PASSES.
        b, s, g = chain(report_payload=payload, silver_kw={"mode": "ci_evidence"},
                        gold_kw={"mode": "ci_evidence",
                                 "gold_type": "ci_evidence"})
        res = validate(b, s, g)
        self.assertEqual(res["quarantine"], [])
        self.assertEqual(len(res["accepted_gold"]), 1)

    def test_legacy_2026_12_29_shape_resolves_but_is_labelled(self):
        payload = {"report_ready": True, "summary": "legacy"}
        b = rec(payload, repo="r1", stage="report")
        s = silver_of(b)
        legacy_gold = {"repo": "r1", "report_ready": True,
                       "mode": "full_local_static",
                       "content_hash": b["content_hash"],
                       "lineage": {"bronze_hash": b["content_hash"]}}
        res = validate([b], [s], [legacy_gold])
        self.assertEqual(len(res["accepted_gold"]), 1)
        self.assertEqual(res["counts"]["parent_resolution"],
                         {"legacy_content_hash_eq_bronze_hash": 1})


if __name__ == "__main__":
    unittest.main()
