import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from mitred_medallion import BenefitError, annex_markdown, benefit_run, evidence_annex  # noqa: E402

BASE_LIVING = """
schema_version = 1
tenant = "metis-lab"
[agent]
id = "rig-mitred-1"
role = "pipeline"
[state]
stage = "assess"
[[logs]]
id = "session-1"
kind = "session"
at = "2026-12-26T02:59:00Z"
summary = "medallion benefit fixture"
refs = []
[[decisions]]
id = "dec-context"
at = "2026-12-26T02:59:30Z"
kind = "decision"
summary = "consume daf-medallion gold context"
refs = []
"""

RECORDS = [
    {"source": "fixture-sensor", "external_id": "fx-1",
     "received_at": "2026-12-26T02:58:00Z",
     "payload": {"entity": "payments-api", "kind": "exposure",
                 "observed_at": "2026-12-26T02:57:00Z",
                 "attributes": {"surface": "public", "auth": "token"},
                 "framework_refs": {"attack": "T1190", "cwe": "CWE-862"}}},
    # duplicate of fx-1 -> quarantined, named, never cited
    {"source": "fixture-sensor", "external_id": "fx-2",
     "received_at": "2026-12-26T02:58:10Z",
     "payload": {"entity": "payments-api", "kind": "exposure",
                 "observed_at": "2026-12-26T02:57:00Z",
                 "attributes": {"surface": "public", "auth": "token"},
                 "framework_refs": {"attack": "T1190", "cwe": "CWE-862"}}},
    # unmapped gold -> indexed, excluded from citation by name
    {"source": "fixture-sensor", "external_id": "fx-3",
     "received_at": "2026-12-26T02:58:20Z",
     "payload": {"entity": "payments-api", "kind": "note",
                 "observed_at": "2026-12-26T02:57:30Z",
                 "attributes": {"surface": "public"}}},
    # invalid -> quarantined
    {"source": "fixture-sensor", "external_id": "fx-4",
     "received_at": "2026-12-26T02:58:30Z",
     "payload": {"kind": "exposure", "observed_at": "not-a-date"}},
]


class BenefitTest(unittest.TestCase):
    def run_benefit(self, tmp, records=RECORDS, tenant="metis-lab"):
        return benefit_run(records, tenant, BASE_LIVING,
                           Path(tmp) / "events.jsonl",
                           "payments-api exposure T1190", focus_top=1,
                           upto_decision="dec-context")

    def test_gold_cited_with_lineage_unmapped_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_benefit(tmp)
            annex = out["annex"]
            self.assertEqual(annex["accounting"],
                             {"bronze": 4, "silver": 2, "gold": 2, "cited": 1,
                              "excluded_unmapped": 1, "held_quality_gate": 0,
                              "quarantined": 2})
            cited = annex["citations"][0]
            self.assertEqual(cited["framework_refs"],
                             {"attack": "T1190", "cwe": "CWE-862"})
            self.assertTrue(cited["lineage"]["bronze_id"].startswith("brz_"))
            self.assertTrue(cited["lineage"]["silver_id"])
            md = out["annex_markdown"]
            self.assertIn("AP-labelled context; not a verdict", md)
            self.assertIn("Excluded from citation", md)
            self.assertEqual(md, annex_markdown(annex))  # deterministic

    def test_rig_focus_set_externalises_rest_and_living_replays(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_benefit(tmp)
            self.assertEqual(len(out["focus_working_set"]), 1)
            self.assertEqual(out["externalised_gold"], 1)
            self.assertEqual(len(out["living_sync_logs"]), 2)
            again = self.run_benefit(tmp)
            self.assertEqual(again["applied"]["applied"], 0)  # idempotent no-op
            self.assertEqual(again["annex"]["annex_hash"],
                             out["annex"]["annex_hash"])
            self.assertEqual(again["annex_markdown"], out["annex_markdown"])

    def test_tenant_mismatch_refuses_whole(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception):
                self.run_benefit(tmp, tenant="other-tenant")

    def test_annex_tenant_guard_and_focus_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_benefit(tmp)
            fake = {"tenant": "metis-lab", "gold": [], "gold_hash": "x",
                    "bronze": 0, "silver": 0, "held": [], "quarantine": []}
            with self.assertRaises(BenefitError):
                evidence_annex(fake, [], "other", "q")
            with self.assertRaises(BenefitError):
                benefit_run(RECORDS, "metis-lab", BASE_LIVING,
                            Path(tmp) / "e2.jsonl", "q", focus_top=0)

    def test_unknown_tenant_query_zero_hits_no_citations(self):
        # Gold exists for metis-lab; a different tenant sees nothing cited.
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_benefit(tmp)
            from mitred_medallion import wiring
            hits = wiring.query_gold(
                wiring.build_gold_index(
                    [{"gold_id": "gld_x", "tenant": "metis-lab",
                      "entity": "payments-api", "kind": "exposure",
                      "observed_at": "2026-12-26T02:57:00Z",
                      "framework_refs": {"attack": "T1190"},
                      "report_ready": True,
                      "lineage": {"content_hash": "abc"}}], "metis-lab"),
                "payments-api", "other-tenant")
            self.assertEqual(hits, [])
            self.assertEqual(out["accounting"]["cited"], 1)


if __name__ == "__main__":
    unittest.main()
