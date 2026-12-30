"""Medallion lineage tests for the Caldera adapter — Lane 6 fix for
Lane 5 defect D4 (2026-12-30). Prototype-package scope.

Leo's ruling: bronze -> silver -> gold, full stop. These tests pin the
three invariants the fix introduces:
  - gold without silver is impossible (no code path);
  - every gold record's silver_parent_hash resolves in silver;
  - tampered silver blocks gold.
Plus the silver gate itself: canonicalisation is substantive and an
invalid bronze payload is quarantined with no gold.
Run: python3 -m unittest discover -s tests -v   (from the pack root)
"""
import hashlib
import inspect
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import caldera_adapter  # noqa: E402
from caldera_adapter import (  # noqa: E402
    Ability, CalderaAdapter, GoldLineageError, MockCalderaClient,
    OperationReport, AbilityResult, ScopeReceipt, gold_from_silver,
    silver_from_bronze,
)

TARGET = "lab-host-01"
DISCOVERY = Ability("ab-discovery", "Host discovery", "T1082", tactic="discovery")
CLEANUP = Ability("ab-cleanup", "Cleanup", "T1070", tactic="defense-evasion",
                  is_cleanup=True)


def make_receipt():
    return ScopeReceipt(
        receipt_id="scope-001", authorised_targets=(TARGET,),
        agent_group="lab-group", profile="lab-profile",
        ability_allowlist=("ab-discovery", "ab-cleanup"),
        destructive_ban=("ab-wipe",))


def run_adapter():
    adapter = CalderaAdapter(MockCalderaClient())
    adapter.client.script["ab-discovery"] = (
        "success", True, {"Host Name": TARGET, "note": "  spaced   out "})
    adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
    adapter.close_operation()
    return adapter


class TestGoldWithoutSilverImpossible(unittest.TestCase):
    def test_gold_without_silver_impossible_no_code_path(self):
        # The gold constructor refuses anything that is not silver.
        with self.assertRaises(GoldLineageError):
            gold_from_silver(None)
        with self.assertRaises(GoldLineageError):
            gold_from_silver({"operation_id": "op-1", "facts": {}})  # raw/bronze dict
        with self.assertRaises(GoldLineageError):
            gold_from_silver("bronze-payload")
        # And no code path in the module mints gold from a raw payload:
        # the pre-fix bypass expression must not exist anywhere.
        src = inspect.getsource(caldera_adapter)
        self.assertNotIn("redact_facts(payload)", src)
        self.assertNotIn("gold=redact_facts", src)
        # ingest_evidence must route through the silver stage first.
        ingest_src = inspect.getsource(CalderaAdapter.ingest_evidence)
        self.assertLess(ingest_src.index("silver_from_bronze"),
                        ingest_src.index("gold_from_silver"))


class TestGoldParentResolvesInSilver(unittest.TestCase):
    def test_gold_parent_hash_resolves_in_silver(self):
        adapter = run_adapter()
        silver_hashes = {s.silver_hash for s in adapter.silver}
        self.assertTrue(adapter.evidence)
        self.assertEqual(len(adapter.silver), len(adapter.evidence))
        for rec in adapter.evidence:
            self.assertFalse(rec.quarantined)
            self.assertIsNotNone(rec.gold)
            self.assertIn(rec.silver_parent_hash, silver_hashes)
            # the named parent hash is the hash of the record's silver payload
            expect = hashlib.sha256(json.dumps(
                rec.silver, sort_keys=True, separators=(",", ":"),
                default=str).encode()).hexdigest()
            self.assertEqual(rec.silver_parent_hash, expect)
            # gold is the redacted form of silver, not of bronze
            self.assertEqual(rec.gold, caldera_adapter.redact_facts(rec.silver))

    def test_silver_canonicalisation_is_substantive(self):
        adapter = run_adapter()
        rec = [r for r in adapter.evidence if r.kind == "ability_result"
               and r.bronze.get("ability_id") == "ab-discovery"][0]
        # bronze keeps the raw intake untouched
        self.assertEqual(rec.bronze["facts"], {"Host Name": TARGET,
                                               "note": "  spaced   out "})
        # silver normalised the key and collapsed the whitespace
        self.assertEqual(rec.silver["facts"]["host_name"], TARGET)
        self.assertEqual(rec.silver["facts"]["note"], "spaced out")
        self.assertNotEqual(rec.silver, rec.bronze)


class TestTamperedSilverBlocksGold(unittest.TestCase):
    def test_tampered_silver_blocks_gold(self):
        silver, reasons = silver_from_bronze(
            "ability_result",
            {"operation_id": "op-1", "ability_id": "ab-x",
             "technique_id": "T1059", "status": "success",
             "detected": True, "facts": {"host": TARGET}},
            bronze_hash="b" * 64)
        self.assertEqual(reasons, [])
        self.assertIsNotNone(silver)
        silver.canonical_payload["facts"]["host"] = "tampered-host"
        with self.assertRaises(GoldLineageError) as ctx:
            gold_from_silver(silver)
        self.assertIn("tampered silver blocks gold", str(ctx.exception))


class TestSilverQuarantineGate(unittest.TestCase):
    def test_invalid_bronze_quarantined_no_silver_no_gold(self):
        adapter = CalderaAdapter(MockCalderaClient())
        report = OperationReport(
            operation_id="",  # fails the silver contract
            results=[AbilityResult("ab-discovery", "T1082", "bogus-status")])
        records = adapter.ingest_evidence(report)
        self.assertEqual(adapter.silver, [])
        self.assertEqual(len(adapter.quarantine), len(records))
        for rec in records:
            self.assertTrue(rec.quarantined)
            self.assertIsNone(rec.silver)
            self.assertIsNone(rec.gold)
            self.assertIsNone(rec.silver_parent_hash)
            self.assertTrue(rec.quarantine_reasons)
            self.assertFalse(rec.suppression_allowed)


if __name__ == "__main__":
    unittest.main()
