"""Tests for the Caldera adapter prototype — prototype-package scope.

Stdlib unittest only; mock Caldera client; no network, no real target.
Run: python3 -m unittest discover -s tests -v   (from the pack root)
"""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from caldera_adapter import (  # noqa: E402
    Ability, AgentLeftoverError, CalderaAdapter, CleanupMissingError,
    DestructiveAbilityRefusedError, LaneClosedError, MockCalderaClient,
    PromotionGateError, ScopeReceipt, ScopeReceiptMissingError,
)

TARGET = "lab-host-01"

DISCOVERY = Ability("ab-discovery", "Host discovery", "T1082", tactic="discovery")
CLEANUP = Ability("ab-cleanup", "Cleanup", "T1070", tactic="defense-evasion",
                  is_cleanup=True)
DESTRUCTIVE = Ability("ab-wipe", "Disk wipe", "T1485", tactic="impact",
                      destructive=True)


def make_receipt(allowlist=("ab-discovery", "ab-cleanup")):
    return ScopeReceipt(
        receipt_id="scope-001",
        authorised_targets=(TARGET,),
        agent_group="lab-group",
        profile="lab-profile",
        ability_allowlist=tuple(allowlist),
        destructive_ban=("ab-wipe",),
    )


def make_adapter(**client_kwargs):
    return CalderaAdapter(MockCalderaClient(**client_kwargs))


class TestHappyPath(unittest.TestCase):
    def test_mock_operation_produces_candidates_and_hashed_evidence(self):
        adapter = make_adapter()
        adapter.client.script["ab-discovery"] = ("success", False, {"host": TARGET})
        report = adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        adapter.close_operation()

        # candidates, never findings
        self.assertTrue(adapter.candidates)
        for cand in adapter.candidates:
            self.assertEqual(cand.status, "CANDIDATE")
            self.assertFalse(cand.suppression_allowed)
        # success + no detection => defence-hole candidate
        disc = [c for c in adapter.candidates if c.ability_id == "ab-discovery"][0]
        self.assertEqual(disc.classification, "defence-hole-candidate")
        # hashed evidence at the boundary
        self.assertTrue(adapter.evidence)
        for rec in adapter.evidence:
            self.assertEqual(len(rec.sha256), 64)
            int(rec.sha256, 16)  # valid hex
            self.assertFalse(rec.suppression_allowed)
        # independently recompute one hash
        rec = adapter.evidence[0]
        expect = hashlib.sha256(json.dumps(
            rec.bronze, sort_keys=True, separators=(",", ":"),
            default=str).encode()).hexdigest()
        self.assertEqual(rec.sha256, expect)
        self.assertEqual(report.operation_id, adapter.receipts[1].subject)

    def test_candidate_not_promotable_without_all_gates(self):
        adapter = make_adapter()
        adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        cand = adapter.candidates[0]
        with self.assertRaises(PromotionGateError):
            cand.attempt_promotion()
        self.assertEqual(cand.status, "CANDIDATE")


class TestScopeAndAbilityGates(unittest.TestCase):
    def test_no_scope_receipt_refusal(self):
        adapter = make_adapter()
        with self.assertRaises(ScopeReceiptMissingError) as ctx:
            adapter.run_operation(None, [DISCOVERY, CLEANUP], [TARGET])
        self.assertIn("no scope receipt", str(ctx.exception))
        self.assertEqual(adapter.client.operations, {})  # nothing created

    def test_destructive_ability_refusal(self):
        adapter = make_adapter()
        receipt = make_receipt(allowlist=("ab-discovery", "ab-cleanup", "ab-wipe"))
        with self.assertRaises(DestructiveAbilityRefusedError):
            adapter.run_operation(receipt, [DISCOVERY, DESTRUCTIVE, CLEANUP],
                                  [TARGET])

    def test_missing_cleanup_refusal(self):
        adapter = make_adapter()
        with self.assertRaises(CleanupMissingError):
            adapter.run_operation(make_receipt(), [DISCOVERY], [TARGET])

    def test_ability_not_on_allowlist_refused(self):
        adapter = make_adapter()
        other = Ability("ab-other", "Other", "T1059", tactic="execution")
        with self.assertRaises(Exception):
            adapter.run_operation(make_receipt(), [other, CLEANUP], [TARGET])


class TestAgentLifecycle(unittest.TestCase):
    def test_agent_leftover_exit_gate_failure(self):
        adapter = make_adapter(linger_agent=True)
        adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        with self.assertRaises(AgentLeftoverError) as ctx:
            adapter.close_operation()
        self.assertIn("leftover agent", str(ctx.exception))

    def test_clean_close_receipts_deploy_and_remove(self):
        adapter = make_adapter()
        adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        self.assertTrue(adapter.close_operation() is None)
        kinds = [r.kind for r in adapter.receipts]
        self.assertIn("agent-deploy", kinds)
        self.assertIn("agent-remove", kinds)
        self.assertIn("exit-gate", kinds)


class TestLaneClosure(unittest.TestCase):
    def test_adapter_absent_lane_closes_by_name(self):
        adapter = CalderaAdapter(None)
        self.assertEqual(adapter.lane_status, "closed:caldera")
        with self.assertRaises(LaneClosedError) as ctx:
            adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        self.assertIn("caldera", str(ctx.exception))

    def test_adapter_unreachable_lane_closes(self):
        adapter = make_adapter(reachable=False)
        with self.assertRaises(LaneClosedError):
            adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])


class TestEvidenceAndBridge(unittest.TestCase):
    def test_credential_fact_redacted_before_gold(self):
        adapter = make_adapter()
        adapter.client.script["ab-discovery"] = (
            "success", True,
            {"host": TARGET, "credential": "hunter2-secret",
             "api_token": "tok-123", "note": "plain"})
        adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        gold_blob = json.dumps([r.gold for r in adapter.evidence])
        self.assertNotIn("hunter2-secret", gold_blob)
        self.assertNotIn("tok-123", gold_blob)
        self.assertIn("[REDACTED]", gold_blob)
        self.assertIn("plain", gold_blob)  # non-sensitive facts survive

    def test_failure_ability_is_inconclusive_not_clean(self):
        adapter = make_adapter()
        adapter.client.script["ab-discovery"] = ("failure", None, {})
        adapter.run_operation(make_receipt(), [DISCOVERY, CLEANUP], [TARGET])
        cand = [c for c in adapter.candidates
                if c.ability_id == "ab-discovery"][0]
        self.assertEqual(cand.classification, "inconclusive-debt")
        self.assertFalse(cand.is_clean)
        self.assertNotEqual(cand.classification, "clean")


class TestResponsePlugin(unittest.TestCase):
    def test_response_action_imported_as_external_only(self):
        adapter = make_adapter()
        ext = adapter.import_response_action("isolate-host")
        self.assertFalse(ext.is_mitred_decision)
        self.assertEqual(ext.actor, "caldera:response-plugin")
        with self.assertRaises(Exception):
            adapter.execute_response_action_as_mitred("isolate-host")


if __name__ == "__main__":
    unittest.main()
