#!/usr/bin/env python3
"""Unit tests for scripts/dogfood/normalize.py (stdlib unittest).

Run: python3 -m unittest discover -s scripts/dogfood -v
Fixtures are SYNTHETIC (labelled in-file) — they prove the mapping +
loopback guard + determinism, never a real scan result.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import normalize as dogfood_normalize  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TARGET = "http://127.0.0.1:8857"
PINNED_AT = "2026-12-18T01:00:00Z"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class LoopbackGuardTests(unittest.TestCase):
    def test_loopback_origin_accepted(self):
        self.assertEqual(dogfood_normalize.assert_loopback_origin(TARGET), TARGET)
        self.assertEqual(
            dogfood_normalize.assert_loopback_origin("http://localhost:8857"),
            "http://localhost:8857",
        )

    def test_non_loopback_refused(self):
        for url in (
            "http://example.com:8857",
            "https://203.0.113.10:8857",
            "http://127.0.0.1.evil.example:8857",
            "http://user:pass@127.0.0.1:8857",
            "ftp://127.0.0.1:8857",
            "http://127.0.0.1",  # no explicit port
            "http://127.0.0.1:8857/healthz",  # not an origin
        ):
            with self.subTest(url=url):
                with self.assertRaises(dogfood_normalize.LoopbackRefusal):
                    dogfood_normalize.assert_loopback_origin(url)

    def test_raw_output_naming_non_loopback_refused(self):
        raw = fixture("raw-sqlmap.log").replace("127.0.0.1", "203.0.113.10")
        with self.assertRaises(dogfood_normalize.LoopbackRefusal):
            dogfood_normalize.normalize("sqlmap", raw, "active", {}, TARGET, PINNED_AT)

        raw = fixture("raw-zap.json").replace("127.0.0.1", "example.com")
        with self.assertRaises(dogfood_normalize.LoopbackRefusal):
            dogfood_normalize.normalize("zap", raw, "passive", {}, TARGET, PINNED_AT)

        raw = fixture("raw-nuclei.jsonl").replace("127.0.0.1", "example.com")
        with self.assertRaises(dogfood_normalize.LoopbackRefusal):
            dogfood_normalize.normalize("nuclei", raw, "active", {}, TARGET, PINNED_AT)

    def test_cli_refusal_writes_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "findings.json"
            rc = dogfood_normalize.main(
                [
                    "--tool", "sqlmap",
                    "--input", str(FIXTURES / "raw-sqlmap.log"),
                    "--output", str(out),
                    "--scan-kind", "active",
                    "--target", "http://example.com:8857",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists(), "refusal must write nothing (fail-closed)")


class MappingTests(unittest.TestCase):
    def test_sqlmap_confirmed_block(self):
        doc = dogfood_normalize.normalize(
            "sqlmap", fixture("raw-sqlmap.log"), "active",
            {"sqlmap_version": "1.10.12"}, TARGET, PINNED_AT,
        )
        self.assertEqual(doc["schema"], "mitred.findings/v1")
        self.assertEqual(doc["generated_at"], PINNED_AT)
        self.assertEqual(doc["target_ref"], TARGET)
        self.assertEqual(len(doc["observations"]), 1)
        obs = doc["observations"][0]
        self.assertEqual(obs["tool_id"], "boolean-blind")
        self.assertEqual(obs["severity"], "high")
        self.assertEqual(obs["confidence"], "high")
        self.assertEqual(obs["cwe_id"], "CWE-89")
        self.assertNotIn("capec_id", obs)

    def test_sqlmap_clean_log_is_empty_ledger(self):
        doc = dogfood_normalize.normalize(
            "sqlmap", fixture("raw-sqlmap-clean.log"), "active", {}, TARGET, PINNED_AT
        )
        self.assertEqual(doc["observations"], [])

    def test_zap_passive_mapping_sorted(self):
        doc = dogfood_normalize.normalize(
            "zap", fixture("raw-zap.json"), "passive", {}, TARGET, PINNED_AT
        )
        self.assertEqual([o["id"] for o in doc["observations"]], ["zap-10021", "zap-40018"])
        low, high = doc["observations"]
        self.assertEqual((low["severity"], low["cwe_id"]), ("low", "CWE-693"))
        self.assertEqual((high["severity"], high["cwe_id"]), ("high", "CWE-89"))
        for obs in doc["observations"]:
            self.assertNotIn("capec_id", obs, "ZAP never emits CAPEC (schema x-mitred-mapping)")

    def test_nuclei_mapping(self):
        doc = dogfood_normalize.normalize(
            "nuclei", fixture("raw-nuclei.jsonl"), "active", {}, TARGET, PINNED_AT
        )
        by_id = {o["id"]: o for o in doc["observations"]}
        self.assertEqual(by_id["nuclei-mitred-serve-contract"]["severity"], "info")
        critical = by_id["nuclei-error-based-sql-injection"]
        self.assertEqual(critical["severity"], "critical")
        self.assertEqual(critical["cwe_id"], "CWE-89")
        self.assertEqual(critical["capec_id"], "CAPEC-66")
        self.assertEqual(critical["attack_ids"], ["T1190"])
        self.assertEqual(critical["template_id"], "error-based-sql-injection")

    def test_deterministic_render(self):
        first = dogfood_normalize.normalize(
            "zap", fixture("raw-zap.json"), "passive",
            {"b": "2", "a": "1"}, TARGET, PINNED_AT,
        )
        second = dogfood_normalize.normalize(
            "zap", fixture("raw-zap.json"), "passive",
            {"a": "1", "b": "2"}, TARGET, PINNED_AT,
        )
        self.assertEqual(
            dogfood_normalize.render(first), dogfood_normalize.render(second)
        )
        self.assertEqual(list(json.loads(dogfood_normalize.render(first))["scan_meta"]), ["a", "b"])

    def test_fail_on_gate(self):
        doc = dogfood_normalize.normalize(
            "zap", fixture("raw-zap.json"), "active", {}, TARGET, PINNED_AT
        )
        self.assertTrue(dogfood_normalize.fail_on_hit(doc, "high"))
        self.assertFalse(dogfood_normalize.fail_on_hit(doc, "critical"))
        self.assertFalse(dogfood_normalize.fail_on_hit(doc, None))

    def test_bad_generated_at_rejected(self):
        with self.assertRaises(ValueError):
            dogfood_normalize.normalize(
                "sqlmap", fixture("raw-sqlmap-clean.log"), "active",
                {}, TARGET, "2026-12-18 01:00:00",
            )


if __name__ == "__main__":
    unittest.main()
