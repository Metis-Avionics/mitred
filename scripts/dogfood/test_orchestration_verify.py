#!/usr/bin/env python3
"""Unit tests for scripts/dogfood/orchestration_verify.py.

Run: python3 -m unittest discover -s scripts/dogfood -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import normalize as dogfood_normalize  # noqa: E402
import orchestration_verify as verify  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TARGET = "http://127.0.0.1:8857"
PINNED_AT = "2026-12-18T01:00:00Z"


def lane_document(tool: str, fixture_name: str, scan_kind: str) -> dict:
    raw = (FIXTURES / fixture_name).read_text(encoding="utf-8")
    return dogfood_normalize.normalize(tool, raw, scan_kind, {}, TARGET, PINNED_AT)


class ReadoutShapeTests(unittest.TestCase):
    def test_all_five_frameworks_present_atlas_empty_explicit(self):
        readout = verify.render_readout(
            event="push",
            sha="0" * 64,
            lane_status={"sqlmap": "ran", "zap-active": "not run (posture)"},
            lane_documents={"sqlmap": lane_document("sqlmap", "raw-sqlmap-clean.log", "active")},
            consumer={"findings": [], "tested_by": []},
            graph={"nodes": [], "edges": []},
            sample_notes=["SAMPLE note"],
            generated_at=PINNED_AT,
        )
        for framework in verify.FRAMEWORKS:
            self.assertIn(f"### {framework}", readout)
        atlas_section = readout.split("### ATLAS", 1)[1]
        self.assertIn("none recorded", atlas_section)
        self.assertIn("zap-active: not run (posture)", readout)
        verify.assert_readout_shape(readout)  # must not raise

    def test_atlas_ids_render_when_present(self):
        consumer = {
            "findings": [
                {
                    "attack_ids": ["T1190"],
                    "atlas_ids": ["AML.T0051"],
                    "cwe": "CWE-89",
                }
            ],
            "tested_by": [{}],
        }
        graph = {
            "nodes": [
                {"id": "urn:mitred:capec:CAPEC-66"},
                {"id": "urn:mitred:d3fend:D3-NTA"},
            ],
            "edges": [],
        }
        rows = verify.framework_rows(consumer, graph)
        self.assertEqual(rows["ATLAS"], [("AML.T0051", 1)])
        self.assertEqual(rows["ATT&CK"], [("T1190", 1)])
        self.assertEqual(rows["CAPEC"], [("CAPEC-66", 1)])
        self.assertEqual(rows["CWE"], [("CWE-89", 1)])

    def test_missing_atlas_section_fails(self):
        with self.assertRaises(verify.VerifyFailure):
            verify.assert_readout_shape("### ATT&CK\n- none recorded\n")


class SampleSmokeTests(unittest.TestCase):
    def test_committed_samples_stay_labelled_sample(self):
        notes = verify.sample_smokes()
        self.assertEqual(len(notes), 2)
        for note in notes:
            self.assertIn("SAMPLE", note)


class EndToEndVerifyTests(unittest.TestCase):
    def test_verify_passes_with_expected_lanes_and_absent_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "findings"
            findings.mkdir()
            documents = {
                "findings-sqlmap.json": lane_document("sqlmap", "raw-sqlmap-clean.log", "active"),
                "findings-zap-passive.json": lane_document("zap", "raw-zap.json", "passive"),
                "findings-nuclei.json": lane_document("nuclei", "raw-nuclei.jsonl", "active"),
            }
            for name, document in documents.items():
                (findings / name).write_text(
                    dogfood_normalize.render(document), encoding="utf-8"
                )
            aggregate = {
                "schema": "mitred.findings/v1",
                "generated_at": PINNED_AT,
                "tool": "aggregate",
                "scan_kind": "active",
                "target_ref": TARGET,
                "scan_meta": {"missing_tools": "none"},
                "observations": [],
            }
            (root / "findings-all.json").write_text(json.dumps(aggregate), encoding="utf-8")
            (root / "consumer.json").write_text(
                json.dumps({"findings": [], "tested_by": []}), encoding="utf-8"
            )
            (root / "graph.json").write_text(
                json.dumps({"nodes": [], "edges": []}), encoding="utf-8"
            )
            readout = root / "readout.md"
            rc = verify.main(
                [
                    "--findings-dir", str(findings),
                    "--aggregate", str(root / "findings-all.json"),
                    "--consumer", str(root / "consumer.json"),
                    "--graph", str(root / "graph.json"),
                    "--expect-lanes", "sqlmap,zap-passive,nuclei",
                    "--readout-out", str(readout),
                    "--event", "push",
                    "--sha", "0" * 64,
                ]
            )
            self.assertEqual(rc, 0)
            text = readout.read_text(encoding="utf-8")
            self.assertIn("### ATLAS", text)
            self.assertIn("zap-active: not run (posture)", text)

    def test_verify_fails_when_expected_lane_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "findings").mkdir()
            aggregate = {
                "schema": "mitred.findings/v1",
                "generated_at": PINNED_AT,
                "tool": "aggregate",
                "scan_kind": "passive",
                "target_ref": TARGET,
                "observations": [],
            }
            (root / "findings-all.json").write_text(json.dumps(aggregate), encoding="utf-8")
            (root / "consumer.json").write_text(
                json.dumps({"findings": [], "tested_by": []}), encoding="utf-8"
            )
            (root / "graph.json").write_text(
                json.dumps({"nodes": [], "edges": []}), encoding="utf-8"
            )
            rc = verify.main(
                [
                    "--findings-dir", str(root / "findings"),
                    "--aggregate", str(root / "findings-all.json"),
                    "--consumer", str(root / "consumer.json"),
                    "--graph", str(root / "graph.json"),
                    "--expect-lanes", "sqlmap,zap-passive,nuclei,zap-active",
                    "--readout-out", str(root / "readout.md"),
                ]
            )
            self.assertEqual(rc, 1)

    def test_non_loopback_findings_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "findings-sqlmap.json"
            document = lane_document("sqlmap", "raw-sqlmap-clean.log", "active")
            document["target_ref"] = "http://203.0.113.10:8857"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaises(verify.VerifyFailure):
                verify.validate_findings_file(path)


if __name__ == "__main__":
    unittest.main()
