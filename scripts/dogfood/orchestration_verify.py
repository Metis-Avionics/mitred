#!/usr/bin/env python3
"""orchestration_verify.py — the dogfood orchestration-verify assertions.

The dogfood.yml `orchestration-verify` job downloads the per-lane
findings artifacts, aggregates them, feeds the aggregate through the
real `mitred ingest-findings` consumer, and then runs this script to
assert the loop actually closed:

  1. every lane findings file + the aggregate conform to
     `mitred.findings/v1` (validated with the security lane's own
     validator, `scripts/security/validate_findings.py`, against
     `.scanning/findings-schema.json` — one schema implementation);
  2. every `target_ref` is a loopback origin (fail-closed, same guard
     as normalize.py);
  3. the rendered readout carries ALL FIVE framework sections
     (ATT&CK / D3FEND / CAPEC / CWE / ATLAS) — an empty section says
     "none recorded" explicitly, never omitted (the ATLAS section in
     particular: present-but-empty is a pass, absent is a failure);
  4. the sample-fixture smokes are labelled SAMPLE: the committed
     `data/samples/atlas-sample.json` + `data/samples/nvd-sample.json`
     must still declare their authored-sample provenance, so sample
     data can never silently pass as live intel.

Lane presence policy (`--expect-lanes`): lanes named there MUST have a
findings file or the verify fails; lanes present but not expected are
recorded; expected-absent lanes (e.g. zap-active on push/PR, where the
active lane is weekly/dispatch-only by posture) are recorded as
"not run (posture)" in the readout — absence is stated, never silent.

usage:
    orchestration_verify.py \
        --findings-dir artifacts/dogfood/findings \
        --aggregate artifacts/dogfood/findings-all.json \
        --consumer artifacts/dogfood/consumer.json \
        --graph artifacts/dogfood/graph.json \
        --expect-lanes sqlmap,zap-passive,nuclei \
        --readout-out artifacts/dogfood/readout.md \
        [--event push] [--sha <64-hex>]

Exit 0 = every assertion held; exit 1 = a named assertion failed
(the readout is still written when possible, so the artifact shows
what was seen). Stdlib only.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import importlib.util
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from normalize import LoopbackRefusal, assert_loopback_origin  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / ".scanning" / "findings-schema.json"
VALIDATOR_PATH = REPO_ROOT / "scripts" / "security" / "validate_findings.py"
ATLAS_SAMPLE = REPO_ROOT / "data" / "samples" / "atlas-sample.json"
NVD_SAMPLE = REPO_ROOT / "data" / "samples" / "nvd-sample.json"

FRAMEWORKS = ["ATT&CK", "D3FEND", "CAPEC", "CWE", "ATLAS"]
# Lane name -> findings filename the lane uploads.
LANE_FILES = {
    "sqlmap": "findings-sqlmap.json",
    "zap-passive": "findings-zap-passive.json",
    "zap-active": "findings-zap-active.json",
    "nuclei": "findings-nuclei.json",
}


class VerifyFailure(Exception):
    """A named orchestration assertion failed."""


def load_validator():
    spec = importlib.util.spec_from_file_location(
        "mitred_security_validate_findings", VALIDATOR_PATH
    )
    if spec is None or spec.loader is None:
        raise VerifyFailure(f"cannot load the findings validator at {VALIDATOR_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_findings_file(path: Path) -> dict:
    """Schema-validate one findings file; return the parsed document."""
    if not path.is_file():
        raise VerifyFailure(f"findings file missing: {path}")
    validator = load_validator()
    schema = validator.load_and_check_schema(str(SCHEMA_PATH))
    document = validator.load_json(str(path))
    violations: list[str] = []
    validator.validate(document, schema, "$", violations, schema)
    if violations:
        raise VerifyFailure(f"{path.name}: mitred.findings/v1 violations: {violations}")
    if document.get("schema") != "mitred.findings/v1":
        raise VerifyFailure(f"{path.name}: schema is {document.get('schema')!r}, want 'mitred.findings/v1'")
    try:
        assert_loopback_origin(str(document.get("target_ref", "")))
    except LoopbackRefusal as error:
        raise VerifyFailure(f"{path.name}: {error}") from error
    return document


def framework_rows(consumer: dict, graph: dict) -> dict[str, list[tuple[str, int]]]:
    """Count framework ids from the consumer document + ontology graph.

    Mirrors live-loop.yml's readout assembly (same shapes): ATT&CK /
    ATLAS / CWE from consumer findings, CAPEC / D3FEND from graph node
    URNs, ATLAS falling back to graph URNs when consumer rows carry
    none. Every framework key is always present in the result.
    """
    findings = consumer.get("findings", [])
    node_ids = [node.get("id", "") for node in graph.get("nodes", [])]

    def counted(ids) -> list[tuple[str, int]]:
        return sorted(collections.Counter(ids).items())

    atlas = counted(i for f in findings for i in f.get("atlas_ids", []))
    if not atlas:
        atlas = counted(
            n.rsplit(":", 1)[1] for n in node_ids if n.startswith("urn:mitred:atlas:")
        )
    return {
        "ATT&CK": counted(i for f in findings for i in f.get("attack_ids", [])),
        "D3FEND": counted(
            n.rsplit(":", 1)[1] for n in node_ids if n.startswith("urn:mitred:d3fend:")
        ),
        "CAPEC": counted(
            n.rsplit(":", 1)[1] for n in node_ids if n.startswith("urn:mitred:capec:")
        ),
        "CWE": counted(f["cwe"] for f in findings if f.get("cwe")),
        "ATLAS": atlas,
    }


def render_readout(
    *,
    event: str,
    sha: str,
    lane_status: dict[str, str],
    lane_documents: dict[str, dict],
    consumer: dict,
    graph: dict,
    sample_notes: list[str],
    generated_at: str | None = None,
) -> str:
    rows = framework_rows(consumer, graph)
    lines = [
        "# mitred dogfood readout — orchestration verify",
        "",
        "## Provenance",
        f"- generated_at: {generated_at or datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- event: {event} @ {sha}",
        "- target: loopback fixture only (mitred-serve, http://127.0.0.1:8857, booted per lane runner)",
        "",
        "## Lanes",
        "",
    ]
    for lane in sorted(LANE_FILES):
        status = lane_status.get(lane, "not run (posture)")
        document = lane_documents.get(lane)
        if document is not None:
            observations = document.get("observations", [])
            severities = collections.Counter(o.get("severity", "unknown") for o in observations)
            histogram = ", ".join(f"{k}={v}" for k, v in sorted(severities.items())) or "clean"
            lines.append(
                f"- {lane}: {status} — {document.get('tool')} {document.get('scan_kind')}, "
                f"{len(observations)} observations ({histogram})"
            )
        else:
            lines.append(f"- {lane}: {status}")
    lines += [
        "",
        "## Findings summary",
        f"- consumer findings: {len(consumer.get('findings', []))}",
        f"- tested_by rows: {len(consumer.get('tested_by', []))}",
        f"- graph nodes: {len(graph.get('nodes', []))}, edges: {len(graph.get('edges', []))}",
        "",
        "## Framework coverage",
        "",
    ]
    for framework in FRAMEWORKS:
        lines.append(f"### {framework}")
        if rows[framework]:
            lines += [f"- {ident} (count {count})" for ident, count in rows[framework]]
        else:
            lines.append("- none recorded")
        lines.append("")
    lines += ["## Sample-fixture smokes (labelled sample — not live intel)", ""]
    lines += [f"- {note}" for note in sample_notes] or ["- none run"]
    lines.append("")
    return "\n".join(lines)


def assert_readout_shape(readout: str) -> None:
    """The ATLAS section (and every framework section) must be present;
    empty is explicit, absent is a failure."""
    for framework in FRAMEWORKS:
        heading = f"### {framework}"
        if heading not in readout:
            raise VerifyFailure(f"readout is missing the {framework} section ({heading!r})")
    atlas_section = readout.split("### ATLAS", 1)[1]
    if "none recorded" not in atlas_section and "AML." not in atlas_section:
        raise VerifyFailure(
            "ATLAS section is present but neither lists AML.* ids nor says 'none recorded'"
        )


def sample_smokes() -> list[str]:
    """Assert the committed samples still declare authored-sample
    provenance. Returns readout notes; raises VerifyFailure otherwise.
    These are SAMPLE fixtures — this smoke proves shape + labelling,
    never live ATLAS/NVD coverage."""
    notes: list[str] = []

    atlas = json.loads(ATLAS_SAMPLE.read_text(encoding="utf-8"))
    provenance = json.dumps(atlas.get("provenance", {})).lower()
    if "sample" not in provenance:
        raise VerifyFailure(
            "data/samples/atlas-sample.json no longer declares sample provenance — "
            "sample data must stay labelled sample"
        )
    techniques = atlas.get("techniques") or {}
    notes.append(
        f"ATLAS sample fixture: provenance declares authored sample; "
        f"{len(techniques)} technique rows in the sample shape (SAMPLE, not the live ATLAS bundle)"
    )

    nvd = json.loads(NVD_SAMPLE.read_text(encoding="utf-8"))
    provenance = json.dumps(nvd.get("provenance", {})).lower()
    if "sample" not in provenance:
        raise VerifyFailure(
            "data/samples/nvd-sample.json no longer declares sample provenance — "
            "sample data must stay labelled sample"
        )
    vulnerabilities = nvd.get("vulnerabilities") or []
    notes.append(
        f"vuln-intel sample fixture (NVD shape): provenance declares authored sample; "
        f"{len(vulnerabilities)} vulnerability rows in the sample shape (SAMPLE, not a live feed)"
    )
    return notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings-dir", required=True)
    parser.add_argument("--aggregate", required=True)
    parser.add_argument("--consumer", required=True)
    parser.add_argument("--graph", required=True)
    parser.add_argument(
        "--expect-lanes",
        default="sqlmap,zap-passive,nuclei",
        help="comma-separated lanes that MUST have produced findings",
    )
    parser.add_argument("--readout-out", required=True)
    parser.add_argument("--event", default="unknown")
    parser.add_argument("--sha", default="unknown")
    args = parser.parse_args(argv)

    findings_dir = Path(args.findings_dir)
    expected = [lane.strip() for lane in args.expect_lanes.split(",") if lane.strip()]
    unknown = [lane for lane in expected if lane not in LANE_FILES]
    if unknown:
        print(f"orchestration_verify: unknown lanes {unknown}; known: {sorted(LANE_FILES)}", file=sys.stderr)
        return 1

    lane_status: dict[str, str] = {}
    lane_documents: dict[str, dict] = {}
    failures: list[str] = []

    for lane, filename in LANE_FILES.items():
        path = findings_dir / filename
        if path.is_file():
            try:
                lane_documents[lane] = validate_findings_file(path)
                lane_status[lane] = "ran"
            except VerifyFailure as error:
                lane_status[lane] = "FAILED validation"
                failures.append(str(error))
        elif lane in expected:
            lane_status[lane] = "MISSING (expected lane produced no findings)"
            failures.append(f"expected lane {lane} produced no {filename}")
        else:
            lane_status[lane] = "not run (posture)"

    try:
        validate_findings_file(Path(args.aggregate))
    except VerifyFailure as error:
        failures.append(f"aggregate: {error}")

    consumer: dict = {}
    graph: dict = {}
    for label, raw_path, sink in (
        ("consumer", args.consumer, "consumer"),
        ("graph", args.graph, "graph"),
    ):
        path = Path(raw_path)
        if not path.is_file():
            failures.append(f"{label} document missing: {path} (mitred ingest-findings did not emit it)")
            continue
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as error:
            failures.append(f"{label} document is not JSON: {error}")
            continue
        if sink == "consumer":
            consumer = parsed
        else:
            graph = parsed

    sample_notes: list[str] = []
    try:
        sample_notes = sample_smokes()
    except (VerifyFailure, ValueError, OSError) as error:
        failures.append(f"sample smoke: {error}")

    readout = render_readout(
        event=args.event,
        sha=args.sha,
        lane_status=lane_status,
        lane_documents=lane_documents,
        consumer=consumer,
        graph=graph,
        sample_notes=sample_notes,
    )
    try:
        assert_readout_shape(readout)
    except VerifyFailure as error:
        failures.append(str(error))

    out = Path(args.readout_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(readout, encoding="utf-8")
    print(readout)

    if failures:
        for failure in failures:
            print(f"orchestration_verify: FAIL: {failure}", file=sys.stderr)
        return 1
    print("orchestration_verify: all assertions held", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
