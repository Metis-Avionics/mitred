#!/usr/bin/env python3
"""normalize.py — dogfood-lane normaliser: raw scanner output → mitred.findings/v1.

This is deliberately NOT a second implementation of the mapping rules.
The mapping contract lives in `.scanning/findings-schema.json`
(`x-mitred-mapping`) and its one implementation is
`scripts/security/normalize_findings.py` (the security.yml lane). This
wrapper loads that module and adds only what the dogfood lane needs on
top:

  * a fail-closed LOOPBACK assertion — the `--target` origin and every
    target named inside the raw output (sqlmap `target URL:` lines, ZAP
    `site[].@name` + instance URIs, Nuclei `host`/`matched-at`) must be
    loopback (`127.0.0.1`, `localhost`, `::1`) or the run is refused
    with exit 2 and NO output file is written. Dogfood targets are the
    loopback fixture only, never production or third-party hosts; the
    guardrail travels in the normaliser, not just in the workflow.
  * DETERMINISTIC output — observations sorted by id, `scan_meta`
    values stringified, JSON keys sorted, and `--generated-at` pins the
    emission timestamp so fixture runs are byte-stable (CI omits the
    pin and gets the real emission time).
  * `--fail-on high|critical` — same strict-gate semantics as the
    security lane (exit 2 after the file is written, so the artifact
    still uploads).

usage:
    normalize.py --tool sqlmap|zap|nuclei --input <raw> --output <json> \
        --scan-kind passive|active --target http://127.0.0.1:8857 \
        [--scan-meta '{"k":"v"}'] [--generated-at 2026-01-01T00:00:00Z] \
        [--fail-on high]

Stdlib only. Unit tests: `python3 -m unittest discover -s scripts/dogfood`.
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

SCHEMA_NAME = "mitred.findings/v1"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
GENERATED_AT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": -1}

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_NORMALIZER = REPO_ROOT / "scripts" / "security" / "normalize_findings.py"


class LoopbackRefusal(Exception):
    """A non-loopback target was named — refuse, write nothing."""


def load_security_normalizer():
    """Load scripts/security/normalize_findings.py as a module (the one
    mapping implementation; see module docstring)."""
    spec = importlib.util.spec_from_file_location(
        "mitred_security_normalize_findings", SECURITY_NORMALIZER
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the security-lane normaliser at {SECURITY_NORMALIZER}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def assert_loopback_url(url: str, what: str) -> str:
    """Assert `url` is an http(s) loopback origin/URL; return it unchanged.

    Fail-closed: unparseable, non-http(s), missing host, or any host
    outside LOOPBACK_HOSTS is a refusal. Userinfo is refused too — a
    dogfood target never carries credentials.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise LoopbackRefusal(f"{what}: refusing non-http(s) target {url!r}")
    if parsed.username or parsed.password:
        raise LoopbackRefusal(f"{what}: refusing target with embedded credentials {url!r}")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise LoopbackRefusal(
            f"{what}: refusing non-loopback target {url!r} "
            f"(dogfood targets are loopback fixtures only: {sorted(LOOPBACK_HOSTS)})"
        )
    return url


def assert_loopback_origin(target: str) -> str:
    """The findings `target_ref` contract: scheme://loopback-host:port,
    no path/query/fragment (`.scanning/findings-schema.json`)."""
    assert_loopback_url(target, "--target")
    parsed = urlparse(target)
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise LoopbackRefusal(f"--target: refusing non-origin target {target!r} (want scheme://host:port)")
    if parsed.port is None:
        raise LoopbackRefusal(f"--target: refusing target without an explicit port {target!r}")
    return target.rstrip("/")


def assert_raw_targets_loopback(tool: str, raw: str) -> None:
    """Every target the raw scanner output names must be loopback.

    A scanner pointed somewhere else must not be laundered into a
    loopback findings file by passing a loopback `--target`.
    """
    if tool == "sqlmap":
        for url in re.findall(r"target URL: (\S+)", raw):
            assert_loopback_url(url, "sqlmap log target URL")
    elif tool == "zap":
        report = json.loads(raw)
        for site in report.get("site") or []:
            name = site.get("@name")
            if name:
                assert_loopback_url(name, "zap report site @name")
            for alert in site.get("alerts") or []:
                for instance in alert.get("instances") or []:
                    uri = instance.get("uri")
                    if uri:
                        assert_loopback_url(uri, "zap alert instance uri")
    elif tool == "nuclei":
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue  # broken lines are counted by the mapping layer, not hidden here
            for field in ("host", "matched-at"):
                value = event.get(field)
                if value:
                    assert_loopback_url(str(value), f"nuclei {field}")
    else:  # pragma: no cover - argparse choices guard this
        raise ValueError(f"unknown tool {tool!r}")


def normalize(
    tool: str,
    raw: str,
    scan_kind: str,
    meta: dict,
    target: str,
    generated_at: str | None = None,
) -> dict:
    """Raw scanner output → deterministic mitred.findings/v1 document."""
    target = assert_loopback_origin(target)
    assert_raw_targets_loopback(tool, raw)
    if generated_at is not None and not GENERATED_AT_RE.match(generated_at):
        raise ValueError(f"--generated-at must be YYYY-MM-DDTHH:MM:SSZ, got {generated_at!r}")

    module = load_security_normalizer()
    mapper = {
        "sqlmap": module.normalize_sqlmap,
        "zap": module.normalize_zap,
        "nuclei": module.normalize_nuclei,
    }[tool]
    # scan_meta values are strings by contract; stringify deterministically.
    clean_meta = {str(k): str(v) for k, v in sorted(meta.items())}
    document = mapper(raw, scan_kind, clean_meta, target)

    if document.get("schema") != SCHEMA_NAME:
        raise RuntimeError(f"mapping layer emitted schema {document.get('schema')!r}, want {SCHEMA_NAME!r}")
    document["target_ref"] = target
    document["generated_at"] = generated_at or datetime.datetime.now(
        datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    document["scan_meta"] = {str(k): str(v) for k, v in sorted(document.get("scan_meta", {}).items())}
    document["observations"] = sorted(
        document.get("observations", []), key=lambda obs: (obs.get("id", ""), obs.get("tool_id", ""))
    )
    return document


def render(document: dict) -> str:
    """Deterministic serialisation: sorted keys, stable indent, final LF."""
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def fail_on_hit(document: dict, fail_on: str | None) -> bool:
    if fail_on is None:
        return False
    floor = SEVERITY_RANK[fail_on]
    return any(
        SEVERITY_RANK.get(obs.get("severity", "unknown"), -1) >= floor
        for obs in document.get("observations", [])
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, choices=["sqlmap", "zap", "nuclei"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--scan-kind", required=True, choices=["passive", "active"])
    parser.add_argument("--target", required=True, help="loopback origin, e.g. http://127.0.0.1:8857")
    parser.add_argument("--scan-meta", default="{}", help="JSON object of scan provenance")
    parser.add_argument("--generated-at", default=None, help="pin emission time (fixture determinism)")
    parser.add_argument("--fail-on", choices=["high", "critical"], default=None)
    args = parser.parse_args(argv)

    try:
        meta = json.loads(args.scan_meta)
        if not isinstance(meta, dict):
            raise ValueError("--scan-meta must be a JSON object")
        raw = Path(args.input).read_text(encoding="utf-8")
        document = normalize(args.tool, raw, args.scan_kind, meta, args.target, args.generated_at)
    except LoopbackRefusal as error:
        print(f"dogfood normalize: REFUSED (fail-closed): {error}", file=sys.stderr)
        return 2
    except (ValueError, OSError, RuntimeError) as error:
        print(f"dogfood normalize: {error}", file=sys.stderr)
        return 1

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(document), encoding="utf-8")

    counted: dict[str, int] = {}
    for observation in document["observations"]:
        counted[observation["severity"]] = counted.get(observation["severity"], 0) + 1
    histogram = ", ".join(f"{k}={v}" for k, v in sorted(counted.items())) or "clean"
    print(
        f"dogfood normalize: {args.tool} {args.scan_kind}: "
        f"{len(document['observations'])} observations ({histogram}) -> {out}"
    )

    if fail_on_hit(document, args.fail_on):
        print(
            f"dogfood normalize: STRICT GATE — observations at/above {args.fail_on} "
            "(file written for the artifact upload; the lane fails)",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
