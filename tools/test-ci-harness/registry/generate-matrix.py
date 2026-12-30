#!/usr/bin/env python3
"""Generate the mitred test CI matrix from the registry.

The registry (registry/*.ci) is the source of truth for the test CI
workflow. Each <asset-name>-<scope>.ci file is a small declarative
registration: `key = value` lines, `#` comments, and repeatable
`source_repo`, `expected_output`, `settles` and `open_leg` keys.

This generator parses every registration, validates it (required keys
present, registration name matches the file name, referenced script
exists under ci-harness/scripts/, filename follows the
<asset-name>-<scope>.ci convention with scope matching the `scope`
field), and emits the GitHub Actions matrix JSON.

FACTORY SHAPE: each registration IS a triple — (asset-name, programme,
scope). The asset-name is derived from the file name (the part before
the `-<scope>.ci` suffix); the artefact name is derived from the
triple as `<asset-name>-<scope>`. The workflow's factory job
manufactures one job per triple from these fields — job identity,
script and artefact name all come from the triple, nothing else is
hand-maintained. A registration may carry `example = true`: it is a
synthetic EXAMPLE registration (extensibility demonstration) — it
appears in the matrix flagged `"example": true` and the workflow
never executes it.

    {"include": [{"programme": ..., "handle": ..., "registration": ...,
                  "asset_name": ..., "scope": ..., "artefact": ...,
                  "script": ..., "example": ...}, ...]}

Usage:
    generate-matrix.py [--check] [--out PATH]
                       [--only-asset A --only-programme P --only-scope S]

Without --out, the matrix JSON is printed to stdout (the workflow's
prepare/factory job consumes it that way). With --out, it is also
written to PATH (used to commit registry/matrix.generated.json as
the reviewed snapshot). --check validates only and prints a summary.

Single-triple mode: the three --only-* options select exactly one
triple. They must be given together and non-empty, and the triple
must match a registration exactly — otherwise the generator fails
closed (exit non-zero, no matrix emitted).

Exit code is non-zero on any validation failure. Stdlib only.
"""

import json
import re
import sys
from pathlib import Path

REGISTRY_DIR = Path(__file__).resolve().parent
HARNESS_ROOT = REGISTRY_DIR.parent

REQUIRED_KEYS = [
    "registration",
    "programme",
    "handle",
    "asset",
    "scope_type",
    "scope",
    "script",
]
REPEATABLE_KEYS = {"source_repo", "expected_output", "settles", "open_leg"}
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\.ci$")


def parse_ci(path):
    entry = {}
    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{path.name}:{lineno}: not a key = value line: {raw!r}")
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key in REPEATABLE_KEYS:
            entry.setdefault(key, []).append(value)
        elif key in entry:
            raise ValueError(f"{path.name}:{lineno}: duplicate key {key!r}")
        else:
            entry[key] = value
    return entry


def load_registry():
    entries = []
    errors = []
    for path in sorted(REGISTRY_DIR.glob("*.ci")):
        try:
            entry = parse_ci(path)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        for key in REQUIRED_KEYS:
            if key not in entry:
                errors.append(f"{path.name}: missing required key {key!r}")
        if entry.get("registration") != path.name:
            errors.append(
                f"{path.name}: registration field {entry.get('registration')!r} "
                "does not match file name"
            )
        if not NAME_RE.match(path.name):
            errors.append(f"{path.name}: filename breaks the <asset-name>-<scope>.ci convention")
        elif entry.get("scope") and not path.name.endswith(f"-{entry['scope']}.ci"):
            errors.append(
                f"{path.name}: filename scope suffix does not match scope = {entry['scope']!r}"
            )
        script = entry.get("script")
        if script and not (HARNESS_ROOT / script).is_file():
            errors.append(f"{path.name}: script {script!r} not found under ci-harness/")
        if not entry.get("source_repo"):
            errors.append(f"{path.name}: no source_repo recorded")
        # Triple derivation: (asset-name, programme, scope). The
        # asset-name is the file name minus the `-<scope>.ci` suffix;
        # the artefact name is `<asset-name>-<scope>`.
        scope = entry.get("scope")
        if scope and path.name.endswith(f"-{scope}.ci"):
            entry["asset_name"] = path.name[: -len(f"-{scope}.ci")]
            if not entry["asset_name"]:
                errors.append(f"{path.name}: empty asset-name in triple")
            entry["artefact"] = f"{entry.get('asset_name', '')}-{scope}"
        entry["example"] = entry.get("example", "").lower() == "true"
        entry["_file"] = path.name
        entries.append(entry)
    handles = [e.get("handle") for e in entries]
    if len(handles) != len(set(handles)):
        errors.append("duplicate handle across registrations")
    return entries, errors


def opt_value(argv, name):
    if name in argv:
        idx = argv.index(name)
        if idx + 1 < len(argv):
            return argv[idx + 1]
        return ""
    return None


def main(argv):
    check_only = "--check" in argv
    out_path = None
    if "--out" in argv:
        out_path = Path(argv[argv.index("--out") + 1])

    only = {
        "asset_name": opt_value(argv, "--only-asset"),
        "programme": opt_value(argv, "--only-programme"),
        "scope": opt_value(argv, "--only-scope"),
    }

    entries, errors = load_registry()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if any(v is not None for v in only.values()):
        # Single-triple mode: all three parts required, non-empty,
        # and the triple must match exactly one registration.
        if any(not v for v in only.values()):
            print(
                "ERROR: single-triple mode needs all three of "
                "--only-asset, --only-programme, --only-scope, non-empty",
                file=sys.stderr,
            )
            return 1
        entries = [
            e
            for e in entries
            if e.get("asset_name") == only["asset_name"]
            and e.get("programme") == only["programme"]
            and e.get("scope") == only["scope"]
        ]
        if len(entries) != 1:
            print(
                "ERROR: triple "
                f"({only['asset_name']}, {only['programme']}, {only['scope']}) "
                f"matched {len(entries)} registrations — fail closed",
                file=sys.stderr,
            )
            return 1

    matrix = {
        "include": [
            {
                "programme": e["programme"],
                "handle": e["handle"],
                "registration": e["registration"],
                "asset_name": e["asset_name"],
                "scope": e["scope"],
                "artefact": e["artefact"],
                "script": e["script"],
                "example": e["example"],
            }
            for e in entries
        ]
    }
    payload = json.dumps(matrix, indent=2) + "\n"
    if out_path is not None:
        out_path.write_text(payload)
        print(f"wrote {out_path} ({len(entries)} legs)", file=sys.stderr)
    if check_only:
        print(f"registry OK: {len(entries)} registrations, all scripts present")
        for e in entries:
            marker = " [EXAMPLE — not executed]" if e["example"] else ""
            print(
                f"  triple=({e['asset_name']}, {e['programme']}, {e['scope']})"
                f" artefact={e['artefact']} script={e['script']}{marker}"
            )
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
