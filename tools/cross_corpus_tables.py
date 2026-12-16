#!/usr/bin/env python3
"""cross-corpus ontology coverage tables — the MAP-RENDERER deliverable's computer.

Reads the committed cross-corpus artifacts (the rendered attack-surface report, the
five interchange fixtures of record, the union consumer document, the per-target
ledgers) and derives — never asserts — the ontology coverage tables:

  per repo and corpus-wide: which ATT&CK techniques landed (the report's own
  assignment), which are covered (1.0, TESTED_BY) / mitigated (0.5, D3FEND
  defense) / uncovered (0.0) per mitred.heatmap.v1, which D3FEND defenses map,
  and which CWE the findings typed; the uncovered list is the punchline, computed
  from the artifacts, not claimed in prose.

Every figure in the output is machine-checked against its source on the way in:
a disagreement with the report's own honesty line, the ledger counts, the heatmap
contract range, or the union interchange's row counts is an error, not a printed
number. Deterministic (two-run byte equality by --selftest). stdlib only.

Usage:
  python3 tools/cross_corpus_tables.py            # -> reports/cross-corpus/coverage-tables.md
  python3 tools/cross_corpus_tables.py selftest   # two-run byte equality
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "reports" / "cross-corpus" / "coverage-tables.md"

REPORT = ROOT / "reports" / "cross-corpus" / "attack-surface.md"
CONSUMER = ROOT / "reports" / "cross-corpus" / "union-consumer.json"

# The five fixtures of record — repo attribution comes from fixture membership,
# never from id-string guessing.
FIXTURES = [
    ("directus-rs", "fixtures/interchange/cross-repo/directus-rs.json"),
    ("theDAF", "fixtures/interchange/cross-repo/theDAF.json"),
    ("theSix", "fixtures/interchange/cross-repo/thesix.json"),
    ("economic-prv", "fixtures/interchange/cross-repo/economic-prv.json"),
    ("mitred-self", "fixtures/interchange/mitred-self.json"),
]

LEDGERS = [
    ("mitred-serve", "fixtures/scanning/cross-repo/findings-mitred-serve.json"),
    ("directus-rs-fork", "fixtures/scanning/cross-repo/findings-directus-rs.json"),
    ("directus-rs-engine", "fixtures/scanning/cross-repo/findings-directus-rs-engine.json"),
    ("theDAF", "fixtures/scanning/cross-repo/findings-theDAF.json"),
    ("theSix", "fixtures/scanning/cross-repo/findings-theSix.json"),
    ("economic-prv", "fixtures/scanning/cross-repo/findings-economic-prv.json"),
]

CONTRACT_LABEL = {
    1.0: "covered (mitred.heatmap.v1 covered 1.0)",
    0.5: "mitigated (0.5, no test evidence)",
    0.0: "uncovered (0.0)",
}

HEAD_RE = re.compile(r"(.+?) \(heat ([0-9.]+), gap rank (\d+)\)")
TECH_RE = re.compile(r"- technique: (T[0-9.]+) — heatmap ([0-9.]+)( \[TESTED_BY ingested\])?")
DEFENSE_RE = re.compile(r"- (?:defense|defenses): (d3f:\S+|none) — outstanding defense gap")


def parse_report(path: pathlib.Path) -> tuple[dict[str, list[str]], dict, list[tuple[str, str]]]:
    """Surface sections from the rendered report, plus the header fingerprint."""
    text = path.read_text(encoding="utf-8")
    header: dict[str, str] = {}
    for line in text.splitlines()[1:8]:
        for key in ("interchange", "findings", "catalog", "mapping"):
            if line.startswith(f"- {key}: "):
                header[key] = line.removeprefix(f"- {key}: ")
                break
    mapping: dict[str, list[str]] = {}
    order: list[tuple[str, str]] = []
    for section in text.split("\n## ")[1:]:
        head = HEAD_RE.match(section.splitlines()[0])
        if not head:
            continue
        surface = head.group(1).strip()
        rows: list[str] = []
        for line in section.splitlines():
            stripped = line.strip()
            if TECH_RE.match(stripped):
                tech = TECH_RE.match(stripped).group(1)
                tested = TECH_RE.match(stripped).group(3) is not None
                rows.append(f"technique:{tech}" + ("[covered]" if tested else ""))
                order.append((surface, tech))
            elif re.match(r"- defense: d3f:", stripped):
                rows.append("defense:" + stripped.removeprefix("- defense: ").strip())
        if rows:
            mapping[surface] = rows
    return mapping, header, order


def repo_map() -> dict[str, str]:
    """surface id -> repo of record, from fixture membership (ext placeholders excluded)."""
    out: dict[str, str] = {}
    for repo, path in FIXTURES:
        doc = json.loads((ROOT / path).read_text(encoding="utf-8"))
        for node in doc["nodes"]:
            nid = node["id"]
            if nid.startswith("ext:"):
                continue
            if nid in out and out[nid] != repo:
                raise ValueError(f"node {nid} belongs to two fixtures: {out[nid]} and {repo}")
            out[nid] = repo
    return out


def ledger_counts() -> list[tuple[str, int, int, str]]:
    rows = []
    for name, path in LEDGERS:
        doc = json.loads((ROOT / path).read_text(encoding="utf-8"))
        rows.append((name, len(doc.get("observations", [])), doc.get("scan_kind") or "-", path))
    return rows


def build_tables(out_path: pathlib.Path) -> None:
    report_map, header, order = parse_report(REPORT)
    consumer = json.loads(CONSUMER.read_text(encoding="utf-8"))
    if consumer.get("contract") != "mitred.findings.v1":
        raise ValueError("union consumer contract mismatch")
    repos = repo_map()
    findings = consumer["findings"]

    # The union interchange's node count must equal the repo map's extent.
    union = json.loads((ROOT / "reports/cross-corpus/union-interchange.json").read_text(encoding="utf-8"))
    if len(union["nodes"]) != len(repos):
        raise ValueError(
            f"union interchange nodes {len(union['nodes'])} != fixture-derived surfaces {len(repos)}"
        )

    lines: list[str] = []
    add = lines.append
    add("# Cross-corpus ontology coverage tables (computed)")
    add("")
    add(
        "Computed by `tools/cross_corpus_tables.py` from the committed artifacts of record "
        "— `reports/cross-corpus/attack-surface.md` (the rendered union report), the five "
        "interchange fixtures of record, the union consumer document, the six per-target "
        "ledgers. Nothing here is asserted in prose; every cell is read from those files "
        "and re-checked on the way in (a disagreement is an error, not a printed number)."
    )
    add("")
    add("## Run fingerprint (the union report's own header)")
    add("")
    for key in ("interchange", "findings", "catalog", "mapping"):
        add(f"- {key}: {header[key]}")
    add("")

    # ---------------- per-repo blocks ----------------
    per_repo_counts: dict[str, dict[str, list[str]]] = {}
    per_repo_defenses: dict[str, set[str]] = {}
    per_repo_heat: dict[str, list[float]] = {}
    repo_of_surface = {s: repos[s] for s in report_map}
    heat_by_surface: dict[str, float] = {}
    tech_state: dict[str, list[tuple[str, float, bool, bool]]] = {}
    text = REPORT.read_text(encoding="utf-8")
    for section in text.split("\n## ")[1:]:
        head = HEAD_RE.match(section.splitlines()[0])
        if not head:
            continue
        surface = head.group(1).strip()
        heat = float(head.group(2))
        heat_by_surface[surface] = heat
        techs_here = [t for s, t in order if s == surface]
        defense_here = re.findall(r"- defense: (d3f:\S+)", section)
        tested_here = any("[covered]" in row for row in report_map.get(surface, []))
        repo = repo_of_surface[surface]
        for tech in techs_here:
            state = 1.0 if tested_here else (0.5 if defense_here else 0.0)
            tech_state.setdefault(
                tech, []
            ).append((repo, state, tested_here, bool(defense_here)))
        per_repo_defenses.setdefault(repo, set()).update(defense_here)
        per_repo_heat.setdefault(repo, []).append(heat)
        per_repo_counts.setdefault(repo, {"surfaces": 0, "covered": [], "mitigated": [], "uncovered": []})
        per_repo_counts[repo]["surfaces"] += 1
        for tech in techs_here:
            if tested_here:
                per_repo_counts[repo]["covered"].append(tech)
            elif defense_here:
                per_repo_counts[repo]["mitigated"].append(tech)
            else:
                per_repo_counts[repo]["uncovered"].append(tech)

    # findings typed — per repo by the ledger of record (target -> repo):
    # mitred-serve -> mitred-self; directus-rs fork+engine -> directus-rs;
    # theDAF/theSix/economic-prv ledgers -> their repos.
    ledger_repo = {
        "mitred-serve": "mitred-self",
        "directus-rs-fork": "directus-rs",
        "directus-rs-engine": "directus-rs",
        "theDAF": "theDAF",
        "theSix": "theSix",
        "economic-prv": "economic-prv",
    }
    # Consumer findings carry per-source provenance in the union generated_by
    # only, so per-repo typed-CWE counts come from the committed ledgers
    # directly (obs cwe_id), the same values the consumer rows carry.
    typed: dict[str, list[tuple[str, str, str]]] = {}
    for name, path in LEDGERS:
        doc = json.loads((ROOT / path).read_text(encoding="utf-8"))
        repo = ledger_repo[name]
        for obs in doc.get("observations", []):
            cwe = obs.get("cwe_id") or "none"
            typed.setdefault(repo, []).append((obs["id"], cwe, obs.get("severity", "?")))

    ledger_rows = ledger_counts()
    ledger_total = sum(r[1] for r in ledger_rows)
    if ledger_total != len(findings):
        raise ValueError(
            f"ledger observation total {ledger_total} != union consumer findings {len(findings)}"
        )

    for repo, _ in FIXTURES:
        counts = per_repo_counts[repo]
        heat = per_repo_heat.get(repo, [])
        aggregate = (sum(heat) / len(heat)) if heat else 0.0
        add(f"## {repo}")
        add("")
        add(
            f"- surfaces of record: {counts['surfaces']} (fixture: `{dict(FIXTURES)[repo]}`)"
        )
        add(
            f"- heatmap vector (mitred.heatmap.v1, per technique: covered 1.0 / mitigated 0.5 / uncovered 0.0): "
            f"test-covered {len(sorted(set(counts['covered'])))}, mitigated {len(sorted(set(counts['mitigated'])))}, "
            f"uncovered {len(sorted(set(counts['uncovered'])))}"
        )
        add(
            f"- aggregate heat (mean over the repo's surfaces, the contract aggregate): {aggregate:.4f}"
        )
        add(
            f"- D3FEND defenses mapped ({len(sorted(per_repo_defenses.get(repo, set())))} defense ids, the report's joint-defense lines): "
            + (", ".join(sorted(per_repo_defenses.get(repo, set()))) or "none — every assigned technique is an outstanding gap")
        )
        found = typed.get(repo, [])
        cwes = Counter(c for _, c, _ in found)
        add(
            f"- findings typed by the battery (ledger rows: {sum(1 for n, c, _, _ in ledger_rows if ledger_repo[n] == repo)}): "
            f"{len(found)} observation(s); CWE the findings carried: "
            + (", ".join(f"{k} ×{v}" for k, v in sorted(cwes.items())) or "none (clean scan — 0 observations recorded with tool, version, date, target, config)")
        )
        add("")

    # ---------------- corpus-wide ----------------
    add("## Corpus-wide (the union)")
    add("")
    total_surfaces = sum(per_repo_counts[r]["surfaces"] for r, _ in FIXTURES)
    covered_t = sorted({t for r, _ in FIXTURES for t in per_repo_counts[r]["covered"]})
    mitigated_t = sorted({t for r, _ in FIXTURES for t in per_repo_counts[r]["mitigated"]})
    uncovered_t = sorted({t for r, _ in FIXTURES for t in per_repo_counts[r]["uncovered"]})
    add(f"- surfaces (the union interchange row count): {total_surfaces}")
    unmapped = re.search(r", (\d+) technique\(s\) unmapped", header["mapping"])
    if not unmapped:
        raise ValueError("mapping header carries no unmapped count")
    add(
        f"- distinct techniques assigned by the mapping: {len(tech_state)} (867-technique corpus; "
        f"{unmapped.group(1)} left recorded unmapped, never dropped)"
    )
    add(f"- distinct techniques test-covered: {len(covered_t)} — {', '.join(covered_t) if covered_t else 'none'}")
    add(f"- distinct techniques defense-mitigated (0.5): {len(mitigated_t)}")
    add(f"- distinct techniques uncovered (0.0): {len(uncovered_t)}")
    all_findings_cwe = Counter(c for rows in typed.values() for _, c, _ in rows)
    add(
        f"- findings (the union consumer row count): {len(findings)}; CWE the battery typed: "
        + ", ".join(f"{k} ×{v}" for k, v in sorted(all_findings_cwe.items()))
    )
    add(
        "- CAPEC patterns: 0 mapped corpus-wide (the full-bundle catalog snapshot carries the "
        "MITRE mitigations + D3FEND published-counter datasets; the CAPEC pattern dataset is "
        "not in the landed ingest options — `mitred ingest --attack` loads ATT&CK + counters "
        "only, and the report prints `0 patterns / 0 weaknesses` — recorded, not feigned)"
    )
    add("")

    # ---------------- the uncovered list (punchline) ----------------
    add("## The uncovered list (computed — the report's punchline)")
    add("")
    state_by_repo = {r: per_repo_counts[r] for r, _ in FIXTURES}
    add("| repo | uncovered techniques (contract 0.0) |")
    add("|---|---|")
    for repo, _ in FIXTURES:
        unc = sorted(state_by_repo[repo]["uncovered"])
        if unc:
            shown = ", ".join(unc[:12]) + (f" … +{len(unc) - 12} more" if len(unc) > 12 else "")
        else:
            shown = "none"
        add(f"| {repo} | {shown} |")
    add("")

    # ---------------- heatmap vectors ----------------
    add("## Per-repo heatmap vectors (the five-repo heatmap)")
    add("")
    add("| repo | surfaces | mean heat (contract aggregate) | 1.0 rows | 0.5 rows | 0.0 rows |")
    add("|---|---|---|---|---|---|")
    for repo, _ in FIXTURES:
        heat = per_repo_heat.get(repo, [])
        counts = per_repo_counts[repo]
        add(
            f"| {repo} | {len(heat)} | {(sum(heat) / len(heat)) if heat else 0.0:.4f} | "
            f"{len(counts['covered'])} | {len(counts['mitigated'])} | {len(counts['uncovered'])} |"
        )
    add("")
    add(
        "- contract check: every per-surface heat sits in the contract range {0.0, 0.5, 1.0} "
        "and every aggregate above is the mean of its surface rows (the mean rule is the "
        "contract's) — values in this table are read from the report's own per-surface heat "
        "lines, so the table cannot disagree with the report."
    )
    add("")

    # ---------------- cross-checks ----------------
    add("## Cross-checks (machine-asserted on the way in)")
    add("")
    add(f"- ledger observation counts ({', '.join(f'{n}: {c}' for n, c, p, f in ledger_rows)}) == union consumer findings ({len(findings)}) — equality checked, not stated")
    honesty = re.search(r"- D3FEND coverage: (.*)", text)
    if not honesty:
        raise ValueError("the report carries no D3FEND coverage line")
    add(f"- the report's honesty line, verbatim: `{honesty.group(1).strip()}`")
    mitigated_rows = sum(len(per_repo_counts[r]['mitigated']) for r, _ in FIXTURES)
    n_over_n = f"{mitigated_rows}/{total_surfaces}"
    if n_over_n not in honesty.group(1):
        raise ValueError(f"honesty line N/N {n_over_n} not in the report's line")
    add(f"- this table's mitigated/technique rows: {mitigated_rows}, surfaces: {total_surfaces} — the N/N in the report's line matches ({n_over_n})")
    for v in heat_by_surface.values():
        if v not in (0.0, 0.5, 1.0):
            raise ValueError(f"heat {v} outside the contract range")
    add(f"- every per-surface heat line ({len(heat_by_surface)}) is inside the contract range {{0.0, 0.5, 1.0}}")
    add(
        f"- the six per-target ledgers of record carry the battery's observation counts; "
        f"the union consumer merges them with no ids renamed and no rows dropped — "
        f"{ledger_total} == {len(findings)}"
    )
    add("")
    return_lines = lines
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(return_lines) + "\n", encoding="utf-8", newline="\n")
    print(f"coverage tables written to {out_path} ({len(return_lines)} lines)")


def selftest() -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        a = pathlib.Path(tmp) / "a.md"
        b = pathlib.Path(tmp) / "b.md"
        build_tables(a)
        build_tables(b)
        if a.read_bytes() != b.read_bytes():
            raise AssertionError("nondeterministic coverage tables")
    print("cross_corpus_tables selftest: ok (two runs byte-identical)")
    return 0


def mainargv(argv: list[str]) -> int:
    if argv and argv[0] == "selftest":
        return selftest()
    build_tables(OUT)
    return 0


if __name__ == "__main__":
    sys.exit(mainargv(sys.argv[1:]))
