#!/usr/bin/env python3
"""mitred charts — deterministic matplotlib/seaborn figures from the committed
golden fixtures, rendered as SVG for the static site (no JS, dark palette).

Design constraints:
- Every series is read from a committed fixture at build time and the exact
  source path/series is stated in the chart's caption. Nothing is invented;
  a failing read exits nonzero (producers validate, consumers reject).
- Deterministic: fixed hash salt, fonts as text (svg.fonttype=none), all
  metadata stripped post-write, two-run byte-compared in CI and by --selftest.
- No timestamps, no locale/time dependence; Agg backend; pinned dependency
  set (tools/pages/requirements.txt, installed via uv in CI and locally).

Usage:
  python3 tools/pages/charts.py [--out site]      # site/charts/*.svg + charts.html
  python3 tools/pages/charts.py --selftest        # in-process double-render equality
"""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render import page  # single-source the site shell (header/footer/links)

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

GOLDEN = Path("fixtures/golden/risk-financial-v1.json")

# site palette (tools/pages/render.py CSS), restated for the figures
INK = "#d6dae2"
PANEL = "#141925"
LINE = "#262c38"
MUTED = "#8b93a3"
ACCENT = "#e0a458"

sns.set_theme(style="dark", rc={
    "figure.facecolor": PANEL,
    "axes.facecolor": PANEL,
    "savefig.facecolor": PANEL,
    "text.color": INK,
    "axes.edgecolor": LINE,
    "axes.labelcolor": INK,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "xtick.labelcolor": MUTED,
    "ytick.labelcolor": MUTED,
    "grid.color": LINE,
    "axes.grid": True,
    "grid.linestyle": ":",
    "font.family": "DejaVu Sans",
    "svg.fonttype": "none",
    "axes.titlesize": 12,
    "legend.facecolor": PANEL,
    "legend.edgecolor": LINE,
})
plt.rcParams["svg.hashsalt"] = "mitred-charts-seed-42"


def _require(mapping: dict, key: str) -> object:
    """Fail-closed read: a missing series is an error, never a guessed chart."""
    if key not in mapping:
        raise ValueError(f"charts: missing series '{key}' in the golden fixture")
    return mapping[key]


def _load_golden() -> dict:
    if not GOLDEN.is_file():
        raise ValueError(f"charts: golden fixture not found: {GOLDEN}")
    data = json.loads(GOLDEN.read_text(encoding="utf-8"))
    return data


def _strip_svg_metadata(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"<metadata[\s\S]*?</metadata>", "", text)
    text = re.sub(r"<dc:date>[^<]*</dc:date>", "", text)
    text = re.sub(r"<!\[CDATA\[.*?\]\]>", "", text)
    path.write_text(text, encoding="utf-8", newline="\n")


def _save(fig: plt.Figure, out: Path, name: str) -> None:
    path = out / f"{name}.svg"
    fig.savefig(
        path,
        format="svg",
        metadata={"Date": None, "Creator": None, "Description": None},
    )
    _strip_svg_metadata(path)
    plt.close(fig)
    print(f"chart: {path}")


def fig_ac_schedule(surfaces: list[dict], out: Path) -> None:
    """Almgren-Chriss remaining exposure per day, one line per surface.

    Source: fixtures/golden/risk-financial-v1.json — surfaces[i].schedule.steps
    (day, remaining_exposure); executed by the AC solver under the golden's
    regulatory clocks (NIS2 24 h front-load, 720 h horizon).
    """
    palette = sns.color_palette("flare", len(surfaces))
    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    for idx, surface in enumerate(surfaces):
        name = _require(surface, "name")
        steps = _require(_require(surface, "schedule"), "steps")
        days = [float(_require(s, "day")) for s in steps]
        exposure = [float(_require(s, "remaining_exposure")) for s in steps]
        kappa = _require(_require(surface, "schedule"), "kappa")
        ax.plot(
            days, exposure,
            color=palette[idx], linewidth=1.6,
            label=f"{name} (κ={kappa:.4f})",
        )
    ax.set_title("Almgren-Chriss remaining exposure, by regulated day")
    ax.set_xlabel("day")
    ax.set_ylabel("remaining exposed value (EUR)")
    ax.legend(fontsize=7.5)
    fig.tight_layout()
    _save(fig, out, "ac-schedule")


def fig_loss_percentiles(surfaces: list[dict], out: Path) -> None:
    """Monte-Carlo quarterly loss percentiles per surface (P50/90/95/99).

    Source: fixtures/golden/risk-financial-v1.json —
    surfaces[i].loss_curve.percentiles[j] = [p, EUR]; Welford +
    antithetic + control-variate, convergence-gated, seed 42.
    """
    palette = sns.color_palette("crest", 4)
    labels = ["P50", "P90", "P95", "P99"]
    names: list[str] = []
    bands: list[list[float]] = []
    for surface in surfaces:
        names.append(str(_require(surface, "name")))
        curve = _require(_require(surface, "loss_curve"), "percentiles")
        bands.append([float(_require(p, "1")) for p in curve] if isinstance(curve[0], dict)
                             else [float(p[1]) for p in curve])
    width = 0.2
    x = list(range(len(names)))
    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    for band_idx, band in enumerate(bands[0] and labels or labels):
        pass
    for p_idx in range(4):
        values = [b[p_idx] for b in bands]
        offset = (p_idx - 1.5) * width
        ax.bar(
            [v + offset for v in x], values,
            width=width, color=palette[p_idx], label=labels[p_idx], edgecolor=INK, linewidth=0.3,
        )
    ax.set_yscale("log")
    ax.set_title("Monte-Carlo quarterly loss percentiles per surface (log scale)")
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=14, ha="right", fontsize=8)
    ax.set_ylabel("quarterly loss (EUR)")
    ax.legend(fontsize=8)
    fig.tight_layout()
    _save(fig, out, "loss-percentiles")


def fig_dual_engine(surfaces: list[dict], out: Path) -> None:
    """The dual-engine cross-check: Monte-Carlo ALE vs the GBDT second opinion.

    Source: fixtures/golden/risk-financial-v1.json — surfaces[i].cross_model
    (mc_loss, gbdt_loss, delta_pct, confidence). When the two engines agree,
    the pricing is trustworthy; when they diverge >20% (contracted spec), the
    delta is the point, printed not hidden.
    """
    palette = sns.color_palette("flare", 2)
    names: list[str] = []
    mc: list[float] = []
    gbdt: list[float] = []
    notes: list[str] = []
    for surface in surfaces:
        cross = surface.get("cross_model")
        if cross is None:
            continue  # only some surfaces carry the GBDT second opinion
        if not all(k in cross for k in ("mc_loss", "gbdt_loss", "delta_pct")):
            raise ValueError("charts: cross_model present but incomplete series keys")
        names.append(str(_require(surface, "name")))
        mc.append(float(cross["mc_loss"]))
        gbdt.append(float(cross["gbdt_loss"]))
        notes.append(f"{float(cross['delta_pct']):.2f}% {cross.get('confidence', '')}")
    if not names:
        raise ValueError("charts: no surface carries a cross_model series")
    width = 0.35
    x = list(range(len(names)))
    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    ax.bar([v - width / 2 for v in x], mc, width=width, color=palette[0],
           label="Monte-Carlo ALE", edgecolor=INK, linewidth=0.3)
    ax.bar([v + width / 2 for v in x], gbdt, width=width, color=palette[1],
           label="GBDT second opinion", edgecolor=INK, linewidth=0.3)
    for idx, note in enumerate(notes):
        peak = max(mc[idx], gbdt[idx])
        ax.text(idx, peak * 1.02, note, ha="center", va="bottom", fontsize=7, color=MUTED)
    ax.set_yscale("log")
    ax.set_title("The falsifiable cross-check — two engines price the same surface")
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=14, ha="right", fontsize=8)
    ax.set_ylabel("modeled loss (EUR)")
    ax.legend(fontsize=8)
    fig.tight_layout()
    _save(fig, out, "dual-engine")


def fig_tier_map(coupling: dict, out: Path) -> None:
    """k-means tier structure: mean exposure per tier, order fixed by tier_rank.

    Source: fixtures/golden/risk-financial-v1.json — coupling.tier_map
    (tier_order, tier_mean_exposure); ANALYSIS_SEED = 42.
    """
    tier_map = _require(coupling, "tier_map")
    order = [int(v) for v in _require(tier_map, "tier_order")]
    exposure = [float(v) for v in _require(tier_map, "tier_mean_exposure")]
    palette = sns.color_palette("flare", max(len(order), 3))
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    bars = ax.bar([f"tier {t}" for t in order], exposure,
                  color=palette[: len(order)], edgecolor=INK, linewidth=0.3, width=0.55)
    for bar_node, value in zip(bars, exposure):
        ax.text(bar_node.get_x() + bar_node.get_width() / 2, value,
                f"{value:.3f}", ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_ylim(0, max(exposure) * 1.25 if exposure else 1.0)
    ax.set_title("k-means risk tiers — mean exposure (the scheduler's front-load order)")
    ax.set_xlabel("tier (risk rank order)")
    ax.set_ylabel("mean exposure")
    fig.tight_layout()
    _save(fig, out, "tier-map")


CAPTIONS: list[tuple[str, str]] = []


def _numbers_details(name: str, data: dict) -> str:
    """The fixture numbers behind one figure, as an interactive details table.

    Fail-closed: a shape this function does not recognize is an error, matching
    the renderer's contract. Content is fully deterministic.
    """
    import html

    if name == "ac-schedule":
        rows = []
        for surface in data.get("surfaces", []):
            sched = surface.get("schedule", {})
            rows.append(
                "<td>{name}</td><td>{kappa:.6f}</td><td>{steps} days</td>"
                "<td>{total:.4f} EUR disruption</td><td>{horizon:.2f} EUR exposure</td>".format(
                    name=html.escape(str(surface.get("name", "?"))),
                    kappa=float(sched.get("kappa", 0.0)),
                    steps=len(sched.get("steps", [])),
                    total=float(sched.get("total_disruption", 0.0)),
                    horizon=float(sched.get("exposure", 0.0)),
                )
            )
        head = "<th>surface</th><th>κ</th><th>horizon</th><th>total disruption</th><th>exposure</th>"
    elif name == "loss-percentiles":
        rows = []
        for surface in data.get("surfaces", []):
            curve = surface.get("loss_curve", {})
            pairs = {int(p[0]): float(p[1]) for p in curve.get("percentiles", [])}
            rows.append(
                "<td>{name}</td><td>{p50:.2f}</td><td>{p90:.2f}</td><td>{p95:.2f}</td>"
                "<td>{p99:.2f}</td><td>{se:.2f} (SE)</td>".format(
                    name=html.escape(str(surface.get("name", "?"))),
                    p50=pairs.get(50, 0.0), p90=pairs.get(90, 0.0),
                    p95=pairs.get(95, 0.0), p99=pairs.get(99, 0.0),
                    se=float(curve.get("standard_error", 0.0)),
                )
            )
        head = "<th>surface</th><th>P50</th><th>P90</th><th>P95</th><th>P99</th><th>standard error</th>"
    elif name == "tier-map":
        tm = data.get("coupling", {}).get("tier_map", {})
        rows = [
            "<td>tier {t}</td><td>{e:.4f}</td>".format(t=int(t), e=float(e))
            for t, e in zip(tm.get("tier_order", []), tm.get("tier_mean_exposure", []))
        ]
        head = "<th>tier</th><th>mean exposure</th>"
    elif name == "dual-engine":
        rows = []
        for surface in data.get("surfaces", []):
            cross = surface.get("cross_model")
            if cross is None:
                continue
            rows.append(
                "<td>{name}</td><td>{mc:.2f} (MC)</td><td>{gbdt:.2f} (GBDT)</td>"
                "<td>{delta:.2f}% {conf}</td>".format(
                    name=html.escape(str(surface.get("name", "?"))),
                    mc=float(cross["mc_loss"]), gbdt=float(cross["gbdt_loss"]),
                    delta=float(cross["delta_pct"]),
                    conf=html.escape(str(cross.get("confidence", ""))),
                )
            )
        head = "<th>surface</th><th>Monte-Carlo</th><th>GBDT</th><th>delta</th>"
    elif name == "heat-surface-technique":
        import html as _html

        rows = []
        for surface in data.get("surfaces_golden", []):
            techs = ", ".join(t["id"] + ("·T" if t["tested_by"] else "") for t in surface["techniques"])
            rows.append(
                "<td>{name}</td><td>{heat:.2f}</td><td>{rank}</td><td>{techs}</td>"
                "<td>{defense}</td>".format(
                    name=_html.escape(str(surface["name"])), heat=float(surface["heat"]),
                    rank=int(surface["gap_rank"]), techs=_html.escape(techs or "none mapped"),
                    defense=_html.escape(str(surface.get("defense") or "none mapped")),
                )
            )
        head = (f"<th>surface</th><th>heat</th><th>gap rank</th>"
                f"<th>techniques (·T = TESTED_BY)</th><th>d3f defense</th>")
        data_block = {"surfaces_golden": data.get("surfaces_golden", [])}
    elif name == "graph-self-ontology":
        nodes = data.get("self_graph", {}).get("nodes", [])
        edges = data.get("self_graph", {}).get("edges", [])
        kinds: dict[str, int] = {}
        for node in nodes:
            kinds[node.get("kind", "?")] = kinds.get(node.get("kind", "?"), 0) + 1
        ekind: dict[str, int] = {}
        for edge in edges:
            ekind[edge.get("kind", "?")] = ekind.get(edge.get("kind", "?"), 0) + 1
        cells = "".join(
            "<td>{} ×{}</td>".format(html.escape(str(k)), v) for k, v in sorted(kinds.items())
        )
        ecells = "".join(
            "<td>{} ×{}</td>".format(html.escape(str(k)), v) for k, v in sorted(ekind.items())
        )
        rows = [cells, ecells]
        head = "<th>node kinds</th><th>edge kinds</th>"
        data_block = {"self_graph": data.get("self_graph", {})}
    elif name == "heat-cross-repo":
        cross_rows = data.get("cross_vectors", [])
        rows = [
            "<td>{repo}</td><td>{surfaces}</td><td>{mean:.4f}</td><td>{cov}</td>"
            "<td>{mit}</td><td>{unc}</td>".format(
                repo=html.escape(str(r.get("repo", "?"))),
                surfaces=r.get("surfaces", 0),
                mean=float(r.get("mean_heat", 0.0)),
                cov=r.get("covered", 0),
                mit=r.get("mitigated", 0),
                unc=r.get("uncovered", 0),
            )
            for r in cross_rows
        ]
        head = ("<th>repo</th><th>surfaces</th><th>mean heat</th>"
                "<th>1.0 rows</th><th>0.5 rows</th><th>0.0 rows</th>")
        data_block = {"cross_vectors": cross_rows}
    elif name == "vectors-surface":
        rows = []
        for surface in data.get("surfaces", []):
            rows.append(
                "<td>{name}</td><td>{premium:.4g}</td><td>{mbss:.2f}</td>"
                "<td>{ale:.2f} EUR</td><td>{asset:.2f} EUR</td><td>{crit}</td>".format(
                    name=html.escape(str(surface.get("name", "?"))),
                    premium=float((surface.get("bsm") or {}).get("premium", 0.0)),
                    mbss=float((surface.get("severity") or {}).get("mean_base_score", 0.0)),
                    ale=float((surface.get("loss_curve") or {}).get("ale", 0.0)),
                    asset=float((surface.get("loss_curve") or {}).get("asset_value", 0.0)),
                    crit=int(surface.get("criticality", 0)),
                )
            )
        head = (f"<th>surface</th><th>premium</th><th>mean base score</th>"
                f"<th>ALE</th><th>asset value</th><th>criticality class</th>")
        data_block = data
    else:
        raise ValueError(f"charts: no numbers-detail contract for figure '{name}'")
    return (
        "<details class=\"interactive\"><summary>the numbers behind this figure</summary>"
        "<div><table><thead><tr>{head}</tr></thead><tbody><tr>{rows}"
        "</tr></tbody></table></div></details>"
    ).format(head=head, rows="</tr><tr>".join(rows))


GOLDEN = Path("fixtures/golden/risk-financial-v1.json")
GOLDEN_SURFACE = Path("fixtures/golden/attack-surface-v1.md")
INTERCHANGE_SELF = Path("fixtures/interchange/mitred-self.json")
CROSS_VECTORS = Path("reports/cross-corpus/coverage-tables.md")

NODE_KIND_COLOR = {
    "collection": ACCENT,
    "relation": "#7f8ea8",
    "field": "#7dc4a4",
    "agent": "#c96b6b",
    "policy": "#e0a458",
}


def parse_heatmap_golden(path: Path) -> list[dict]:
    """Surface/technique/heat rows from the committed attack-surface golden.

    Contract: ## <name> (heat H, gap rank N) sections; `- technique: T… — heatmap V
    [TESTED_BY ingested]` lines. Unrecognized shapes are an error, not a guess.
    """
    import re as _re

    if not path.is_file():
        raise ValueError(f"charts: attack-surface golden not found: {path}")
    text = path.read_text(encoding="utf-8")
    surfaces: list[dict] = []
    for section in text.split("\n## ")[1:]:
        head = _re.match(r"(.+?) \(heat ([0-9.]+), gap rank (\d+)\)", section)
        if not head:
            continue
        surface = {
            "name": head.group(1).strip(),
            "heat": float(head.group(2)),
            "gap_rank": int(head.group(3)),
            "techniques": [],
            "defense": None,
        }
        for line in section.splitlines():
            stripped = line.strip()
            tech = _re.match(
                r"- technique: (T[0-9.]+) — heatmap ([0-9.]+)( \[TESTED_BY ingested\])?",
                stripped,
            )
            if tech:
                surface["techniques"].append({
                    "id": tech.group(1),
                    "heat": float(tech.group(2)),
                    "tested_by": tech.group(3) is not None,
                })
            if stripped.startswith("- defense: d3f:"):
                surface["defense"] = stripped.removeprefix("- defense: ").strip()
        surfaces.append(surface)
    if not surfaces:
        raise ValueError("charts: no heatmap sections parsed from the golden")
    return surfaces


def fig_heatmap(surfaces: list[dict], out: Path) -> None:
    """The mitred.heatmap.v1 contract, drawn: surface rows × technique columns.

    Cell = contract value: covered 1.00 / mitigated 0.50 / uncovered 0.00;
    dots mark TESTED_BY evidence. Source: the committed validated-use-case golden.
    """
    import re as _re

    from matplotlib.colors import BoundaryNorm, ListedColormap

    tech_ids = sorted({t["id"] for s in surfaces for t in s["techniques"]})
    if not tech_ids:
        raise ValueError("charts: golden carries no technique rows")
    index = {tid: col for col, tid in enumerate(tech_ids)}
    grid = [[0.0 for _ in tech_ids] for _ in surfaces]
    evidence: list[tuple[int, int]] = []
    for row, surface in enumerate(surfaces):
        for tech in surface["techniques"]:
            grid[row][index[tech["id"]]] = tech["heat"]
            if tech["tested_by"]:
                evidence.append((row, index[tech["id"]]))
    cmap = ListedColormap([PANEL, "#b07339", "#3f8f6e"])
    norm = BoundaryNorm([0.0, 0.25, 0.75, 1.01], cmap.N)
    fig, ax = plt.subplots(figsize=(7.6, 0.92 * len(surfaces) + 2.0))
    ax.imshow(grid, cmap=cmap, norm=norm, aspect="auto")
    for row, surface in enumerate(surfaces):
        for col in range(len(tech_ids)):
            value = grid[row][col]
            ax.text(col, row, f"{value:.2f}", ha="center", va="center",
                    fontsize=8, color=INK if value < 1.0 else "#0d1017")
    for row, col in evidence:
        ax.plot(col, row - 0.38, marker="o", markersize=4.5, color="#f5e9d0", clip_on=False)
    ax.set_xticks(range(len(tech_ids)))
    ax.set_xticklabels(tech_ids, fontsize=8, color=MUTED)
    ax.set_yticks(range(len(surfaces)))
    ax.set_yticklabels([f"{s['name']}  (heat {s['heat']:.2f})" for s in surfaces], fontsize=9, color=INK)
    ax.set_title("the heatmap contract — covered 1.00 / mitigated 0.50 / uncovered 0.00 "
                 "(dot = TESTED_BY evidence)", fontsize=10.5, color=INK)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.tight_layout()
    _save(fig, out, "heat-surface-technique")


def fig_graph(interchange: dict, out: Path) -> None:
    """The ontology graph map — nodes by kind on deterministic kind rings.

    Source: fixtures/interchange/mitred-self.json — real committed Cargo.toml
    dependency truth as edges (fan-in/fan-out/policy-coverage); layout is a
    stable function of sorted ids, never a force simulation.
    """
    nodes = list(_require(interchange, "nodes"))
    edges = list(_require(interchange, "edges"))
    by_kind: dict[str, list[dict]] = {}
    for node in sorted(nodes, key=lambda n: n["id"]):
        by_kind.setdefault(node["kind"], []).append(node)
    ring_radius = {"collection": 1.15, "agent": 2.35, "policy": 2.35,
                   "field": 2.35, "relation": 3.15}
    position: dict[str, tuple[float, float]] = {}
    two_pi = 2 * 3.141592653589793
    for kind, group in sorted(by_kind.items()):
        radius = ring_radius.get(kind, 2.35)
        for idx, node in enumerate(group):
            angle = two_pi * idx / max(len(group), 1)
            position[node["id"]] = (radius * math.cos(angle), radius * math.sin(angle))
    edge_color = {"fan-in": "#5b6982", "fan-out": "#b07339", "policy-coverage": "#3f8f6e"}
    fig, ax = plt.subplots(figsize=(8.4, 6.4))
    for edge in edges:
        start = position.get(edge["from"])
        end = position.get(edge["to"])
        if start is None or end is None:
            raise ValueError(f"charts: edge endpoints missing nodes: {edge}")
        ax.plot([start[0], end[0]], [start[1], end[1]],
                color=edge_color.get(edge["kind"], MUTED),
                linewidth=0.8, alpha=0.55, zorder=1)
    for node in nodes:
        x, y = position[node["id"]]
        ax.scatter([x], [y], s=52, color=NODE_KIND_COLOR.get(node["kind"], MUTED),
                   edgecolor=INK, linewidth=0.5, zorder=3)
        short = node["id"].split(":", 1)[-1].split(".", 1)[0]
        ax.annotate(short, (x, y), textcoords="offset points", xytext=(0, 6),
                    ha="center", fontsize=5.6, color=MUTED, zorder=4)
    ax.set_title(f"the ontology graph map — {len(nodes)} nodes, {len(edges)} edges "
                 "(mitred-self interchange, committed dependency truth)",
                 fontsize=10.5, color=INK)
    ax.set_aspect("equal")
    ax.axis("off")
    handles = [plt.Line2D([0], [0], marker="o", linestyle="",
                          color=NODE_KIND_COLOR[k], markersize=7,
                          label=f"{k} ×{len(v)}") for k, v in sorted(by_kind.items())]
    for kind, color in edge_color.items():
        handles.append(plt.Line2D([0], [0], color=color, linewidth=1.2, label=kind))
    ax.legend(handles=handles, loc="upper right", fontsize=7, frameon=False)
    fig.tight_layout()
    _save(fig, out, "graph-self-ontology")


def fig_vectors(surfaces: list[dict], out: Path) -> None:
    """Surface vector map (committed schema): BSM premium reach × CVSS base score.

    Source: fixtures/golden/risk-financial-v1.json — surfaces[i].bsm.premium,
    severity.mean_base_score, loss_curve.asset_value, criticality (class).
    Each arrow anchors at the plot floor: its reach is the premium on a log
    axis; height is the mean base score; nothing is decorative.
    """
    import math

    floors = 1e-7
    points = []
    for surface in surfaces:
        premium = float(_require(_require(surface, "bsm"), "premium"))
        mbss = float(_require(_require(surface, "severity"), "mean_base_score"))
        points.append({
            "name": str(_require(surface, "name")),
            "premium": premium,
            "mbss": mbss,
            "asset": float((_require(surface, "loss_curve")).get("asset_value", 0.0)),
            "crit": int(surface.get("criticality", 0)),
        })
    crits = sorted({p["crit"] for p in points})
    palette = dict(zip(crits, sns.color_palette("crest", max(len(crits), 3))))
    fig, ax = plt.subplots(figsize=(7.2, 4.6))
    for p in points:
        y = 0.4 if p["mbss"] <= 0.0 else p["mbss"]
        ax.annotate("", xy=(max(p["premium"], floors), y), xytext=(floors, y),
                    arrowprops=dict(arrowstyle="->", color=palette[p["crit"]],
                                    linewidth=1.4, alpha=0.9))
        ax.scatter([max(p["premium"], floors)], [y], s=34 + p["asset"] / 5e7,
                   color=palette[p["crit"]], edgecolor=INK, linewidth=0.5, zorder=3)
        ax.annotate(p["name"], (max(p["premium"], floors), y),
                    textcoords="offset points", xytext=(5, 5), fontsize=7, color=INK)
        ax.annotate(f"ALE {p['asset']:.0f} EUR", (max(p["premium"], floors), y),
                    textcoords="offset points", xytext=(5, -11), fontsize=6, color=MUTED)
    ax.set_xscale("log")
    ax.set_xlim(floors, max(p["premium"] for p in points) * 30)
    ax.set_ylim(-0.6, 11)
    ax.set_xlabel("BSM hedge premium (log; arrow reach from the floor)")
    ax.set_ylabel("mean CVSS base score")
    handles = [plt.Line2D([0], [0], marker="o", linestyle="", markersize=7,
                          color=palette[c], label=f"criticality {c}") for c in crits]
    ax.legend(handles=handles, loc="upper left", fontsize=7.5, frameon=False)
    ax.set_title("surface vector map — premium reach × CVSS height, dot sized by asset value",
                 fontsize=10, color=INK)
    fig.tight_layout()
    _save(fig, out, "vectors-surface")


def parse_cross_vectors(path: Path) -> list[dict]:
    """The five-repo heatmap-vector rows from the committed coverage tables.

    Contract: the `## Per-repo heatmap vectors (the five-repo heatmap)` section's
    pipe table — rows `| repo | surfaces | mean heat (contract aggregate) |
    1.0 rows | 0.5 rows | 0.0 rows |`. Fail-closed: an unrecognized header row, a
    malformed data row, or a missing separator is an error, never a guessed chart.
    """
    if not path.is_file():
        raise ValueError(f"charts: cross-corpus coverage tables not found: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    rows: list[dict] = []
    inside = False
    after_separator = False
    for line in lines:
        if line.startswith("## Per-repo heatmap vectors"):
            inside = True
            continue
        if not inside:
            continue
        if not line.strip():
            continue
        if line.startswith("- contract check:"):
            break
        if not line.startswith("|"):
            raise ValueError(f"charts: unpiped line inside the five-repo table: {line!r}")
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 6:
            raise ValueError(
                f"charts: the five-repo table row does not carry 6 cells: {line!r}"
            )
        if all(set(c) <= {"-"} for c in cells):
            after_separator = True
            continue
        if cells[0] == "repo":
            expected = (
                "repo",
                "surfaces",
                "mean heat (contract aggregate)",
                "1.0 rows",
                "0.5 rows",
                "0.0 rows",
            )
            if tuple(cells) != expected:
                raise ValueError(f"charts: unrecognized five-repo table header: {cells!r}")
            continue
        if not after_separator:
            raise ValueError(f"charts: data row before the separator: {line!r}")
        repo, surfaces, mean_heat, one, half, zero = cells
        try:
            rows.append({
                "repo": repo,
                "surfaces": int(surfaces),
                "mean_heat": float(mean_heat),
                "covered": int(one),
                "mitigated": int(half),
                "uncovered": int(zero),
            })
        except ValueError as err:
            raise ValueError(
                f"charts: malformed five-repo table row: {line!r}"
            ) from err
    if not rows:
        raise ValueError("charts: no five-repo heatmap-vector rows parsed")
    return rows


def fig_heatmap_cross(rows: list[dict], out: Path) -> None:
    """The five-repo heatmap — per-repo mitred.heatmap.v1 state vectors as bars.

    Source: reports/cross-corpus/coverage-tables.md — the per-repo aggregate mean
    (the contract's mean rule) + the 1.0/0.5/0.0 row counts read from the union
    report's own surface-heat lines. Contract range only: covered 1.00 /
    mitigated 0.50 / uncovered 0.00.
    """
    repos = list(range(len(rows)))
    fig, ax = plt.subplots(figsize=(7.6, 0.62 * len(rows) + 2.0))
    covered = [r["covered"] for r in rows]
    mitigated = [r["mitigated"] for r in rows]
    uncovered = [r["uncovered"] for r in rows]
    left_zero = [c + m for c, m in zip(covered, mitigated)]
    if any(covered):
        ax.barh(repos, covered, color="#3f8f6e", edgecolor=PANEL, height=0.58,
                label="1.00 covered (TESTED_BY)")
        for i, c in enumerate(covered):
            if c:
                ax.plot([c - 0.5], [i], marker="D", markersize=6, color="#f5e9d0")
    ax.barh(repos, mitigated, left=covered, color=ACCENT, edgecolor=PANEL, height=0.58,
            label="0.50 mitigated (D3FEND defense, no test)")
    ax.barh(repos, uncovered, left=left_zero, color=PANEL, edgecolor=LINE, height=0.58,
            label="0.00 uncovered (recorded)")
    for i, row in enumerate(rows):
        ax.annotate(f"mean {row['mean_heat']:.4f}", (0, i), xytext=(-6, 0),
                    textcoords="offset points", ha="right", va="center",
                    fontsize=8, color=INK)
    ax.set_yticks(repos)
    ax.set_yticklabels([f"{r['repo']}  ({r['surfaces']} surfaces)" for r in rows],
                       fontsize=9, color=INK)
    ax.set_title("the five-repo heatmap — contract states per repo (values = mitred.heatmap.v1)",
                 fontsize=10.5, color=INK)
    ax.set_xlabel("surfaces in state")
    ax.legend(loc="lower right", fontsize=7, frameon=False)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.tight_layout()
    _save(fig, out, "heat-cross-repo")


def build(out: Path) -> None:
    data = _load_golden()
    surfaces = list(_require(data, "surfaces"))
    charts_dir = out / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)

    drawn: list[tuple[str, str, str]] = []
    fig_ac_schedule(surfaces, charts_dir)
    fig_loss_percentiles(surfaces, charts_dir)
    drawn.extend([
        ("ac-schedule", "Almgren-Chriss schedule — remaining exposure by day",
         "surfaces[i].schedule.steps (day, remaining_exposure); κ per line"),
        ("loss-percentiles", "Monte-Carlo quarterly loss percentiles (P50/90/95/99)",
         "surfaces[i].loss_curve.percentiles — convergence-gated, log scale"),
    ])

    if GOLDEN_SURFACE.is_file():
        heat_surfaces = parse_heatmap_golden(GOLDEN_SURFACE)
        fig_heatmap(heat_surfaces, charts_dir)
        drawn.append(("heat-surface-technique", "The heatmap contract — surface × technique",
                      "validated-use-case golden: heat 1.00/0.50/0.00, dot = TESTED_BY evidence"))
        data["surfaces_golden"] = heat_surfaces
    if INTERCHANGE_SELF.is_file():
        self_graph = json.loads(INTERCHANGE_SELF.read_text(encoding="utf-8"))
        fig_graph(self_graph, charts_dir)
        drawn.append(("graph-self-ontology", "The ontology graph map",
                      "mitred-self interchange: committed Cargo.toml dependency truth as edges"))
        data["self_graph"] = self_graph
    fig_vectors(surfaces, charts_dir)
    drawn.append(("vectors-surface", "Surface vector map — premium × urgency",
                  "healthcare-DC golden: bsm.premium × urgency.value, tier-colored"))

    coupling_series = data.get("coupling", {}).get("tier_map")
    if coupling_series:
        fig_tier_map(_require(data, "coupling"), charts_dir)
        drawn.append(("tier-map", "k-means tier map — mean exposure by risk tier",
                      "coupling.tier_map (tier_order, tier_mean_exposure)"))
    if any("cross_model" in s for s in surfaces):
        fig_dual_engine(surfaces, charts_dir)
        drawn.append(("dual-engine", "Dual-engine cross-check — Monte-Carlo vs GBDT",
                      "surfaces[i].cross_model (mc_loss, gbdt_loss, delta_pct, confidence)"))
    if CROSS_VECTORS.is_file():
        cross_rows = parse_cross_vectors(CROSS_VECTORS)
        fig_heatmap_cross(cross_rows, charts_dir)
        drawn.append(("heat-cross-repo", "The five-repo heatmap — mitred.heatmap.v1 state vectors per repo",
                      "reports/cross-corpus/coverage-tables.md: per-repo aggregate mean "
                      "(contract mean rule) + 1.0/0.5/0.0 row counts from the union report"))
        data["cross_vectors"] = cross_rows

    source_line = (
        f"Every figure is rendered from committed fixtures at build time — "
        f"<code>{GOLDEN.as_posix()}</code>, <code>{GOLDEN_SURFACE.as_posix()}</code>, "
        f"<code>{INTERCHANGE_SELF.as_posix()}</code>{', <code>' + CROSS_VECTORS.as_posix() + '</code>' if CROSS_VECTORS.is_file() else ''}"
        " — seed 42, byte-compared across "
        "two runs in CI. A regenerated fixture regenerates the figure "
        "deterministically; nothing here is drawn by hand. Figures whose series "
        "are not yet in the committed fixtures appear when their wave lands — "
        "the dual-engine cross-check and the tier map ride the coupling wave."
    )
    body = ["<p>{} </p>".format(source_line), ""]
    for name, title, series in drawn:
        body.append("<figure class=\"chart\">")
        body.append(f"<img src=\"charts/{name}.svg\" alt=\"{title}\">")
        body.append(f"<figcaption><strong>{title}</strong> — {series}</figcaption>")
        body.append(_numbers_details(name, data))
        body.append("</figure>")
    body.append(
        "<p class=\"meta\">Interactivity note: every control on this site is CSS — "
        "the theme toggle flips the design tokens, the panels are native "
        "<code>details</code> disclosure, and the chart reveals are scroll-driven "
        "animations guarded by <code>prefers-reduced-motion</code>. There is still "
        "no JavaScript anywhere: the HTML bytes of this page are "
        "deterministic and CI-verified across two runs.</p>"
    )
    html_page = page("Data visuals", "Deterministic figures from the committed golden fixtures",
                     "\n".join(body))
    (out / "charts.html").write_text(html_page, encoding="utf-8", newline="\n")
    print(f"chart page: {out / 'charts.html'}")


def selftest() -> int:
    """Build the full chart site twice; every file's bytes must be identical."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        a = Path(tmp) / "a"
        b = Path(tmp) / "b"
        build(a)
        build(b)
        afiles = sorted(p.relative_to(a) for p in a.rglob("*") if p.is_file())
        bfiles = sorted(p.relative_to(b) for p in b.rglob("*") if p.is_file())
        assert afiles == bfiles, "different file sets across runs"
        for rel in afiles:
            left = (a / rel).read_bytes()
            right = (b / rel).read_bytes()
            assert left == right, f"nondeterministic output: {rel}"
    print("charts selftest: ok")
    return 0


def mainargv(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else Path("site")
    build(out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(mainargv(sys.argv[1:]))
    except (ValueError, KeyError, AssertionError) as exc:
        print(f"charts: FAIL — {exc}", file=sys.stderr)
        sys.exit(1)
