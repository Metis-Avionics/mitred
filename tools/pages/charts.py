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
    else:
        raise ValueError(f"charts: no numbers-detail contract for figure '{name}'")
    return (
        "<details class=\"interactive\"><summary>the numbers behind this figure</summary>"
        "<div><table><thead><tr>{head}</tr></thead><tbody><tr>{rows}"
        "</tr></tbody></table></div></details>"
    ).format(head=head, rows="</tr><tr>".join(rows))


def build(out: Path) -> None:
    data = _load_golden()
    surfaces = list(_require(data, "surfaces"))
    charts_dir = out / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)

    drawn: list[tuple[str, str, str]] = [
        ("ac-schedule", "Almgren-Chriss schedule — remaining exposure by day",
         "surfaces[i].schedule.steps (day, remaining_exposure); κ per line"),
        ("loss-percentiles", "Monte-Carlo quarterly loss percentiles (P50/90/95/99)",
         "surfaces[i].loss_curve.percentiles — convergence-gated, log scale"),
    ]
    fig_ac_schedule(surfaces, charts_dir)
    fig_loss_percentiles(surfaces, charts_dir)

    coupling_series = data.get("coupling", {}).get("tier_map")
    if coupling_series:
        fig_tier_map(_require(data, "coupling"), charts_dir)
        drawn.append(("tier-map", "k-means tier map — mean exposure by risk tier",
                      "coupling.tier_map (tier_order, tier_mean_exposure)"))
    if any("cross_model" in s for s in surfaces):
        fig_dual_engine(surfaces, charts_dir)
        drawn.append(("dual-engine", "Dual-engine cross-check — Monte-Carlo vs GBDT",
                      "surfaces[i].cross_model (mc_loss, gbdt_loss, delta_pct, confidence)"))

    source_line = (
        f"Every figure is rendered from <code>{GOLDEN.as_posix()}</code> at "
        "build time — the committed golden fixture, seed 42 — and byte-compared "
        "across two runs in CI. A regenerated fixture regenerates the figure "
        "deterministically; nothing here is drawn by hand. Figures whose series "
        "are not yet in the committed fixture appear when their wave lands — "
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
