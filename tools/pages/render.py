#!/usr/bin/env python3
"""mitred pages renderer — deterministic, dependency-free markdown → static HTML.

Renders docs/blog/*.md and docs/site/*.md into site/*.html for GitHub Pages.

Design constraints (the repo's discipline, applied to tooling):
- No third-party dependencies (stdlib only), no JavaScript in the output,
  inline CSS in every page, MIT notice in every footer.
- Deterministic: identical inputs produce byte-identical outputs across runs.
  No timestamps, no locale/time dependence, stable sorting, UTF-8 + LF only.
- Fail-closed: unsupported constructs render as plain escaped text; malformed
  front matter or unsafe links exit nonzero instead of guessing (producers
  validate, consumers reject — the same rule the interchange contract uses).

Markdown subset implemented (everything the site authors use):
  ATX headings #..####, paragraphs, unordered lists (-/*), ordered lists (N.),
  pipe tables with a |---| separator row, fenced code blocks (```lang),
  blockquotes (>), horizontal rules (---), inline code, bold, italic,
  links [text](href). Anything else is escaped and rendered as text.

Usage:
  python3 tools/pages/render.py                 # docs/blog + docs/site → site/
  python3 tools/pages/render.py --blog D --site D --out D
  python3 tools/pages/render.py selftest
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

BLOG_DEFAULT = Path("docs/blog")
SITE_DEFAULT = Path("docs/site")
OUT_DEFAULT = Path("site")
SITE_TITLE = "MITRED"
SITE_TAGLINE = "pentesting and automated security reporting across your repos"
REPO_NOTE = "The repository's documentation is the source of every number on these pages — evidence-first; coverage is counted, not asserted."

LICENSE_LINE = (
    "MIT License — Copyright (c) 2026 M&#275;tis Avionics. "
    "The <code>LICENSE</code> file in the repository carries the full text."
)
RENDER_LINE = (
    "Rendered deterministically by <code>tools/pages/render.py</code> — "
    "static HTML, no JavaScript, no frameworks."
)

CSS = (
    ":root{--ink:#d6dae2;--paper:#0d1017;--line:#262c38;--muted:#8b93a3;--accent:#e0a458;"
    "--panel:#141925;--flow:1.65;--scale:16px;--radius:4px;"
    "--chart-accent:#e0a458;--ok:#7dc4a4;--warn:#d9a05b;}"
    "*{box-sizing:border-box}"
    "body{margin:0;background:var(--paper);color:var(--ink);"
    "font:calc(var(--scale)/1em)/var(--flow) Georgia,'Times New Roman',serif;"
    "transition:background .18s ease,color .18s ease}"
    "/* theme toggle: the checkbox IS the token flipper — no JS, no cookies, no history */"
    "#theme{position:absolute;opacity:0;pointer-events:none}"
    "#theme:checked ~ .theme-label::after{content:' dark (default)'}"
    ".theme-label::after{content:' light'}"
    "body:has(#theme:checked){--ink:#1b1b1f;--paper:#fdfcfb;--line:#ddd6c8;--muted:#6b6357;"
    "--accent:#7a2e2e;--panel:#f2efe9;--chart-accent:#7a2e2e}"
    ".theme-label{cursor:pointer;user-select:none;padding:.15rem .55rem;"
    "border:1px solid var(--line);border-radius:var(--radius);font-size:.78rem;"
    "font-family:'Segoe UI',Helvetica,Arial,sans-serif;color:var(--muted)}"
    ".theme-label:hover{color:var(--accent);border-color:var(--accent)}"
    "header,footer{padding:1rem 1.5rem;border-bottom:1px solid var(--line);"
    "font-family:'Segoe UI',Helvetica,Arial,sans-serif;font-size:.9rem;background:var(--paper)}"
    "footer{border-bottom:0;border-top:1px solid var(--line);color:var(--muted)}"
    "main{max-width:52rem;margin:0 auto;padding:1.25rem 1.5rem 3rem}"
    "h1,h2,h3,h4{line-height:1.25;font-family:'Segoe UI',Helvetica,Arial,sans-serif}"
    "h1{font-size:1.7rem;border-bottom:2px solid var(--line);padding-bottom:.4rem}"
    "h2{font-size:1.3rem;margin-top:2rem}"
    "h3{font-size:1.1rem}"
    "a{color:var(--accent)}"
    "a:hover{text-decoration:underline}"
    "pre{background:var(--panel);border:1px solid var(--line);padding:.8rem 1rem;"
    "overflow-x:auto;font-size:.85rem;line-height:1.5}"
    "code{font:.92em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
    "background:var(--panel);padding:.1em .3em;border-radius:3px}"
    "pre code{background:none;padding:0}"
    "table{border-collapse:collapse;width:100%;font-size:.9rem;margin:1rem 0}"
    "th,td{border:1px solid var(--line);padding:.35rem .6rem;text-align:left}"
    "th{background:var(--panel)}"
    "blockquote{border-left:3px solid var(--accent);margin:1rem 0;padding:.2rem 1rem;"
    "color:var(--muted)}"
    "hr{border:0;border-top:1px solid var(--line);margin:2rem 0}"
    "li{margin:.25rem 0}"
    "img{max-width:100%;height:auto;border:1px solid var(--line);border-radius:var(--radius)}"
    "figure.chart{margin:1.4rem 0;padding:0}"
    "figure.chart figcaption{font-size:.85rem;color:var(--muted);margin-top:.45rem}"
    "figure.chart figcaption strong{color:var(--ink);font-family:'Segoe UI',Helvetica,Arial,sans-serif}"
    "details.interactive{border:1px solid var(--line);border-radius:var(--radius);"
    "margin:1rem 0;background:var(--panel)}"
    "details.interactive summary{cursor:pointer;padding:.55rem .8rem;"
    "font-family:'Segoe UI',Helvetica,Arial,sans-serif;font-size:.9rem;"
    "list-style:none;position:relative;padding-right:2rem}"
    "details.interactive summary::-webkit-details-marker{display:none}"
    "details.interactive summary::after{content:'+';position:absolute;right:.8rem;"
    "color:var(--accent);font-weight:600}"
    "details.interactive[open] summary::after{content:'−'}"
    "details.interactive[open]{border-left:3px solid var(--accent)}"
    "details.interactive>div{padding:.2rem .9rem .7rem;font-size:.88rem;color:var(--ink)}"
    "/* scroll-driven, token-scale reading progress — pure CSS, motion-safe */"
    "@supports (animation-timeline: scroll()){"
    "@media (prefers-reduced-motion: no-preference){"
    "body::before{content:'';position:fixed;inset:0 0 auto 0;height:2px;"
    "background:var(--accent);transform-origin:0 50%;transform:scaleX(0.001);z-index:2;"
    "animation:grow linear both;animation-timeline:scroll(root block)}"
    "@keyframes grow{to{transform:scaleX(1)}}}}"
    "@media (prefers-reduced-motion: reduce){*{transition:none!important}}"
    "@media (prefers-reduced-motion: no-preference){"
    "@supports (animation-timeline: view()){"
    "figure.chart{animation:reveal both;animation-timeline:view();"
    "animation-range:entry 5% cover 22%}"
    "@keyframes reveal{from{opacity:0;transform:translateY(10px)}}}}"
    ".site-head{display:flex;gap:1rem;align-items:baseline;justify-content:space-between}"
    ".site-head a{color:inherit;text-decoration:none;font-weight:600}"
    ".site-head span{color:var(--muted);font-weight:400}"
    ".meta{color:var(--muted);font-size:.85rem;margin:.2rem 0 1.6rem;"
    "font-family:'Segoe UI',Helvetica,Arial,sans-serif}"
    ".post-list li{margin:.7rem 0}"
)

HREF_SAFE = re.compile(r"^(https?://[^\s)\"']+|#[^\s)\"']+|[A-Za-z0-9_./-]+)$")
FRONT_MATTER = re.compile(r"\A<!--\s*\n(.*?)\n-->\s*\n?", re.DOTALL)
META_KEYS = ("title", "date", "order", "slug", "summary")
LIST_ITEM = re.compile(r"""^([-*]|\d+\.)\s+(.*)$""")
TABLE_SEP = re.compile(r"^\|\s*-{3,}(\s*\|\s*-{3,})*\s*\|$")


def safe_href(href: str) -> str:
    """Fail-closed href check: http(s), site-relative, or #anchor only."""
    lowered = href.lower()
    if not HREF_SAFE.match(href) or any(
        lowered.startswith(p) for p in ("javascript:", "data:", "vbscript:")
    ):
        raise ValueError(f"unsafe or malformed link href: {href!r}")
    return href


# --- inline markup -----------------------------------------------------------

def render_inline(text: str) -> str:
    """Escape first, then apply inline markup over the escaped text."""
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(?<!\w)\*([^*\s][^*]*)\*(?!\w)", r"<em>\1</em>", out)
    out = re.sub(
        r"!\[([^\]]+)\]\(([^)\s]+)\)",
        lambda m: "<figure class=\"chart\"><img src=\"{}\" alt=\"{}\" loading=\"lazy\"></figure>".format(
            safe_href(html.unescape(m.group(2))),
            m.group(1).replace('"', "&quot;"),
        ),
        out,
    )
    out = re.sub(
        r"\[([^\]]+)\]\(([^)\s]+)\)",
        lambda m: "<a href=\"{}\">{}</a>".format(
            safe_href(html.unescape(m.group(2))), m.group(1)
        ),
        out,
    )
    return out


# --- block markup ---------------------------------------------------------------

def render_blocks(lines: list[str]) -> str:
    buf: list[str] = []
    para: list[str] = []
    i = 0

    def flush_para() -> None:
        if para:
            buf.append("<p>{}</p>".format(render_inline(" ".join(para))))
            para.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_para()
            lang = stripped[3:].strip()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            if i >= len(lines):
                raise ValueError("unterminated fenced code block")
            i += 1
            cls = " class=\"language-{}\"".format(html.escape(lang, quote=True)) if lang else ""
            buf.append("<pre><code{}>{}</code></pre>".format(
                cls, html.escape("\n".join(code), quote=False)))
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            flush_para()
            level = len(m.group(1))
            buf.append("<h{0}>{1}</h{0}>".format(level, render_inline(m.group(2))))
            i += 1
            continue
        if stripped == "---":
            flush_para()
            buf.append("<hr>")
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and TABLE_SEP.match(lines[i + 1].strip()):
            flush_para()
            header = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            body_rows: list[list[str]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                body_rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            buf.append("<table><thead><tr>")
            buf.append("".join("<th>{}</th>".format(render_inline(c)) for c in header))
            buf.append("</tr></thead><tbody>")
            for row in body_rows:
                buf.append("<tr>" + "".join("<td>{}</td>".format(render_inline(c)) for c in row) + "</tr>")
            buf.append("</tbody></table>")
            continue
        if stripped.startswith(">"):
            flush_para()
            quote: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            buf.append("<blockquote><p>{}</p></blockquote>".format(render_inline(" ".join(quote))))
            continue
        m = LIST_ITEM.match(stripped)
        if m:
            flush_para()
            ordered = m.group(1).endswith(".")
            items = [m.group(2)]
            i += 1
            while i < len(lines):
                nxt = LIST_ITEM.match(lines[i].strip())
                if nxt and (nxt.group(1).endswith(".")) == ordered:
                    items.append(nxt.group(2))
                    i += 1
                elif not lines[i].strip():
                    break
                else:
                    # a continuation line folds into the current item
                    items[-1] = " ".join((items[-1], lines[i].strip()))
                    i += 1
            tag = "ol" if ordered else "ul"
            buf.append("<{0}>{1}</{0}>".format(
                tag, "".join("<li>{}</li>".format(render_inline(it)) for it in items)))
            continue
        if not stripped:
            flush_para()
            i += 1
            continue
        if line.startswith("    ") or line.startswith("\t"):
            raise ValueError("over-indented block is not supported: {!r}".format(line))
        para.append(stripped)
        i += 1
    flush_para()
    return "\n".join(buf)


# --- front matter and documents ----------------------------------------------

def parse_front_matter(text: str, path: Path) -> dict[str, str]:
    m = FRONT_MATTER.match(text)
    if not m:
        raise ValueError("{}: missing front matter block <!-- … -->".format(path))
    meta: dict[str, str] = {}
    for raw in m.group(1).splitlines():
        key, _, value = raw.partition(":")
        key = key.strip()
        if key not in META_KEYS or not value.strip():
            raise ValueError("{}: bad front matter line {!r}".format(path, raw))
        meta[key] = value.strip()
    missing = {"title", "date", "order", "slug"} - meta.keys()
    if missing:
        raise ValueError("{}: missing front matter keys: {}".format(path, sorted(missing)))
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", meta["date"]):
        raise ValueError("{}: date must be YYYY-MM-DD".format(path))
    if not re.match(r"^\d+$", meta["order"]):
        raise ValueError("{}: order must be numeric".format(path))
    if not re.match(r"^[a-z0-9][a-z0-9-]*$", meta["slug"]):
        raise ValueError("{}: slug must match [a-z0-9-]+".format(path))
    return meta


def parse_doc(path: Path) -> tuple[dict[str, str], str]:
    text = path.read_text(encoding="utf-8")
    meta = parse_front_matter(text, path)
    body_md = FRONT_MATTER.sub("", text, count=1)
    return meta, render_blocks(body_md.splitlines())


def page(title: str, description: str, body: str) -> str:
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>{0} — {1}</title>\n"
        "<meta name=\"description\" content=\"{2}\">\n"
        "<style>\n{3}\n</style>\n"
        "</head>\n"
        "<body>\n"
        "<input type=\"checkbox\" id=\"theme\">"
        "<header class=\"site-head\">"
        "<div><a href=\"index.html\">{1}</a> &nbsp;<span>{4}</span></div>"
        "<label for=\"theme\" class=\"theme-label\">theme</label>"
        "</header>\n"
        "<main>\n{5}\n</main>\n"
        "<footer>\n"
        "{6}<br>\n{7}<br>\n{8}\n"
        "</footer>\n"
        "</body>\n"
        "</html>\n"
    ).format(
        html.escape(title, quote=True), SITE_TITLE, html.escape(description, quote=True),
        CSS, SITE_TAGLINE, body, LICENSE_LINE, RENDER_LINE, REPO_NOTE,
    )


POST_ITEM = (
    "<li><a href=\"{href}\">{title}</a> — {summary}"
    "<br><span class=\"meta\">{date}</span></li>\n"
)
POST_LIST = "<h2>Posts</h2>\n<ul class=\"post-list\">\n{items}</ul>\n"


def render_post_list(posts: list[tuple[dict[str, str], str]]) -> str:
    ordered = sorted(posts, key=lambda pm: (int(pm[0]["order"]), pm[0]["slug"]))
    items = "".join(
        POST_ITEM.format(href="{}.html".format(meta["slug"]), title=meta["title"],
                         summary=meta.get("summary", ""), date=meta["date"])
        for meta, _body in ordered
    )
    return POST_LIST.format(items=items)


def mainargv(argv: list[str]) -> int:
    if argv and argv[0] == "selftest":
        return selftest()
    blog = Path(argv[argv.index("--blog") + 1]) if "--blog" in argv else BLOG_DEFAULT
    site = Path(argv[argv.index("--site") + 1]) if "--site" in argv else SITE_DEFAULT
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else OUT_DEFAULT

    if not blog.is_dir() or not site.is_dir():
        raise SystemExit("render: missing input dirs: {} and/or {}".format(blog, site))
    index_path = site / "index.md"
    if not index_path.is_file():
        raise SystemExit("render: {}/index.md is required".format(site))

    out.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    posts: list[tuple[dict[str, str], str]] = []

    site_files = sorted(p for p in site.glob("*.md") if p != index_path)
    blog_files = sorted(blog.glob("*.md"))

    for path in site_files + blog_files:
        meta, body = parse_doc(path)
        name = meta["slug"] + ".html"
        if name in seen:
            raise SystemExit("render: slug collision on {}".format(name))
        seen.add(name)
        desc = meta.get("summary", meta["title"])
        (out / name).write_text(page(meta["title"], desc, body),
                                encoding="utf-8", newline="\n")
        if path in blog_files:
            posts.append((meta, body))

    index_meta, index_body = parse_doc(index_path)
    (out / "index.html").write_text(
        page(index_meta["title"], index_meta.get("summary", index_meta["title"]),
             index_body + render_post_list(posts)),
        encoding="utf-8", newline="\n",
    )
    return 0


def selftest() -> int:
    cases = [
        ("# H\n\nplain **bold** and `code`.",
         "<h1>H</h1>\n<p>plain <strong>bold</strong> and <code>code</code>.</p>"),
        ("- a\n- b\n\n1. one\n2. two",
         "<ul><li>a</li><li>b</li></ul>\n<ol><li>one</li><li>two</li></ol>"),
        ("| x |\n|---|\n| 1 |",
         "<table><thead><tr>\n<th>x</th>\n</tr></thead><tbody>\n<tr><td>1</td></tr>\n</tbody></table>"),
        ("> quoted text", "<blockquote><p>quoted text</p></blockquote>"),
        ("- one\ntext continues\n- two", "<ul><li>one text continues</li><li>two</li></ul>"),
        ("1. one\ntext continues\n2. two", "<ol><li>one text continues</li><li>two</li></ol>"),
        ("par\n\n---\n\npar", "<p>par</p>\n<hr>\n<p>par</p>"),
        ("x < y & \"z\"", "<p>x &lt; y &amp; \"z\"</p>"),
    ]
    for md, want in cases:
        got = render_blocks(md.splitlines())
        assert got == want, "selftest mismatch:\n got: {!r}\nwant: {!r}".format(got, want)
    assert render_inline("[a](https://example.com)") == "<a href=\"https://example.com\">a</a>"
    for bad in ("javascript:alert(1)", "data:text/plain,x", "two words"):
        try:
            safe_href(bad)
            raise AssertionError("safe_href accepted {!r}".format(bad))
        except ValueError:
            pass
    one = render_blocks("# t\n- l1\n- l2".splitlines())
    two = render_blocks("# t\n- l1\n- l2".splitlines())
    assert one == two, "in-process determinism"
    print("selftest: ok")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(mainargv(sys.argv[1:]))
    except (ValueError, AssertionError, SystemExit):
        raise
