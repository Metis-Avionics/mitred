# tools/pages — the deterministic GitHub Pages renderer

`render.py` renders the site from the repository's own documentation —
no third-party dependencies, no JavaScript in the output, inline CSS,
MIT notice in every footer. It exists to make the public pages obey the
same rules as the reports: deterministic (two consecutive runs are
byte-identical), evidence-first (the markdown sources are the repo's
own docs), fail-closed (malformed front matter or unsafe links exit
nonzero).

- Inputs: `docs/blog/*.md` (the posts) and `docs/site/*.md`
  (`index.md`, `methodology.md`).
- Output: `site/*.html` — generated, never committed (see
  `.gitignore`); GitHub Pages builds it fresh from the checkout via
  `.github/workflows/pages.yml`.
- Markdown subset implemented: ATX headings, paragraphs, `-`/`1.`
  lists, pipe tables with a `|---|` separator row, fenced code blocks,
  blockquotes, horizontal rules, inline code/bold/italic/links.
  Anything else renders as plain escaped text.
- Front matter: an HTML comment head with `title:`, `date:`,
  `order:`, `slug:`, optional `summary:`. The `index.html` page
  carries a deterministic post listing generated from the posts'
  front matter.

Usage:

```
python3 tools/pages/render.py selftest   # in-process assertions
python3 tools/pages/render.py            # docs/blog + docs/site → site/
python3 tools/pages/render.py --blog docs/blog --site docs/site --out site
```

This directory is intentionally NOT a workspace member: it adds no
crate, no dependency and no manifest churn to the mitred workspace —
the CI gates other agents hold stay untouched.
