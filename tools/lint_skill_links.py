#!/usr/bin/env python3
"""Lint relative markdown links and `references/...` mentions in a skill dir."""
import pathlib, re, sys
root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "skills/mitred")
errors, checked = [], 0
for md in sorted(root.rglob("*.md")):
    text = md.read_text()
    targets = re.findall(r"\[[^\]]+\]\(([^)]+)\)", text)
    targets += re.findall(r"`(references/[A-Za-z0-9_./-]+)`", text)
    for t in targets:
        t = t.split("#")[0].strip()
        if not t or "://" in t or t.startswith(("mailto:", "#")):
            continue
        checked += 1
        if not (md.parent / t).resolve().exists():
            errors.append(f"{md}: broken link {t}")
    if "~/workspace" in text:
        errors.append(f"{md}: machine-local ~/workspace path in repo bundle")
print(f"checked {checked} links in {root}")
if errors:
    print("\n".join(errors)); sys.exit(1)
print("lint clean")
