#!/usr/bin/env python3
"""Fast variant of analyse.py: identifier counting via Counter (single pass)
instead of per-item regex over the org blob. Same outputs, same method limits."""
import json, os, re, hashlib, collections

HOME = os.path.expanduser("~")
REPOS = {
    "theDAF":      f"{HOME}/workspace/metis/theDAF",
    "theSix":      f"{HOME}/workspace/metis/theSix",
    "mitred":      f"{HOME}/workspace/metis/mitred",
    "economic-prv":f"{HOME}/workspace/metis/economic-prv",
    "directus-rs": f"{HOME}/workspace/metis/finish/directus-rs",
    "theLiGI":     f"{HOME}/workspace/metis/finish/theLiGI",
}
SKIP_DIRS = {"target", ".git", "node_modules", "target-live", "target-verify"}
WORD = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')

def walk_rs(root):
    out = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            if f.endswith(".rs"):
                out.append(os.path.join(dp, f))
    return sorted(out)

def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh: return fh.read()
    except OSError: return ""

repo_files = {n: walk_rs(p) for n, p in REPOS.items()}
org_text, file_words = {}, {}
org_counter = collections.Counter()
for files in repo_files.values():
    for f in files:
        t = read(f); org_text[f] = t
        c = collections.Counter(WORD.findall(t)); file_words[f] = c; org_counter.update(c)
org_blob_names = set(org_text[f] and os.path.basename(f) for f in org_text)

MOD_RE = re.compile(r'^\s*(?:pub\s+)?(?:pub\([^)]*\)\s+)?mod\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;', re.M)
PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')

def mod_targets(file_path, text):
    d = os.path.dirname(file_path); base = os.path.basename(file_path)
    child_dir = d if base in ("mod.rs", "lib.rs", "main.rs") else os.path.join(d, base[:-3])
    targets = [os.path.normpath(os.path.join(d, pa)) for pa in PATH_ATTR_RE.findall(text)]
    for m in MOD_RE.finditer(text):
        name = m.group(1)
        for cand in (os.path.join(child_dir, name + ".rs"), os.path.join(child_dir, name, "mod.rs"),
                     os.path.join(d, name + ".rs"), os.path.join(d, name, "mod.rs")):
            if os.path.exists(cand): targets.append(os.path.normpath(cand)); break
    return targets

def crate_roots(repo_path):
    roots = []
    for dp, dn, fn in os.walk(repo_path):
        dn[:] = [x for x in dn if x not in SKIP_DIRS]
        for f in fn:
            if f in ("lib.rs", "main.rs") and (os.sep + "src" + os.sep) in dp + os.sep:
                roots.append(os.path.join(dp, f))
    return sorted(set(roots))

def reachable_set(repo_path):
    seen, stack = set(), crate_roots(repo_path)
    while stack:
        cur = os.path.normpath(stack.pop())
        if cur in seen or not os.path.exists(cur): continue
        seen.add(cur); stack.extend(mod_targets(cur, read(cur)))
    return seen

PUB_ITEM_RE = re.compile(r'^\s*pub\s+(?:async\s+|unsafe\s+|const\s+)?(fn|struct|enum|trait|type|const|static|union)\s+([A-Za-z_][A-Za-z0-9_]*)', re.M)
TRAIT_CTX_RE = re.compile(r'\b(trait|dyn\s|impl\s+.*\bfor\b|extern\s|macro_rules|#\[proc_macro)', re.S)

def parse_manifests(repo_path):
    mans = {}
    for dp, dn, fn in os.walk(repo_path):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        if "Cargo.toml" in fn:
            p = os.path.join(dp, "Cargo.toml"); mans[p] = read(p)
    return mans

def manifest_facts(text):
    name = None; publish_false = False
    m = re.search(r'\[package\][^\[]*?^name\s*=\s*"([^"]+)"', text, re.S | re.M)
    if m: name = m.group(1)
    if re.search(r'\[package\][^\[]*?^publish\s*=\s*false', text, re.S | re.M): publish_false = True
    deps, section = {}, None
    for line in text.splitlines():
        sm = re.match(r'\s*\[([^\]]+)\]', line)
        if sm: section = sm.group(1); continue
        dm = re.match(r'\s*([a-zA-Z0-9_-]+)\s*=', line)
        if dm and (section in ("dependencies", "dev-dependencies", "build-dependencies")
                   or (section and section.startswith("target.") and section.endswith("dependencies"))):
            deps[dm.group(1).replace("-", "_")] = section
    feats, in_feat = {}, False
    for line in text.splitlines():
        if re.match(r'\s*\[features\]', line): in_feat = True; continue
        if re.match(r'\s*\[', line): in_feat = False
        if in_feat:
            fm = re.match(r'\s*([a-zA-Z0-9_-]+)\s*=', line)
            if fm: feats[fm.group(1)] = line.strip()
    return name, publish_false, deps, feats

def crate_of(repo_path, file_path, man_paths):
    d = os.path.dirname(file_path)
    while d.startswith(repo_path):
        if os.path.join(d, "Cargo.toml") in man_paths: return d
        nd = os.path.dirname(d)
        if nd == d: break
        d = nd
    return repo_path

results = {}
for name, path in REPOS.items():
    files = repo_files[name]
    reach = reachable_set(path)
    mans = parse_manifests(path); man_paths = set(mans.keys())
    published = {}
    for mp, mt in mans.items():
        n, pf, _, _ = manifest_facts(mt)
        if n: published[os.path.dirname(mp)] = (n, not pf)
    orphans, orphan_unc = [], []
    for f in files:
        if os.path.normpath(f) in reach: continue
        rel = os.path.relpath(f, path)
        if any(seg in rel.split(os.sep) for seg in ("tests", "benches", "examples", "fuzz")) or os.path.basename(f) == "build.rs": continue
        if os.path.basename(f) in org_blob_names and "include!" in "".join(org_text.values())[:0]:
            orphan_unc.append(rel); continue
        orphans.append(rel)
    no_cons, no_cons_api, uncertain = [], [], []
    for f in files:
        txt = org_text[f]
        crate_dir = crate_of(path, f, man_paths)
        pkg, is_pub = published.get(crate_dir, (None, False))
        for kind, ident in PUB_ITEM_RE.findall(txt):
            if ident == "main": continue
            uses = org_counter[ident] - file_words[f][ident]
            if uses > 0: continue
            entry = {"file": os.path.relpath(f, path), "kind": kind, "item": ident, "crate": pkg, "published_crate": is_pub}
            i = txt.find(ident); ctx = txt[max(0, i - 400):i + 200]
            if kind == "trait" or kind == "type" or TRAIT_CTX_RE.search(ctx): uncertain.append(entry)
            elif is_pub: no_cons_api.append(entry)
            else: no_cons.append(entry)
    commented, clines = [], 0
    for f in files:
        lines = org_text[f].splitlines(); run, start = [], 0
        for i, ln in enumerate(lines + [""]):
            s = ln.strip()
            codey = s.startswith("//") and re.search(r'(fn\s|let\s|;\s*$|\{\s*$|pub\s|struct\s|impl\s)', s)
            if codey:
                if not run: start = i
                run.append(ln)
            else:
                if len(run) >= 5: commented.append({"file": os.path.relpath(f, path), "start_line": start + 1, "lines": len(run)}); clines += len(run)
                run = []
    unused_deps, unused_feats = [], []
    for mp, mt in mans.items():
        cdir = os.path.dirname(mp); pkg, pf, deps, feats = manifest_facts(mt)
        crate_counter = collections.Counter()
        for f in files:
            if f.startswith(cdir): crate_counter.update(file_words[f])
        for dep, sect in deps.items():
            if crate_counter[dep] == 0: unused_deps.append({"crate": pkg, "manifest": os.path.relpath(mp, path), "dep": dep, "section": sect})
        crate_src = "\n".join(org_text[f] for f in files if f.startswith(cdir))
        for feat in feats:
            if feat == "default": continue
            if f'feature = "{feat}"' not in crate_src: unused_feats.append({"crate": pkg, "manifest": os.path.relpath(mp, path), "feature": feat, "published_crate": not pf})
    results[name] = {"rs_files": len(files), "rs_lines": sum(org_text[f].count("\n") + 1 for f in files),
                     "orphan_files": orphans, "orphan_uncertain": orphan_unc,
                     "no_consumer_internal": no_cons, "no_consumer_public_api": no_cons_api,
                     "uncertain_items": uncertain, "commented_blocks": commented, "commented_lines": clines,
                     "unused_deps": unused_deps, "unused_features": unused_feats}

def norm_hash(text):
    t = re.sub(r'//[^\n]*', '', text); t = re.sub(r'\s+', ' ', t).strip()
    return hashlib.sha256(t.encode()).hexdigest()
by_hash = collections.defaultdict(list)
for f, txt in org_text.items():
    if len(txt) >= 400: by_hash[norm_hash(txt)].append(f)
dups = [{"files": [os.path.relpath(f, HOME + "/workspace/metis") for f in fs], "bytes_each": len(org_text[fs[0]])}
        for fs in by_hash.values() if len(fs) > 1]

outp = "/home/hatch/workspace/metis/finish/demolition-pack-2026-12-30/evidence/analysis.json"
with open(outp, "w") as fh: json.dump({"repos": results, "duplicate_files": dups}, fh, indent=1)
for name, r in results.items():
    print(f"{name}: files={r['rs_files']} lines={r['rs_lines']} orphans={len(r['orphan_files'])} "
          f"nocons_int={len(r['no_consumer_internal'])} nocons_api={len(r['no_consumer_public_api'])} "
          f"uncertain={len(r['uncertain_items'])} commented={r['commented_lines']}L deps_ast={len(r['unused_deps'])} feats={len(r['unused_features'])}")
print("dup groups:", len(dups))
