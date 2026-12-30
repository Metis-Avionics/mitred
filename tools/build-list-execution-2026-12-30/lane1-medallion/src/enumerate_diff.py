"""B8 proof: re-enumerate theDAF with the ORIGINAL (2026-12-29) logic and
the PATCHED logic, and diff line-by-line: files/bytes before vs after,
which paths were excluded (artefact class), which bytes were re-tagged
(vendored_data class). Original logic is reimplemented verbatim from
originals/run_cycles.py (SKIP_DIRS without dist/build/caches/stores).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))
from run_cycles import enumerate_repo, is_artefact_dir  # noqa: E402

OLD_SKIP = {".git", "target", "node_modules", "target-live", "target-verify",
            "__pycache__", ".venv"}
THEDAF = Path.home() / "workspace/metis/theDAF"


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def enumerate_old(path: Path) -> dict:
    files, total = [], 0
    sizes = {}
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in OLD_SKIP]
        for fn in filenames:
            fp = Path(dirpath) / fn
            rel = str(fp.relative_to(path))
            try:
                sz = fp.stat().st_size
            except OSError:
                continue
            files.append(rel)
            sizes[rel] = sz
            total += sz
    return {"file_count": len(files), "total_bytes": total,
            "inventory_hash": sha(sorted(files)), "sizes": sizes, "files": sorted(files)}


def main():
    old = enumerate_old(THEDAF)
    new = enumerate_repo(THEDAF)
    old_files = set(old["files"])
    # Recompute the new included file set for the path-level diff.
    new_files = set()
    for dirpath, dirnames, filenames in os.walk(THEDAF):
        dirnames[:] = [d for d in dirnames if not is_artefact_dir(d)]
        for fn in filenames:
            new_files.add(str((Path(dirpath) / fn).relative_to(THEDAF)))
    excluded = sorted(old_files - new_files)
    excluded_detail = [{"path": p, "bytes": old["sizes"][p],
                        "reason": "artefact_dir:" + next(
                            (part for part in Path(p).parts if is_artefact_dir(part)), "?")}
                       for p in excluded]
    result = {
        "repo": "theDAF", "repo_path": str(THEDAF),
        "scope": "single-repo re-enumeration, local tree as of run time",
        "before_original_logic": {"file_count": old["file_count"],
                                  "total_bytes": old["total_bytes"],
                                  "inventory_hash": old["inventory_hash"]},
        "after_patched_logic": {"file_count": new["file_count"],
                                "total_bytes": new["total_bytes"],
                                "inventory_hash": new["inventory_hash"],
                                "artefact_file_count": new["artefact_file_count"],
                                "artefact_bytes": new["artefact_bytes"],
                                "vendored_data_bytes": new["vendored_data_bytes"],
                                "vendored_data_files": new["vendored_data_files"]},
        "excluded_paths": excluded_detail,
        "excluded_files_check": len(excluded),
        "bytes_delta": old["total_bytes"] - new["total_bytes"],
        "note": "excluded paths are exactly the artefact-class paths the old logic "
                "counted and the new logic does not; vendored_data files stay IN the "
                "inventory but their bytes are tagged as a separate class.",
    }
    (HERE / "evidence" / "thedaf_enumerate_diff.json").write_text(json.dumps(result, indent=1))
    print(json.dumps({k: result[k] for k in ("before_original_logic", "after_patched_logic",
                                              "excluded_files_check", "bytes_delta")}, indent=1))
    for d in excluded_detail:
        print(f"EXCLUDED {d['bytes']:>10}  {d['path']}  ({d['reason']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
