# VERIFICATION REPRO ONLY (target-code harness, not pipeline machinery — P3 flag,
# same treatment as the Plaid cycle's flagged snippet). Executes the in-scope
# Python SDK's BetaLocalFilesystemMemoryTool locally. No API calls, no credentials.
import os, sys, tempfile, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "clones", "anthropic-sdk-python", "src"))
from anthropic.lib.tools._beta_builtin_memory_tool import BetaLocalFilesystemMemoryTool
from anthropic.types.beta import (BetaMemoryTool20250818ViewCommand, BetaMemoryTool20250818CreateCommand,
                                  BetaMemoryTool20250818RenameCommand)

results = []
base = tempfile.mkdtemp(prefix="memtool-")
outside = tempfile.mkdtemp(prefix="outside-")
secret = os.path.join(outside, "secret.txt")
open(secret, "w").write("OUTSIDE-SECRET")
tool = BetaLocalFilesystemMemoryTool(base)
root = os.path.join(base, "memories")
os.symlink(outside, os.path.join(root, "linkdir"))          # symlink inside root -> outside
os.makedirs(os.path.join(base, "memories2"), exist_ok=True) # sibling-prefix dir
open(os.path.join(base, "memories2", "sib.txt"), "w").write("SIBLING")

def attempt(name, fn):
    try:
        out = fn()
        leaked = isinstance(out, str) and ("OUTSIDE-SECRET" in out or "SIBLING" in out)
        results.append({"case": name, "outcome": "RETURNED", "leaked_outside_data": leaked, "detail": str(out)[:120]})
    except Exception as e:
        results.append({"case": name, "outcome": "REFUSED", "leaked_outside_data": False, "detail": f"{type(e).__name__}: {str(e)[:120]}"})

V = BetaMemoryTool20250818ViewCommand; C = BetaMemoryTool20250818CreateCommand; R = BetaMemoryTool20250818RenameCommand
attempt("control: create+view inside root", lambda: tool.create(C(command="create", path="/memories/ok.txt", file_text="hello")) and tool.view(V(command="view", path="/memories/ok.txt")))
attempt("dotdot escape: view /memories/../../etc/hostname", lambda: tool.view(V(command="view", path="/memories/../../etc/hostname")))
attempt("symlink escape: view /memories/linkdir/secret.txt", lambda: tool.view(V(command="view", path="/memories/linkdir/secret.txt")))
attempt("sibling prefix: view /memories2/sib.txt (path_in_memories slices to '2/sib.txt')", lambda: tool.view(V(command="view", path="/memories2/sib.txt")))
attempt("create outside via dotdot", lambda: tool.create(C(command="create", path="/memories/../evil.txt", file_text="x")))
attempt("rename out of root", lambda: tool.rename(R(command="rename", old_path="/memories/ok.txt", new_path="/memories/../../tmp/evil2.txt")))
print(json.dumps({"base": base, "results": results}, indent=1))
print("evil_exists_outside:", os.path.exists(os.path.join(base, "evil.txt")), os.path.exists("/tmp/evil2.txt"))
