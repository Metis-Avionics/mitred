# kubernetes — Batch 1 lane D deep verification, 2026-12-30
Prior state: 852 files / 337 stored leads over two clones (git-sync, kubectl); class counts in cycles/kubernetes/enumerate.json (git-sync symlink-path-validation 57, kubectl archive-extraction 4 raw class counts 48/105 total stored).
Method note: same execution-risk constraint as chainlink — code-trace + plain file viewing only, nothing executed or git-processed in the clones. Execution-based verification is execution_blocked for this lane.

## P1 refresh
Prior OSV pulls reused: k8s.io/kubernetes 87 vulns, k8s.io/apiserver 1, k8s.io/kubectl 0. Steering entries for this lane: **GHSA-34jx-wx69-9x8v "Symlink Attack in kubectl cp"** and **GHSA-6qfg-8799-r575 "Kubernetes kubectl cp Vulnerable to Symlink Attack"** (both in the k8s.io/kubernetes OSV pull). Disclosed corpus gold: kubernetes 77 rows (feed-covered, duplicate-rich programme). GitHub Advisory repo API UNRESOLVED (rate limit).

## Deep-verified top leads
1. **kubectl cp archive-extraction / symlink class — FIXED AT HEAD, Gate D duplicate-class.** Plain read of `pkg/cmd/cp/cp.go` `untarAll` at the cloned HEAD: tar entries must carry the expected prefix ("tar contents corrupted" otherwise), destination containment is enforced (`isRelative(dest, destFileName)` — outside-destination entries are skipped with a warning), and **symlink entries are skipped entirely** with a warning. That is precisely the remediation for the GHSA-34jx/GHSA-6qfg kubectl-cp symlink-attack class. No adjacent variant found in the stored leads (remaining fs-path leads are operator-supplied local filenames for a local CLI: create secret --cert/--key, get -o custom-columns template file, cluster-info dump output — the operator's own files).
2. **git-sync symlink-path-validation class — VERIFY KILL.** The symlink is git-sync's publishing mechanism by design (README + main.go: the `--link` symlink is atomically repointed at each new worktree). At HEAD the root path is de-linked before use (`filepath.EvalSymlinks` on the root, main.go:727-729, comment: "Get rid of symlinks in the root path to avoid getting confused about them later"). The one fs-path flag, `os.OpenFile("/etc/passwd", os.O_APPEND...)` at main.go:1349, plain-read in context: it is `addUser()`, the container's self-provisioning of its own arbitrary-UID passwd entry (documented k8s arbitrary-UID pattern) — writes only its own uid/gid line, no input-controlled content.
3. **kubectl shell-exec class — Gate C engineering observation.** Editor launcher (`pkg/cmd/util/editor/`) and plugin completion exec are the local operator's own $EDITOR / plugin binaries — local CLI by-design execution, no remote path.

## Funnel (this lane)
Stored leads 337 → deep-traced: kubectl archive/symlink/fs-path classes, git-sync symlink/fs-path classes, kubectl shell-exec class → candidates promoted 3 (K8S-B1-1..3) → Verify kills 1 (git-sync class) → Gate D kills 1 (kubectl cp class — known GHSA class, fixed at HEAD) → Gate C kills 1 (editor/plugin by-design) → **survivors 0**.
Crossfyre (P2): not run (kubectl/git-sync are CLIs, no loopback HTTP surface). P4/P5: no survivors; dry run not performed (debt).

## Exactly where the lane stopped
Stopped after the git-sync/kubectl classes named in the task were deep-traced. secret-handling (120 stored, dominated by CI secret references and kubectl's 1,352 raw class count) and authz-check classes were not deep-verified; they are pattern-noise-dominated but that is a sample judgement, not a clearance. Open debt recorded.
