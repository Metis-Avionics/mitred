# Fix 3 — theLiGI workflow fix: local findings

## Found locally — the fix commit is present

- Tree: `~/workspace/metis/finish/theLiGI/` (git repo).
- Commit: `9ef15b358696a18bae10071cbd1c09a3ba51e5f6`
  "ci: clone sibling path deps two levels up where Cargo expects them"
  (Rayan Aliane, 2026-12-25).
- Containment: `git branch -a --contains 9ef15b3` →
  only the local `scaffold/fail-closed-2026-12-19` branch (checked out
  in a linked worktree, hence the `+` marker). It is **not** on the
  local `main` (HEAD `921df35`, Merge PR #5) and not on any
  `remotes/origin/*` branch in this clone — consistent with the
  diagnosis pack: the fix exists locally, is not on the pushed branch,
  and is workflow-only, so the GitHub App (no `workflows` permission)
  cannot push it. **Leo push or App permission is the landing gate.**
- Evidence in this directory: `9ef15b3.diff` (full `git show`),
  `9ef15b3.stat.txt`, `9ef15b3-branches.txt`.

## What the diff changes (2 files, 4 lines)

- `.github/workflows/ci.yml` ("Restore theMQL and theDAF dependencies",
  pwsh): sibling clones `..\theMQL` / `..\theDAF` → `..\..\theMQL` /
  `..\..\theDAF` (both the Test-Path check and the clone target).
- `.github/workflows/publish-crates.yml` ("Restore parent workspaces",
  bash): `../theMQL` / `../theDAF` → `../../theMQL` / `../../theDAF`.

That is the whole fix — the workspace's path deps expect the siblings
two levels up; the workflows cloned them one level up, which is the
structural root cause of both theLiGI CI failing at Format and the
publish-next-crate loop failing every run (diagnosis pack §2).

## Not done here (parent/Leo)

- No push attempted (task instruction + the App cannot push workflow
  files anyway).
- The diagnosis also recommends dropping the publish cron from
  `*/10 * * * *` to daily until green — that edit is **not** in
  `9ef15b3` and was not added; it is a separate Leo decision.
