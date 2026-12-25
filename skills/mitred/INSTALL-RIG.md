# Installing the mitred skill for a Rig agent

Local bundle only — nothing here is pushed or published. Leo owns the
push/merge/publish gate.

## Layout

```text
skills/mitred/SKILL.md
skills/mitred/references/pipeline.md
skills/mitred/references/gates-and-evidence.md
skills/mitred/references/worked-fixture-example.md
INSTALL-RIG.md
MANIFEST.json
SHA256SUMS
```

## Install into a repo

Copy `skills/mitred/` into the target repository at the same relative
path (or your agent-skills directory), preserving `references/` beside
`SKILL.md`. The skill links its references by relative path; do not
flatten the directory.

```sh
cp -R skills/mitred <repo>/skills/
python3 tools/lint_skill_links.py <repo>/skills/mitred
```

## Wire into a Rig agent

1. Load `skills/mitred/SKILL.md` as the agent's system/skill prompt
   before the first run, and make `references/pipeline.md`,
   `references/gates-and-evidence.md` and
   `references/worked-fixture-example.md` retrievable in the same context.
2. Register only the six typed tools named in the skill
   (`mitred.enumerate/scan/analyse/verify/report/submit`) through the
   gateway/executor seams. Do not add a generic run/shell tool.
3. Inject credentials executor-side from the vault at call time; never
   place credentials in tool args, prompts or logs.
4. Configure approval tokens exact-args and single-use; approval never
   waives a gate. Submit/send/publish remain human gates.
5. Check branch provenance in the skill against the tree you deploy.
   This copy sits in the local merged finishing tree
   (`merge/full-scope-mitred-2026-12-25`, tip `fd0f762`, unpushed)
   with tools/policy, jobs and matchgorithm as ancestors; older
   trees lack some surfaces. Claim only surfaces present in your tree.
6. Fixture executor results prove mechanics only and must stay labelled
   FIXTURE. Unbuilt surfaces listed in the skill stay unclaimed.

## Verify the bundle

```sh
sha256sum -c SHA256SUMS
python3 tools/lint_skill_links.py skills/mitred
```

Both must pass before the skill is handed to an agent.
