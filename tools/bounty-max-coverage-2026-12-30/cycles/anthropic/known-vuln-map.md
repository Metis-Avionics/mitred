# Anthropic — P1 Known-Vulnerability Map (Gate D evidence)

Corpus pull: **2026-12-30**. Sources queried:
- **OSV API** (api.osv.dev/v1/query, raw responses in `corpus/osv-*.json`): npm `@anthropic-ai/sdk` → **2**; PyPI `anthropic` → **4** (2 unique GHSA + their PYSEC aliases); Go `github.com/anthropics/anthropic-sdk-go` → **0**; npm `@anthropic-ai/claude-code` → **30**; npm `@anthropic-ai/claude-agent-sdk` → **0**; PyPI `claude-agent-sdk` → **1**; RubyGems `anthropic` → **0**; crates.io `anthropic` → **0**. Total unique advisories mapped: **35** (37 OSV records incl. 2 PYSEC aliases).
- **GitHub Advisory Database** (unauthenticated REST, `corpus/ghsa-*.json`): npm @anthropic-ai/sdk query returned the same 2 GHSAs as OSV (cross-check consistent); the pip/claude-code `affects` queries returned malformed/empty payloads — recorded as partial, OSV (which mirrors GHSA) is the authoritative local copy for those.
- Repo changelogs in the clones corroborate the fix versions below.

Rule: a candidate matching a mapped ID/class+component is **Gate D DUPLICATE** (ID logged). The map steers enumeration to adjacent variants: same class in a sibling SDK, incomplete fixes, residual variants at HEAD.

## SDK memory-tool cluster (the cross-language pattern — this cycle's steering target)
| ID | CVE | Component | Affected | Fixed | Class (CWE) |
|---|---|---|---|---|---|
| GHSA-w828-4qhx-vxx3 | CVE-2026-34452 | PyPI `anthropic` — local filesystem memory tool | 0.86.0 (introduced) | **0.87.0** | Path-validation race → sandbox escape (CWE-367, CWE-59) |
| GHSA-q5f5-3gjm-7mfm | CVE-2026-34450 | PyPI `anthropic` — local filesystem memory tool | 0.86.0 | **0.87.0** | Insecure default file permissions (CWE-276, CWE-732) |
| GHSA-5474-4w2j-mq4c | CVE-2026-34451 | npm `@anthropic-ai/sdk` — memory tool | 0.79.0 | **0.81.0** | Path validation allows escape to sibling directories (CWE-22, CWE-41) |
| GHSA-p7fg-763f-g4gf | CVE-2026-41686 | npm `@anthropic-ai/sdk` — memory tool | 0.79.0 | **0.91.1** | Insecure default file permissions (CWE-732) |

Adjacent-variant logic applied: fixes landed per-language at different times/versions → check (a) Go SDK for a local memory tool (none exists — API resources only, no gap), (b) residual variants at HEAD in the Python + TS implementations (executed repro, Python: all refused; code-traced differential, TS: mirrored secure-fs port), (c) the agent SDKs.

## Agent SDK
| ID | CVE | Component | Affected | Fixed | Class (CWE) |
|---|---|---|---|---|---|
| GHSA-h4mw-j7qp-8mwm | CVE-2026-96620 | PyPI `claude-agent-sdk` | < 0.2.121 | **0.2.121** | Argument injection via `resume` option → arbitrary command execution (CWE-20, CWE-78, CWE-88) |

Adjacent-variant logic applied: TS agent SDK has **no source in its repo** (npm bundle only — see README); Python transport at HEAD systematically uses `--flag=value` single-arg form (`_flag_with_value`/`_flag_and_value` in `_internal/transport/subprocess_cli.py`) and UUID-validates resume IDs (`_internal/session_resume.py`) — the fix pattern is applied transport-wide, no unmitigated sibling option found.

## Claude Code (@anthropic-ai/claude-code) — 30 advisories
The CLI is a closed binary (not in the in-scope repo), so these map the *class space* Anthropic has already paid/fixed — any repo-side candidate in these classes is a Gate D duplicate risk and the policy notes an active remediation project for permission-modal bypasses.

| GHSA | CVE | Summary | Fixed |
|---|---|---|---|
| GHSA-2jjv-qf24-vfm4 | CVE-2025-59828 | Arbitrary code execution via plugin autoloading with specific Yarn versions | 1.0.39 |
| GHSA-4fgq-fpq9-mr3g | CVE-2025-59536 | Commands execute prior to the startup trust dialog | 1.0.111 |
| GHSA-4q92-rfm6-2cqx | CVE-2026-25724 | Permission deny bypass through symbolic links | 2.1.7 |
| GHSA-4vp2-6q8c-pvq2 | CVE-2026-46406 | Insecure temp file in /copy: response disclosure + symlink file write | 2.1.128 |
| GHSA-5cwg-9f6j-9jvx | CVE-2026-35603 | Insecure system-wide config loading → local privesc on Windows | 2.1.75 |
| GHSA-5hhx-v7f6-x7gv | CVE-2025-65099 | Command execution prior to startup trust dialog | 1.0.39 |
| GHSA-5xjx-9qx6-jcrv | CVE-2026-88968 | TOCTOU race in Edit tool → file writes outside workspace | 2.1.251 |
| GHSA-66m2-gx93-v996 | CVE-2025-59829 | Permission deny bypass through symlink | 1.0.120 |
| GHSA-66q4-vfjg-2qhh | CVE-2026-25722 | Command injection via directory change bypasses write protection | 2.0.57 |
| GHSA-7835-87q9-rgvv | CVE-2026-55607 | Sandbox escape via Git worktree path confusion | 2.1.163 |
| GHSA-7mv8-j34q-vp7q | CVE-2025-64755 | Sed command validation bypass → arbitrary file writes | 2.0.31 |
| GHSA-9f65-56v6-gxw7 | CVE-2025-52882 | Improper authorization via websocket connections from arbitrary origins | 1.0.24 |
| GHSA-ff64-7w26-62rf | CVE-2026-25725 | Sandbox escape via persistent configuration injection in settings.json | 2.1.2 |
| GHSA-fg94-h982-f3mm | CVE-2026-54316 | OOB data exfiltration via pre-approved HuggingFace domain in WebFetch | 2.1.163 |
| GHSA-j4h9-wv2m-wrf7 | CVE-2025-59041 | Arbitrary code execution via maliciously configured git email | 1.0.105 |
| GHSA-jh7p-qr78-84p7 | CVE-2026-21852 | Data leak via malicious environment configuration before trust confirmation | 2.0.65 |
| GHSA-mhg7-666j-cqg4 | CVE-2026-25723 | Command injection via piped sed bypasses file-write restrictions | 2.0.55 |
| GHSA-mmgp-wc2j-qcv7 | CVE-2026-33068 | Workspace trust dialog bypass via repo-controlled settings file | 2.1.53 |
| GHSA-ph6w-f82w-28w6 | — | Arbitrary code execution due to insufficient startup warning | 1.0.87 |
| GHSA-pmw4-pwvc-3hx2 | CVE-2025-54794 | Path restriction bypass → unauthorized file access (Research Preview) | 0.2.111 |
| GHSA-pq7j-f95f-qfcv | CVE-2026-86063 | Plugin hash pin bypass | 2.1.179 |
| GHSA-q5hj-mxqh-vv77 | CVE-2026-40068 | Trust dialog bypass via Git worktree spoofing → arbitrary code execution | 2.1.84 |
| GHSA-q728-gf8j-w49r | CVE-2026-24053 | Path restriction bypass via ZSH clobber → arbitrary file writes | 2.0.74 |
| GHSA-qgqw-h4xq-7w8w | CVE-2026-24887 | Command injection in find command bypasses approval prompt | 2.0.72 |
| GHSA-qxfv-fcpc-w36x | CVE-2025-58764 | rg vulnerability does not protect against approval prompt bypass | 1.0.105 |
| GHSA-vhw5-3g5m-8ggf | CVE-2026-24052 | Domain validation bypass → automatic requests to attacker-controlled domains | 1.0.111 |
| GHSA-vp62-r36r-9xqp | CVE-2026-39861 | Sandbox escape via symlink following → arbitrary file write outside workspace | 2.1.64 |
| GHSA-x56v-x2h6-7j34 | CVE-2025-54795 | echo command allowed bypass of user approval prompt | 1.0.20 |
| GHSA-x5gv-jw7f-j6xj | CVE-2025-55284 | Permissive default allowlist enables unauthorized file read + network exfiltration | 1.0.4 |
| GHSA-xq4m-mc3c-vvg3 | CVE-2025-66032 | Command validation bypass → arbitrary code execution | 1.0.93 |

## Zero-hit components (OSV, 2026-12-30)
Go SDK (`anthropic-sdk-go`), RubyGems `anthropic`, crates.io `anthropic`, npm `@anthropic-ai/claude-agent-sdk`: **0 advisories**. Zero is a corpus result, not a safety claim — the Go SDK was still pattern-scanned and its lack of a local memory tool was verified by code search.
