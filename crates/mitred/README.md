# `mitred` (binary)

The `mitred` command-line entry point — one orchestrator for the
pipeline `enumerate → assess → pentest → report`.

**Status: scaffold.** The CLI shape is real (subcommands, `--config`,
`--help`, `--version`); every subcommand except `scope` prints the
scaffold notice and exits non-zero. `scope` actually validates the
scope + authorization record.
