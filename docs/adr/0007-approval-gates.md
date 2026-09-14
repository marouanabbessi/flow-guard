# ADR 0007 — Explicit approval gates for mutating and destructive operations

**Status:** accepted
**Date:** 2026-12-31

## Context

Several CLI operations mutate local files or the server-side enforcement boundary:
installing git hooks, overwriting config/machine/scaffold files, applying rulesets/settings,
and overwriting foreign hooks or trusted config. Automation-friendly flags like `--yes` must
not silently approve destructive actions.

## Decision

1. Every mutating/destructive operation has an explicit approval gate:
   - interactive: a `[y/N]` prompt (default **No**);
   - non-interactive: a dedicated `--approve-*` flag (`--approve-hooks`, `--approve-setup`,
     `--approve-force`).
2. `--yes` never implies approval; approval is never derived from `--actor`, environment
   variables or repo config.
3. All approvals are validated **before** any file is written or remote call is made, so a
   declined or missing approval leaves no partial state.
4. Force operations (`--force`, `--force-config`, `--force-hooks`) require a separate force
   approval in addition to the operation approval; backups are unique and symlink targets are
   refused.
5. Dry-run prints the plan and never mutates anything.
6. Behavioural tests cover the protocol invariants: no mutation without approval, no force
   without force approval, and no mutation in dry-run mode.

## Consequences

- Scripts must pass the explicit approval flag; interactive users confirm each step.
- Approval is UX, not authorization: server-side rulesets and credentials remain the real
  boundary (ADR 0005).
