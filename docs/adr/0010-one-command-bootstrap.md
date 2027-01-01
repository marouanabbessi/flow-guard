# ADR 0010 — One-command guided bootstrap with preflight and resume

**Status:** accepted
**Date:** 2027-01-01

## Context

End-to-end setup was split across `flow init`, `flow setup`, manual commits of
`.agents/flow.json`/`machine.json`, and `flow doctor`. `flow setup` required mandatory flags and
did not prompt, `flow init --setup` and `flow setup` behaved differently, the global trusted
config was overwritten when bootstrapping a second repository, and activating a ruleset before
the verifier workflow and repo config were on the base branch could deadlock PRs.

## Decision

1. Add `flow bootstrap` as the single guided entrypoint; keep `flow init` and `flow setup` as
   granular/advanced building blocks.
2. Run a read-only **preflight** before any write: local checks (Python, git repo, repo from
   `origin`, worktree, write access, trusted-config path, existing setup, catalog) and, when
   enforcement is enabled, token identity/scopes, repository admin permission, Actions, default
   branch, existing ruleset/scaffold. Any `FAIL` stops before writes; warnings are explicit.
3. Ask all needed inputs with defaults: process menu (default `minimal`), docs (default repo),
   optional advanced selectors, advisory hooks (default yes), agent skill (default yes),
   enforcement (default yes), repo (detected), admin token (hidden, never stored), human actor
   (default authenticated login), integration id (default `15368`), required checks (default
   `flow-guard/verify`), approvals (default `1`). Show a plan and require explicit apply
   confirmation.
4. **Deadlock-safe ordering:** with a human admin token, commit repo config + scaffold files to
   `main` before activating the ruleset; with a bot token, open the scaffold PR first, do not
   activate the ruleset, and resume with `flow bootstrap --resume` after a human merges it.
   Include `.agents/flow.json` and `.agents/flow/machine.json` in the scaffold commit/PR.
5. Checkpoint non-sensitive progress outside the repo at
   `~/.config/flow/repos/<owner>/<repo>.bootstrap.json` (never tokens) after each completed
   step. `--resume` skips completed steps and re-validates preconditions; `--restart` starts
   over; `--preflight` checks only; `--dry-run` writes nothing.
6. Store trusted config per repository at `~/.config/flow/repos/<owner>/<repo>.json` (mode
   `600`), with resolution order `FLOW_TRUSTED_CONFIG` → per-repo → legacy
   `~/.config/flow/flow.json` fallback.
7. Verification is optional and uses a separate read-only token, never the admin token. For
   fine-grained read-only tokens, `token_attestation="read-only"` is written only after an
   explicit prompt/flag. `flow doctor --repo` is optional and auto-detects the repo from
   `origin`.
8. Non-interactive `--yes` uses defaults; mutating steps still require explicit
   `--approve-hooks`, `--approve-skill`, `--approve-setup`, and `--approve-force` flags
   (ADR 0007).

## Consequences

- Operators get a single guided setup path with fail-closed preflight and safe resume.
- Tokens stay in memory only; state and trusted config contain no secrets.
- Multi-repo setups no longer overwrite each other's trusted config.
- Existing `flow init`/`flow setup` scripts and tests remain valid.
