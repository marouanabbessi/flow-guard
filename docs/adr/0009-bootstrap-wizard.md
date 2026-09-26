# ADR 0009 — Enforcement bootstrap wizard during `flow init`

**Status:** accepted
**Date:** 2026-12-31

## Context

After `flow init` writes the repo config and machine copy, the server-side enforcement boundary
(rulesets, tag protection, repo/Actions settings, labels, trusted config, verifier workflow and
CODEOWNERS) still has to be configured. Operators may prefer to hand the CLI an admin token so
it can apply the plan, or they may prefer to perform the GitHub steps manually and have the CLI
verify them afterwards.

## Decision

1. `flow init --setup` runs an interactive enforcement-bootstrap wizard after writing the init
   files.
2. The wizard first shows the plan (rulesets, required check, trusted config path, scaffold
   files), then asks whether the user wants to provide a GitHub admin token.
3. **Admin-token path:** the token is read with a hidden prompt (`getpass`), never written to
   disk or echoed; the user must explicitly approve applying the plan. The wizard writes trusted
   config (env-var name only), scaffold files, rulesets, repo/Actions settings and labels via the
   existing `flow setup` use case. If the token identity is a configured human actor, the
   scaffold files are committed directly to `main` **before** the ruleset is activated (a
   human-authored PR cannot be self-approved under the required-review ruleset); if the token
   is a bot/agent identity, a branch/commit/PR is opened via the GitHub Git Data API and never
   auto-merged.
4. **Manual path:** the wizard prints exact GitHub steps (branch/tag rulesets, repo/Actions
   settings, labels, trusted config JSON, scaffold files), writes local scaffold/trusted-config
   files where missing, then asks the user to return and re-checks with `flow doctor` — looping
   on failures until the boundary is green or the user skips.
5. Non-interactive use: `--setup --approve-setup` with `GITHUB_TOKEN` applies automatically;
   without a token it prints the manual steps and the verify command. No token is accepted from
   CLI arguments or repo config.
6. The wizard does not weaken `flow doctor`: verification still fails closed (e.g. an admin
   token fails the token-permissions check; use a read-only token for verification).

## Consequences

- Operators can choose automatic or manual bootstrap without changing the enforcement model.
- Tokens stay in memory only; trusted config stores the env-var name.
- Manual setup is verified with the same fail-closed doctor used everywhere else.
