# ADR 0005 — Enforcement boundary and threat model

**Status:** accepted
**Date:** 2026-12-30

## Context

A development-process guard runs on the same machine as the agent it is meant to constrain.
Anything the agent can edit or invoke locally (CLI flags, env vars, hooks, repo files,
plugins) can be bypassed by that agent. Treating local checks as a security boundary would
be dishonest and dangerous.

## Decision

1. **Local tools are advisory UX.** `flow guard`, `flow check-*`, git hooks and editor
   plugins catch mistakes early; they are not a security boundary.
2. **The boundary is server-side:** forge rulesets/branch protection, least-privilege
   credentials, required status checks produced by a trusted verifier, and tracker roles.
3. **No client-supplied trust.** There is no `--actor` or `--offline` flag. Actor identity is
   derived from the authenticated credential (`whoami`); if identity cannot be established
   the command fails closed.
4. **Trusted vs repo configuration.** Backends, base URL, token env var, human actor
   allowlist, required checks and integration id live in trusted user/CI config
   (`~/.config/flow/repos/<owner>/<repo>.json`, legacy `~/.config/flow/flow.json`, or
   `FLOW_TRUSTED_CONFIG`). Repo config
   (`.agents/flow.json`) may only select non-sensitive values (process type, docs path,
   issue-key pattern, branch/commit templates, state labels). Unknown/trusted-only keys in
   repo config are ignored and flagged by `flow check-workflow`.
5. **Trusted machine source.** The active machine is loaded from the installed package
   catalog, never from a repo-local file. `flow init` copies the catalog machine into the
   repo for visibility; `flow check-workflow` verifies the copy matches.
6. **Fail-closed remote handling.** `flow doctor --strict` treats unreadable rulesets,
   unreadable token permissions, missing required checks, wrong integration id, unexpected
   bypass actors and unprotected tags as failures. It never reports OK for a control it
   cannot verify.
7. **Closing-keyword guard.** A PR/commit must not contain a closing keyword (`fixes`,
   `closes`, `resolves`, …, including full issue URLs) for an issue other than the branch's
   issue key. `flow verify-pr` applies the rule to PR title, body and all commit messages
   (paginated). A server-side reopen guard that verifies the merged PR's branch key and human
   merge actor is an operator-side control, not shipped in the CLI; until configured, treat
   auto-close as a residual risk covered by traceability checks.
8. **Pinned verifier artifact.** The trusted verifier may install flow-guard from the base
   checkout (`pip install --no-deps .`) or from a content-pinned artifact: a commit archive
   URL with a 40-hex commit SHA, or a release asset URL with `--hash=sha256:<64-hex>`.
   Tag-only/unpinned URLs and arbitrary `pip install` commands are rejected. Pinning by
   content keeps the verifier reproducible even if release assets are mutable; the trade-off
   is that the verifier executes an external pinned artifact rather than only base-branch code.
9. **Credential split (documented for operators):** the agent credential can push branches
   and open/update PRs but cannot merge, close issues, push tags, edit workflows or
   administer the repo. Human-only actions use a human credential. The verifier runs from a
   trusted source (pinned workflow on the protected base branch that never checks out PR
   code, or a GitHub App) with the check's `integration_id` pinned in the ruleset. The
   guided auth layer (ADR 0011) stores human and agent credentials separately and validates
   that the identities differ and the agent has no admin permission.
10. **No secrets in output.** URLs are redacted before printing; tokens never appear in git
   remote URLs (use a credential helper reading a 0600 file outside repos).

## Consequences

- The docs and process-type READMEs separate **guarantees** (what the tooling checks) from
  **assumptions** (what the forge/tracker must enforce).
- Operators must configure the server-side controls; `flow doctor --strict` verifies them.
- Local bypasses remain possible by design; they do not change the server-side outcome.
- Per-backend capability gaps fail closed with an actionable message.
