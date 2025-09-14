---
name: flow-guard
description: Use when working in a repository that has .agents/flow.json, or before creating a branch, committing, opening a PR, merging, closing an issue, or pushing tags. Nudges the agent to inspect the active flow-guard machine, use only legal transitions, run the guard before risky actions, and stop on fail-closed errors.
---

# Following the flow-guard process

This repository declares its development process in `.agents/flow.json` and
`.agents/flow/machine.json`. `flow-guard` is the process guardrail: local checks are advisory
UX; server rulesets, least-privilege credentials and the trusted verifier are the real
boundary.

## When to use

At session start, and before any branch, commit, PR, merge, close or tag action, whenever
`.agents/flow.json` exists.

## Procedure

1. **Inspect the active process.** Run:
   `flow plugin context --state <state> --actor agent`
   Use the returned JSON as the source of truth for legal transitions and required checks.
   Never invent a transition or a check.
2. **Start work.** Run `flow start <key> --type feature --base <base> --repo <owner/repo>`.
   Do not create branches by hand.
3. **Commit.** Use the configured commit prefix, for example
   `git commit -m "[<key>] <what changed>"`. Run `flow check-traceability` if unsure.
4. **Open the PR.** Run `flow pr <key> --base <base> --repo <owner/repo>`.
   It checks issue state, base branch, branch template, commit prefixes and closing keywords.
5. **Before a risky action**, run
   `flow guard <action> --state <state> --issue <key> --repo <owner/repo> [--pr <n>]`.
   If it fails, report the exact FAIL reason and the legal next step; do not work around it.
6. **Wait for the human.** Never merge, close, push tags, edit `.github/**`, or use
   `--no-verify`. Never ask for or use a human/admin token. If the agent credential cannot
   perform an action, stop and ask the human.
7. **Fail closed.** If evidence is missing, a command errors, or the process is unclear, stop
   and report; do not guess.

## Process types

The active machine may be `minimal`, `github-flow` or `git-flow`. Always read the active
machine through `flow plugin context`; do not assume `main` is the only base or that CI is
required.

## Boundary

Local checks, hooks and plugin context are advisory. The real enforcement is server-side:
rulesets, least-privilege credentials, required status checks and the trusted verifier.
