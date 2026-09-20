# ADR 0008 — Agent skill is an advisory nudge, not enforcement

**Status:** accepted
**Date:** 2026-12-31

## Context

AI agents need a nudge to adopt the declared process: read the active machine, use only legal
transitions, run the guard before risky actions, and stop on fail-closed errors. Editor/agent
harnesses such as OpenCode load skills on demand from project-local directories. A skill is
prompt-level guidance: an agent can ignore it, and a copy of the rules can drift from
`machine.json`.

## Decision

1. Ship a packaged `SKILL.md` at `src/flow/data/skills/flow-guard/SKILL.md`.
2. Install it to `.agents/skills/flow-guard/SKILL.md` — the project-local skill layout OpenCode
   discovers — via `flow skill install` or `flow init --skill --approve-skill`. A custom
   `--dir` is supported for other harness layouts.
3. Keep the skill thin and CLI-driven: it tells the agent to call `flow plugin context`, use
   only the returned transitions/checks, run `flow guard` before risky actions, follow
   `flow start` / commit / `flow pr`, and stop on the exact `FAIL` reason. It does not copy
   machine rules.
4. The skill is **advisory UX only**. Server rulesets, least-privilege credentials and the
   trusted verifier remain the real boundary (ADR 0005).
5. Installation is approval-gated like other mutating operations (ADR 0007). Overwriting an
   existing skill requires `--force --approve-force`; symlink targets are refused.
6. Tests assert that every `flow ...` command referenced by the skill exists in the CLI parser
   and exercise the OpenCode session contract: skill discovery path, actor-filtered plugin
   context (agent never sees `merge`; human does), and traceability.

## Consequences

- Agents get a repeatable procedure without a second source of truth for the process.
- Skill drift is caught by tests when CLI commands change.
- Harness-specific install paths stay in the install command, not in the skill content.
- The skill cannot force compliance; operators must still configure the server-side boundary.
