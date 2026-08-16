# ADR 0002 — Public process-type catalog with plain-English guarantees

**Status:** accepted
**Date:** 2026-12-30

## Context

Users should pick a ready-made **development process type** during `flow init` instead of
authoring workflow definitions by hand. The public repository must present each type in plain
English — what it guarantees, what it assumes, and what defaults it sets — and validate the
catalog with checks contributors can run.

## Decision

1. The public repository ships **process types** under `processes/<slug>/`:
   - `machine.json` — the runtime state machine (states, transitions, actors, invariants);
   - `README.md` — plain-English description, guarantees, assumptions and defaults;
   - catalog metadata in `processes/index.json`.
2. `flow init` asks the user which process type to use (plus backends, docs backend, issue-key
   format, hooks) and writes the chosen machine into the repo.
3. The public quality gate is Python-only: `flow processes check` validates schema, reachability,
   dead ends and invariant references; each process type also has behavioural tests.
4. Every process type states its **guarantees** (what the tooling enforces) separately from its
   **assumptions** (what the forge/tracker/credentials must enforce outside the tool).
5. Maintainers may run additional assurance checks before releasing a process type; those checks
   are not part of the public product or contributor workflow.

## Consequences

- Clean public product: users see process types and behavioural guarantees, with no extra
  toolchain to install.
- Public CI needs only Python (tests + `flow processes check`).
- Public claims are behavioural ("the CLI refuses X", "review required before merge"), never
  claims of mathematical proof.
- Contributors can add process types with `machine.json` + tests; the maintainer reviews and
  releases them.

## Alternatives rejected

- **One monolithic configurable workflow** — hard to explain, hard to validate, and users must
  understand every gate before starting.
- **No catalog (users write their own machine)** — too high a barrier for first-run onboarding.
