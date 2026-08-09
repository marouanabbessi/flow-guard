# ADR 0001 — DDD / hexagonal architecture with pluggable tracker, forge and docs adapters

**Status:** accepted
**Date:** 2026-12-30

## Context

The development-process workflow (state machine, guard, traceability and documentation checks)
was embedded in a private repo and coupled to one stack: one issue tracker for issues/wiki/
versions, one forge for PRs/reviews/branch protection, plus personal names and internal
hostnames. To open-source it as `flow-guard` with GitHub as the default and GitLab, Jira,
Confluence, Forgejo and Redmine as alternatives, the vendor I/O must be replaceable without
touching the process rules.

## Decision

1. Model the process as a **pure domain**: the work-item lifecycle (`process/transitions.json`),
   value objects (`IssueKey`, `BranchName`, `WorkItemState`, `Actor`), policies (`GuardPolicy`,
   `DorPolicy`, `DocsPolicy`, `TraceabilityPolicy`) and domain services (`StateMachine`). The
   domain imports the Python standard library only.
2. Define **ports** for every external boundary: `TrackerPort`, `ForgePort`, `DocsPort`,
   `GitPort`, `CredentialPort`, `ConfigPort`, `HttpPort`. Each reports `capabilities()` so a
   missing feature fails closed with an actionable message.
3. Implement **adapters** per backend: GitHub (default), GitLab, Jira, Confluence, Forgejo,
   Redmine, plus `RepoDocs` as the default docs backend (`docs/features/<key>.md`).
4. Put **application use cases** between CLI/hooks and ports; `bootstrap.py` is the composition
   root. The CLI is a driving adapter.
5. Consolidate the duplicated bash checker logic into `flow check-workflow` and
   `flow check-traceability`; the shell scripts become thin shims.
6. Configuration (`.agents/flow.json` / profile) selects backends, token env vars, issue-key
   format and state mapping. Tokens are read from env/keychain, never from git remote URLs.

## Consequences

- The domain and use cases are testable with in-memory fakes; adapter contract tests run against
  fake HTTP servers; no live credentials in CI.
- Adding a backend touches only a new adapter + config mapping, not the state machine or the
  process-type catalog.
- More upfront structure than a monolithic script; the existing tests are the safety net during
  extraction.
- Some backends lack capabilities (Jira has no forge/docs; Confluence has no issues); the
  capability check must fail closed and the docs explain the supported combinations.
- The private fleet repo keeps its private overlay (customer mode, makefile fragments) and can
  vendor `flow-guard` releases later.

## Alternatives rejected

- **Keep one monolith with `if backend == ...` branches** — every new backend edits the core and
  the duplicated bash checkers; no isolation, hard to test.
- **Separate tools per backend** — duplicates the state machine and invariants; drift.
- **Keep Redmine/Forgejo first** — smaller OSS audience; GitHub-first was chosen for reach, with
  the existing adapters preserved behind the same ports.
