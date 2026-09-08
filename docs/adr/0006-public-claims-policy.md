# ADR 0006 — Public claims policy

**Status:** accepted
**Date:** 2026-12-30

## Context

Early drafts described process types with claims that could not be verified by users and
referenced internal assurance work. Public documentation must be accurate and checkable.

## Decision

- Public docs and UX describe **behaviour** ("the CLI refuses X", "the guard requires an
  approved review"), never mathematical-proof claims.
- Every process type states **guarantees** (checked by the tooling) separately from
  **assumptions** (enforced by the forge/tracker/credentials outside the tool).
- Internal assurance artefacts are not part of the public product and are never named in
  public docs or commit history.
- README status is honest about what is implemented today versus roadmap.
- Any capability claim maps to a test or a validation rule in the repository.

## Consequences

- Public CI needs only Python (tests + catalog check).
- Contributors can verify every claim locally.
- Marketing language is avoided in favour of precise, testable statements.
