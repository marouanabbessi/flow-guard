# ADR 0004 — Project name `flow-guard`, CLI `flow`

**Status:** accepted
**Date:** 2026-12-30

## Context

The project needs a public name and a command name. A review flagged collisions to be aware
of: an unrelated GitHub project named `flow-guard`, Microsoft's "Control Flow Guard" term,
and Meta's "Flow" language/checker. The command `flow` is short but common.

## Decision

- Repository and Python package: **`flow-guard`**.
- CLI binary: **`flow`** (installed by the `flow-guard` package).
- The README states the scope plainly ("process guardrails for AI-assisted development") so
  users do not confuse it with Microsoft CFG or Meta Flow.
- If a rename becomes necessary before a 1.0 release, it is a packaging/CLI change only:
  the domain, process catalog and schema are name-independent.

## Consequences

- Short, memorable command; some collision risk in search results is accepted for now.
- PyPI availability and trademark checks must be confirmed by the maintainer before the
  first public release.
