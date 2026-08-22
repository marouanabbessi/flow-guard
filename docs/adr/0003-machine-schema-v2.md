# ADR 0003 — Machine schema v2 with declarative guards

**Status:** accepted
**Date:** 2026-12-30

## Context

The first scaffold shipped a single `process/transitions.json` containing several machines,
free-form transition hints, a hardcoded `WorkItemState` enum and no machine-readable guard
requirements. Validation could not check that a transition's preconditions were known or
that every invariant was referenced.

## Decision

1. One file per process type: `src/flow/data/processes/<slug>/machine.json`, plus a
   `README.md` and a catalog entry in `index.json`.
2. Schema v2 fields:
   - `schema: 2`, `name`, `title`, `description`;
   - explicit `initial` and `terminal` states (both must be in `states`);
   - `actors` from the closed set `agent | human | owner | customer`;
   - `invariants` as an object keyed by id, each with `description` and `enforced_by`
     (`server | cli | ci | assumption`);
   - `transitions` with `id`, `action`, `from`, `to`, `actors`, `invariants`, `requires`,
     `hint`, optional `legal_next`.
3. `requires` is a list of `{ "check": "<name>", ...params }` objects. The check names and
   required parameters are a **closed registry** (`domain/services/guard_registry.py`);
   unknown checks fail validation and fail closed at runtime.
4. `(action, from)` must be unique; transition ids must be unique.
5. The catalog is packaged data loaded via `importlib.resources`; the domain never reads
   files. State names are catalog-defined strings — there is no hardcoded state enum.
6. Validation checks: schema, unique states, initial/terminal, actor names, invariant
   references (no orphans), check names and params, forward reachability from `initial`,
   reverse reachability to `terminal`, dead ends, index↔directory↔README consistency and
   state-map coverage.

## Consequences

- Adding a process type is data + tests, not code.
- Guards are declared where the transition is defined and evaluated by the application
  layer through ports; the domain stays pure.
- Adding a new check is a deliberate core change (registry entry + evaluator + test).
- Schema v1 files are rejected (`schema must be 2`).
