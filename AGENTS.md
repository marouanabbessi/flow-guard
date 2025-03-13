# AGENTS.md — flow-guard

This repository is the open-source extraction of the development-process workflow
(issue -> branch -> PR -> review -> merge -> close) with pluggable tracker/forge/docs adapters.

- Architecture: DDD / hexagonal — `domain` imports stdlib only; external systems go behind
  ports (`src/flow/domain/ports/`) and adapters (`src/flow/adapters/`).
- Commits: one line, imperative, `[#<issue>] <what changed>` (public issues once the repo is
  public; maintainer tracker before that).
- Never commit secrets, internal hostnames, customer names, or personal paths.
- Every change gets a written security pass and an independent review.
- Process types live in `processes/`; validate with `flow processes check`.
