# Contributing to flow-guard

Thanks for helping. This project is in early extraction; keep changes small and evidence-backed.

## Development setup

```bash
python3 -m pip install -e .
python3 -m pytest
flow processes check
```

## Ground rules

- **Domain stays pure.** `src/flow/domain/` imports the Python standard library only; no HTTP,
  git, env or file I/O. External systems go behind ports (`domain/ports/`) and adapters
  (`adapters/`).
- **Every change references an issue.** Commit messages are one line, imperative, prefixed with
  the issue key, e.g. `[#12] add GitHub tracker adapter`.
- **Tests prove behaviour.** Domain unit tests, application tests with in-memory fakes, adapter
  contract tests, CLI end-to-end tests. A test that cannot fail proves nothing.
- **Process types are checked.** Every entry in `processes/index.json` must pass
  `flow processes check` (schema, reachability, dead ends, invariants) and its guarantees are
  stated in plain English in its README.
- **No secrets.** Tokens come from environment variables named in config; never commit
  credentials, tokens in remote URLs, or personal data.
- **Every change gets a security pass** in the PR description (abuse cases, trust boundaries,
  secrets/PII, fail-open/closed, residual).
- **Sign off your commits** (`git commit -s`, DCO). No CLA.

## Pull requests

- One unit of work per PR; describe what changed, why, and how it was verified.
- CI must pass: tests (Python 3.11–3.13), process-type checks, wheel-install smoke test and
  secret scan.
- Fill in the security-pass section of the pull request template.
- Review is required before merge; the maintainer merges.

## Reporting security issues

See `SECURITY.md` — do not open a public issue for a vulnerability.
