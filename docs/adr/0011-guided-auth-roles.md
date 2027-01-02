# ADR 0011 — Guided auth with separate human and agent roles

**Status:** accepted
**Date:** 2027-01-02

## Context

Setup required three credentials (human admin token, bot/agent token, read-only doctor token)
and manual PAT creation. Collapsing them into one token would let the agent act as the human
actor, breaking `merge.human`/`no_self_approval` and least-privilege separation.

## Decision

1. Add a guided `flow auth setup` that configures two distinct credentials in one flow:
   - `human`: GitHub OAuth device flow when `FLOW_OAUTH_CLIENT_ID` is set, otherwise a hidden
     token prompt/env fallback;
   - `agent`: GitHub App private key (short-lived installation tokens) or bot token.
2. Store credentials separately by role in the OS keyring when available, with a `0600` JSON
   file fallback outside the repository (`~/.config/flow/auth.json`, `FLOW_AUTH_FILE`
   override). Tokens are never printed.
3. Validate identities before storing: human and agent must be distinct; an agent credential
   with admin permission on the repository is rejected. A GitHub App credential is validated
   via `/app`.
4. Role-aware resolution: `flow bootstrap`, `flow setup` and `flow doctor` use the human
   credential; `flow start`, `flow pr` and `flow guard` use the agent credential; the
   configured env variable remains a fallback for CI.
5. `flow doctor` verifies the boundary with the human credential and skips the strict
   least-privilege token audit by default; `flow doctor --token-check` runs that audit using
   the env token (fine-grained read-only token with `token_attestation: "read-only"`).
6. `flow bootstrap` uses the stored human credential when present, shows credential status in
   preflight, and no longer prompts for a read-only token/attestation in the normal flow.
7. Keep `flow auth login` (human only), `flow auth agent` (agent only), `flow auth status` and
   `flow auth logout` for granular use. Device flow and GitHub App token minting use stdlib
   HTTP plus PyJWT/cryptography; both are lazy-imported so `--no-deps` verifier installs work.

## Consequences

- Normal usage needs two credentials (human + agent); the read-only token is optional for the
  strict token audit.
- Human-only merge and least-privilege agent separation remain intact.
- Device flow requires an OAuth App client id (one-time operator setup); without it the hidden
  token/env fallback works.
- GitHub App credentials require a private key and app installation; bot tokens remain supported.
