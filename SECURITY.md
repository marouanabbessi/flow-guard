# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately through GitHub's
private vulnerability reporting:

https://github.com/marouanabbessi/flow-guard/security/advisories/new

Include:

- a description of the issue and its impact,
- reproduction steps or a proof of concept,
- affected version/commit.

You will get an acknowledgement and a remediation plan; credit is given unless you prefer
otherwise.

## Design rules

- **Tokens never live in the repository or in git remote URLs.** They are read from environment
  variables (or a keychain) named in configuration.
- **Least privilege.** Document the minimum token scopes per backend.
- **Fail closed.** Missing credentials or missing backend capabilities stop the command with a
  clear message instead of silently skipping a check.
- **No secrets in logs or errors.** Redact tokens and headers.
- **Sanitized history.** The public repository has a fresh history with no private hostnames,
  customer names, personal paths or credentials.
