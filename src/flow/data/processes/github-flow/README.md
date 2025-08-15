# Process type: `github-flow`

**Lifecycle:** Backlog → Developing → InReview → Merged → Closed

Short-lived branches off `main`; every change goes through a pull request with review and green
CI; `main` is always deployable.

## Guarantees

- Every branch, commit and PR links to exactly one issue.
- `main` moves only via a merged PR (no direct push).
- No merge without an approved review.
- No merge without green CI.
- No close without merge.
- The agent never merges — merge is human-only.
- Branches are short-lived and cut from `main`.

## Assumptions (enforced outside the tool)

- Branch protection on `main` (no direct push, merge whitelist = the human).
- CI is configured to run on pull requests and report a required status check.

## Defaults

- Docs backend: `repo` — `docs/features/{key}.md` (optional for this type)
- Issue key: numeric (`123` / `#123`)
- Branch: `{type}/{key}`; commit prefix: `[{key}]`
