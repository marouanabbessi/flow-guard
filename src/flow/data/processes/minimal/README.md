# Process type: `minimal`

**Lifecycle:** Backlog → Developing → InReview → Merged → Closed

The default process. One unit of work = one issue = one branch = one pull request.

## Guarantees

- Every branch, commit and PR links to exactly one issue.
- `main` moves only via a merged PR (no direct push).
- No merge without an approved review.
- No close without merge.
- The agent never merges — merge is human-only.
- Branches are cut from `main`.

## Assumptions (enforced outside the tool)

- Branch protection on `main` (no direct push, merge whitelist = the human).
- Tracker credentials are kept out of the repository.

## Defaults

- Docs backend: `repo` — `docs/features/{key}.md` (optional for this type)
- Issue key: numeric (`123` / `#123`)
- Branch: `{type}/{key}`; commit prefix: `[{key}]`
