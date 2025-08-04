# Process type: `git-flow`

**Feature lifecycle:** Backlog → Developing → InReview → MergedToDevelop → Closed
**Release lifecycle:** MergedToDevelop → Release → Main → MergedBack → Closed
**Hotfix lifecycle:** Main → Hotfix → Main → MergedBack → Closed

The classic two-long-lived-branch model: feature branches merge into `develop`; release
branches are cut from `develop` and merged into `main` (tagged); hotfix branches are cut from
`main` and merged back into `main` and `develop`.

## Guarantees

- Every branch, commit and PR links to exactly one issue.
- Feature branches are cut from `develop`.
- Feature merges to `develop` only after review.
- Release branches are cut from `develop`.
- `main` moves only via a reviewed release or hotfix merge.
- Release and hotfix merges are merged back to `develop` before close.
- The agent never merges — merge is human-only.
- Hotfix branches are cut from `main` and merged back to `develop`.

## Assumptions (enforced outside the tool)

- Branch protection on `main` and `develop` (no direct push, merge whitelist = the human).
- Release tags are created only on `main` by the human.

## Defaults

- Docs backend: `repo` — `docs/features/{key}.md` (optional for this type)
- Issue key: numeric (`123` / `#123`)
- Branch: `feature/{key}`, `release/{version}`, `hotfix/{key}`; commit prefix: `[{key}]`
