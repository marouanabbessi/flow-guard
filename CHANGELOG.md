# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.21] - 2027-01-02

### Added

- Guided auth layer: `flow auth setup` configures both the human admin credential and the
  agent credential in one flow; `flow auth login` (human), `flow auth agent`, `flow auth status`
  and `flow auth logout` remain available.
- Human login supports GitHub OAuth device flow when `FLOW_OAUTH_CLIENT_ID` is set, with a
  hidden token prompt/env fallback. Agent credentials support a GitHub App private key
  (short-lived installation tokens via PyJWT/cryptography) or a bot token.
- Credentials are stored separately by role in the OS keyring when available, with a `0600`
  file fallback outside the repo (`FLOW_AUTH_FILE` override). Validation rejects identical
  human/agent identities and agent credentials with admin permission; tokens are never printed.
- Role-aware forge resolution: `flow bootstrap`, `flow setup` and `flow doctor` use the human
  credential; `flow start`, `flow pr` and `flow guard` use the agent credential; env fallback
  is preserved.
- `flow doctor --token-check` runs the strict least-privilege token audit using the env token;
  default `flow doctor` uses the human credential for boundary checks and skips that audit.
- `flow bootstrap` uses the stored human credential when present, shows human/agent credential
  status in preflight, and no longer asks for a read-only token/attestation in the normal flow.
- Dependencies: `keyring>=24` and `PyJWT[crypto]>=2.8` (lazy-imported so `--no-deps` verifier
  installs keep working).

## [0.1.20] - 2027-01-01

### Added

- `flow bootstrap`: guided one-command setup with a read-only **preflight** (local and
  enforcement checks, fail closed before any write), process menu (default `minimal`), docs,
  optional advanced selectors, advisory hooks (default yes), agent skill (default yes), and
  GitHub enforcement boundary (default yes). It shows a plan and requires explicit apply
  confirmation.
- Deadlock-safe apply ordering: a human admin token commits repo config + scaffold files to
  `main` before ruleset activation; a bot token opens a scaffold PR first and resumes with
  `flow bootstrap --resume` after a human merges it.
- Progress checkpointing outside the repo (no tokens) for `--resume`/`--restart`; `--preflight`
  runs checks only; `--dry-run` writes nothing; non-interactive `--yes` uses defaults and keeps
  explicit `--approve-*` gates.
- Per-repo trusted config at `~/.config/flow/repos/<owner>/<repo>.json` with legacy
  `~/.config/flow/flow.json` fallback and `FLOW_TRUSTED_CONFIG` override.
- Optional verification with a separate read-only token (never the admin token); optional
  `token_attestation="read-only"` prompt/`--attest-read-only` for fine-grained tokens.
- `flow doctor --repo` is now optional (detects the repo from `origin`); `flow guard`, `flow
  pr`, `flow start` also auto-detect the repo when `--repo` is omitted.

### Fixed

- Repo config (`.agents/flow.json`, `.agents/flow/machine.json`) is included in the scaffold
  commit/PR so `flow verify-pr` does not fail on PRs after setup.
- Scaffold files are written locally before the scaffold commit/PR is created.

## [0.1.19] - 2027-01-01

### Added

- `workflow.trusted_install` accepts content-pinned flow-guard installs in addition to the
  trusted base checkout (`pip install --no-deps .`): a commit archive URL pinned to a 40-hex
  commit SHA, or a release asset URL pinned with `--hash=sha256:<64-hex>`. Unpinned/tag-only
  URLs and arbitrary `pip install` commands remain rejected. The scaffolded verifier template
  now uses the pinned commit archive so non-Python consumer repositories do not need to vendor
  the flow-guard package.

## [0.1.18] - 2027-01-01

### Fixed

- Round-11 stress-test fixes: `doctor_service`/PyYAML is now imported lazily so the trusted
  `pip install --no-deps .` verifier runner can execute `flow verify-pr`, `guard`, `hooks`,
  `processes`, and other non-doctor commands without PyYAML installed. Configured
  lowercase/mixed-case issue-key patterns match casing variants case-insensitively; hooks accept
  any `git worktree move` target and scan nested duplicate `.git` pointers; non-dict step
  `env`/`with` fail `workflow.schema`; PyYAML alias/node expansion is bounded; duplicate mapping
  keys normalize via `str(key)`; lone surrogates, recursive aliases, invalid
  `continue-on-error` types, and whitespace-padded trigger names fail closed; multi-document
  workflows and `on: !!set` parse like GitHub Actions; vendor-prefixed CSS properties
  (`text-stroke`, `text-emphasis`, `tap-highlight`) are suppressed.

## [0.1.17] - 2027-01-01

### Changed

- Replaced the hand-written YAML subset parser in the doctor with PyYAML's `SafeLoader`
  (`PyYAML>=6.0` dependency). A small loader subclass keeps GitHub Actions boolean semantics
  (`true`/`false` only), rejects YAML merge keys and duplicate mapping keys, rejects unknown
  tags and multi-document workflows, and fails closed on parse errors. This removes the custom
  YAML folding/anchor/alias/flow parser and its edge-case maintenance surface.

## [0.1.16] - 2027-01-01

### Fixed

- Round-10 stress-test fixes: double-quoted scalars with an escaped line continuation followed by
  a blank line now preserve the newline (rejecting hidden extra shell commands); raw alias jobs
  (e.g. from a matrix anchor) are normalized through the job/step allowlist so `defaults.run.shell`,
  `container`, `services`, `uses`, and `secrets` cannot bypass doctor; non-dict step `with`/`env`
  values fail closed instead of crashing; inline step explicit-indent block scalars (`- run: |2`)
  compute content indentation from the mapping key; top-level block `concurrency:` mappings parse
  cleanly; quoted-space job names are trimmed for decoy/required-check comparison; trigger names
  are trimmed so explicit-indent anchor triggers fail `workflow.trigger`.
- CSS hex suppression recognizes space-separated color keywords (`color #123456`), vendor-prefixed
  properties (`-webkit-text-fill-color`), case-insensitive inline `STYLE=`, and suppresses
  prose-prefixed property contexts while still detecting explicit issue cues (`See #123456`).
- Lowercase keyed prose (`task-43`, `bug-43`, `Python-3`, `Ubuntu-22`, `test-1`, etc.) is ignored
  unless the configured `issue_key` pattern literally matches it; configured lowercase/mixed-case
  keys are detected even when their prefix is in the prose list; literal-prefix extraction treats
  `_` as an identifier boundary; issue-key anchor validation handles leading-`]` character classes
  and `(?#...)` comments.
- Hooks accept `git worktree move` and touched admin metadata while rejecting forged worktree
  back-pointers (including backdated mtimes, nonexistent back-pointers, and duplicate `.git`
  pointers to another worktree's admin directory).

## [0.1.15] - 2027-01-01

### Fixed

- Round-9 stress-test fixes: `flow guard` without `--process` now resolves the process from
  `.agents/flow.json` instead of rejecting the repo; only an explicit mismatching `--process`
  fails. Lowercase keyed closing/issue refs are enforced for explicit closing keywords and issue
  cues (`Fixes api-99`, `See api-99`), while prose words (`round-3`, `Round-3`, `step-2`,
  `covid-19`) remain ignored; the 60-char cue window was removed so padded or commit-message
  lowercase other-issue refs are detected.
- CSS hex suppression now recognizes hyphenated properties (`background-color`, `border-top`,
  `background-image`), inline `style="..."`, background `/` shorthand, and CSS color functions
  (`var()`, `color-mix()`, `light-dark()`), while prose words (`no`, `text`, etc.) and
  `fill: url(...) #123456` no longer hide issue references.
- Doctor honors explicit block-scalar indentation (`|2-`, `>2-`, `|-2`, …), marks unexpected
  leftover job-property lines as `workflow.schema` errors, and rejects out-of-range Unicode
  escapes (`\UFFFFFFFF`) without crashing. Quoted multiline scalars fold blank lines to real
  newlines (so hidden extra shell commands are rejected), flow collections parse plain-scalar
  quotes and escapes correctly (no hidden triggers/steps/actions/shells/permissions), anchors on
  allowed job keys store the resolved scalar/block value, and UTF-8 BOMs/indented root mappings
  fail closed instead of hiding extra-workflow decoys.
- Literal-prefix keyed extraction respects alphanumeric boundaries (`xPROJ-99` ignored,
  `x-PROJ-99` detected) and recognizes inline-flag/noncapturing/word-boundary patterns; hooks
  accept symlinked/renamed linked worktrees while refusing forged worktree back-pointers and
  prefix-named admin directories; `branch_base` treats `branch: Reset to` reflogs as stale
  creation hints, prefers the closer candidate tip on distance ties, and returns `None` on an
  unresolved tie instead of guessing; issue-key anchor validation respects character classes
  and backslash parity; alias merge keys (`*m: *extra`) fail `workflow.schema`; CSS custom
  properties (`--color: #hex`) are suppressed; guard `review.approved` restricts reviewers to
  configured `human_actors` when present; guard `--pr` and `verify_pr` validate commit/file
  lists, counts, and PR/issue/compare metadata shapes fail closed.

## [0.1.14] - 2027-01-01

### Fixed

- Round-8 stress-test fixes: doctor workflow parser decodes explicit-indent block scalars
  (`|2-`, `>2-`, `|-2`, …) and multi-line quoted scalars, rejects YAML merge keys in all
  positions (list items, job properties, quoted/tagged `!!merge`), and catches malformed
  `!<tag:...>` keys as `workflow.schema` without crashing; extra workflows with syntax errors
  or dynamic/decoy `flow-guard/verify` names fail `workflows.required_checks`.
- Closing-keyword and issue-ref scanning now treats lowercase keyed prose (`round-3`, `step-2`,
  `phase-1`, `covid-19`) as non-issues while still detecting lowercase keyed refs with an issue
  cue; singular `Fix`/`fix` closing keywords are enforced like `Fixes`; mixed-case keyed closing
  refs normalize consistently; hyphen-adjacent keyed tokens are not issue references.
- Shared repo-config validation restored `_template_regex` checks and rejects empty/anchored
  `issue_key`, named-group collisions and global flags across check-workflow, plugin, verify-pr,
  open_pr, start_work, check-traceability and init; `flow guard` validates the repo config and
  process match; `IssueKey.parse` derives canonical case only from literal pattern letters
  (ignoring escapes, flags and group names).
- `verify_pr` validates counts/lists strictly (negative, mismatched, non-list or non-dict
  commit/file results fail closed; single lister error; files listed once); CSS hex suppression
  handles 3/4/6/8-digit hex and long gradient values without hiding prose issue references;
  `branch_base` consults the creation reflog before ancestor-status filtering while ignoring
  stale creation hints after reset/rebase, and restores branch-type tie preference
  (develop-first for features, main-first for hotfix/release); hooks services/CLI return clean
  errors on malformed `.git` pointers and refuse forged worktree back-pointers; keyed refs with
  an explicit literal prefix are found inside punctuation-wrapped tokens, URL `#issuecomment-N`
  fragments are ignored, and `_parse_repo_from_url` is case-insensitive for schemes and
  scp-style hosts.

## [0.1.13] - 2027-01-01

### Fixed

- Round-7 stress-test fixes: doctor workflow parser now resolves YAML tags/anchors/aliases in
  sequence items, mapping keys, flow collections and top-level values (unknown aliases and
  malformed/unclosed flow collections fail `workflow.schema`); top-level `permissions` aliases
  (scalar `write-all` or flow-mapped anchors) are enforced; inline flow-job steps share the
  block-step normalization so extra keys like `shell` and tagged steps are checked; block jobs
  with inline `steps: [...]` are parsed instead of ignored; the verify-pr job still must be
  named `flow-guard/verify`.
- Shared repo-config validation (`validate_repo_config`) is used by verify-pr, check-workflow,
  check-traceability, plugin context, open_pr and start_work: rejects unknown process, empty or
  partial `state_map`, unsupported docs backend, empty/`{key}`-less `docs_path`, invalid
  templates/regex and trusted-only keys; keyed issue keys are canonicalized consistently
  (uppercase for uppercase patterns) for tracker lookup and results; lowercase keyed closing
  keywords/other-issue refs are detected case-insensitively.
- `verify_pr` fails closed on missing/invalid `commits`/`changed_files` counts and missing
  `get_pr`/`list_pr_commits` capabilities, lists PR files once, and scopes hex-color suppression
  to immediate color literals so same-line `; See #123456` is still an issue reference.
- `branch_base` now uses ancestry distance first (so reset/rebase updates the base) with the
  branch creation reflog as tie-breaker, resolving linked worktrees, reflog-disabled repos and
  explicit-SHA branch creation; `_parse_repo_from_url` accepts `ssh://`/`git://` GitHub remotes
  with optional port; `flow hooks uninstall`/`status` return nonzero on unsafe hooks directories.
- Additional round-7 adversarial hardening: YAML merge keys (`<<`) fail `workflow.schema`;
  dynamic (`${{ ... }}`) or block-scalar decoy job names fail `workflow.job_name`; extra
  workflows may not define a `flow-guard/verify` job context; hooks refuse `.git` file pointers
  outside registered linked worktrees; CODEOWNERS coverage includes root `CODEOWNERS` and
  `docs/CODEOWNERS`; `extract_issue_refs` handles multi-hyphen keyed patterns; CSS multi-color
  hex values are suppressed without hiding prose `#123456`; guard returns a clean error for
  invalid `commit_prefix` templates.

## [0.1.12] - 2027-01-01

### Fixed

- Round-6 stress-test fixes: doctor workflow parser decodes YAML double-quoted escapes,
  handles bare-dash/comment/anchor/tag sequence items, resolves aliases from all nodes
  (preserving unknown aliases fail-closed), rejects multiline plain-scalar continuations,
  validates flow-mapped job keys/permissions/actions, requires the verify-pr job itself to be
  named `flow-guard/verify` (no decoy job), pins `actions/checkout`/`actions/setup-python` to
  40-hex SHAs, allows harmless step keys (`id`, `timeout-minutes`, `working-directory`), and
  rejects verify-pr flag abbreviations/unknown flags/duplicates/command substitution; the
  verify-pr CLI disables argparse abbreviations.
- `verify_pr` fails closed on truncated PR commit/file lists, missing commit SHAs for ancestry
  and CODEOWNERS, and URL issue refs with trailing junk; hex-color suppression is scoped to the
  immediate color literal; closing/issue-ref scanning is pattern-aware for technical prefixes
  and validates URL hosts (userinfo/port/trailing-dot) consistently.
- Shared repo-config validation covers `ignored_keys`, `docs`/`docs_path`, partial `state_map`,
  template format errors, and base-loaded configs across verify-pr/flow pr/check-traceability;
  `start_work` rejects trusted-only keys; `load_repo_config` rejects non-regular files;
  case-insensitive keyed branches and commit prefixes are consistent; guard `branch.name`
  preserves fixed-width patterns.
- `branch_base` uses branch reflog creation source (with ancestry fallback) so branches cut
  from `main` or `develop` stay correctly classified after either advances; hooks resolve the
  common git dir for worktrees while rejecting symlinked `.git`/`.git/hooks` in install,
  uninstall, and status; `_parse_repo_from_url` anchors the GitHub host; setup requires
  `flow-guard/verify` in required checks; `init --setup` uses the resolved repo state map;
  guard rejects conflicting `--branch-base` with `--pr`; verify-pr refuses a trusted-config
  path inside the repo even when missing.

## [0.1.11] - 2027-01-01

### Fixed

- Round-5 stress-test fixes: `branch_base` orders distance before ancestor status so
  feature/release branches cut from `develop` stay classified as `develop` after `develop`
  advances, and branches cut from `main` stay `main`; shared repo-config validation now
  applies to base-loaded `verify-pr`, `flow pr`, and `check-traceability` (template must
  contain one `{key}` and one `{type}`, commit prefix one `{key}`, no unknown placeholders,
  trusted-only keys rejected); release branches are git-flow-only in verify/traceability.
- Doctor verifier-workflow checks hardened: verify step must be a single `flow verify-pr`
  command; only `actions/checkout` and `actions/setup-python` actions are allowed; run steps
  are limited to the trusted local install and `verify-pr`; custom `shell`/`defaults` are
  rejected; the verifier job must be named `flow-guard/verify`; only the verify job may hold
  `checks: write`; parser handles dedented sibling step keys, block-scalar indentation,
  YAML aliases/anchors in flow values, bracket-chain GitHub expressions, `${{ env.NAME }}`/
  `printenv`/backslash-continued `gh pr`, and exact event PR/repo expressions; `jobs:` flow
  mappings are parsed; shell-looking lines inside scripts are no longer false positives.
- Closing-keyword scanner requires `#`/`owner/repo#`/URL (no bare numbers), supports
  `/`-separated refs, ignores technical identifiers while allowing single-letter project keys,
  and normalizes URL hosts with ports/trailing dots; issue-ref scanning narrows hex-color
  suppression and requires numeric boundaries.
- `verify-pr` fails closed on missing base/head commit SHAs (ancestry and CODEOWNERS),
  `guard` normalizes issue keys in `branch.name` and CLI lookups, `flow pr` passes configured
  enterprise issue hosts to closing checks, and `load_repo_config`/`load_trusted_config` reject
  symlinked paths; hooks refuse symlinked/escaping `.git/hooks`; setup detects excluded
  Actions event policies; bootstrap failures no longer write trusted config.
- CODEOWNERS directory-only patterns no longer match same-named files, leading `!` is treated
  literally, and protected-path matching no longer over-matches `CODEOWNERS.bak`.

## [0.1.10] - 2026-12-31

### Fixed

- Round-4 stress-test fixes: `branch_base` now prefers ancestors over non-ancestors so
  hotfix/feature branches cut from `main` while `develop` is ahead are classified correctly;
  `flow pr` uses `branch_parts` and accepts leading-zero branch keys; branch templates must
  contain exactly one `{key}` and one `{type}` across init/check-workflow/plugin/verify;
  fixed-width numeric issue-key patterns preserve leading zeros; guard `branch.name` and
  `pr.single_issue` normalize keys; approvals survive `COMMENTED` reviews.
- Doctor workflow parser handles YAML anchors/aliases and flow mappings for `env`/`with`,
  job-level flow maps, block anchors, shell comments, job inline comments, and nested job
  names; rejects failure suppression (`set +o errexit`, `set +e`, `trap ... exit 0`, all
  `exit 0` forms, commands after `verify-pr`, custom shells without `-e`), bracket PR-head
  expressions, PR number/URL env taint outside `verify-pr`, `gh pr` commands, separator-less
  `flowguard` installs, and wrong `verify-pr` `--pr`/`--repo`/`--default-branch` arguments;
  accepts top-level `read-all` with job-level verify permissions; rejects empty listed
  workflow files and unknown top-level keys.
- Closing-keyword and issue-reference scanning share the technical-key deny list, restrict
  URL issue refs to GitHub/configured hosts, support uppercase schemes and single-letter
  keys, and ignore hex-color contexts.
- CODEOWNERS rejects `[ ]`/`***`/`!` patterns and email owners consistently in doctor and
  verify-pr; doctor coverage includes nested workflow paths; verify-pr fails closed when
  `human_actors` is not configured (trusted config or protected repo config).
- `verify-pr` fails closed on missing fork metadata, reads `.agents/flow.json` only from
  `base.sha`, validates `commit_prefix`, and passes configured issue hosts to closing checks.
- Guard CLI validates `--issue` against the branch key, rejects conflicting `--pr` evidence
  (`--ci`, `--pr-base`, `--pr-author`, `--changed-path`), merges `--pr-issue`/`--closing-text`,
  and resolves `tag_protected` from the ruleset for merge/release.
- Setup/init refuse trusted config paths inside a repository or through symlinked parents,
  refuse symlinked scaffold reads/commits, defer bootstrap trusted-config writes until remote
  apply succeeds, reject non-`main` default branches for all built-in processes, and document
  repo-only `--skill-dir`.

## [0.1.9] - 2026-12-31

### Fixed

- Round-3 stress-test fixes: fork PRs are rejected and ancestry compares base/head SHAs;
  git-flow merge-back requires the default branch and same-repo head; CODEOWNERS `dir/*`
  patterns no longer descend, directory patterns cover contents, read errors fail closed,
  owner syntax is validated, and trusted `human_actors` are enforced when available.
- `verify-pr` fails closed when base `.agents/flow.json` is missing/empty/unreadable, validates
  `commit_prefix` contains `{key}`, normalizes leading-zero numeric issue keys, and checks
  git-flow release branches against the configured template.
- Other-issue scanning ignores technical identifiers/hex colors/commit-body footnotes and
  detects `www.github.com`/enterprise issue URLs and lowercase custom keys; closing keywords
  handle non-`github.com` hosts and keyed prefixes with digits.
- Guard review identities are normalized (case/@/bots/empty author); `commit.issue_prefix`
  validates the issue-key pattern; `ci.green` fails closed without `integration_id`/required
  checks; `--pr` uses PR head/facts over local branch and conflicting flags; delivery excludes
  normalize directory boundaries.
- Doctor workflow parser handles inline comments, flow-mapping permissions, aliases, block
  lists, quoted/commented names, and nested job names; rejects job/step `if`/`continue-on-error`
  suppression, `set +e`/`exit 0`, workflow/job `env` PR-head indirection, PR number/URL checkout,
  fake `actions/checkout` substrings, and normalized `flow_guard`/`Flow-Guard` installs; accepts
  read-only job permissions for non-verifier jobs and `~ALL` tag rulesets.
- Doctor rejects empty classic scope headers, listed-but-missing workflow files, blank required
  checks, and non-`main` git-flow default branches; CODEOWNERS coverage uses the real matcher.
- `init`/`skill`/`setup` refuse writes through symlinked parent directories; `init --dry-run`
  no longer fails on existing files; `check-workflow`/plugin context validate selectors and
  state-map coverage; `flow pr` rejects empty release keys and titles use the newest commit;
  `flow start --type release` reports git-flow-only without token lookup.

## [0.1.8] - 2026-12-31

### Fixed

- Round-2 stress-test fixes: git-flow `branch_base` now picks the closest ancestor
  (`develop` over `main`); release/hotfix PRs only target `main` (merge-back `main -> develop`
  is handled explicitly); release branches are git-flow-only and version-validated; CLI
  `--base` defaults are process/branch-type aware; `flow release` and release PRs validate
  the version key.
- Guard `commit.issue_prefix` fails closed without commit/issue evidence; `no_self_approval`
  and `two_person_rule` use latest review states; actor matching is case-insensitive and
  `@login` is normalized; `branch.name` honors the configured issue-key pattern; `guard --pr`
  derives the issue key from the branch.
- Doctor workflow parser handles inline `pull_request: {}` triggers, flow sequences/maps,
  anchors, block scalars, quoted keys and arbitrary job-name indentation; rejects
  failure-suppressed `verify-pr` (`|| true`, `;`, `--help`, `continue-on-error`, `if: false`),
  job-level `permissions: write-all`, `merge_commit_sha`/`env:`/`pull/` checkout bypasses,
  extra `flow-guard` installs, and requires `refs/tags/**` (not `refs/tags/*`).
- Doctor CODEOWNERS checks require every owner to be a configured human user (no teams, no
  ownerless rules); verify-pr implements CODEOWNERS directory/glob semantics, handles
  `previous_filename` renames, empty CODEOWNERS files, and checks bot base/ancestry/protected
  paths (allowing only `.github/workflows/` for trusted bots).
- Verify-pr fails closed on missing/unknown compare status and missing forge capabilities;
  other-issue scanning ignores technical false positives (`UTF-8`, `SHA-256`, `CVE-*`, hex
  colors, `[1]`, `PR #7`) and catches issue URLs/`owner/repo#N`; hotfix template validation
  is enforced.
- Fine-grained PATs require `token_attestation: "read-only"` in trusted config; guard
  `ci.green` filters check runs by pinned `integration_id`, paginates and picks the newest
  run per name.
- `flow init`/`check-workflow` validate full state-map coverage; doctor validates
  `integration_id` on extra protected branches; `flow transitions` prints transition ids;
  closing keywords handle `, and` / `;` separators.

## [0.1.7] - 2026-12-31

### Fixed

- `flow doctor` now probes fine-grained PATs (repository `permissions` and read endpoints)
  instead of accepting any `github_pat_*` token; write/admin repository permissions fail.
- `flow verify-pr` now checks protected-path ownership from CODEOWNERS, branch ancestry
  (`compare` status), process-specific base branches, keyed/bracketed issue references,
  PR-as-issue confusion, and still rejects draft/empty PRs for trusted bots.
- `flow verify-pr` no longer falls back to the base branch tip when the base-SHA config read
  fails.
- `flow doctor` workflow checks are indentation-aware: decoy strings in `run: |` blocks and
  step `name:` entries no longer satisfy trigger/base/install/required-check checks.
- `flow doctor` ignores disabled rulesets and excluded refs, requires tag rulesets to cover
  `refs/tags/**` (or `refs/tags/*`), and rejects all bypass actors (including humans).
- `flow doctor` validates full protection on extra branches (git-flow `develop`) and requires
  CODEOWNERS coverage for `.agents/**`.
- `flow guard` now derives branch base, PR issue references, changed paths, PR author/CI
  status and tag protection from the forge when `--pr` is supplied; stale reviews and bot
  approvals no longer count; `--force-push` is tri-state (`--force-push` / `--no-force-push`);
  `--transition-id` pins a transition; commit prefixes come from repo config.
- `flow guard` uses only required check contexts for `ci.green` (no commit-status fallback).
- Trusted config files must be owned by the current user and not group/world writable; `flow
  setup`/`flow init --setup` write them with mode `0600`.
- Hooks refuse installation when `core.hooksPath` is set and detect spoofed hook markers.
- Closing-keyword scanning catches markdown-linked references such as `Fixes [#99](...)`.
- Removed the unreachable `owner` actor from process machines; humans in `human_actors` can
  start branches. Git-flow now has a `ci` transition and `ci.green` merge gates, hotfix
  branches from `Backlog`, `flow release <version>`, branch-type-aware bases, `pr.base`
  evidence on merge transitions, and `tag.protected` evidence on release/hotfix merges.
- Release branches (`release/<version>`) are accepted by traceability checks without an issue
  key.

## [0.1.6] - 2026-12-31

### Fixed

- Added a `ci-ok` aggregate job to the CI workflow so failing tests, wheel smoke or secret
  scan block merge when `ci-ok` is a required check.
- `flow doctor` now validates required status-check contexts across all workflow files on the
  base branch (verifier + CI), not only the verifier workflow.

## [0.1.5] - 2026-12-31

### Fixed

- Branch types are now restricted to the allowed set (`feature`, `fix`, `task`, `hotfix`,
  `docs`, `chore`, `refactor`, `test`, `perf`, `build`, `ci`, `style`, `release`).
- `flow pr` and `flow verify-pr` reject branches with no commits.
- `flow verify-pr` rejects draft PRs and PRs that reference other issues.
- `flow doctor` clarifies that fine-grained token write scopes are not introspectable.

## [0.1.4] - 2026-12-31

### Fixed

- `flow guard` now reports unreadable/missing issues separately from closed issues.
- `flow hooks uninstall` prints a note when no flow-guard hooks are installed.
- `flow init --skill` requires the explicit `--force-skill --approve-force` pair to
  overwrite an existing custom skill, independent of config/machine `--force`.

## [0.1.3] - 2026-12-31

### Fixed

- `flow hook run` now recognizes `master` as a base branch fallback, avoiding false
  traceability failures on repositories whose default branch is `master`.
- `flow doctor` fetches full Actions policy details before checking `pull_request_target`,
  fixing a false negative caused by GitHub's list endpoint omitting conditions/rules.
- `flow permissions --for doctor` now states that classic PATs cannot satisfy the
  write-scope check; use a fine-grained PAT.

## [0.1.2] - 2026-12-31

### Added

- `flow permissions [--for agent|doctor|setup|workflow|all]` prints the minimum GitHub token
  permissions for each use case (fine-grained and classic).

### Changed

- `flow doctor` accepts fine-grained PATs (`github_pat_...`), relying on endpoint probes for
  read access instead of failing closed on the missing classic scope header.

## [0.1.1] - 2026-12-31

### Changed

- `flow init` now reminds you to export the configured token environment variable before
  `flow pr`/`flow guard`/`flow doctor`, and warns against committing tokens.
- CI workflows use the latest pinned `actions/checkout` and `actions/setup-python` releases.

## [0.1.0] - 2026-12-31

### Added

- Initial scaffold: DDD/hexagonal package layout, schema-v2 process-type catalog packaged as
  data (`src/flow/data/processes/`), declarative guard registry, catalog validation.
- Process types: `minimal`, `github-flow`, `git-flow` with plain-English guarantees, assumptions
  and defaults; `examples/customer-mirror/` as an experimental example.
- `flow init` (interactive or `--process`/`--yes`/`--dry-run`/`--force`) writes the chosen
  machine copy and repo selectors. The interactive default path asks at most three questions
  (process type, docs backend, hooks); `--advanced` adds docs path, issue-key pattern, branch
  template, commit prefix and state map, each also settable via flags and validated before
  any file is written.
- `flow guard` evaluates declarative checks with actor identity derived from the authenticated
  credential (no `--actor`/`--offline` flags; fail closed on identity failure).
- `flow doctor --strict` fail-closed verification of trusted config completeness, ruleset,
  required checks, integration id, bypass actors, tag rules, token permissions and local repo
  config/machine consistency; exits non-zero on any failure.
- `flow setup` plans/applies the branch ruleset, tag protection, pinned required check,
  squash-only merge settings, read-only Actions permissions, an Actions event policy allowing
  `pull_request_target` for the verifier workflow on public repos, process labels, trusted
  config and scaffolds the trusted verifier workflow + CODEOWNERS; prints manual steps by design.
- `flow verify-pr` trusted PR metadata verifier (branch key, commit prefixes, closing
  keywords, open issue) for use from the protected base branch workflow; trusted
  `dependabot[bot]` dependency PRs are allowed but still cannot use closing keywords.
- `flow doctor` verifies repo/Actions settings, verifier workflow safety, CODEOWNERS coverage,
  labels and local repo consistency in addition to rulesets and token permissions.
- GitHub ruleset read/create/update support (branch + tag rulesets, bypass actors), labels,
  file contents, Actions permissions and PR commits.
- `flow hooks install|status|uninstall` and `flow hook run <stage>`: advisory pre-commit and
  pre-push hooks calling the installed flow binary via an absolute path (no repo-local
  execution, no `FLOW_BIN`), with foreign-hook protection and backup on `--force`.
- `flow init` can install advisory hooks behind an explicit approval step: interactive
  `[y/N]` prompt, or `--hooks --approve-hooks` non-interactively (`--yes` never implies
  approval); `--force-hooks` overwrites foreign hooks after approval.
- Approval gates for destructive/mutating flags: `flow setup --apply` requires
  `--approve-setup`, `--force-config` requires `--approve-force`, `flow init --force` and
  `flow hooks install --force` require `--approve-force` (interactive prompts otherwise).
- `flow plugin context --state S --actor A`: schema-versioned validated JSON for editor/agent
  plugins (active machine, legal transitions, required checks) with no raw repo file injection.
- `flow init --setup` enforcement bootstrap wizard: offers an admin-token path (hidden prompt,
  explicit apply approval, applies rulesets/settings/labels/scaffold/trusted config). For a
  human admin token it commits scaffold files directly to `main` before activating the ruleset
  (no self-approval deadlock); for a bot token it opens a scaffold PR via the Git Data API
  (never auto-merged). The manual path prints exact GitHub steps, writes local
  scaffold/trusted-config files where missing, optionally offers the scaffold PR, then
  re-checks with `flow doctor` in a loop until green or skipped.
- Agent skill: `flow skill show|install` and `flow init --skill --approve-skill` install
  `.agents/skills/flow-guard/SKILL.md` (OpenCode project skill layout). The skill is a thin
  nudge to use `flow plugin context`, follow only legal transitions, run `flow guard`, and
  stop on fail-closed errors; it is advisory UX, not enforcement. Overwrites require
  `--force --approve-force`; symlink targets are refused.
- Contract tests against a fake GitHub HTTP server (rulesets, settings, files, labels,
  workflow permissions, PR verification, doctor fail-closed behavior) and subprocess CLI
  end-to-end tests in a temporary git repository.
- Doctor verifies default branch, workflow base-checkout commit, trusted base-checkout verifier install,
  and CODEOWNERS ownership against configured human actors.

### Fixed

- Process machine hints no longer advertise nonexistent `flow cleanup` / `flow docs write`
  commands; they now describe the manual branch cleanup / doc step.
- `flow verify-pr` now scans full commit messages (including bodies), follows commit
  pagination, recognises full-URL and multi-issue closing references, supports git-flow
  bases/release branches, and reads repo selectors from the PR base commit.
- Hook commands invoke the installed package through an isolated interpreter (`python -I -c`
  with an absolute package path), never repo-local code; symlink hook paths are refused,
  foreign hooks block all-or-nothing installs, and backups are unique.
- `flow setup --apply` requires `--approve-setup`, refuses to overwrite existing scaffold
  files without `--force-config --approve-force`, refuses symlink targets, requires running
  inside the repo, validates repo/human actor/token env/approvals, redacts `base_url`, and
  protects `develop` for git-flow.
- `flow doctor` handles null review counts, resolves bypass actors to logins, default-denies
  classic PAT scopes, merges all matching rulesets, verifies tag ruleset enforcement, parses
  workflow permissions/triggers and CODEOWNERS lines, checks the required check context, and
  `--strict` additionally requires traceability.
- `flow guard` fetches issue/PR/review/commit/CI facts from the forge with `--pr`, accepts
  GitHub review shapes, validates branch templates, and fails closed when evidence is missing.
- Trusted config inside a repository is refused; malformed config/catalog/machine JSON
  reports clean errors; catalog `issue_key_pattern` metadata is used and validated;
  `examples/customer-mirror` migrated to schema v2.
- Design models updated: git-flow lifecycle gaps closed, github-flow close gate covered,
  approval-gate protocol covered, and machine↔model structural mapping checked.
- `flow check-workflow` and `flow check-traceability` consolidate workflow/traceability checks.
- GitHub forge adapter (read facts + PR creation) using stdlib HTTP.
- Trusted vs repo configuration separation; repo config cannot set backend/base URL/token env.
- Closing-keyword scanner rejecting closing keywords for issues other than the branch issue.
- URL redaction helper; credentials never printed.
- ADRs 0003 (schema v2), 0004 (name/binary), 0005 (enforcement/threat model), 0006 (public
  claims policy).
- CI workflow (tests matrix, wheel-install smoke test, secret scan) and CODEOWNERS.

### Changed

- Machine schema v2: explicit `initial`/`terminal`, typed invariants with `enforced_by`,
  declarative `requires` checks, unique `(action, from)` transitions.
- Catalog is shipped inside the package and loaded via `importlib.resources`; the old
  `process/transitions.json` multi-machine file and hardcoded state enum are removed.
- Catalog I/O moved out of the domain layer into an application service + package adapter.
- `git-flow` redesigned with separate feature/release/hotfix lifecycles and unambiguous
  transitions; `github-flow` has a CI transition and merge requires green CI.
- Private/internal docs moved out of the public tree; LICENSE copyright filled.
