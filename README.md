<div align="center">

<p align="center">
  <a href="assets/hero.svg"><img src="assets/hero.svg" alt="flow-guard — process guardrails for AI-assisted development" width="100%" /></a>
  <br/><sub><a href="assets/hero.svg">🔍 Open full-size hero</a></sub>
</p>

# flow-guard

**Process guardrails for AI-assisted development — one declared state machine from issue to merge.**

[![CI](https://github.com/marouanabbessi/flow-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/marouanabbessi/flow-guard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#why-flow-guard)

`flow-guard` turns your development process into a small, explicit state machine —
**issue → branch → pull request → review → merge → close** — and gives you a CLI that checks
work against it, plus a catalog of ready-made process types to start from.

</div>

---

## Table of contents

- [Why flow-guard?](#why-flow-guard)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Capabilities](#capabilities)
- [Process types](#process-types)
- [Usage scenarios](#usage-scenarios)
- [Configuration](#configuration)
- [Architecture](#architecture)
- [Trust boundary](#trust-boundary)
- [How this differs](#how-this-differs)
- [Key concepts](#key-concepts)
- [Roadmap](#roadmap)
- [Contributing & licence](#contributing--licence)

---

## Why flow-guard?

Most repositories keep their process in scattered places: branch protection, CI config, commit
conventions, PR templates, issue trackers and tribal knowledge. `flow-guard` makes that process
**explicit, inspectable and testable**.

| | |
|---|---|
| **One source of truth** | A schema-v2 `machine.json` declares states, transitions, actors, invariants and declarative guard checks. |
| **Fail-closed by design** | Unknown checks, missing credentials, unreadable rulesets and identity failures stop the command instead of silently passing. |
| **Honest enforcement** | Local checks are advisory UX; the real boundary is server-side (rulesets, least-privilege credentials, required checks). Every process type separates **guarantees** from **assumptions**. |
| **Small dependency set** | Python 3.11+; PyYAML for workflow parsing, keyring for credential storage, PyJWT[crypto] for GitHub App tokens (all lazy-imported where the verifier does not need them). |

> **Project status** — early alpha. The catalog, schema validation, `init`, `guard`, `doctor`,
> `setup`, `verify-pr`, `start`, `pr`, workflow/traceability checks and the GitHub adapter are
> implemented and tested. Additional backends (GitLab, Jira, Confluence, Forgejo, Redmine) are
> on the roadmap.

---

## How it works

A process type is a state machine. Every transition declares **who** may perform it and **what
must be true** before it is allowed. The guard evaluates those checks fail-closed.

<p align="center">
  <a href="assets/guard-flow.svg"><img src="assets/guard-flow.svg" alt="How flow guard decides: transition, actor, requirements, allow or refuse" width="100%" /></a>
  <br/><sub><a href="assets/guard-flow.svg">🔍 Open full-size diagram</a></sub>
</p>

```json
{
  "id": "merge",
  "action": "merge",
  "from": "InReview",
  "to": "Merged",
  "actors": ["human"],
  "invariants": ["main_via_pr", "review_required", "human_merge"],
  "requires": [
    { "check": "review.approved", "count": 1 },
    { "check": "no_self_approval" },
    { "check": "merge.human" }
  ],
  "hint": "wait for the human to review and merge the PR into main"
}
```

Checks live in a **closed registry** — an unknown check fails validation and fails closed at
runtime. Adding one is a deliberate core change, not a free-form string.

---

## Quick start

<p align="center">
  <a href="assets/quickstart.svg"><img src="assets/quickstart.svg" alt="Quick start in four moves: install, bootstrap, work, verify" width="100%" /></a>
  <br/><sub><a href="assets/quickstart.svg">🔍 Open full-size diagram</a></sub>
</p>

```bash
# install the v0.1.21 wheel from the GitHub release
python3 -m pip install https://github.com/marouanabbessi/flow-guard/releases/download/v0.1.21/flow_guard-0.1.21-py3-none-any.whl

# or from a clone
python3 -m pip install -e ".[dev]"

flow --version
flow processes list
flow processes check

# one guided auth flow: human login + agent credential (separate identities)
flow auth setup

# guided one-command setup: preflight, repo config, hooks/skill, enforcement
flow bootstrap

# or configure only the local repo selectors (granular/advanced)
flow init --process github-flow --yes

# inspect what is active
flow states
flow transitions --state InReview

# verify the repo config/machine consistency
flow check-workflow

# traceability expects a <type>/<key> branch, e.g. on feature/42
flow check-traceability
```

<details>
<summary><b>Example output</b></summary>

```text
$ flow processes list
minimal          Minimal PR flow            issue -> branch -> pull request -> review -> merge -> close
github-flow      GitHub Flow                short-lived branches off main; PR + review + green CI; deploy from main
git-flow         Git-flow                   feature branches to develop; release branches to main; hotfix branches off main; merge back to develop

$ flow transitions --state InReview
InReview         --review      --> InReview         [agent,human] checks=-  review the PR; address findings and push
InReview         --merge       --> Merged           [human] checks=review.approved,no_self_approval,merge.human  wait for the human to review and merge the PR into main

$ flow processes check
ok    process catalog valid
```

</details>

Run the test suite:

```bash
python3 -m pytest -q
```

---

## Capabilities

| Capability | Command | What it does |
|---|---|---|
| **Process catalog** | `flow processes list` / `flow processes check` | Lists shipped process types and validates schema, reachability, dead ends, invariant references and state maps. |
| **Inspect the machine** | `flow states` / `flow transitions` | Shows the active states and legal transitions with actors and required checks. |
| **Guided auth** | `flow auth setup` / `login` / `agent` / `status` / `logout` | One guided flow configures the human admin credential (GitHub OAuth device flow when `FLOW_OAUTH_CLIENT_ID` is set, otherwise hidden token/env fallback) and the agent credential (GitHub App private key or bot token). Credentials are stored separately by role in the OS keyring or a `0600` file outside the repo (`FLOW_AUTH_FILE` override). Validates distinct identities and rejects admin agent credentials; tokens are never printed. `flow bootstrap`/`setup`/`doctor` use the human credential; `flow start`/`pr`/`guard` use the agent credential; env fallback is preserved. |
| **One-command bootstrap** | `flow bootstrap` | Guided end-to-end setup: read-only preflight first (local + enforcement checks, fail closed before any write), process menu (default `minimal`), docs, optional advanced selectors, advisory hooks (default yes), agent skill (default yes), enforcement boundary (default yes), then applies repo config + hooks/skill + per-repo trusted config + scaffold/rulesets/settings/labels and optionally verifies with a separate read-only token. Human admin tokens commit repo config + scaffold to `main` before ruleset activation; bot tokens open a scaffold PR first and resume after a human merges (`--resume`). Uses the stored human credential when present (no admin-token prompt) and no longer asks for a read-only token; prints `flow doctor`. Progress is checkpointed outside the repo (no tokens) for `--resume`/`--restart`; `--preflight` runs checks only; `--yes` uses defaults and still requires explicit `--approve-*` flags for mutating steps. |
| **Repo config only** | `flow init` | Interactive default path asks at most three questions (process type, docs backend, hooks); `--advanced` adds selector questions (docs path, issue key, branch template, commit prefix, state map). Non-interactive via `--process`, `--docs`, `--docs-path`, `--issue-key`, `--branch-template`, `--commit-prefix`, `--state-map`, `--yes`, `--dry-run`, `--force`; writes `.agents/flow/machine.json` and non-sensitive repo selectors. Optional advisory hooks are approval-gated (`--hooks` + `--approve-hooks` non-interactively, or an interactive `[y/N]` prompt); the agent skill is approval-gated (`--skill` + `--approve-skill`). `--setup` runs the enforcement-boundary bootstrap wizard: it can apply with an admin token or print exact manual steps, write scaffold/trusted config locally, then re-check with `flow doctor` in a loop until green. |
| **Guard transitions** | `flow guard <action> --state <state> ... [--pr N]` | Evaluates declarative checks (`issue.open`, `review.approved`, `no_self_approval`, `ci.green`, `merge.human`, `pr.single_issue`, …). With `--pr` it fetches issue/PR/review/commit/CI facts from the forge; missing evidence fails closed. Actor identity comes from the authenticated credential — no `--actor` or `--offline` bypass. |
| **Start work** | `flow start <key>` | Verifies the issue is open, checks the base branch against the active machine (branch-type-aware for git-flow: feature from `develop`, hotfix from `main`), cuts the configured branch template. |
| **Cut a release** | `flow release <version>` | Git-flow only: cuts `release/<version>` from `develop` without requiring a tracker issue. |
| **Open a PR** | `flow pr <key>` | Verifies issue open (or version for release branches), machine-allowed base, branch template, commit prefixes and closing-keyword safety across full commit messages, then opens the PR. |
| **Automate setup** | `flow setup --repo o/r ...` | Plans (dry-run) or applies branch + tag rulesets, pinned required check + `integration_id`, squash-only settings, read-only Actions permissions, labels, per-repo trusted config, and scaffolds the trusted verifier workflow + CODEOWNERS. Git-flow also protects `develop`. Overwriting existing scaffold/config requires `--force-config --approve-force`. Prints the manual steps. |
| **Verify enforcement** | `flow doctor --strict [--repo o/r] [--token-check]` | Auto-detects the repo from `origin` when `--repo` is omitted; uses the stored human credential for boundary checks. `--token-check` runs the strict least-privilege token audit using the env token. Fail-closed check of config completeness, ruleset, required checks, `integration_id`, bypass actors, tags, token permissions (default-deny), repo/Actions settings, verifier workflow (parsed, not substring), CODEOWNERS, labels, local repo consistency; `--strict` also requires traceability. |
| **Trusted PR verifier** | `flow verify-pr --repo o/r --pr N` | Runs from the protected base branch (CI): reads repo selectors from the PR base commit, checks process-specific base/type, branch template, commit prefixes, closing-keyword safety across title/body/all commit messages (paginated), protected-path CODEOWNERS ownership (including renames), branch ancestry and open issue without executing PR code. Exceptions: `release/<version>` PRs are issue-key-free only in git-flow; `dependabot[bot]` PRs skip branch/issue/prefix checks but still require the default base, ancestry, draft/empty checks, closing-keyword safety and CODEOWNERS ownership outside `.github/workflows/`; team CODEOWNERS owners are unsupported (use user owners). |
| **Workflow checks** | `flow check-workflow` | Validates the active machine, repo selectors and the repo-local machine copy against the installed catalog. |
| **Traceability checks** | `flow check-traceability` | Verifies branch name and commit subjects link to exactly one issue. |
| **Advisory git hooks** | `flow hooks install` / `status` / `uninstall` | Installs `pre-commit` and `pre-push` hooks calling the **installed** flow binary (absolute path, never repo-local code). Advisory UX; bypassable with `--no-verify`. |
| **Plugin context** | `flow plugin context --state S --actor A` | Emits validated JSON (active machine, legal transitions, required checks) for editor/agent plugins — no raw repo file injection. |
| **Agent skill** | `flow skill show` / `flow skill install` / `flow init --skill` | Installs `.agents/skills/flow-guard/SKILL.md` — a thin nudge that tells an agent to read `flow plugin context`, use only legal transitions, run `flow guard` before risky actions, and stop on fail-closed errors. Advisory UX, not enforcement. |

---

## Process types

<p align="center">
  <a href="assets/lifecycle.svg"><img src="assets/lifecycle.svg" alt="Lifecycle diagrams for minimal, github-flow and git-flow" width="100%" /></a>
  <br/><sub><a href="assets/lifecycle.svg">🔍 Open full-size diagram</a></sub>
</p>

| Type | Lifecycle | Highlights |
|---|---|---|
| **`minimal`** | Backlog → Developing → InReview → Merged → Closed | Review required before merge; `main` moves only via merged PR; merge is human-only; branches cut from `main`. |
| **`github-flow`** | Backlog → Developing → InReview → Merged → Closed | Short-lived branches off `main`; PR + review + green CI; deploy from `main`. |
| **`git-flow`** | Feature / release / hotfix lifecycles | Features merge to `develop`; releases cut from `develop` and merge to `main`; hotfixes cut from `main`; merge back to `develop` before close. |

Each type ships with a plain-English `README.md` describing its **guarantees** (checked by the
tooling) and **assumptions** (enforced by the forge/tracker outside the tool). An experimental
`examples/customer-mirror/` shows a private-to-customer delivery flow.

---

## Usage scenarios

### 0. Authenticate once (human + agent)

```bash
flow auth setup        # guided: human login + agent credential
flow auth status
flow auth logout --role agent
```

`flow auth setup` configures two distinct identities in one flow:

- **Human admin** — GitHub OAuth device flow when `FLOW_OAUTH_CLIENT_ID` is set (shows a code and asks you to approve in the browser), otherwise a hidden token prompt or env fallback. Stored as the `human` role.
- **Agent** — GitHub App private key (short-lived installation tokens) or bot token. Stored as the `agent` role.
- Credentials are stored in the OS keyring when available, otherwise in a `0600` file outside the repository (`~/.config/flow/auth.json`; `FLOW_AUTH_FILE` overrides). Tokens are never printed.
- Validation rejects using the same identity for both roles and rejects an agent credential with admin permission.

`flow auth login` configures the human role only; `flow auth agent` configures the agent role only. `flow bootstrap`, `flow setup` and `flow doctor` use the human credential; `flow start`, `flow pr` and `flow guard` use the agent credential; env-var fallback remains for CI.

### 1. Bootstrap a repository (one guided command)

```bash
flow bootstrap                 # preflight -> guided questions -> apply -> optional verify
flow bootstrap --preflight     # read-only checklist only
flow bootstrap --resume        # continue from the last completed step
flow bootstrap --restart       # ignore saved progress and start over
flow bootstrap --dry-run       # show the plan without writing or applying
```

Run `flow auth setup` first (or provide a token via env). `flow bootstrap` starts with a read-only
preflight (Python, git repo, `origin` repo, worktree, write access, trusted-config path, existing
setup, human/agent credential status, catalog, and — when enforcement is enabled — token
identity/scopes, repo admin permission, Actions, default branch, existing ruleset/scaffold).
It fails closed before any write if a required check fails.

The wizard asks for the process type from a menu (default `minimal`), docs backend (default
repo), optional advanced selectors, advisory git hooks (default yes), the agent skill (default
yes), and the GitHub enforcement boundary (default yes). For enforcement it uses the stored
human credential when present (otherwise prompts for an admin token), asks for the human actor
(default authenticated login), integration id (default `15368`), required checks (default
`flow-guard/verify`), and approvals (default `1`), then shows a plan and asks for explicit apply
confirmation. It does not ask for a read-only token; it prints `flow doctor --repo ...` at the end.

Ordering is deadlock-safe:

- **human admin token:** repo config + scaffold files are committed to `main` **before** the
  ruleset is activated;
- **bot token:** a scaffold PR is opened first, the ruleset is not activated yet, and bootstrap
  stops with `flow bootstrap --resume` to run after a human merges the PR.

Progress is checkpointed in `~/.config/flow/repos/<owner>/<repo>.bootstrap.json` (no tokens).
Resume skips completed steps and re-validates preconditions; `--restart` clears the checkpoint.
Non-interactive `--yes` uses defaults; mutating steps still require explicit `--approve-hooks`,
`--approve-skill`, `--approve-setup`, and `--approve-force` flags.

#### Granular repo config only

```bash
flow init                              # interactive: process type, docs backend, hooks
flow init --advanced                   # also ask docs path, issue key, branch, commit prefix, state map
flow init --process github-flow --yes  # non-interactive
flow init --process github-flow --yes --dry-run   # preview only

# non-interactive selector overrides
flow init --process github-flow --yes \
  --issue-key 'PROJ-[0-9]+' --branch-template 'feature/{key}' --commit-prefix '[{key}]'

# advisory hooks are opt-in and approval-gated
flow init --process github-flow --yes --hooks --approve-hooks
```

This writes:

- `.agents/flow/machine.json` — a copy of the chosen machine for visibility (the guard loads
  the trusted copy from the installed package and `flow check-workflow` verifies they match).
- `.agents/flow.json` — non-sensitive selectors only (`process`, `docs`, `docs_path`,
  `issue_key`, `branch`, `commit_prefix`, `state_map`).

Hooks are never installed implicitly: interactive `init` asks `[y/N]`, and non-interactive
`init` requires both `--hooks` and `--approve-hooks` (`--yes` alone does **not** approve).
`--force` (overwrite existing config/machine files) and `--force-hooks` (overwrite foreign
hooks, `.bak` kept) each require `--approve-force` non-interactively or a separate interactive
confirmation. All approvals are validated before any file is written.

### 2. Guard an agent before it acts

```bash
# identity is resolved from the authenticated credential; no --actor flag exists
flow guard merge --state InReview --issue 42 --repo owner/repo --pr 7
```

With `--pr` the guard fetches the issue state, PR head/base/author/commits/files, reviews,
required CI check status (filtered by the pinned `integration_id`) and tag ruleset from the
forge; PR facts take precedence over conflicting local flags (a conflicting `--branch` or
`--commit` fails). The guard refuses the transition with a precise reason if a check fails —
for example a missing approval, a self-approval, a stale review (latest review is
`CHANGES_REQUESTED`/`DISMISSED`), a bot approval, red/missing required CI, a foreign closing
keyword (`Fixes #99` in a PR for `#42`) or an actor not allowed to merge. Checks whose evidence
was not supplied (`docs.sections`, `no_force_push`, `delivery.*`, `tag.protected`) fail closed;
`--force-push` is tri-state (`--force-push` / `--no-force-push`). `docs.sections`, `issue.dor`,
`delivery.squash`, `delivery.excludes` and `two_person_rule` are schema-extension checks
available to custom machines; current process machines do not require them and `verify-pr`
does not enforce docs pages. In git-flow, `flow pr` opens feature PRs to `develop` and
release/hotfix PRs to `main`; the release/hotfix merge gates are `flow guard merge --state
Release|Hotfix` (there are no `open-pr` transitions for those states).

### 3. Start work and open a pull request

```bash
flow start 42 --type feature --base main --repo owner/repo
# ... make changes and commit with the configured prefix ...
git commit -m "[42] add feature"
flow pr 42 --base main --repo owner/repo --body "Summary of the change"
```

`flow start` checks the issue is open and the base branch is allowed by the active machine.
`flow pr` verifies issue open, machine-allowed base, branch template, every commit prefix and
closing-keyword safety across full commit messages before calling the forge API.

### 4. Automate the enforcement boundary

```bash
# dry-run: prints the exact rulesets, settings, labels and trusted config
flow setup --repo owner/repo --human-actor alice \
  --token-env GITHUB_TOKEN --integration-id 15368

# apply with an admin token (approval-gated; interactive prompt or --approve-setup)
flow setup --repo owner/repo --human-actor alice \
  --token-env GITHUB_TOKEN --integration-id 15368 --apply --approve-setup

# overwriting an existing trusted config also needs --approve-force (or an interactive confirm)
flow setup --repo owner/repo --human-actor alice \
  --token-env GITHUB_TOKEN --integration-id 15368 \
  --apply --approve-setup --force-config --approve-force
```

`flow setup` automates:

- branch ruleset — review, required check pinned to `integration_id`, non-fast-forward, deletion;
- tag protection — creation/update/deletion blocked for non-bypass actors;
- repo settings — squash-only merges, delete head branch, no auto-merge;
- Actions permissions — read-only default workflow token, no PR approvals;
- labels from the process `state_map`;
- per-repo trusted config outside the repo (`~/.config/flow/repos/<owner>/<repo>.json`);
- scaffolds `.github/workflows/flow-guard-verify.yml` + `.github/CODEOWNERS`.

The workflow uses `pull_request_target`, checks out only the trusted base branch
(`base.sha`), installs flow-guard from a content-pinned release artifact (or the trusted base
checkout with `pip install --no-deps .`) and
defines a job named `flow-guard/verify` so the required check context matches. It runs `flow verify-pr` against PR metadata via the API —
never PR code. Existing scaffold files are not overwritten unless `--force-config
--approve-force` is passed; `--apply` requires `--approve-setup` (or an interactive confirm).

<details>
<summary><b>Manual steps by design (printed by <code>flow setup</code>)</b></summary>

1. **Review and merge** the scaffolded workflow and CODEOWNERS via a human PR — never let an
   agent self-approve `.github/**`.
2. **Issue a least-privilege agent credential** (deploy key for git push, or a classic PAT
   with read-only scopes for API reads) and keep the admin token out of agent runtime.
   Fine-grained PATs/App tokens do not expose token scopes, so `flow doctor --strict` fails
   closed on them until you verify permissions manually.
3. **Only if using a custom GitHub App** instead of GitHub Actions: create/install it in the
   browser and set `integration_id` to the App ID.
4. **Release tags**: the tag ruleset has no bypass actors. A human admin temporarily disables
   the tag ruleset, pushes the tag, and re-enables it; `flow doctor` verifies the tag ruleset
   is active afterwards.
5. **Verify** with `flow doctor --strict --repo owner/name`.

</details>

### 5. Install advisory local hooks and plugin context

```bash
flow hooks install --approve-hooks   # pre-commit + pre-push (approval-gated)
flow hooks status
flow hooks uninstall

# editor/agent plugins consume validated JSON instead of raw repo files
flow plugin context --state Developing --actor agent
```

Hooks are **advisory UX only** — they run traceability/workflow checks locally, invoke the
installed package through an isolated interpreter (`python -I -c` with the absolute package
path, never repo-local code or `FLOW_BIN`), and can be bypassed with `git commit --no-verify`.
Symlink hook paths are refused and foreign hooks are left untouched unless `--force` plus
approval is given. Server-side rulesets and the trusted verifier remain the real enforcement
boundary. `flow plugin context` emits schema-versioned JSON with the active machine and the
transitions allowed for the given state/actor, validating repo selectors first.

### 6. Install the agent skill (OpenCode / agent harnesses)

```bash
flow init --process github-flow --yes --skill --approve-skill
# or install/update the skill on its own
flow skill install --approve-skill
flow skill show
```

The skill is written to `.agents/skills/flow-guard/SKILL.md` — the project-local skill layout
OpenCode discovers. It nudges the agent to:

1. inspect the active machine with `flow plugin context --state <state> --actor agent`;
2. use only the legal transitions and required checks returned by that JSON;
3. run `flow start`, commit with the configured prefix, then `flow pr`;
4. run `flow guard` before risky actions and stop on the exact `FAIL` reason;
5. never merge, close, push tags, edit `.github/**`, or use `--no-verify`.

The skill is advisory UX: server rulesets, least-privilege credentials and the trusted verifier
remain the real boundary. Existing skill files are not overwritten without `--force` plus
`--approve-force` (or an interactive confirmation).

### 7. Bootstrap the enforcement boundary during init

`flow bootstrap` is the recommended one-command path (preflight + resume + per-repo trusted
config). The older `flow init --setup` path remains available:

```bash
flow init --process github-flow --yes --setup
```

The `--setup` wizard offers two paths:

- **Provide an admin token** (hidden prompt; never written to disk): it shows the plan, asks for
  explicit approval, writes trusted config + scaffold files, applies the branch/tag rulesets,
  repo settings, Actions permissions and labels, then handles the scaffold files:
  - if the token belongs to a configured human actor, it commits the scaffold files directly to
    `main` **before** activating the ruleset (avoiding the self-approval deadlock);
  - if the token is a bot/agent identity, it opens a branch/commit/PR (never auto-merged).
  It then prints the remaining manual steps.
- **Do it manually**: it prints the exact GitHub steps (rulesets, repo/Actions settings, labels,
  trusted config JSON, scaffold files), writes the local scaffold/trusted-config files where
  missing, optionally offers to create the scaffold PR if a write token is provided, then asks
  you to come back and re-checks with `flow doctor` — looping on failures until the boundary is
  green or you skip.

Non-interactive use: `--setup --approve-setup` with `GITHUB_TOKEN` set applies automatically;
without the token it prints the manual steps and the verify command.

### 8. Verify the boundary

```bash
flow doctor --strict --repo owner/repo
```

`flow doctor --strict` never reports OK for a control it cannot verify, and exits non-zero on
any failure. By default it uses the stored human credential and skips the least-privilege token
audit; `flow doctor --token-check` runs that audit using the env token (for a fine-grained
read-only token with `token_attestation: "read-only"`).

<details>
<summary><b>Full doctor checklist</b></summary>

- trusted config completeness: `human_actors`, `required_checks`, `integration_id`, `token_env`,
  `default_branch`; trusted config must live outside the repository, be owned by the current
  user, and not be group/world writable (mode `600` is written by setup);
- authenticated identity is derivable (`whoami` succeeds);
- with `--token-check`, token permissions are readable and default-deny: only explicitly
  read-only classic scopes pass; unknown scopes and any write level fail; fine-grained tokens
  require `token_attestation: "read-only"` in trusted config after manual verification, then
  are probed via repository `permissions` (write/admin flags fail) and read-only endpoints;
  App tokens without scope introspection fail closed;
- all matching active rulesets are merged conservatively (disabled rulesets and excluded refs
  are ignored): active, target default branch, ≥1 approval, stale-review dismissal, last-push
  approval, code-owner review, thread resolution, strict status checks, non-fast-forward,
  deletion; git-flow also checks full protection on `develop`;
- required status checks are present and pinned to the trusted `integration_id`;
- bypass actors must be empty; tags are protected by an active tag ruleset covering
  `refs/tags/**` (or `refs/tags/*`) with no bypass;
- repo settings: squash-only, delete head branch, no auto-merge, default branch matches;
- Actions: read-only default workflow permissions, no PR approvals;
- verifier workflow is parsed with indentation awareness (anchors/aliases, flow mappings,
  comments and `run: |` decoys included): uses `pull_request_target` only, defines a job
  named `flow-guard/verify` (the job that runs `verify-pr`), allows only SHA-pinned
  `actions/checkout` and `actions/setup-python`, checks out `github.event.pull_request.base.sha`,
  never PR head refs/numbers/URLs, runs only the trusted local or content-pinned install
  and a single-line `verify-pr` command with exact event PR/repo/default-branch arguments and
  no failure suppression, rejects custom shells/`defaults` and unknown/abbreviated flags, and
  grants `checks: write` only to the verify job (top-level read-only or verify-only checks
  write); every required status-check context must be defined as a job (name or id) by some
  workflow file on the base branch — verifier or CI;
- `verify-pr` reads `.agents/flow.json` from the trusted base commit and fails closed when it is
  missing, empty or unreadable, so repositories must commit their repo config;
- CODEOWNERS is parsed with directory/glob semantics: representative protected paths
  (`.github/workflows/x.yml`, `.github/workflows/sub/x.yml`, `.github/CODEOWNERS`,
  `.agents/flow.json`, `README.md`) must be covered, and every owner of every rule must be a
  configured human user (`@login`; team owners, email owners, bare/`@@` owners, `[ ]`/`***`/
  `!` patterns and ownerless rules are rejected);
- expected labels exist;
- local repo config exists, contains no trusted-only keys, and `.agents/flow/machine.json`
  matches the installed catalog machine; `--strict` also requires branch/commit traceability.

</details>

---

## Configuration

<p align="center">
  <a href="assets/config.svg"><img src="assets/config.svg" alt="Trusted config vs repo config: what each side may select" width="100%" /></a>
  <br/><sub><a href="assets/config.svg">🔍 Open full-size diagram</a></sub>
</p>

`flow-guard` separates **trusted configuration** (outside the repository) from **repo
selectors** (inside the repository, untrusted).

### Trusted config — `~/.config/flow/repos/<owner>/<repo>.json` (or `FLOW_TRUSTED_CONFIG`)

Per-repo trusted config is preferred so bootstrapping a second repository does not overwrite the
first. Resolution order: `FLOW_TRUSTED_CONFIG` (explicit override) → per-repo path → legacy
`~/.config/flow/flow.json` fallback. `flow bootstrap` and `flow setup --apply` write the
per-repo path with mode `600`.

```json
{
  "tracker": "github",
  "forge": "github",
  "base_url": "https://api.github.com",
  "token_env": "GITHUB_TOKEN",
  "human_actors": ["marouanabbessi"],
  "required_checks": ["flow-guard/verify", "ci-ok"],
  "integration_id": 15368,
  "default_branch": "main"
}
```

### Repo config — `.agents/flow.json`

```json
{
  "process": "github-flow",
  "docs": "repo",
  "docs_path": "docs/features/{key}.md",
  "issue_key": "(?:[A-Z]+-[0-9]+|#?[0-9]+)",
  "branch": "{type}/{key}",
  "commit_prefix": "[{key}]"
}
```

Trusted-only keys (`base_url`, `token_env`, `forge`, …) in repo config are **ignored and
flagged** by `flow check-workflow` — a malicious PR cannot redirect your token to another host
or read arbitrary environment variables. `human_actors` may also be committed in repo config
on the protected base branch as the CI fallback when no trusted config is available (trusted
config takes precedence). Branch templates must contain exactly one `{key}` and one `{type}`,
and built-in process machines require `default_branch` `main`.

Tokens are read from the environment variable named in trusted config — never from git remote
URLs or repo config.

---

## Architecture

DDD / hexagonal — the domain is pure Python with no I/O; application use cases orchestrate
ports; adapters implement those ports; `bootstrap.py` is the composition root.

<p align="center">
  <a href="assets/architecture.svg"><img src="assets/architecture.svg" alt="Hexagonal architecture: driving adapters, application use cases, pure domain, ports and driven adapters" width="100%" /></a>
  <br/><sub><a href="assets/architecture.svg">🔍 Open full-size diagram</a></sub>
</p>

```text
src/flow/
  domain/       model, services, ports (no external I/O)
  application/  use cases: catalog, guard, doctor, init, setup, verify, traceability, workflow, hooks, plugin
  adapters/     cli/, forge/github, infra/ (config, git, package catalog)
  data/         packaged process-type catalog and workflow template
  bootstrap.py  composition root
examples/       experimental process types (not in the catalog)
```

Read the decision records in [`docs/adr/`](docs/adr/):

- [0001 — DDD / hexagonal architecture](docs/adr/0001-ddd-hexagonal-architecture.md)
- [0002 — Public process-type catalog](docs/adr/0002-public-process-catalog.md)
- [0003 — Machine schema v2 with declarative guards](docs/adr/0003-machine-schema-v2.md)
- [0004 — Name and binary](docs/adr/0004-name-and-binary.md)
- [0005 — Enforcement boundary and threat model](docs/adr/0005-enforcement-and-threat-model.md)
- [0006 — Public claims policy](docs/adr/0006-public-claims-policy.md)
- [0007 — Approval gates for mutating operations](docs/adr/0007-approval-gates.md)
- [0008 — Agent skill is an advisory nudge](docs/adr/0008-agent-skill.md)
- [0009 — Enforcement bootstrap wizard during init](docs/adr/0009-bootstrap-wizard.md)

---

## Trust boundary

<p align="center">
  <a href="assets/enforcement.svg"><img src="assets/enforcement.svg" alt="Enforcement boundary: local advisory checks vs server-side enforcement controls" width="100%" /></a>
  <br/><sub><a href="assets/enforcement.svg">🔍 Open full-size diagram</a></sub>
</p>

**Honest boundary:** local CLI checks, git hooks and editor plugins are advisory — they can be
bypassed by a user with credentials. The real enforcement boundary is server-side: forge
rulesets, tracker roles, least-privilege credentials and required CI checks. Each process type
lists its **guarantees** separately from its **assumptions**.

---

## How this differs

| Tool | Focus | How flow-guard differs |
|---|---|---|
| **Branch protection / rulesets** | Merge gates on the forge | Models the whole lifecycle from issue to close, links every step to one issue, and checks traceability, branch base and actor separation. |
| **pre-commit / husky / lefthook** | Local hooks | Treats local hooks as UX only and pairs them with server-side protections and fail-closed verification. |
| **Danger / review bots** | PR comments | Is a state machine plus a guard that refuses illegal transitions before they run. |

---

## Key concepts

| Term | Meaning |
|---|---|
| **Process type** | A ready-made state machine (`minimal`, `github-flow`, `git-flow`) shipped in the package catalog. |
| **Machine** | The schema-v2 JSON declaring states, transitions, actors, invariants and guard checks. |
| **Transition** | One legal move (`action`, `from`, `to`) with allowed actors and required checks. |
| **Guard check** | A declarative requirement such as `review.approved` or `ci.green`, evaluated fail-closed. |
| **Invariant** | A property the process guarantees, tagged with how it is enforced (`server`, `cli`, `ci`, `assumption`). |
| **Trusted config** | Operator-owned config outside the repo (backends, URL, token env, human actors). |
| **Repo config** | Non-sensitive selectors committed to the repo (process type, branch/commit templates). |
| **Trusted verifier** | The `pull_request_target` workflow running `flow verify-pr` from the protected base branch. |

---

## Roadmap

- [x] Schema-v2 process catalog (`minimal`, `github-flow`, `git-flow`)
- [x] `init`, `guard`, `doctor --strict`, `setup`, `start`, `pr`, `verify-pr`, `check-workflow`, `check-traceability`
- [x] GitHub adapter (read facts + PR creation), trusted-vs-repo config, closing-keyword guard
- [x] `flow setup` automates rulesets, tag protection, pinned check integration, Actions permissions, labels, trusted config, verifier workflow and CODEOWNERS scaffold
- [x] `flow verify-pr` trusted verifier + `flow doctor` verification of workflow, CODEOWNERS, labels and repo settings
- [x] Advisory local hooks (`flow hooks install`) and validated plugin context (`flow plugin context`)
- [ ] GitLab, Jira, Confluence, Forgejo and Redmine adapters

---

## Contributing & licence

Issues and pull requests are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). For security reports, follow
[`SECURITY.md`](SECURITY.md).

Apache-2.0 — see [`LICENSE`](LICENSE).
