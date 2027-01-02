"""flow — CLI entry point (driving adapter).

Thin: parses arguments and calls application use cases. There is deliberately no
``--actor`` or ``--offline`` flag: actor identity comes from the authenticated credential
and checks always run (fail closed).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from flow import __version__
from flow.adapters.forge.factory import ForgeUnavailable, build_forge
from flow.adapters.forge.github import GitHubError
from flow.adapters.infra.auth_store import (
    AuthError,
    Credential,
    clear_credentials,
    delete_credential,
    load_credential,
    resolve_token,
    save_credential,
)
from flow.adapters.infra.config import (
    ConfigError,
    bootstrap_state_path,
    load_repo_config,
    load_trusted_config,
    repo_config_path,
    trusted_config_candidates,
    trusted_config_path,
    trusted_config_path_error,
)
from flow.adapters.infra.git_repo import GitError, GitRepo
from flow.application.services.catalog_service import check_catalog, load_catalog
if TYPE_CHECKING:
    from flow.application.services.doctor_service import DoctorReport
from flow.application.services.guard_service import GuardContext, derive_actor, evaluate_transition
from flow.application.services.hooks_service import (
    hooks_status,
    install_hooks,
    run_hook,
    uninstall_hooks,
)
from flow.application.services.init_service import plan_init
from flow.application.services.plugin_service import PluginError, plugin_context
from flow.application.services.setup_service import apply_setup, plan_setup
from flow.application.services.skill_service import (
    SkillError,
    install_skill,
    plan_skill_install,
    skill_text,
)
from flow.application.services.traceability_service import (
    check_traceability,
    check_workflow,
)
from flow.application.services.verify_service import extract_issue_refs, verify_pr
from flow.application.services.workflow_service import open_pr, start_work
from flow.bootstrap import active_machine, catalog, repo_root
from flow.domain.errors import FlowError
from flow.domain.model.config import DEFAULT_ISSUE_KEY_PATTERN, RepoConfig, TrustedConfig
from flow.domain.model.url import redact_url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flow",
        description="flow-guard: a fail-fast development-process state machine.",
    )
    parser.add_argument("--version", action="version", version=f"flow {__version__}")
    sub = parser.add_subparsers(dest="command")

    states = sub.add_parser("states", help="list the states of the active machine")
    states.add_argument("--process", default=None, help="catalog slug (default: active/default)")

    transitions = sub.add_parser("transitions", help="list the legal transitions")
    transitions.add_argument("--process", default=None, help="catalog slug (default: active/default)")
    transitions.add_argument("--state", default=None, help="filter by from-state")

    processes = sub.add_parser("processes", help="inspect the process-type catalog")
    psub = processes.add_subparsers(dest="processes_command")
    psub.add_parser("list", help="list available process types")
    psub.add_parser("check", help="validate every process type in the catalog")

    init = sub.add_parser("init", help="choose a process type and write repo selectors")
    init.add_argument("--process", default=None, help="process type slug")
    init.add_argument("--docs", default=None, choices=["repo", "none"])
    init.add_argument(
        "--advanced",
        action="store_true",
        help="ask advanced selector questions (docs path, issue key, branch, commit prefix, state map)",
    )
    init.add_argument("--docs-path", default=None, help="docs page path template (advanced)")
    init.add_argument("--issue-key", default=None, help="issue-key regex pattern (advanced)")
    init.add_argument("--branch-template", default=None, help="branch name template (advanced)")
    init.add_argument("--commit-prefix", default=None, help="commit subject prefix template (advanced)")
    init.add_argument("--state-map", default=None, help="state map JSON object (advanced)")
    init.add_argument("--yes", action="store_true", help="non-interactive (use defaults)")
    init.add_argument("--dry-run", action="store_true")
    init.add_argument("--force", action="store_true")
    init.add_argument("--hooks", action="store_true", help="request advisory git hooks installation")
    init.add_argument(
        "--approve-hooks",
        action="store_true",
        help="explicit approval for hook installation (required non-interactively)",
    )
    init.add_argument(
        "--skill",
        action="store_true",
        help="install the flow-guard agent skill (SKILL.md) into the repository",
    )
    init.add_argument(
        "--approve-skill",
        action="store_true",
        help="explicit approval for agent-skill installation (required non-interactively)",
    )
    init.add_argument(
        "--force-skill",
        action="store_true",
        help="overwrite an existing agent skill (still requires --approve-force)",
    )
    init.add_argument(
        "--skill-dir",
        default=None,
        help="skill directory inside the repository (default: .agents/skills/flow-guard)",
    )
    init.add_argument(
        "--setup",
        action="store_true",
        help="run the enforcement-boundary bootstrap wizard after writing files",
    )
    init.add_argument(
        "--setup-repo",
        default=None,
        help="owner/name for the enforcement bootstrap (default: detect from origin)",
    )
    init.add_argument(
        "--human-actor",
        default=None,
        help="human GitHub login allowed to merge/close (default: git config user.name)",
    )
    init.add_argument(
        "--integration-id",
        type=int,
        default=15368,
        help="trusted verifier integration/app id for the enforcement bootstrap",
    )
    init.add_argument(
        "--approve-setup",
        action="store_true",
        help="explicit approval for non-interactive bootstrap apply",
    )
    init.add_argument(
        "--force-hooks",
        action="store_true",
        help="overwrite foreign hooks (backup kept); still requires approval",
    )
    init.add_argument(
        "--approve-force",
        action="store_true",
        help="explicit approval for --force / --force-hooks (required non-interactively)",
    )

    boot = sub.add_parser(
        "bootstrap",
        help="guided one-command setup: preflight, repo config, helpers, enforcement boundary, verification",
    )
    boot.add_argument("--process", default=None, help="process type slug")
    boot.add_argument("--docs", default=None, choices=["repo", "none"])
    boot.add_argument("--advanced", action="store_true", help="ask advanced selector questions")
    boot.add_argument("--docs-path", default=None, help="docs page path template (advanced)")
    boot.add_argument("--issue-key", default=None, help="issue-key regex pattern (advanced)")
    boot.add_argument("--branch-template", default=None, help="branch name template (advanced)")
    boot.add_argument("--commit-prefix", default=None, help="commit subject prefix template (advanced)")
    boot.add_argument("--state-map", default=None, help="state map JSON object (advanced)")
    boot.add_argument("--repo", default=None, help="owner/name (default: detect from origin)")
    boot.add_argument("--human-actor", default=None, help="human GitHub login allowed to merge/close")
    boot.add_argument("--token-env", default="GITHUB_TOKEN", help="env var holding the admin token")
    boot.add_argument("--integration-id", type=int, default=15368, help="trusted verifier app id")
    boot.add_argument("--default-branch", default="main")
    boot.add_argument("--required-check", action="append", default=None)
    boot.add_argument("--approvals", type=int, default=1)
    boot.add_argument("--base-url", default=None)
    boot.add_argument("--hooks", action=argparse.BooleanOptionalAction, default=None)
    boot.add_argument("--skill", action=argparse.BooleanOptionalAction, default=None)
    boot.add_argument("--setup", action=argparse.BooleanOptionalAction, default=None)
    boot.add_argument("--yes", action="store_true", help="non-interactive (use defaults)")
    boot.add_argument("--dry-run", action="store_true", help="print the plan without writing or applying")
    boot.add_argument("--force", action="store_true", help="overwrite existing repo config/machine files")
    boot.add_argument("--resume", action="store_true", help="resume from saved bootstrap progress")
    boot.add_argument("--restart", action="store_true", help="ignore saved progress and start over")
    boot.add_argument("--preflight", action="store_true", help="run read-only preflight checks and exit")
    boot.add_argument("--approve-hooks", action="store_true")
    boot.add_argument("--approve-skill", action="store_true")
    boot.add_argument("--approve-setup", action="store_true")
    boot.add_argument("--approve-force", action="store_true")
    boot.add_argument("--force-hooks", action="store_true")
    boot.add_argument("--force-skill", action="store_true")
    boot.add_argument("--skill-dir", default=None)
    boot.add_argument(
        "--attest-read-only",
        action="store_true",
        help="write token_attestation='read-only' for a fine-grained read-only token",
    )

    guard = sub.add_parser("guard", help="check whether an action is legal (advisory UX)")
    guard.add_argument("action")
    guard.add_argument("--state", required=True)
    guard.add_argument("--issue", default="")
    guard.add_argument("--process", default=None)
    guard.add_argument("--branch", default="")
    guard.add_argument("--branch-base", default=None)
    guard.add_argument("--commit", action="append", default=[])
    guard.add_argument("--pr", type=int, default=None, help="PR number to fetch facts from")
    guard.add_argument("--pr-base", default=None)
    guard.add_argument("--pr-issue", action="append", default=[])
    guard.add_argument("--pr-author", default=None)
    guard.add_argument("--ci", default=None)
    guard.add_argument("--closing-text", action="append", default=[])
    guard.add_argument(
        "--force-push",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="explicit force-push evidence (--force-push / --no-force-push)",
    )
    guard.add_argument("--docs-missing", action="append", default=None)
    guard.add_argument("--delivery", default=None)
    guard.add_argument("--changed-path", action="append", default=None)
    guard.add_argument("--tag-protected", action="store_true")
    guard.add_argument("--dor-complete", action="store_true")
    guard.add_argument("--transition-id", default=None, help="pin a specific transition id")
    guard.add_argument("--repo", default=None, help="owner/name for forge identity")

    doctor = sub.add_parser("doctor", help="verify the enforcement boundary")
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="also require local branch/commit traceability",
    )
    doctor.add_argument("--repo", default=None, help="owner/name")
    doctor.add_argument(
        "--token-check",
        action="store_true",
        help="run the strict least-privilege token audit using the env token",
    )

    sub.add_parser("check-workflow", help="validate the active machine and repo config")
    ct = sub.add_parser("check-traceability", help="check branch and commit traceability")
    ct.add_argument("--issue", default=None)

    start = sub.add_parser("start", help="cut a work branch from the base branch")
    start.add_argument("key")
    start.add_argument("--type", default="feature")
    start.add_argument(
        "--base", default=None, help="base branch (default: process/branch-type aware)"
    )
    start.add_argument("--repo", default=None, help="owner/name for tracker access")

    pr = sub.add_parser("pr", help="open a pull request for the current branch")
    pr.add_argument("key")
    pr.add_argument(
        "--base", default=None, help="PR base branch (default: process/branch-type aware)"
    )
    pr.add_argument("--repo", default=None, help="owner/name for forge access")
    pr.add_argument("--body", default="")

    release = sub.add_parser(
        "release", help="cut a release/<version> branch from develop (git-flow)"
    )
    release.add_argument("version")
    release.add_argument("--base", default=None, help="base branch (default: develop)")
    release.add_argument("--repo", default=None, help="owner/name for forge access")

    setup = sub.add_parser("setup", help="plan/apply the server-side enforcement boundary")
    setup.add_argument("--repo", required=True, help="owner/name")
    setup.add_argument("--human-actor", required=True, help="human login allowed to merge/close")
    setup.add_argument("--token-env", required=True, help="env var holding the admin token")
    setup.add_argument("--integration-id", required=True, type=int, help="trusted verifier app id")
    setup.add_argument("--default-branch", default="main")
    setup.add_argument("--base-url", default=None)
    setup.add_argument("--required-check", action="append", default=None)
    setup.add_argument("--approvals", type=int, default=1)
    setup.add_argument("--process", default=None, help="process type for label scaffolding")
    setup.add_argument("--apply", action="store_true", help="apply changes (default: dry-run)")
    setup.add_argument(
        "--approve-setup",
        action="store_true",
        help="explicit approval for --apply (required non-interactively)",
    )
    setup.add_argument("--force-config", action="store_true", help="overwrite trusted config")
    setup.add_argument(
        "--approve-force",
        action="store_true",
        help="explicit approval for --force-config (required non-interactively)",
    )

    permissions = sub.add_parser(
        "permissions", help="show minimum GitHub token permissions per use case"
    )
    permissions.add_argument(
        "--for",
        dest="scope",
        choices=["agent", "doctor", "setup", "workflow", "all"],
        default="all",
    )

    verify = sub.add_parser(
        "verify-pr", help="trusted PR metadata verifier (CI)", allow_abbrev=False
    )
    verify.add_argument("--repo", required=True, help="owner/name")
    verify.add_argument("--pr", required=True, type=int)
    verify.add_argument("--token-env", default="GITHUB_TOKEN")
    verify.add_argument("--base-url", default=None)
    verify.add_argument("--default-branch", default="main")

    hooks = sub.add_parser("hooks", help="install/inspect advisory local git hooks")
    hsub = hooks.add_subparsers(dest="hooks_command")
    hi = hsub.add_parser("install", help="install pre-commit and pre-push hooks")
    hi.add_argument("--force", action="store_true", help="overwrite foreign hooks (backup kept)")
    hi.add_argument(
        "--approve-hooks",
        action="store_true",
        help="explicit approval for hook installation (required non-interactively)",
    )
    hi.add_argument(
        "--approve-force",
        action="store_true",
        help="explicit approval for --force (required non-interactively)",
    )
    hsub.add_parser("uninstall", help="remove flow-guard hooks")
    hsub.add_parser("status", help="show hook status")

    hook = sub.add_parser("hook", help="run a hook stage (called by installed hooks)")
    hksub = hook.add_subparsers(dest="hook_command")
    hrun = hksub.add_parser("run", help="run advisory checks for a stage")
    hrun.add_argument("stage", choices=["pre-commit", "pre-push"])

    plugin = sub.add_parser("plugin", help="validated JSON context for editor/agent plugins")
    psub2 = plugin.add_subparsers(dest="plugin_command")
    pctx = psub2.add_parser("context", help="emit active machine + legal transitions as JSON")
    pctx.add_argument("--state", default=None)
    pctx.add_argument("--actor", default="agent")

    skill = sub.add_parser("skill", help="show or install the flow-guard agent skill")
    ssub = skill.add_subparsers(dest="skill_command")
    ssub.add_parser("show", help="print the packaged SKILL.md")
    si = ssub.add_parser("install", help="install SKILL.md into the repository")
    si.add_argument("--dir", default=None, help="skill directory inside the repository (default: .agents/skills/flow-guard)")
    si.add_argument("--force", action="store_true", help="overwrite an existing skill file")
    si.add_argument("--dry-run", action="store_true", help="print the target without writing")
    si.add_argument(
        "--approve-skill",
        action="store_true",
        help="explicit approval for skill installation (required non-interactively)",
    )
    si.add_argument(
        "--approve-force",
        action="store_true",
        help="explicit approval for --force (required non-interactively)",
    )
    auth = sub.add_parser(
        "auth", help="configure human and agent credentials (keyring or 0600 file)"
    )
    asub = auth.add_subparsers(dest="auth_command")
    asetup = asub.add_parser("setup", help="guided setup of human + agent credentials")
    asetup.add_argument("--client-id", default=None, help="GitHub OAuth App client id for device flow")
    asetup.add_argument("--base-url", default=None, help="GitHub API base URL")
    asetup.add_argument("--app-id", default=None, help="GitHub App id for the agent credential")
    asetup.add_argument("--private-key", default=None, help="GitHub App private key path")
    asetup.add_argument("--human-token-env", default="GITHUB_TOKEN")
    asetup.add_argument("--agent-token-env", default="GITHUB_TOKEN")
    asetup.add_argument("--yes", action="store_true", help="non-interactive (reuse/validate stored credentials)")
    alogin = asub.add_parser("login", help="log in as the human admin")
    alogin.add_argument("--client-id", default=None, help="GitHub OAuth App client id for device flow")
    alogin.add_argument("--base-url", default=None, help="GitHub API base URL")
    alogin.add_argument("--token-env", default="GITHUB_TOKEN")
    aagent = asub.add_parser("agent", help="configure the agent credential")
    aagent.add_argument("--app-id", default=None, help="GitHub App id")
    aagent.add_argument("--private-key", default=None, help="GitHub App private key path")
    aagent.add_argument("--token-env", default="GITHUB_TOKEN")
    aagent.add_argument("--base-url", default=None, help="GitHub API base URL")
    asub.add_parser("status", help="show configured credential roles")
    alogout = asub.add_parser("logout", help="remove stored credentials")
    alogout.add_argument("--role", choices=["human", "agent", "all"], default="all")

    return parser


def _approve(interactive: bool, approve_flag: bool, prompt: str, message: str) -> bool | None:
    """Return True/False for interactive answer, or approval flag for non-interactive."""
    if interactive:
        answer = input(f"{prompt} [y/N]: ").strip().lower()
        return answer in ("y", "yes")
    if approve_flag:
        return True
    print(f"FAIL  {message}", file=sys.stderr)
    return None


def _parse_repo_from_url(url: str) -> str | None:
    from urllib.parse import urlsplit

    text = (url or "").strip()
    if text.lower().startswith(("http://", "https://", "ssh://", "git://")):
        parsed = urlsplit(text)
        host = (parsed.hostname or "").casefold()
        if host not in ("github.com", "www.github.com"):
            return None
        try:
            port = parsed.port
        except ValueError:
            return None
        if port is not None and not (0 < port < 65536):
            return None
        path = parsed.path
        if not path.startswith("/") or path.startswith("//"):
            return None
        path = path[1:]
        match = re.fullmatch(r"([^/]+)/([^/]+?)(?:\.git)?/?", path)
        if not match:
            return None
        return f"{match.group(1)}/{match.group(2)}"
    match = re.fullmatch(
        r"(?:[^@/]+@)?github\.com:([^/]+)/([^/]+?)(?:\.git)?/?",
        text,
        re.IGNORECASE,
    )
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


def _detect_repo(root: Path) -> str | None:
    try:
        return _parse_repo_from_url(GitRepo(root).remote_url())
    except GitError:
        return None


def _resolve_repo(root: Path | None, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    if root is not None:
        return _detect_repo(root)
    return None


def _git_user(root: Path) -> str:
    try:
        return GitRepo(root).config("user.name")
    except GitError:
        return ""


def _manual_setup_steps(plan, cfg_path: Path) -> list[str]:
    branch = plan.branch_ruleset
    tag = plan.tag_ruleset
    refs = ", ".join(branch["conditions"]["ref_name"]["include"])
    checks = ", ".join(
        f"{c['context']} (integration_id {c['integration_id']})"
        for c in branch["rules"][1]["parameters"]["required_status_checks"]
    )
    labels = ", ".join(f"{l['name']} (#{l['color']})" for l in plan.labels)
    return [
        (
            f"Create branch ruleset '{branch['name']}' (target branch, active): "
            f"include {refs}; rules: pull_request (1 approval, dismiss stale reviews, "
            "code-owner review, last-push approval, thread resolution, squash only), "
            f"required_status_checks (strict, {checks}), non_fast_forward, deletion; "
            "bypass actors: none."
        ),
        (
            f"Create tag ruleset '{tag['name']}' (target tag, active): include refs/tags/**; "
            "block creation, update and deletion; bypass actors: none."
        ),
        (
            "Repository settings: allow squash merge only; disable merge commit and rebase; "
            "delete head branch on merge; disable auto-merge."
        ),
        "Actions permissions: default workflow permissions read-only; disallow PR approvals.",
        f"Create labels: {labels}.",
        f"Write trusted config to {cfg_path}:\n{json.dumps(plan.trusted_config, indent=2)}",
        (
            "Commit the scaffold files via a human PR: "
            + ", ".join(plan.scaffold_files)
        ),
    ]


def _write_bootstrap_local_files(
    root: Path, plan, cfg_path: Path, *, write_config: bool = True
) -> list[str]:
    from flow.adapters.infra.safe_path import ensure_within_root

    notes: list[str] = []
    for rel, content in plan.scaffold_files.items():
        path = root / rel
        try:
            ensure_within_root(root, path)
        except ValueError as exc:
            notes.append(str(exc))
            continue
        if path.is_symlink():
            notes.append(f"refusing to write through symlink {path}")
            continue
        if path.exists():
            try:
                same = path.read_text(encoding="utf-8") == content
            except OSError:
                same = False
            if not same:
                notes.append(f"{rel} exists with different content; review it manually")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        notes.append(f"wrote scaffold file {rel}")
    if not write_config:
        return notes
    cfg_text = json.dumps(plan.trusted_config, indent=2) + "\n"
    path_error = trusted_config_path_error(cfg_path, root)
    if path_error:
        notes.append(path_error)
    elif cfg_path.exists():
        try:
            same = cfg_path.read_text(encoding="utf-8") == cfg_text
        except OSError:
            same = False
        if not same:
            notes.append(f"{cfg_path} exists with different content; review it manually")
    else:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(cfg_text, encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        notes.append(f"wrote trusted config {cfg_path}")
    return notes


def _doctor_report(
    root: Path | None,
    trusted: TrustedConfig,
    forge,
    *,
    strict: bool = False,
    check_token_permissions: bool = True,
) -> "DoctorReport":
    from flow.application.services.doctor_service import DoctorReport, run_doctor
    expected_labels = None
    expected_branches = None
    if root is not None:
        try:
            repo_cfg = load_repo_config(root)
            expected_labels = sorted(set(repo_cfg.state_map.values()))
            if repo_cfg.process == "git-flow":
                expected_branches = ["main", "develop"]
        except ConfigError as exc:
            report = DoctorReport([])
            report.add("repo.config", False, str(exc))
            return report
    report = run_doctor(
        trusted,
        forge,
        expected_labels=expected_labels or None,
        expected_branches=expected_branches,
        check_token_permissions=check_token_permissions,
    )
    if root is None:
        report.add("repo.local", False, "not inside a git repository")
    else:
        try:
            sm = active_machine()
            cfg_path = repo_config_path(root)
            cfg = load_repo_config(root)
            wf = check_workflow(sm, cfg)
            report.add(
                "repo.config",
                cfg_path.is_file(),
                str(cfg_path) if cfg_path.is_file() else f"{cfg_path} missing; run flow init",
            )
            report.add(
                "repo.workflow",
                wf.ok,
                "; ".join(wf.errors) if wf.errors else f"process={sm.name}",
            )
            local = root / ".agents" / "flow" / "machine.json"
            if not local.is_file():
                report.add("repo.machine", False, f"{local} missing; run flow init")
            else:
                from flow.domain.model.machine import Machine

                local_machine = Machine.from_dict(json.loads(local.read_text(encoding="utf-8")))
                match = local_machine == sm.machine
                report.add(
                    "repo.machine",
                    match,
                    "matches installed catalog" if match
                    else "differs from installed catalog; re-run flow init --force",
                )
            if strict:
                git = GitRepo(root)
                branch = git.current_branch()
                base = git.branch_base()
                tr = check_traceability(branch, git.commit_subjects(base), cfg)
                report.add(
                    "repo.traceability",
                    tr.ok,
                    "; ".join(tr.errors) if tr.errors else f"branch={branch}",
                )
        except Exception as exc:
            report.add("repo.local", False, str(exc))
    return report


def _print_doctor_report(report: "DoctorReport") -> None:
    for name, ok, detail in report.checks:
        mark = "ok  " if ok else "FAIL"
        print(f"{mark}  {name:28} {detail}")


def _repo_config_files(root: Path) -> dict[str, str]:
    from flow.adapters.infra.safe_path import ensure_within_root

    files: dict[str, str] = {}
    for rel in (".agents/flow.json", ".agents/flow/machine.json"):
        path = root / rel
        try:
            ensure_within_root(root, path)
        except ValueError:
            continue
        if path.is_symlink() or not path.is_file():
            continue
        try:
            files[rel] = path.read_text(encoding="utf-8")
        except OSError:
            continue
    return files


def _scaffold_files_to_commit(forge, root: Path, plan) -> dict[str, str]:
    from flow.adapters.infra.safe_path import ensure_within_root

    files: dict[str, str] = {}
    candidates = dict(plan.scaffold_files)
    for rel, content in _repo_config_files(root).items():
        candidates.setdefault(rel, content)
    for rel, local in candidates.items():
        path = root / rel
        try:
            ensure_within_root(root, path)
        except ValueError:
            continue
        if path.is_symlink() or not path.is_file():
            continue
        local = path.read_text(encoding="utf-8")
        remote = forge.get_file_content(rel, "main")
        if remote != local:
            files[rel] = local
    return files


def _create_scaffold_pr(root: Path, repo: str, plan, token: str) -> dict | None:
    """Create a branch/commit/PR for the scaffold files that differ from the base branch."""
    from flow.adapters.forge.github import GitHubForge

    forge = GitHubForge(token=token, repo=repo)
    files = _scaffold_files_to_commit(forge, root, plan)
    if not files:
        return None
    return forge.create_pr_with_files(
        base="main",
        branch="chore/flow-guard-scaffold",
        files=files,
        title="chore: add flow-guard enforcement scaffold",
        body=(
            "Adds the flow-guard verifier workflow and CODEOWNERS scaffold.\n\n"
            "Human review and merge required — never auto-merged."
        ),
        message="chore: add flow-guard enforcement scaffold",
    )


def _bootstrap_verify(
    root: Path,
    repo: str,
    trusted_data: dict,
    token: str,
    interactive: bool,
    base_url: str | None = None,
) -> int:
    try:
        from flow.adapters.forge.github import GitHubForge

        trusted = TrustedConfig.from_dict(trusted_data)
        resolved_base_url = base_url or trusted.base_url
        if resolved_base_url:
            forge = GitHubForge(token=token, repo=repo, base_url=resolved_base_url)
        else:
            forge = GitHubForge(token=token, repo=repo)
        report = _doctor_report(root, trusted, forge, strict=False)
    except Exception as exc:
        print(f"FAIL  verification failed: {exc}", file=sys.stderr)
        return 1
    _print_doctor_report(report)
    if report.ok:
        print("ok    enforcement boundary verified")
        return 0
    return 1


def _bootstrap_enforcement(root: Path, process: str, index: dict, args: argparse.Namespace) -> int:
    interactive = sys.stdin.isatty()
    entry = next(
        (e for e in index.get("processes", []) if e.get("slug") == process), {}
    )
    state_map = (entry.get("defaults") or {}).get("state_map", {}) or {}
    try:
        repo_cfg = load_repo_config(root)
        if repo_cfg.state_map:
            state_map = dict(repo_cfg.state_map)
    except ConfigError:
        pass
    extra_branches = ["develop"] if process == "git-flow" else []
    repo = args.setup_repo or _detect_repo(root)
    if interactive and not repo:
        repo = input("Repository (owner/name): ").strip()
    if not repo:
        print("FAIL  cannot determine repository; pass --setup-repo owner/name", file=sys.stderr)
        return 1
    human_actor = args.human_actor or _git_user(root)
    if interactive and not human_actor:
        human_actor = input("Human actor (GitHub login): ").strip()
    if not human_actor:
        print("FAIL  human actor required; pass --human-actor <login>", file=sys.stderr)
        return 1
    try:
        plan = plan_setup(
            repo,
            human_actor,
            "GITHUB_TOKEN",
            args.integration_id,
            default_branch="main",
            state_map=state_map,
            extra_branches=extra_branches,
        )
    except ValueError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    cfg_path = trusted_config_path(repo)
    path_error = trusted_config_path_error(cfg_path, root)
    if path_error:
        print(f"FAIL  {path_error}; refusing to write", file=sys.stderr)
        return 1
    print(f"Enforcement boundary plan for {repo}:")
    print(f"  branch ruleset: {plan.branch_ruleset['name']}")
    print(f"  tag ruleset:    {plan.tag_ruleset['name']}")
    print(
        "  required check: "
        + ", ".join(plan.trusted_config["required_checks"])
        + f" (integration_id={plan.trusted_config['integration_id']})"
    )
    print(f"  trusted config: {cfg_path}")
    print(f"  scaffold files: {', '.join(plan.scaffold_files)}")

    token = ""
    if interactive:
        answer = input(
            "Provide a GitHub admin token now to apply the enforcement boundary automatically? [y/N]: "
        ).strip().lower()
        if answer in ("y", "yes"):
            token = getpass.getpass(
                "GitHub admin token (hidden; leave empty to use $GITHUB_TOKEN): "
            ).strip()
            if not token:
                token = os.environ.get("GITHUB_TOKEN", "")
    elif args.approve_setup:
        token = os.environ.get("GITHUB_TOKEN", "")

    if token:
        if interactive:
            answer = input(f"Apply these changes to {repo}? [y/N]: ").strip().lower()
            approved = answer in ("y", "yes")
        else:
            approved = bool(args.approve_setup)
        if not approved:
            print("NOTE  setup not applied (approval declined); showing manual steps")
            token = ""
        elif cfg_path.exists():
            if interactive:
                answer = input(f"Overwrite existing trusted config {cfg_path}? [y/N]: ").strip().lower()
                overwrite = answer in ("y", "yes")
            else:
                overwrite = bool(args.approve_force)
            if not overwrite:
                print("NOTE  trusted config not overwritten; showing manual steps")
                token = ""
    if token:
        direct_human = False
        try:
            from flow.adapters.forge.github import GitHubForge

            forge = GitHubForge(token=token, repo=repo)
            _write_bootstrap_local_files(root, plan, cfg_path, write_config=False)
            identity = forge.whoami()
            human_actors = tuple(plan.trusted_config.get("human_actors", []))
            direct_human = identity in human_actors
            if direct_human:
                files = _scaffold_files_to_commit(forge, root, plan)
                if files:
                    try:
                        forge.commit_files_to_branch(
                            base="main",
                            files=files,
                            message="chore: add flow-guard enforcement scaffold",
                        )
                    except Exception as exc:
                        print(f"NOTE  could not commit scaffold files directly to main: {exc}")
                        print(
                            "      if a ruleset is already active, temporarily relax it or "
                            "use a bot token for a scaffold PR"
                        )
                    else:
                        print("ok    committed scaffold files to main before ruleset activation")
            result = apply_setup(forge, plan, repo_root=root, force_scaffold=False)
            path_error = trusted_config_path_error(cfg_path, root)
            if path_error:
                raise ConfigError(path_error)
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(
                json.dumps(plan.trusted_config, indent=2) + "\n", encoding="utf-8"
            )
            os.chmod(cfg_path, 0o600)
        except (ConfigError, ForgeUnavailable, FlowError, GitHubError, ValueError, OSError) as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        else:
            print(f"ok    wrote trusted config {cfg_path}")
            for name in result.created:
                print(f"ok    created ruleset {name}")
            for name in result.updated:
                print(f"ok    updated ruleset {name}")
            if result.settings_updated:
                print("ok    updated repository merge settings")
            if result.workflow_permissions_updated:
                print("ok    set Actions default workflow permissions to read-only")
            if result.actions_policy_updated:
                print("ok    allowed pull_request_target for the verifier workflow")
            if result.labels_created:
                print(f"ok    created labels: {', '.join(result.labels_created)}")
            for rel in result.scaffold_written:
                print(f"ok    wrote scaffold file {rel}")
            if not direct_human:
                try:
                    pr = _create_scaffold_pr(root, repo, plan, token)
                except Exception as exc:
                    print(f"NOTE  could not open scaffold PR automatically: {exc}")
                    print("      commit the scaffold files manually via a human PR")
                else:
                    if pr:
                        print(
                            f"ok    opened scaffold PR #{pr.get('number', '?')}: "
                            f"{pr.get('html_url', '')}"
                        )
                    else:
                        print("ok    scaffold files already match main; no PR needed")
            print("\nManual steps (by design):")
            for note in plan.notes:
                print(f"  - {note}")
            if interactive:
                answer = input(
                    "Verify the boundary now with a read-only token? [y/N]: "
                ).strip().lower()
                if answer in ("y", "yes"):
                    vtoken = getpass.getpass(
                        "GitHub token for verification (hidden; leave empty to use $GITHUB_TOKEN): "
                    ).strip()
                    if not vtoken:
                        vtoken = os.environ.get("GITHUB_TOKEN", "")
                    if vtoken:
                        return _bootstrap_verify(root, repo, plan.trusted_config, vtoken, interactive)
            print(f"Next: review/merge scaffold files via a human PR; then run flow doctor --strict --repo {repo}")
            return 0

    print("\nManual steps to finish the enforcement boundary:")
    for i, step in enumerate(_manual_setup_steps(plan, cfg_path), 1):
        print(f"{i}. {step}")
    for note in _write_bootstrap_local_files(root, plan, cfg_path):
        print(f"NOTE  {note}")
    if interactive:
        answer = input("Create a PR with the scaffold files now? [y/N]: ").strip().lower()
        if answer in ("y", "yes"):
            pr_token = getpass.getpass(
                "GitHub token for the scaffold PR (hidden; leave empty to use $GITHUB_TOKEN): "
            ).strip()
            if not pr_token:
                pr_token = os.environ.get("GITHUB_TOKEN", "")
            if not pr_token:
                print("NOTE  no token provided; commit the scaffold files manually via a human PR")
            else:
                try:
                    pr = _create_scaffold_pr(root, repo, plan, pr_token)
                except Exception as exc:
                    print(f"NOTE  could not open scaffold PR automatically: {exc}")
                else:
                    if pr:
                        print(
                            f"ok    opened scaffold PR #{pr.get('number', '?')}: "
                            f"{pr.get('html_url', '')}"
                        )
                    else:
                        print("ok    scaffold files already match main; no PR needed")
    if not interactive:
        if os.environ.get("GITHUB_TOKEN"):
            return _bootstrap_verify(root, repo, plan.trusted_config, os.environ["GITHUB_TOKEN"], interactive)
        print(f"Then verify: flow doctor --strict --repo {repo}")
        return 0
    while True:
        answer = input(
            "Press Enter when the manual steps are done (or type 'skip' to verify later): "
        ).strip().lower()
        if answer in ("skip", "s", "q"):
            print(f"Then verify: flow doctor --strict --repo {repo}")
            return 0
        vtoken = getpass.getpass(
            "GitHub token for verification (hidden; leave empty to use $GITHUB_TOKEN): "
        ).strip()
        if not vtoken:
            vtoken = os.environ.get("GITHUB_TOKEN", "")
        if not vtoken:
            print(f"No verification token provided; run: flow doctor --strict --repo {repo}")
            return 0
        if _bootstrap_verify(root, repo, plan.trusted_config, vtoken, interactive) == 0:
            return 0
        answer = input("Fix the reported issues and re-check? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            print(f"Then verify: flow doctor --strict --repo {repo}")
            return 0


def _prompt_yes_no(prompt: str, default: bool = True) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    while True:
        raw = input(f"{prompt} {suffix}: ").strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("Please answer y or n.")


def _prompt_text(prompt: str, default: str = "") -> str:
    raw = input(f"{prompt} [{default}]: ").strip()
    return raw or default


def _prompt_process(port, default: str = "minimal") -> str:
    items = load_catalog(port)
    print("Process type:")
    for i, item in enumerate(items, 1):
        e = item["entry"]
        mark = " (default)" if e["slug"] == default else ""
        print(f"  {i}. {e['slug']:12} {e['title']} — {e['description']}{mark}")
    print(
        "  Hint: choose github-flow if PRs require green CI; "
        "git-flow if you use develop/release branches."
    )
    slugs = {item["entry"]["slug"] for item in items}
    while True:
        raw = input(f"Choose process [1-{len(items)}] (default {default}): ").strip()
        if not raw:
            return default
        if raw.isdigit() and 1 <= int(raw) <= len(items):
            return items[int(raw) - 1]["entry"]["slug"]
        if raw in slugs:
            return raw
        print("Invalid choice; enter a number or slug.")


def _print_preflight(title: str, rows: list[tuple[str, str, str]]) -> None:
    print(title)
    for name, status, detail in rows:
        mark = {"ok": "ok  ", "warn": "warn", "fail": "FAIL", "skip": "skip"}.get(status, status)
        print(f"  {mark}  {name:22} {detail}")


def _local_preflight(
    root: Path | None, repo: str | None, cfg_path: Path
) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    py = f"{sys.version_info.major}.{sys.version_info.minor}"
    rows.append(("python", "ok" if sys.version_info >= (3, 11) else "fail", py))
    rows.append(
        (
            "git repository",
            "ok" if root is not None else "fail",
            str(root) if root is not None else "not inside a git repository",
        )
    )
    valid_repo = bool(
        repo
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
        and not any(part in (".", "..") for part in repo.split("/"))
    )
    rows.append(
        (
            "repository",
            "ok" if valid_repo else "fail",
            repo if valid_repo else "origin does not point to github.com/owner/name; pass --repo owner/name",
        )
    )
    if root is not None:
        proc = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            rows.append(("worktree", "fail", proc.stderr.strip() or "git status failed"))
        elif proc.stdout.strip():
            rows.append(("worktree", "warn", "uncommitted changes present"))
        else:
            rows.append(("worktree", "ok", "clean"))
        writable = os.access(root, os.W_OK)
        for rel in (".agents", ".github"):
            p = root / rel
            if p.exists() and not os.access(p, os.W_OK):
                writable = False
        rows.append(
            (
                "write access",
                "ok" if writable else "fail",
                str(root) if writable else "repository or .agents/.github is not writable",
            )
        )
    else:
        rows.append(("worktree", "fail", "not inside a git repository"))
        rows.append(("write access", "fail", "not inside a git repository"))
    path_error = trusted_config_path_error(cfg_path, root) if root is not None else None
    if path_error:
        rows.append(("trusted config path", "fail", path_error))
    elif cfg_path.exists():
        try:
            load_trusted_config(cfg_path)
            rows.append(("trusted config path", "ok", f"existing config valid: {cfg_path}"))
        except ConfigError as exc:
            rows.append(("trusted config path", "fail", str(exc)))
    else:
        rows.append(("trusted config path", "ok", f"will create {cfg_path}"))
    if root is not None and repo and not os.environ.get("FLOW_TRUSTED_CONFIG"):
        from flow.adapters.infra.config import DEFAULT_TRUSTED_PATH

        if (
            not cfg_path.exists()
            and DEFAULT_TRUSTED_PATH.is_file()
            and DEFAULT_TRUSTED_PATH != cfg_path
        ):
            rows.append(
                (
                    "legacy config",
                    "warn",
                    f"global config exists at {DEFAULT_TRUSTED_PATH}; per-repo config will be used",
                )
            )
    existing = (
        [rel for rel in (".agents/flow.json", ".agents/flow/machine.json") if (root / rel).exists()]
        if root is not None
        else []
    )
    rows.append(
        (
            "existing setup",
            "warn" if existing else "ok",
            "found: " + ", ".join(existing) if existing else "no existing repo config",
        )
    )
    try:
        human_cred = load_credential("human")
    except AuthError as exc:
        human_cred = None
        rows.append(("human credential", "fail", str(exc)))
    else:
        rows.append(
            (
                "human credential",
                "ok" if human_cred else "warn",
                f"{human_cred.login or human_cred.kind} ({human_cred.kind})"
                if human_cred
                else "not configured (will prompt or use token_env)",
            )
        )
    try:
        agent_cred = load_credential("agent")
    except AuthError as exc:
        agent_cred = None
        rows.append(("agent credential", "fail", str(exc)))
    else:
        rows.append(
            (
                "agent credential",
                "ok" if agent_cred else "warn",
                f"{agent_cred.login or agent_cred.kind} ({agent_cred.kind})"
                if agent_cred
                else "not configured (agent commands fall back to token_env)",
            )
        )
    catalog_errors = check_catalog(catalog())
    rows.append(
        (
            "process catalog",
            "ok" if not catalog_errors else "fail",
            "valid" if not catalog_errors else "; ".join(catalog_errors),
        )
    )
    return rows


def _enforcement_preflight(
    repo: str,
    token: str,
    base_url: str | None,
    default_branch: str,
) -> tuple[list[tuple[str, str, str]], object | None, str | None, dict | None]:
    rows: list[tuple[str, str, str]] = []
    if not token:
        rows.append(("admin token", "fail", "not provided"))
        return rows, None, None, None
    rows.append(("admin token", "ok", "provided"))
    try:
        from flow.adapters.forge.github import GitHubForge

        forge = GitHubForge(
            token=token,
            repo=repo,
            base_url=base_url or "https://api.github.com",
        )
    except Exception as exc:
        rows.append(("admin token", "fail", str(exc)))
        return rows, None, None, None
    try:
        identity = forge.whoami()
        rows.append(("identity", "ok", f"authenticated as {identity}"))
    except Exception as exc:
        rows.append(("identity", "fail", str(exc)))
        return rows, forge, None, None
    try:
        perms = forge.get_token_permissions()
    except Exception as exc:
        perms = None
        rows.append(("token permissions", "warn", f"cannot read scopes: {exc}"))
    if perms is not None:
        missing = [s for s in ("repo", "workflow") if s not in perms]
        if missing:
            rows.append(
                (
                    "token permissions",
                    "fail",
                    f"classic token missing scopes: {', '.join(missing)}",
                )
            )
        else:
            rows.append(("token permissions", "ok", "classic scopes: repo, workflow"))
    else:
        if hasattr(forge, "is_fine_grained_token") and forge.is_fine_grained_token():
            rows.append(("token permissions", "ok", "fine-grained token (admin access checked below)"))
        else:
            rows.append(("token permissions", "warn", "scopes not introspectable; checking repo admin access"))
    try:
        settings = forge.get_repo_settings()
    except Exception as exc:
        rows.append(("repository access", "fail", str(exc)))
        return rows, forge, identity, None
    if not isinstance(settings, dict):
        rows.append(("repository access", "fail", "malformed repository metadata"))
        return rows, forge, identity, None
    rows.append(("repository access", "ok", repo))
    perms_obj = settings.get("permissions") if isinstance(settings.get("permissions"), dict) else {}
    if perms_obj.get("admin") is True:
        rows.append(("admin permission", "ok", "admin"))
    else:
        rows.append(("admin permission", "fail", "token does not have admin permission on the repository"))
    if settings.get("default_branch") == default_branch:
        rows.append(("default branch", "ok", default_branch))
    else:
        rows.append(
            (
                "default branch",
                "fail",
                f"repository default branch is {settings.get('default_branch')!r}; expected {default_branch!r}",
            )
        )
    try:
        wf_perms = forge.get_workflow_permissions()
    except Exception as exc:
        wf_perms = None
        rows.append(("actions", "fail", f"cannot read Actions permissions: {exc}"))
    if wf_perms is None:
        if not any(name == "actions" for name, _, _ in rows):
            rows.append(("actions", "fail", "Actions workflow permissions unreadable (Actions disabled or token lacks access)"))
    else:
        rows.append(("actions", "ok", "enabled"))
    try:
        ruleset = forge.get_ruleset(default_branch)
    except Exception as exc:
        ruleset = None
        rows.append(("existing ruleset", "warn", f"cannot read ruleset: {exc}"))
    if ruleset is None:
        if not any(name == "existing ruleset" for name, _, _ in rows):
            rows.append(("existing ruleset", "ok", "none active"))
    else:
        rows.append(
            (
                "existing ruleset",
                "warn",
                "active ruleset exists; bootstrap will update it and may require a scaffold PR first",
            )
        )
    try:
        existing_files = {
            path: forge.get_file_content(path, default_branch) is not None
            for path in (
                ".agents/flow.json",
                ".github/workflows/flow-guard-verify.yml",
                ".github/CODEOWNERS",
            )
        }
    except Exception as exc:
        rows.append(("existing scaffold", "warn", f"cannot read base files: {exc}"))
    else:
        missing = [path for path, present in existing_files.items() if not present]
        if missing:
            rows.append(("existing scaffold", "warn", "missing on base: " + ", ".join(missing)))
        else:
            rows.append(("existing scaffold", "ok", "repo config + verifier workflow + CODEOWNERS present on base"))
        if ruleset is not None and not existing_files.get(".agents/flow.json"):
            rows.append(
                (
                    "existing ruleset",
                    "fail",
                    "active ruleset exists but .agents/flow.json is missing on base; "
                    "commit repo config manually or temporarily relax the ruleset",
                )
            )
    return rows, forge, identity, settings


def _load_bootstrap_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_bootstrap_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ConfigError(f"bootstrap state {path} is a symlink; refusing to write")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _clear_bootstrap_state(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _device_base_url(api_base: str) -> str:
    base = (api_base or "https://api.github.com").rstrip("/")
    if base == "https://api.github.com":
        return "https://github.com"
    from urllib.parse import urlsplit

    parsed = urlsplit(base)
    host = parsed.hostname or ""
    if host.startswith("api."):
        return f"{parsed.scheme}://{host[4:]}"
    return base


def _auth_repo() -> str | None:
    root = repo_root()
    return _detect_repo(root) if root is not None else None


def _validate_human_credential(
    token: str, base_url: str, repo: str | None, *, require_admin: bool
) -> str:
    from flow.adapters.forge.github_auth import repo_permissions, whoami

    login = whoami(token, base_url)
    if repo and require_admin:
        perms = repo_permissions(token, repo, base_url)
        if perms.get("admin") is not True:
            raise AuthError(
                f"human login {login!r} lacks admin permission on {repo}"
            )
    return login


def _obtain_human_credential(
    args: argparse.Namespace,
    *,
    interactive: bool,
    token_env: str,
    base_url: str,
    repo: str | None,
    reuse_existing: bool,
    require_admin: bool,
) -> Credential:
    if reuse_existing:
        stored = load_credential("human")
        if stored is not None and stored.kind == "token" and stored.token:
            try:
                login = _validate_human_credential(
                    stored.token, base_url, repo, require_admin=require_admin
                )
            except AuthError:
                login = None
            if login and (
                not interactive
                or _prompt_yes_no(
                    f"Use existing human login {stored.login or login}?", True
                )
            ):
                return Credential(
                    role="human", kind="token", login=login, token=stored.token
                )
    client_id = args.client_id or os.environ.get("FLOW_OAUTH_CLIENT_ID", "")
    if client_id and interactive:
        from flow.adapters.forge.github_auth import device_flow_login

        token = device_flow_login(
            client_id,
            base_url=_device_base_url(base_url),
        )
    else:
        if interactive:
            token = getpass.getpass(
                f"GitHub human token (hidden; leave empty to use ${token_env}): "
            ).strip()
            if not token:
                token = os.environ.get(token_env, "")
        else:
            token = os.environ.get(token_env, "")
        if not token:
            raise AuthError(
                f"human token required: set {token_env} or configure "
                "FLOW_OAUTH_CLIENT_ID for device flow"
            )
    login = _validate_human_credential(
        token, base_url, repo, require_admin=require_admin
    )
    return Credential(role="human", kind="token", login=login, token=token)


def _validate_agent_credential(
    cred: Credential,
    *,
    human_login: str | None,
    base_url: str,
    repo: str | None,
) -> Credential:
    from flow.adapters.forge.github_auth import (
        repo_permissions,
        validate_app,
        whoami,
    )

    if cred.kind == "github_app":
        data = validate_app(
            cred.app_id or "",
            cred.private_key_path or "",
            base_url,
        )
        slug = data.get("slug") or data.get("name") or cred.app_id or "app"
        return Credential(
            role="agent",
            kind="github_app",
            login=f"app:{slug}",
            app_id=cred.app_id,
            private_key_path=cred.private_key_path,
        )
    if cred.kind == "token" and cred.token:
        login = whoami(cred.token, base_url)
        if human_login and login.casefold() == human_login.casefold():
            raise AuthError(
                "agent credential must be a different identity than the human login "
                f"({human_login!r}); use a bot account or GitHub App"
            )
        if repo:
            perms = repo_permissions(cred.token, repo, base_url)
            if perms.get("admin") is True:
                raise AuthError(
                    f"agent credential {login!r} has admin permission on {repo}; "
                    "use a least-privilege token or GitHub App"
                )
        return Credential(role="agent", kind="token", login=login, token=cred.token)
    raise AuthError("agent credential is incomplete")


def _configure_agent_credential(
    args: argparse.Namespace,
    *,
    interactive: bool,
    token_env: str,
    base_url: str,
    repo: str | None,
    human_login: str | None,
    reuse_existing: bool,
) -> Credential:
    if reuse_existing:
        stored = load_credential("agent")
        if stored is not None:
            try:
                validated = _validate_agent_credential(
                    stored, human_login=human_login, base_url=base_url, repo=repo
                )
            except AuthError:
                validated = None
            if validated is not None and (
                not interactive
                or _prompt_yes_no(
                    f"Use existing agent credential {validated.login or validated.kind}?",
                    True,
                )
            ):
                return validated
    app_id = args.app_id
    private_key = args.private_key
    token = ""
    if app_id or private_key:
        if not app_id or not private_key:
            raise AuthError("GitHub App setup requires both --app-id and --private-key")
        cred = Credential(
            role="agent",
            kind="github_app",
            app_id=str(app_id),
            private_key_path=private_key,
        )
    elif interactive:
        print("Agent credential:")
        print("  1. GitHub App (recommended; short-lived installation tokens)")
        print("  2. Bot token")
        choice = input("Choose [1-2] (default 1): ").strip() or "1"
        if choice in ("1", "app", "github-app"):
            app_id = _prompt_text("GitHub App id", "")
            private_key = _prompt_text("Private key path", "")
            if not app_id or not private_key:
                raise AuthError("GitHub App setup requires an app id and private key path")
            cred = Credential(
                role="agent",
                kind="github_app",
                app_id=str(app_id),
                private_key_path=private_key,
            )
        elif choice in ("2", "token", "bot"):
            token = getpass.getpass(
                f"Bot token (hidden; leave empty to use ${token_env}): "
            ).strip()
            if not token:
                token = os.environ.get(token_env, "")
            if not token:
                raise AuthError(f"bot token required: set {token_env}")
            cred = Credential(role="agent", kind="token", token=token)
        else:
            raise AuthError(f"unknown agent credential choice {choice!r}")
    else:
        token = os.environ.get(token_env, "")
        if not token:
            raise AuthError(
                f"agent credential required: pass --app-id/--private-key or set {token_env}"
            )
        cred = Credential(role="agent", kind="token", token=token)
    return _validate_agent_credential(
        cred, human_login=human_login, base_url=base_url, repo=repo
    )


def _print_auth_status() -> None:
    for role in ("human", "agent"):
        cred = load_credential(role)
        if cred is None:
            print(f"{role:6} not configured")
            continue
        login = cred.login or "?"
        if cred.kind == "github_app":
            print(f"{role:6} configured  kind=github_app login={login} app_id={cred.app_id}")
        else:
            print(f"{role:6} configured  kind=token login={login}")


def _cmd_auth(args: argparse.Namespace) -> int:
    try:
        command = getattr(args, "auth_command", None)
        if command == "status":
            _print_auth_status()
            return 0
        if command == "logout":
            role = args.role
            if role == "all":
                clear_credentials()
                print("ok    removed human and agent credentials")
            else:
                delete_credential(role)
                print(f"ok    removed {role} credential")
            return 0
        interactive = sys.stdin.isatty()
        base_url = args.base_url or "https://api.github.com"
        repo = _auth_repo()
        if command == "login":
            cred = _obtain_human_credential(
                args,
                interactive=interactive,
                token_env=args.token_env,
                base_url=base_url,
                repo=repo,
                reuse_existing=False,
                require_admin=bool(repo),
            )
            store = save_credential(cred)
            print(f"ok    human login: {cred.login} (stored in {store})")
            return 0
        if command == "agent":
            human = load_credential("human")
            cred = _configure_agent_credential(
                args,
                interactive=interactive,
                token_env=args.token_env,
                base_url=base_url,
                repo=repo,
                human_login=human.login if human else None,
                reuse_existing=False,
            )
            store = save_credential(cred)
            print(f"ok    agent credential: {cred.login or cred.kind} (stored in {store})")
            return 0
        if command == "setup":
            interactive = interactive and not args.yes
            human = _obtain_human_credential(
                args,
                interactive=interactive,
                token_env=args.human_token_env,
                base_url=base_url,
                repo=repo,
                reuse_existing=True,
                require_admin=bool(repo),
            )
            agent = _configure_agent_credential(
                args,
                interactive=interactive,
                token_env=args.agent_token_env,
                base_url=base_url,
                repo=repo,
                human_login=human.login,
                reuse_existing=True,
            )
            if (
                agent.kind == "token"
                and human.login
                and agent.login
                and human.login.casefold() == agent.login.casefold()
            ):
                raise AuthError("human and agent credentials must be different identities")
            human_store = save_credential(human)
            agent_store = save_credential(agent)
            print(f"ok    human login: {human.login} (stored in {human_store})")
            print(
                f"ok    agent credential: {agent.login or agent.kind} "
                f"(stored in {agent_store})"
            )
            print("ok    human and agent identities are distinct")
            print("Next: flow bootstrap")
            return 0
        print("usage: flow auth {setup,login,agent,status,logout}", file=sys.stderr)
        return 1
    except (AuthError, ConfigError, OSError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1


def _cmd_bootstrap(args: argparse.Namespace) -> int:
    root = repo_root()
    interactive = sys.stdin.isatty() and not args.yes
    if root is None:
        rows = _local_preflight(None, None, trusted_config_path(None))
        _print_preflight("Preflight", rows)
        print("FAIL  preflight failed; fix the items above and re-run", file=sys.stderr)
        return 1
    repo = _resolve_repo(root, args.repo)
    if interactive and not repo:
        repo = input("Repository (owner/name): ").strip()
    valid_repo = bool(
        repo
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
        and not any(part in (".", "..") for part in repo.split("/"))
    )
    if not valid_repo:
        rows = _local_preflight(root, repo, trusted_config_path(None))
        _print_preflight("Preflight", rows)
        print("FAIL  preflight failed; fix the items above and re-run", file=sys.stderr)
        return 1
    try:
        state_path = bootstrap_state_path(repo)
    except ConfigError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    state_error = trusted_config_path_error(state_path, root)
    if state_error:
        print(f"FAIL  {state_error}; refusing to write state", file=sys.stderr)
        return 1
    state = _load_bootstrap_state(state_path) if state_path.is_file() else {}
    if args.restart and state_path.exists():
        _clear_bootstrap_state(state_path)
        state = {}
    if state and not args.resume and not args.restart and not args.preflight and not args.dry_run:
        if args.yes:
            print(
                "FAIL  saved bootstrap progress exists; pass --resume or --restart",
                file=sys.stderr,
            )
            return 1
        completed = sorted(state.get("steps", {}).keys())
        print(
            f"Found saved bootstrap progress for {repo}: "
            f"phase={state.get('phase', '?')}, completed={', '.join(completed) or 'none'}"
        )
        if _prompt_yes_no("Resume from saved progress?", True):
            args.resume = True
        else:
            _clear_bootstrap_state(state_path)
            state = {}
    if args.resume and not state:
        print("NOTE  no saved bootstrap progress found; starting fresh")
    cfg_path = trusted_config_path(repo)
    rows = _local_preflight(root, repo, cfg_path)
    _print_preflight("Preflight", rows)
    if any(status == "fail" for _, status, _ in rows):
        print("FAIL  preflight failed; fix the items above and re-run", file=sys.stderr)
        return 1
    if args.preflight:
        try:
            token = resolve_token(
                "human",
                repo=repo,
                base_url=args.base_url,
                token_env=args.token_env or "GITHUB_TOKEN",
            )
        except AuthError:
            token = os.environ.get(args.token_env or "GITHUB_TOKEN", "")
        if args.setup is True:
            erows, _, _, _ = _enforcement_preflight(
                repo, token, args.base_url, args.default_branch
            )
            _print_preflight("Enforcement preflight", erows)
            if any(status == "fail" for _, status, _ in erows):
                return 1
        print("ok    preflight passed")
        return 0

    choices = state.get("choices", {}) if args.resume else {}
    selectors = state.get("selectors", {}) if args.resume else {}
    port = catalog()
    index = port.index()
    slugs = [e["slug"] for e in index.get("processes", [])]
    process = args.process or choices.get("process")
    if not process:
        process = _prompt_process(port) if interactive else "minimal"
    if process not in slugs:
        print(f"FAIL  unknown process type {process!r}; available: {', '.join(slugs)}", file=sys.stderr)
        return 1
    docs = args.docs or choices.get("docs")
    if not docs:
        if interactive:
            docs = "repo" if _prompt_yes_no("Store feature docs in docs/features/<key>.md?", True) else "none"
        else:
            docs = "repo"
    entry = next((e for e in index.get("processes", []) if e.get("slug") == process), {})
    defaults = entry.get("defaults", {}) or {}
    docs_path = args.docs_path or selectors.get("docs_path")
    issue_key = args.issue_key or selectors.get("issue_key")
    branch = args.branch_template or selectors.get("branch")
    commit_prefix = args.commit_prefix or selectors.get("commit_prefix")
    state_map = None
    if args.state_map is not None:
        try:
            state_map = json.loads(args.state_map)
        except json.JSONDecodeError as exc:
            print(f"FAIL  --state-map is not valid JSON: {exc}", file=sys.stderr)
            return 1
    elif selectors.get("state_map") is not None:
        state_map = dict(selectors["state_map"])
    advanced = args.advanced or (
        interactive
        and not args.yes
        and _prompt_yes_no("Customize issue-key / branch / commit templates?", False)
    )
    if advanced and interactive and not args.yes:
        default_docs_path = (
            docs_path if docs_path is not None else str(defaults.get("docs_path", "docs/features/{key}.md"))
        )
        if docs == "repo":
            docs_path = _prompt_text("Docs path", default_docs_path)
        elif docs_path is None:
            docs_path = default_docs_path
        default_issue = (
            issue_key
            if issue_key is not None
            else str(defaults.get("issue_key_pattern", DEFAULT_ISSUE_KEY_PATTERN))
        )
        issue_key = _prompt_text("Issue-key pattern", default_issue)
        default_branch_tpl = (
            branch if branch is not None else str(defaults.get("branch", "{type}/{key}"))
        )
        branch = _prompt_text("Branch template", default_branch_tpl)
        default_prefix = (
            commit_prefix
            if commit_prefix is not None
            else str(defaults.get("commit_prefix", "[{key}]"))
        )
        commit_prefix = _prompt_text("Commit prefix template", default_prefix)
        default_map = (
            state_map if state_map is not None else (defaults.get("state_map", {}) or {})
        )
        raw = input(f"State map JSON [{json.dumps(default_map)}]: ").strip()
        if raw:
            try:
                state_map = json.loads(raw)
            except json.JSONDecodeError as exc:
                print(f"FAIL  state map is not valid JSON: {exc}", file=sys.stderr)
                return 1
        else:
            state_map = default_map
    hooks = args.hooks
    if hooks is None:
        hooks = (
            _prompt_yes_no("Install advisory git hooks (pre-commit, pre-push)?", True)
            if interactive
            else False
        )
    skill = args.skill
    if skill is None:
        skill = (
            _prompt_yes_no("Install flow-guard agent skill (.agents/skills/flow-guard/SKILL.md)?", True)
            if interactive
            else False
        )
    enforcement = args.setup
    if enforcement is None:
        enforcement = (
            _prompt_yes_no("Configure the GitHub enforcement boundary now?", True)
            if interactive
            else False
        )
    if args.force_hooks and not hooks:
        print("FAIL  --force-hooks requires --hooks", file=sys.stderr)
        return 1
    if args.force_skill and not skill:
        print("FAIL  --force-skill requires --skill", file=sys.stderr)
        return 1
    if not interactive:
        if hooks and not args.approve_hooks:
            print("FAIL  hooks approval required: pass --approve-hooks explicitly", file=sys.stderr)
            return 1
        if skill and not args.approve_skill:
            print("FAIL  skill approval required: pass --approve-skill explicitly", file=sys.stderr)
            return 1
    token_env = args.token_env or (state.get("enforcement", {}) or {}).get("token_env") or "GITHUB_TOKEN"
    token = ""
    forge = None
    identity = None
    settings = None
    apply_requested = interactive or bool(args.approve_setup)
    if enforcement and not args.dry_run and apply_requested:
        stored_human = None
        try:
            stored_human = load_credential("human")
        except AuthError as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        if stored_human is not None:
            try:
                token = resolve_token(
                    "human",
                    repo=repo,
                    base_url=args.base_url,
                    token_env=token_env,
                )
            except AuthError as exc:
                print(f"FAIL  {exc}", file=sys.stderr)
                return 1
            print(f"Using stored human credential ({stored_human.login or stored_human.kind})")
        else:
            if interactive:
                print("Admin token needs classic scopes: repo, workflow (or fine-grained admin/write).")
                token = getpass.getpass(
                    f"GitHub admin token (hidden; leave empty to use ${token_env}): "
                ).strip()
                if not token:
                    token = os.environ.get(token_env, "")
            else:
                token = os.environ.get(token_env, "")
            if not token:
                print(f"FAIL  admin token required: set {token_env} or run interactively", file=sys.stderr)
                return 1
        erows, forge, identity, settings = _enforcement_preflight(
            repo, token, args.base_url, args.default_branch
        )
        _print_preflight("Enforcement preflight", erows)
        if any(status == "fail" for _, status, _ in erows):
            print("FAIL  enforcement preflight failed; fix the items above and re-run", file=sys.stderr)
            return 1
    state.update(
        {
            "version": 1,
            "repo": repo,
            "choices": {
                "process": process,
                "docs": docs,
                "hooks": bool(hooks),
                "skill": bool(skill),
                "enforcement": bool(enforcement),
            },
            "selectors": {
                "docs_path": docs_path,
                "issue_key": issue_key,
                "branch": branch,
                "commit_prefix": commit_prefix,
                "state_map": state_map,
            },
        }
    )
    state.setdefault("steps", {})
    if not args.dry_run:
        _save_bootstrap_state(state_path, state)
    if args.dry_run:
        try:
            dry = plan_init(
                root,
                process,
                index,
                port.machine(process),
                docs=docs,
                docs_path=docs_path,
                issue_key=issue_key,
                branch=branch,
                commit_prefix=commit_prefix,
                state_map=state_map,
                force=True,
                dry_run=True,
            )
        except (ValueError, FileExistsError) as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        print("DRY-RUN  no files written and no GitHub changes applied")
        print(f"  process: {process}")
        print(f"  docs: {docs}")
        print(f"  hooks: {'yes' if hooks else 'no'}")
        print(f"  skill: {'yes' if skill else 'no'}")
        print(f"  enforcement: {'yes' if enforcement else 'no'}")
        for path in dry.files:
            print(f"  would write {path}")
        if enforcement:
            print(f"  repo: {repo}")
            print(f"  trusted config: {cfg_path}")
        return 0

    machine_path = root / ".agents" / "flow" / "machine.json"
    config_path = root / ".agents" / "flow.json"
    local_done = (
        bool(state.get("steps", {}).get("local_config"))
        and machine_path.is_file()
        and config_path.is_file()
    )
    if not local_done:
        try:
            desired = plan_init(
                root,
                process,
                index,
                port.machine(process),
                docs=docs,
                docs_path=docs_path,
                issue_key=issue_key,
                branch=branch,
                commit_prefix=commit_prefix,
                state_map=state_map,
                force=True,
                dry_run=True,
            )
        except (ValueError, FileExistsError) as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        existing_paths = [p for p in desired.files if p.exists()]
        same = (
            all(
                p.is_file() and p.read_text(encoding="utf-8") == desired.files[p]
                for p in existing_paths
            )
            if existing_paths
            else True
        )
        overwrite = False
        if existing_paths and not same:
            if args.force:
                if interactive:
                    overwrite = _prompt_yes_no(
                        "Overwrite existing flow-guard config/machine files?", False
                    )
                else:
                    overwrite = bool(args.approve_force)
                    if not overwrite:
                        print(
                            "FAIL  force approval required: pass --approve-force explicitly",
                            file=sys.stderr,
                        )
                        return 1
            elif interactive:
                overwrite = _prompt_yes_no(
                    "Overwrite existing flow-guard config/machine files?", False
                )
            else:
                print(
                    "FAIL  existing flow-guard config/machine files differ; "
                    "pass --force --approve-force",
                    file=sys.stderr,
                )
                return 1
            if not overwrite:
                try:
                    existing_cfg = load_repo_config(root)
                except ConfigError as exc:
                    print(f"FAIL  {exc}", file=sys.stderr)
                    return 1
                process = existing_cfg.process
                docs = existing_cfg.docs
                docs_path = existing_cfg.docs_path
                issue_key = existing_cfg.issue_key
                branch = existing_cfg.branch
                commit_prefix = existing_cfg.commit_prefix
                state_map = dict(existing_cfg.state_map or {})
                state["choices"].update(
                    {
                        "process": process,
                        "docs": docs,
                        "hooks": bool(hooks),
                        "skill": bool(skill),
                        "enforcement": bool(enforcement),
                    }
                )
                state["selectors"] = {
                    "docs_path": docs_path,
                    "issue_key": issue_key,
                    "branch": branch,
                    "commit_prefix": commit_prefix,
                    "state_map": state_map,
                }
                print("NOTE  keeping existing flow-guard config files")
                try:
                    desired = plan_init(
                        root,
                        process,
                        index,
                        port.machine(process),
                        docs=docs,
                        docs_path=docs_path,
                        issue_key=issue_key,
                        branch=branch,
                        commit_prefix=commit_prefix,
                        state_map=state_map,
                        force=True,
                        dry_run=True,
                    )
                except (ValueError, FileExistsError) as exc:
                    print(f"FAIL  {exc}", file=sys.stderr)
                    return 1
                for path, content in desired.files.items():
                    if not path.exists():
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(content, encoding="utf-8")
                        print(f"wrote {path}")
        if not existing_paths or same or overwrite:
            try:
                result = plan_init(
                    root,
                    process,
                    index,
                    port.machine(process),
                    docs=docs,
                    docs_path=docs_path,
                    issue_key=issue_key,
                    branch=branch,
                    commit_prefix=commit_prefix,
                    state_map=state_map,
                    force=True,
                    dry_run=False,
                )
            except (ValueError, FileExistsError) as exc:
                print(f"FAIL  {exc}", file=sys.stderr)
                return 1
            for path in result.files:
                print(f"wrote {path}")
        state["steps"]["local_config"] = True
        state["phase"] = "local_config"
        _save_bootstrap_state(state_path, state)

    if hooks and not state["steps"].get("hooks"):
        if args.force_hooks and not interactive and not args.approve_force:
            print("FAIL  force-hooks approval required: pass --approve-force explicitly", file=sys.stderr)
            return 1
        hook_result = install_hooks(root, force=args.force_hooks)
        for err in hook_result.errors:
            print(f"FAIL  {err}", file=sys.stderr)
        if hook_result.errors:
            return 1
        for stage in hook_result.installed:
            print(f"ok    installed {stage} hook (advisory UX; bypass with --no-verify)")
        for note in hook_result.skipped:
            print(f"NOTE  {note}")
        state["steps"]["hooks"] = True
        state["phase"] = "hooks"
        _save_bootstrap_state(state_path, state)
    elif hooks:
        print("ok    hooks already installed (resume)")

    if skill and not state["steps"].get("skill"):
        try:
            skill_plan = plan_skill_install(root, args.skill_dir)
            force_skill = bool(args.force_skill)
            if skill_plan.exists and not skill_plan.same:
                if not force_skill:
                    if interactive and _prompt_yes_no(
                        f"Overwrite existing agent skill {skill_plan.path}?", False
                    ):
                        force_skill = True
                    else:
                        print(
                            f"FAIL  {skill_plan.path} already exists; pass --force-skill --approve-force",
                            file=sys.stderr,
                        )
                        return 1
                if force_skill and not interactive and not args.approve_force:
                    print(
                        "FAIL  force-skill approval required: pass --approve-force explicitly",
                        file=sys.stderr,
                    )
                    return 1
            installed = install_skill(root, args.skill_dir, force=force_skill)
            print(f"wrote {installed.path}")
        except SkillError as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        state["steps"]["skill"] = True
        state["phase"] = "skill"
        _save_bootstrap_state(state_path, state)
    elif skill:
        print("ok    agent skill already installed (resume)")

    if not enforcement:
        print("ok    local setup complete")
        print(
            f"Next: run flow bootstrap again to configure GitHub enforcement, "
            f"or flow setup --repo {repo} ..."
        )
        _clear_bootstrap_state(state_path)
        return 0

    enf_state = state.get("enforcement", {}) if args.resume else {}
    human_actor = args.human_actor or enf_state.get("human_actor")
    if not human_actor:
        if interactive:
            default_actor = identity or _git_user(root)
            human_actor = _prompt_text(
                "Human actor allowed to merge/close (use the human login, not a bot account)",
                default_actor,
            )
        elif apply_requested:
            print(
                "FAIL  human actor required: pass --human-actor <login>",
                file=sys.stderr,
            )
            return 1
        else:
            human_actor = _git_user(root)
    if not human_actor:
        print("FAIL  human actor required; pass --human-actor <login>", file=sys.stderr)
        return 1
    integration_id = enf_state.get("integration_id", args.integration_id)
    if interactive and "integration_id" not in enf_state and args.integration_id == 15368:
        raw = _prompt_text("Verifier integration id (15368 = GitHub Actions)", "15368")
        try:
            integration_id = int(raw)
        except ValueError:
            print("FAIL  integration id must be a positive integer", file=sys.stderr)
            return 1
    required_checks = enf_state.get("required_checks", args.required_check)
    if interactive and "required_checks" not in enf_state and required_checks is None:
        raw = _prompt_text("Required checks, comma-separated", "flow-guard/verify")
        required_checks = [c.strip() for c in raw.split(",") if c.strip()]
    approvals = enf_state.get("approvals", args.approvals)
    if interactive and "approvals" not in enf_state and args.approvals == 1:
        raw = _prompt_text("Required approvals", "1")
        try:
            approvals = int(raw)
        except ValueError:
            print("FAIL  approvals must be a positive integer", file=sys.stderr)
            return 1
    default_branch = enf_state.get("default_branch", args.default_branch)
    state_map_for_setup = state_map
    if state_map_for_setup is None:
        try:
            state_map_for_setup = dict(load_repo_config(root).state_map or {})
        except ConfigError:
            state_map_for_setup = {}
    extra_branches = ["develop"] if process == "git-flow" else []
    try:
        plan = plan_setup(
            repo,
            human_actor,
            token_env,
            integration_id,
            default_branch=default_branch,
            required_checks=required_checks,
            base_url=args.base_url,
            required_approvals=approvals,
            state_map=state_map_for_setup,
            extra_branches=extra_branches,
        )
    except ValueError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    state["enforcement"] = {
        "human_actor": human_actor,
        "token_env": token_env,
        "integration_id": integration_id,
        "required_checks": list(plan.trusted_config.get("required_checks", [])),
        "approvals": approvals,
        "default_branch": default_branch,
    }
    _save_bootstrap_state(state_path, state)
    print(f"\nEnforcement boundary plan for {repo}:")
    print(f"  branch ruleset: {plan.branch_ruleset['name']}")
    print(f"  tag ruleset:    {plan.tag_ruleset['name']}")
    print(
        "  required checks: "
        + ", ".join(plan.trusted_config["required_checks"])
        + f" (integration_id={plan.trusted_config['integration_id']})"
    )
    print(f"  trusted config: {cfg_path}")
    print(f"  scaffold files: {', '.join(plan.scaffold_files)}")
    already_approved = (
        args.resume
        and bool(state.get("enforcement"))
        and state.get("phase") in (
            "waiting_for_scaffold_merge",
            "scaffold_merged",
            "scaffold_committed",
            "trusted_config",
            "rulesets",
        )
    )
    if already_approved:
        approved = True
    elif interactive:
        approved = _prompt_yes_no(f"Apply these changes to {repo}?", False)
    else:
        approved = bool(args.approve_setup)
        if not approved:
            print("NOTE  setup not applied (approval declined); showing manual steps")
            for note in plan.notes:
                print(f"  - {note}")
            return 0
    if not approved:
        print("NOTE  enforcement setup skipped")
        print(f"Next: run flow bootstrap --resume to configure enforcement later")
        return 0
    path_error = trusted_config_path_error(cfg_path, root)
    if path_error:
        print(f"FAIL  {path_error}; refusing to write", file=sys.stderr)
        return 1
    cfg_data = dict(plan.trusted_config)
    if cfg_path.exists():
        try:
            existing_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing_data = None
        if existing_data != cfg_data:
            if interactive:
                if not _prompt_yes_no(f"Overwrite existing trusted config {cfg_path}?", False):
                    print("NOTE  trusted config not overwritten; enforcement setup skipped")
                    return 0
            elif not args.force or not args.approve_force:
                print(
                    f"FAIL  {cfg_path} exists with different content; pass --force --approve-force",
                    file=sys.stderr,
                )
                return 1
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    print(f"ok    wrote trusted config {cfg_path}")
    state["steps"]["trusted_config"] = True
    if state.get("phase") != "waiting_for_scaffold_merge":
        state["phase"] = "trusted_config"
    _save_bootstrap_state(state_path, state)

    direct_human = bool(identity and identity in tuple(plan.trusted_config.get("human_actors", [])))
    existing_ruleset = None
    try:
        existing_ruleset = forge.get_ruleset(default_branch)
    except Exception:
        existing_ruleset = None
    if state.get("phase") == "waiting_for_scaffold_merge" and state.get("scaffold_pr"):
        pr_number = state["scaffold_pr"]
        try:
            pr = forge.get_pr(pr_number)
        except Exception as exc:
            print(f"FAIL  cannot read scaffold PR #{pr_number}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(pr, dict):
            print(f"FAIL  scaffold PR #{pr_number} metadata is malformed", file=sys.stderr)
            return 1
        if pr.get("merged") or pr.get("merged_at"):
            print(f"ok    scaffold PR #{pr_number} merged")
            state["steps"]["scaffold"] = True
            state["phase"] = "scaffold_merged"
            _save_bootstrap_state(state_path, state)
        elif pr.get("state") == "open":
            print(
                f"NOTE  scaffold PR #{pr_number} is still open; merge it as a human and re-run: "
                "flow bootstrap --resume"
            )
            return 0
        else:
            print(
                f"FAIL  scaffold PR #{pr_number} was closed without merge; "
                "re-run with --restart or open a new PR",
                file=sys.stderr,
            )
            return 1
    for note in _write_bootstrap_local_files(root, plan, cfg_path, write_config=False):
        print(f"NOTE  {note}")
    if not state["steps"].get("scaffold"):
        files = _scaffold_files_to_commit(forge, root, plan)
        if files:
            can_direct = direct_human and existing_ruleset is None
            if can_direct:
                try:
                    forge.commit_files_to_branch(
                        base=default_branch,
                        files=files,
                        message="chore: add flow-guard enforcement scaffold",
                    )
                except Exception as exc:
                    print(f"FAIL  could not commit scaffold files directly: {exc}", file=sys.stderr)
                    return 1
                print("ok    committed repo config + scaffold files to main before ruleset activation")
                state["steps"]["scaffold"] = True
                state["phase"] = "scaffold_committed"
                _save_bootstrap_state(state_path, state)
            else:
                try:
                    pr = _create_scaffold_pr(root, repo, plan, token)
                except Exception as exc:
                    print(f"FAIL  could not open scaffold PR: {exc}", file=sys.stderr)
                    return 1
                if pr:
                    pr_number = pr.get("number")
                    print(f"ok    opened scaffold PR #{pr_number}: {pr.get('html_url', '')}")
                    state["phase"] = "waiting_for_scaffold_merge"
                    state["scaffold_pr"] = pr_number
                    _save_bootstrap_state(state_path, state)
                    print(
                        "Next: have a human merge the scaffold PR, then run: "
                        "flow bootstrap --resume"
                    )
                    return 0
                print("ok    scaffold files already match base; no PR needed")
                state["steps"]["scaffold"] = True
                _save_bootstrap_state(state_path, state)
        else:
            print("ok    repo config + scaffold files already match base; no commit/PR needed")
            state["steps"]["scaffold"] = True
            _save_bootstrap_state(state_path, state)
    if not state["steps"].get("rulesets"):
        try:
            result = apply_setup(forge, plan, repo_root=root, force_scaffold=bool(args.force))
        except Exception as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        for name in result.created:
            print(f"ok    created ruleset {name}")
        for name in result.updated:
            print(f"ok    updated ruleset {name}")
        if result.settings_updated:
            print("ok    updated repository merge settings")
        if result.workflow_permissions_updated:
            print("ok    set Actions default workflow permissions to read-only")
        if result.actions_policy_updated:
            print("ok    allowed pull_request_target for the verifier workflow")
        if result.labels_created:
            print(f"ok    created labels: {', '.join(result.labels_created)}")
        for rel in result.scaffold_written:
            print(f"ok    wrote scaffold file {rel}")
        state["steps"]["rulesets"] = True
        state["phase"] = "rulesets"
        _save_bootstrap_state(state_path, state)
    else:
        print("ok    rulesets/settings/labels already applied (resume)")

    if args.attest_read_only:
        cfg_data["token_attestation"] = "read-only"
        cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        print("ok    wrote token_attestation='read-only'")
    print("\nManual steps (by design):")
    for note in plan.notes:
        print(f"  - {note}")
    print(f"Next: flow doctor --repo {repo}")
    _clear_bootstrap_state(state_path)
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    interactive = sys.stdin.isatty() and not args.yes
    port = catalog()
    index = port.index()
    slugs = [e["slug"] for e in index.get("processes", [])]
    process = args.process
    if not process:
        if args.yes or not sys.stdin.isatty():
            process = "minimal"
        else:
            print("Available process types:")
            for item in load_catalog(port):
                e = item["entry"]
                print(f"  {e['slug']:16} {e['title']:24} {e['description']}")
            process = input("Process type [minimal]: ").strip() or "minimal"
    if process not in slugs:
        print(f"FAIL  unknown process type {process!r}; available: {', '.join(slugs)}", file=sys.stderr)
        return 1
    docs = args.docs
    if docs is None:
        if interactive:
            docs = input("Docs backend (repo/none) [repo]: ").strip() or "repo"
        else:
            docs = "repo"
    if docs not in ("repo", "none"):
        print(f"FAIL  docs backend must be 'repo' or 'none', got {docs!r}", file=sys.stderr)
        return 1
    if args.force_hooks and not args.hooks:
        print("FAIL  --force-hooks requires --hooks", file=sys.stderr)
        return 1
    if args.force_skill and not args.skill:
        print("FAIL  --force-skill requires --skill", file=sys.stderr)
        return 1

    entry = next(
        (e for e in index.get("processes", []) if e.get("slug") == process), {}
    )
    defaults = entry.get("defaults", {}) or {}
    docs_path = args.docs_path
    issue_key = args.issue_key
    branch = args.branch_template
    commit_prefix = args.commit_prefix
    state_map = None
    if args.state_map is not None:
        try:
            state_map = json.loads(args.state_map)
        except json.JSONDecodeError as exc:
            print(f"FAIL  --state-map is not valid JSON: {exc}", file=sys.stderr)
            return 1
    if args.advanced and interactive:
        default_docs_path = (
            docs_path
            if docs_path is not None
            else str(defaults.get("docs_path", "docs/features/{key}.md"))
        )
        if docs == "repo":
            docs_path = (
                input(f"Docs path [{default_docs_path}]: ").strip() or default_docs_path
            )
        else:
            docs_path = docs_path if docs_path is not None else default_docs_path
        default_issue = (
            issue_key
            if issue_key is not None
            else str(defaults.get("issue_key_pattern", DEFAULT_ISSUE_KEY_PATTERN))
        )
        issue_key = input(f"Issue-key pattern [{default_issue}]: ").strip() or default_issue
        default_branch = (
            branch
            if branch is not None
            else str(defaults.get("branch", "{type}/{key}"))
        )
        branch = input(f"Branch template [{default_branch}]: ").strip() or default_branch
        default_prefix = (
            commit_prefix
            if commit_prefix is not None
            else str(defaults.get("commit_prefix", "[{key}]"))
        )
        commit_prefix = (
            input(f"Commit prefix template [{default_prefix}]: ").strip() or default_prefix
        )
        default_map = (
            state_map
            if state_map is not None
            else (defaults.get("state_map", {}) or {})
        )
        default_map_text = json.dumps(default_map)
        answer = input(f"State map JSON [{default_map_text}]: ").strip()
        if answer:
            try:
                state_map = json.loads(answer)
            except json.JSONDecodeError as exc:
                print(f"FAIL  state map is not valid JSON: {exc}", file=sys.stderr)
                return 1
        else:
            state_map = default_map

    machine_path = root / ".agents" / "flow" / "machine.json"
    config_path = root / ".agents" / "flow.json"
    skill_plan = None
    if args.skill:
        try:
            skill_plan = plan_skill_install(root, args.skill_dir)
        except SkillError as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
    targets_exist = machine_path.exists() or config_path.exists()
    if skill_plan is not None and skill_plan.exists and not skill_plan.same:
        targets_exist = True
    want_hooks = args.hooks or (interactive and not args.dry_run)
    hooks_approved = False
    skill_approved = False
    skill_force_approved = False
    force_approved = False

    if not args.dry_run:
        # Validate every approval BEFORE writing anything (no partial state).
        if args.force and targets_exist:
            decision = _approve(
                interactive, args.approve_force,
                "Overwrite existing flow config/machine/skill files?",
                "force approval required: pass --approve-force explicitly "
                "(--yes does not approve --force)",
            )
            if decision is None:
                return 1
            if not decision:
                print("NOTE  init cancelled (force declined)")
                return 0
            force_approved = True
        if args.skill:
            decision = _approve(
                interactive, args.approve_skill,
                "Install the flow-guard agent skill (.agents/skills/flow-guard/SKILL.md)?",
                "skill approval required: pass --approve-skill explicitly "
                "(--yes does not approve skill installation)",
            )
            if decision is None:
                return 1
            skill_approved = bool(decision)
            if not skill_approved:
                print("NOTE  agent skill not installed (approval declined)")
        if want_hooks:
            decision = _approve(
                interactive, args.approve_hooks,
                "Install advisory git hooks (pre-commit, pre-push)?",
                "hooks approval required: pass --approve-hooks explicitly "
                "(--yes does not approve hooks)",
            )
            if decision is None:
                return 1
            hooks_approved = bool(decision)
            if not hooks_approved and args.hooks:
                print("NOTE  hooks not installed (approval declined)")
        if hooks_approved and args.force_hooks:
            decision = _approve(
                interactive, args.approve_force,
                "Overwrite foreign git hooks (backup kept)?",
                "force-hooks approval required: pass --approve-force explicitly",
            )
            if decision is None:
                return 1
            if not decision:
                print("NOTE  hooks not installed (force declined)")
                hooks_approved = False
            else:
                force_approved = True
        if skill_plan is not None and skill_approved:
            if skill_plan.exists and not skill_plan.same:
                if not args.force_skill:
                    print(
                        f"FAIL  {skill_plan.path} already exists; pass --force-skill "
                        "--approve-force to overwrite",
                        file=sys.stderr,
                    )
                    return 1
                decision = _approve(
                    interactive, args.approve_force,
                    f"Overwrite existing agent skill {skill_plan.path}?",
                    "force-skill approval required: pass --approve-force explicitly",
                )
                if decision is None:
                    return 1
                if not decision:
                    print("NOTE  agent skill not overwritten (force declined)")
                    skill_approved = False
                else:
                    skill_force_approved = True

    try:
        result = plan_init(
            root,
            process,
            index,
            port.machine(process),
            docs=docs,
            docs_path=docs_path,
            issue_key=issue_key,
            branch=branch,
            commit_prefix=commit_prefix,
            state_map=state_map,
            force=args.force and force_approved,
            dry_run=args.dry_run,
        )
    except (ValueError, FileExistsError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    for path in result.files:
        print(f"{'would write' if result.dry_run else 'wrote'} {path}")
    if args.dry_run:
        if skill_plan is not None:
            print(f"would write {skill_plan.path}")
            print("would ask approval to install the flow-guard agent skill")
        if want_hooks:
            print("would ask approval to install advisory git hooks (pre-commit, pre-push)")
        return 0
    if skill_approved and skill_plan is not None:
        try:
            installed = install_skill(
                root,
                args.skill_dir,
                force=args.force_skill and skill_force_approved,
            )
        except SkillError as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
        print(f"wrote {installed.path}")
    if hooks_approved:
        hook_result = install_hooks(root, force=args.force_hooks)
        for err in hook_result.errors:
            print(f"FAIL  {err}", file=sys.stderr)
        for stage in hook_result.installed:
            print(f"ok    installed {stage} hook (advisory UX; bypass with --no-verify)")
        for note in hook_result.skipped:
            print(f"NOTE  {note}")
        if hook_result.errors:
            return 1
    token_env = "GITHUB_TOKEN"
    try:
        token_env = load_trusted_config(repo=_detect_repo(root)).token_env or "GITHUB_TOKEN"
    except Exception:
        pass
    if not os.environ.get(token_env):
        print(
            f"NOTE  {token_env} is not set; export it before flow pr/guard/doctor"
        )
        print(
            "      keep tokens in a secret manager or a gitignored .env; never commit them"
        )
    if args.setup:
        return _bootstrap_enforcement(root, process, index, args)
    return 0


def _issue_hosts_from_base_url(base_url: str | None) -> tuple[str, ...]:
    from urllib.parse import urlparse

    host = (urlparse(base_url or "https://api.github.com").hostname or "github.com").casefold()
    if host == "api.github.com":
        return ("github.com", "www.github.com")
    if host.startswith("api."):
        web = host[4:]
        return (web, f"www.{web}", host)
    return (host, f"www.{host}")


def _cmd_guard(args: argparse.Namespace) -> int:
    try:
        root = repo_root()
        repo = _resolve_repo(root, args.repo)
        if not repo:
            raise ConfigError("--repo owner/name is required to resolve the authenticated actor")
        trusted = load_trusted_config(repo=repo)
        forge = build_forge(trusted, repo)
        actor = derive_actor(forge.whoami, trusted.human_actors)
        repo_cfg = load_repo_config(root) if root is not None else RepoConfig()
        if root is not None and (
            (root / ".agents" / "flow.json").exists()
            or (root / ".agents" / "flow.json").is_symlink()
        ):
            from flow.application.services.traceability_service import validate_repo_config

            config_errors = validate_repo_config(repo_cfg)
            if args.process is not None and repo_cfg.process != args.process:
                config_errors.append(
                    f"repo config selects process {repo_cfg.process!r} but guard uses {args.process!r}"
                )
            if config_errors:
                raise ConfigError("; ".join(config_errors))
        sm = active_machine(args.process)
    except (ConfigError, ForgeUnavailable, FlowError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    issue_key = args.issue.strip().lstrip("#").strip()
    issue_hosts = _issue_hosts_from_base_url(trusted.base_url)
    branch_name = args.branch
    if not branch_name and args.pr is None and root is not None:
        try:
            branch_name = GitRepo(root).current_branch()
        except GitError:
            branch_name = ""
    branch_base = args.branch_base
    if branch_base is None and root is not None and args.pr is None:
        try:
            branch_base = GitRepo(root).branch_base()
        except GitError:
            branch_base = None
    pr_base = args.pr_base
    pr_author = args.pr_author
    pr_issue_keys = [k.lstrip("#") for k in args.pr_issue]
    closing_texts = list(args.closing_text)
    commit_subjects = list(args.commit)
    reviews: list[dict] = []
    ci_status = args.ci
    changed_paths = list(args.changed_path) if args.changed_path is not None else None
    if args.pr is not None:
        try:
            pr = forge.get_pr(args.pr)
            if not isinstance(pr, dict):
                print(f"FAIL  PR #{args.pr} metadata is malformed (fail closed)", file=sys.stderr)
                return 1
            head_obj = pr.get("head")
            base_obj = pr.get("base")
            user_obj = pr.get("user")
            if not isinstance(head_obj, dict) or not isinstance(base_obj, dict):
                print(f"FAIL  PR #{args.pr} head/base metadata is malformed (fail closed)", file=sys.stderr)
                return 1
            if user_obj is not None and not isinstance(user_obj, dict):
                print(f"FAIL  PR #{args.pr} author metadata is malformed (fail closed)", file=sys.stderr)
                return 1
            pr_head = str(head_obj.get("ref") or "")
            if args.branch and args.branch != pr_head:
                print(
                    f"FAIL  --branch {args.branch!r} conflicts with PR head {pr_head!r}",
                    file=sys.stderr,
                )
                return 1
            branch_name = pr_head
            pr_base = str(base_obj.get("ref") or "")
            branch_base = pr_base
            pr_author = str(((user_obj or {}).get("login")) or "")
            commits = forge.list_pr_commits(args.pr)
            if not isinstance(commits, list) or any(
                not isinstance(c, dict) for c in commits
            ):
                print(f"FAIL  PR #{args.pr} commit list is malformed (fail closed)", file=sys.stderr)
                return 1
            expected_commits = pr.get("commits")
            if (
                isinstance(expected_commits, bool)
                or not isinstance(expected_commits, int)
                or expected_commits < 0
            ):
                print(f"FAIL  PR #{args.pr} commits count is missing or invalid (fail closed)", file=sys.stderr)
                return 1
            if len(commits) != expected_commits:
                label = "is truncated" if len(commits) < expected_commits else "does not match commits count"
                print(
                    f"FAIL  PR commit list {label} ({len(commits)} of {expected_commits}); fail closed",
                    file=sys.stderr,
                )
                return 1
            messages = []
            for c in commits:
                commit_obj = c.get("commit")
                if commit_obj is not None and not isinstance(commit_obj, dict):
                    print(f"FAIL  PR #{args.pr} commit metadata is malformed (fail closed)", file=sys.stderr)
                    return 1
                messages.append(
                    str(((commit_obj or {}).get("message")) or c.get("message") or "")
                )
            pr_subjects = [m.splitlines()[0] if m.splitlines() else "" for m in messages]
            if args.commit and list(args.commit) != pr_subjects:
                print(
                    "FAIL  --commit conflicts with PR commit subjects",
                    file=sys.stderr,
                )
                return 1
            commit_subjects = pr_subjects
            pr_texts = [str(pr.get("title") or ""), str(pr.get("body") or "")]
            closing_texts = [*pr_texts, *messages]
            if args.changed_path is not None:
                print(
                    "FAIL  --changed-path cannot be combined with --pr",
                    file=sys.stderr,
                )
                return 1
            if args.pr_base and args.pr_base != pr_base:
                print(
                    f"FAIL  --pr-base {args.pr_base!r} conflicts with PR base {pr_base!r}",
                    file=sys.stderr,
                )
                return 1
            if args.branch_base and args.branch_base != pr_base:
                print(
                    f"FAIL  --branch-base {args.branch_base!r} conflicts with PR base {pr_base!r}",
                    file=sys.stderr,
                )
                return 1
            if args.pr_author and args.pr_author.casefold() != pr_author.casefold():
                print(
                    f"FAIL  --pr-author {args.pr_author!r} conflicts with PR author {pr_author!r}",
                    file=sys.stderr,
                )
                return 1
            derived = {k.lstrip("#") for k in args.pr_issue}
            derived |= extract_issue_refs(pr_texts, repo_cfg, allowed_hosts=issue_hosts)
            derived |= extract_issue_refs(
                messages, repo_cfg, include_brackets=True, allowed_hosts=issue_hosts
            )
            pr_issue_keys = sorted(derived)
            reviews = forge.list_reviews(args.pr)
            if not isinstance(reviews, list) or any(
                not isinstance(r, dict) for r in reviews
            ):
                print(f"FAIL  PR #{args.pr} review list is malformed (fail closed)", file=sys.stderr)
                return 1
            if not trusted.required_checks or not trusted.integration_id:
                ci_status = "unconfigured"
            else:
                ci_status = forge.get_pr_ci_status(
                    args.pr, trusted.required_checks, trusted.integration_id
                )
            if args.ci is not None and args.ci != ci_status:
                print(
                    f"FAIL  --ci {args.ci!r} conflicts with PR CI status {ci_status!r}",
                    file=sys.stderr,
                )
                return 1
            if args.closing_text:
                closing_texts = [*closing_texts, *args.closing_text]
            if hasattr(forge, "list_pr_files"):
                files = forge.list_pr_files(args.pr)
                if not isinstance(files, list) or any(
                    not isinstance(item, dict) for item in files
                ):
                    print(f"FAIL  PR #{args.pr} file list is malformed (fail closed)", file=sys.stderr)
                    return 1
                expected_files = pr.get("changed_files")
                if (
                    isinstance(expected_files, bool)
                    or not isinstance(expected_files, int)
                    or expected_files < 0
                ):
                    print(f"FAIL  PR #{args.pr} changed_files count is missing or invalid (fail closed)", file=sys.stderr)
                    return 1
                if len(files) != expected_files:
                    label = "is truncated" if len(files) < expected_files else "does not match changed_files count"
                    print(
                        f"FAIL  PR file list {label} ({len(files)} of {expected_files}); fail closed",
                        file=sys.stderr,
                    )
                    return 1
                paths: list[str] = []
                for item in files:
                    for key in ("filename", "path", "previous_filename"):
                        value = str(item.get(key) or "")
                        if value and value not in paths:
                            paths.append(value)
                changed_paths = paths
        except (GitHubError, AttributeError, TypeError, ValueError) as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
    if branch_name:
        from flow.application.services.traceability_service import branch_key as _branch_key

        branch_issue = _branch_key(branch_name, repo_cfg) or ""
        if issue_key and branch_issue:
            def _norm(value: str) -> str:
                text = value.strip().lstrip("#").casefold()
                return str(int(text)) if text.isdigit() else text

            if _norm(issue_key) != _norm(branch_issue):
                print(
                    f"FAIL  --issue {issue_key!r} conflicts with branch key {branch_issue!r}",
                    file=sys.stderr,
                )
                return 1
        if not issue_key:
            issue_key = branch_issue
    if issue_key:
        try:
            from flow.domain.model.issue_key import IssueKey

            issue_key = IssueKey.parse(issue_key, repo_cfg.issue_key).value
        except Exception:
            pass
    issue_open = None
    issue_error = None
    if issue_key:
        try:
            issue = forge.get_issue(issue_key)
            issue_open = str(issue.get("state", "")).lower() == "open"
        except Exception as exc:
            issue_open = False
            issue_error = f"cannot read issue {issue_key}: {exc}"
    extra: dict = {}
    if args.delivery is not None:
        extra["delivery"] = args.delivery
    if changed_paths is not None:
        extra["changed_paths"] = changed_paths
    if args.action in ("merge", "release"):
        try:
            ruleset = forge.get_ruleset(trusted.default_branch)
            derived_tag = bool(
                ((ruleset or {}).get("tag_rules") or {}).get("block_non_human")
            )
        except Exception:
            derived_tag = False
        if args.tag_protected and not derived_tag:
            print(
                "FAIL  --tag-protected conflicts with forge tag ruleset (not protected)",
                file=sys.stderr,
            )
            return 1
        extra["tag_protected"] = derived_tag
    elif args.tag_protected:
        extra["tag_protected"] = True
    if args.dor_complete:
        extra["dor_complete"] = True
    ctx = GuardContext(
        actor=actor,
        issue_key=issue_key,
        issue_open=issue_open,
        issue_error=issue_error,
        branch_name=branch_name,
        branch_template=repo_cfg.branch,
        issue_key_pattern=repo_cfg.issue_key,
        commit_prefix=repo_cfg.commit_prefix,
        branch_base=branch_base,
        commit_subjects=commit_subjects,
        pr_base=pr_base,
        pr_issue_keys=pr_issue_keys,
        pr_author=pr_author,
        reviews=reviews,
        ci_status=ci_status,
        docs_missing=list(args.docs_missing) if args.docs_missing is not None else None,
        merge_actor=actor,
        force_push=args.force_push,
        closing_texts=closing_texts,
        required_checks=trusted.required_checks,
        issue_hosts=issue_hosts,
        human_actors=trusted.human_actors,
        extra=extra,
    )
    try:
        t = evaluate_transition(
            sm, args.action, args.state, actor, ctx, transition_id=args.transition_id
        )
    except FlowError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(f"ok    {t.action}: {t.from_state} -> {t.to_state} (actor={actor})")
    return 0


TOKEN_PERMISSION_SETS = {
    "workflow": {
        "summary": "built-in GITHUB_TOKEN in the verifier workflow",
        "fine": [
            "contents: read",
            "pull-requests: read",
            "checks: write",
        ],
        "classic": ["not needed (use the workflow's built-in GITHUB_TOKEN)"],
    },
    "agent": {
        "summary": "flow pr / flow guard as an agent",
        "fine": [
            "Contents: read",
            "Pull requests: read/write",
            "Issues: read",
            "Checks: read",
            "Metadata: read",
        ],
        "classic": ["repo (write-level; prefer a fine-grained token)"],
    },
    "doctor": {
        "summary": "flow doctor --strict read-only verification",
        "fine": [
            "Administration: read",
            "Contents: read",
            "Pull requests: read",
            "Issues: read",
            "Actions: read",
            "Checks: read",
            "Metadata: read",
        ],
        "classic": [
            "not supported for a fully green doctor: GitHub needs repo scope to read "
            "Actions settings, which doctor rejects; use a fine-grained PAT"
        ],
        "note": "fine-grained write scopes are not introspectable; after manual "
        "verification set token_attestation='read-only' in trusted config",
    },
    "setup": {
        "summary": "flow setup / flow init --setup admin bootstrap",
        "fine": [
            "Administration: read/write",
            "Contents: read/write",
            "Pull requests: read/write",
            "Issues: read/write",
            "Actions: read/write",
            "Workflows: read/write",
            "Metadata: read",
        ],
        "classic": ["repo", "workflow"],
    },
}


def _cmd_permissions(args: argparse.Namespace) -> int:
    scopes = (
        ["workflow", "agent", "doctor", "setup"]
        if args.scope == "all"
        else [args.scope]
    )
    for scope in scopes:
        data = TOKEN_PERMISSION_SETS[scope]
        print(f"[{scope}] {data['summary']}")
        print("  fine-grained PAT:")
        for perm in data["fine"]:
            print(f"    - {perm}")
        print("  classic PAT:")
        for scope_name in data["classic"]:
            print(f"    - {scope_name}")
        if data.get("note"):
            print(f"  note: {data['note']}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = repo_root()
    repo = _resolve_repo(root, args.repo)
    if not repo:
        print("FAIL  config.repo: --repo owner/name is required", file=sys.stderr)
        return 1
    try:
        trusted = load_trusted_config(repo=repo)
    except ConfigError as exc:
        print(f"FAIL  config.file: {exc}", file=sys.stderr)
        return 1
    role = "env" if args.token_check else "human"
    try:
        forge = build_forge(trusted, repo, role=role)
    except ForgeUnavailable as exc:
        print(f"FAIL  config.token: {exc}", file=sys.stderr)
        return 1
    report = _doctor_report(
        root,
        trusted,
        forge,
        strict=args.strict,
        check_token_permissions=args.token_check,
    )
    _print_doctor_report(report)
    return 0 if report.ok else 1


def _cmd_check_workflow() -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    try:
        sm = active_machine()
        cfg_path = repo_config_path(root)
        cfg = load_repo_config(root)
    except (ConfigError, FlowError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    result = check_workflow(sm, cfg)
    if not cfg_path.is_file():
        result.errors.append(f"{cfg_path} is missing; run flow init")
    local = root / ".agents" / "flow" / "machine.json"
    if local.is_file():
        try:
            local_data = json.loads(local.read_text(encoding="utf-8"))
            from flow.domain.model.machine import Machine

            if Machine.from_dict(local_data) != sm.machine:
                result.errors.append(
                    f"{local} differs from the installed catalog machine; re-run flow init --force"
                )
        except Exception as exc:
            result.errors.append(f"cannot read {local}: {exc}")
    else:
        result.errors.append(
            f"{local} is missing; run flow init to record the chosen process machine"
        )
    for err in result.errors:
        print(f"FAIL  {err}", file=sys.stderr)
    if result.errors:
        return 1
    print(f"ok    workflow valid ({result.checked} checks, process={sm.name})")
    return 0


def _cmd_check_traceability(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    try:
        cfg = load_repo_config(root)
        git = GitRepo(root)
        branch = git.current_branch()
        base = git.branch_base()
        subjects = git.commit_subjects(base)
        result = check_traceability(branch, subjects, cfg, expected_key=args.issue)
    except (ConfigError, GitError, FlowError, ValueError, KeyError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    for err in result.errors:
        print(f"FAIL  {err}", file=sys.stderr)
    if result.errors:
        return 1
    print(f"ok    traceability valid ({result.checked} checks, branch={branch})")
    return 0


def _forge_for(repo: str | None):
    if not repo:
        raise ConfigError("--repo owner/name is required")
    trusted = load_trusted_config(repo=repo)
    return build_forge(trusted, repo)


def _cmd_start(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    try:
        sm = active_machine()
        base = args.base
        if base is None:
            if sm.name == "git-flow":
                base = "main" if args.type == "hotfix" else "develop"
            else:
                base = "main"
        forge = None
        if args.type != "release":
            forge = _forge_for(_resolve_repo(root, args.repo))
        result = start_work(
            args.key,
            load_repo_config(root),
            GitRepo(root),
            forge,
            kind=args.type,
            base=base,
            machine=sm,
        )
    except (ConfigError, ForgeUnavailable, FlowError, GitError, GitHubError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(f"ok    {result.branch} cut from {result.base} for issue {result.issue_key}")
    return 0


def _cmd_release(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    try:
        sm = active_machine()
        if sm.name != "git-flow":
            raise FlowError("flow release is only available for the git-flow process")
        result = start_work(
            args.version,
            load_repo_config(root),
            GitRepo(root),
            None,
            kind="release",
            base=args.base or "develop",
            machine=sm,
        )
    except (ConfigError, ForgeUnavailable, FlowError, GitError, GitHubError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(f"ok    {result.branch} cut from {result.base} for release {result.issue_key}")
    return 0


def _cmd_pr(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    try:
        repo = _resolve_repo(root, args.repo)
        forge = _forge_for(repo)
        git = GitRepo(root)
        sm = active_machine()
        base = args.base
        repo_cfg = load_repo_config(root)
        if base is None:
            from flow.application.services.traceability_service import branch_parts

            branch = git.current_branch()
            parts = branch_parts(branch, repo_cfg)
            branch_type = parts[0] if parts else ""
            if sm.name == "git-flow":
                base = "main" if branch_type in ("release", "hotfix") else "develop"
            else:
                base = "main"
        try:
            trusted_cfg = load_trusted_config(repo=repo)
            allowed_hosts = _issue_hosts_from_base_url(trusted_cfg.base_url)
        except ConfigError:
            allowed_hosts = None
        pr = open_pr(
            args.key,
            repo_cfg,
            git,
            forge,
            base=base,
            body_extra=args.body,
            machine=sm,
            tracker=forge,
            allowed_hosts=allowed_hosts,
        )
    except (ConfigError, ForgeUnavailable, FlowError, GitError, GitHubError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    number = pr.get("number", "?")
    print(f"ok    opened PR #{number}: {pr.get('html_url', '')}")
    return 0


def _cmd_setup(args: argparse.Namespace) -> int:
    root = repo_root()
    state_map: dict[str, str] = {}
    process_name = args.process
    if root is not None:
        try:
            repo_cfg = load_repo_config(root)
            state_map = repo_cfg.state_map
            process_name = process_name or repo_cfg.process
        except ConfigError as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return 1
    if args.process:
        port = catalog()
        found = False
        for item in load_catalog(port):
            if item["slug"] == args.process:
                state_map = (item["entry"].get("defaults") or {}).get("state_map", {}) or {}
                found = True
                break
        if not found:
            print(f"FAIL  unknown process type {args.process!r}", file=sys.stderr)
            return 1
    extra_branches = ["develop"] if process_name == "git-flow" else []
    try:
        plan = plan_setup(
            args.repo,
            args.human_actor,
            args.token_env,
            args.integration_id,
            default_branch=args.default_branch,
            required_checks=args.required_check,
            base_url=args.base_url,
            required_approvals=args.approvals,
            state_map=state_map,
            extra_branches=extra_branches,
        )
    except ValueError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    trusted_preview = dict(plan.trusted_config)
    if trusted_preview.get("base_url"):
        trusted_preview["base_url"] = redact_url(trusted_preview["base_url"])
    print(json.dumps(
        {
            "repo": plan.repo,
            "default_branch": plan.default_branch,
            "branch_ruleset": plan.branch_ruleset,
            "tag_ruleset": plan.tag_ruleset,
            "repo_settings": plan.repo_settings,
            "workflow_permissions": plan.workflow_permissions,
            "labels": plan.labels,
            "scaffold_files": list(plan.scaffold_files),
            "trusted_config": trusted_preview,
        },
        indent=2,
    ))
    if not args.apply:
        print("\nDRY-RUN  pass --apply to write trusted config, scaffold files, labels and rulesets")
        for note in plan.notes:
            print(f"NOTE  {note}")
        return 0
    if root is None:
        print("FAIL  setup --apply must run inside the target git repository", file=sys.stderr)
        return 1
    cfg_path = trusted_config_path(args.repo)
    path_error = trusted_config_path_error(cfg_path, root)
    if path_error:
        print(f"FAIL  {path_error}; refusing to write", file=sys.stderr)
        return 1
    if cfg_path.exists() and not args.force_config:
        print(f"FAIL  {cfg_path} exists; pass --force-config to overwrite", file=sys.stderr)
        return 1
    interactive = sys.stdin.isatty()
    decision = _approve(
        interactive, args.approve_setup,
        "Apply these setup changes?",
        "setup approval required: pass --approve-setup explicitly",
    )
    if decision is None:
        return 1
    if not decision:
        print("NOTE  setup not applied (approval declined)")
        return 0
    if cfg_path.exists() and args.force_config:
        decision = _approve(
            interactive, args.approve_force,
            f"Overwrite trusted config {cfg_path}?",
            "force-config approval required: pass --approve-force explicitly",
        )
        if decision is None:
            return 1
        if not decision:
            print("NOTE  setup not applied (force-config declined)")
            return 0
    try:
        from flow.domain.model.config import TrustedConfig

        trusted = TrustedConfig.from_dict(plan.trusted_config)
        forge = build_forge(trusted, plan.repo, role="human")
        result = apply_setup(
            forge, plan, repo_root=root, force_scaffold=args.force_config
        )
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(plan.trusted_config, indent=2) + "\n", encoding="utf-8")
        os.chmod(cfg_path, 0o600)
    except (ConfigError, ForgeUnavailable, FlowError, GitHubError, ValueError, OSError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(f"ok    wrote trusted config {cfg_path}")
    for name in result.created:
        print(f"ok    created ruleset {name}")
    for name in result.updated:
        print(f"ok    updated ruleset {name}")
    if result.settings_updated:
        print("ok    updated repository merge settings")
    if result.workflow_permissions_updated:
        print("ok    set Actions default workflow permissions to read-only")
    if result.actions_policy_updated:
        print("ok    allowed pull_request_target for the verifier workflow")
    if result.labels_created:
        print(f"ok    created labels: {', '.join(result.labels_created)}")
    for rel in result.scaffold_written:
        print(f"ok    wrote scaffold file {rel}")
    print("\nManual steps (by design):")
    for note in plan.notes:
        print(f"  - {note}")
    return 0


def _cmd_verify_pr(args: argparse.Namespace) -> int:
    root = repo_root()
    trusted = None
    try:
        trusted = load_trusted_config(repo=args.repo)
        base_url = trusted.base_url
        token_env = trusted.token_env or "GITHUB_TOKEN"
        default_branch = trusted.default_branch
    except ConfigError as exc:
        candidates = trusted_config_candidates(args.repo)
        path_error = next(
            (trusted_config_path_error(c, root) for c in candidates if trusted_config_path_error(c, root)),
            None,
        )
        if (
            any(c.exists() or c.is_symlink() for c in candidates)
            or path_error
            or (os.environ.get("FLOW_TRUSTED_CONFIG") and not candidates[0].exists())
        ):
            print(f"FAIL  config.file: {exc}", file=sys.stderr)
            return 1
        if args.base_url and args.base_url.rstrip("/") != "https://api.github.com":
            print(
                "FAIL  --base-url requires trusted config (cannot send token to arbitrary host)",
                file=sys.stderr,
            )
            return 1
        base_url = "https://api.github.com"
        token_env = args.token_env
        default_branch = args.default_branch
    token = os.environ.get(token_env, "")
    if not token:
        print(f"FAIL  environment variable {token_env!r} is not set", file=sys.stderr)
        return 1
    try:
        from flow.adapters.forge.github import GitHubForge

        forge = GitHubForge(
            token=token,
            repo=args.repo,
            base_url=base_url or "https://api.github.com",
        )
        result = verify_pr(
            args.pr,
            None,
            forge,
            default_branch=default_branch,
            human_actors=trusted.human_actors if trusted is not None else None,
            allowed_hosts=_issue_hosts_from_base_url(base_url),
        )
    except Exception as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    for err in result.errors:
        print(f"FAIL  {err}", file=sys.stderr)
    if result.errors:
        return 1
    print(f"ok    PR #{args.pr} verified (issue={result.issue_key}, head={result.head})")
    return 0


def _cmd_hooks(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    if args.hooks_command == "install":
        interactive = sys.stdin.isatty()
        decision = _approve(
            interactive, args.approve_hooks,
            "Install advisory git hooks (pre-commit, pre-push)?",
            "hooks approval required: pass --approve-hooks explicitly",
        )
        if decision is None:
            return 1
        if not decision:
            print("NOTE  hooks not installed (approval declined)")
            return 0
        if args.force:
            decision = _approve(
                interactive, args.approve_force,
                "Overwrite foreign git hooks (backup kept)?",
                "force approval required: pass --approve-force explicitly",
            )
            if decision is None:
                return 1
            if not decision:
                print("NOTE  hooks not installed (force declined)")
                return 0
        result = install_hooks(root, force=args.force)
        for err in result.errors:
            print(f"FAIL  {err}", file=sys.stderr)
        for stage in result.installed:
            print(f"ok    installed {stage} hook (advisory UX; bypass with --no-verify)")
        for note in result.skipped:
            print(f"NOTE  {note}")
        return 1 if result.errors else 0
    if args.hooks_command == "uninstall":
        result = uninstall_hooks(root)
        for err in result.errors:
            print(f"FAIL  {err}", file=sys.stderr)
        for stage in result.removed:
            print(f"ok    removed {stage} hook")
        for note in result.skipped:
            print(f"NOTE  {note}")
        if not result.errors and not result.removed and not result.skipped:
            print("NOTE  no flow-guard hooks installed")
        return 1 if result.errors else 0
    if args.hooks_command == "status":
        statuses = hooks_status(root)
        for stage, status in statuses.items():
            mark = "ok  " if status == "installed" else "note"
            print(f"{mark}  {stage:12} {status}")
        return 1 if any(status == "unsafe" for status in statuses.values()) else 0
    print("usage: flow hooks {install,uninstall,status}", file=sys.stderr)
    return 1


def _cmd_hook(args: argparse.Namespace) -> int:
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    if args.hook_command != "run":
        print("usage: flow hook run {pre-commit,pre-push}", file=sys.stderr)
        return 1
    errors = run_hook(args.stage, root)
    for err in errors:
        print(f"FAIL  {err}", file=sys.stderr)
    if errors:
        print("note: local hooks are advisory UX; server-side ruleset remains the boundary", file=sys.stderr)
        return 1
    print(f"ok    {args.stage} checks passed")
    return 0


def _cmd_plugin(args: argparse.Namespace) -> int:
    if args.plugin_command != "context":
        print("usage: flow plugin context [--state STATE] [--actor ACTOR]", file=sys.stderr)
        return 1
    root = repo_root()
    try:
        data = plugin_context(root, state=args.state, actor=args.actor)
    except (PluginError, ConfigError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(json.dumps(data, indent=2))
    return 0


def _cmd_skill(args: argparse.Namespace) -> int:
    if args.skill_command == "show":
        print(skill_text(), end="")
        return 0
    if args.skill_command != "install":
        print("usage: flow skill {show,install}", file=sys.stderr)
        return 1
    root = repo_root()
    if root is None:
        print("FAIL  not inside a git repository", file=sys.stderr)
        return 1
    interactive = sys.stdin.isatty()
    try:
        plan = plan_skill_install(root, args.dir)
    except SkillError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    if args.dry_run:
        print(f"would write {plan.path}")
        return 0
    if plan.exists and not plan.same and not args.force:
        print(f"FAIL  {plan.path} already exists; pass --force to overwrite", file=sys.stderr)
        return 1
    decision = _approve(
        interactive,
        args.approve_skill,
        "Install the flow-guard agent skill?",
        "skill approval required: pass --approve-skill explicitly",
    )
    if decision is None:
        return 1
    if not decision:
        print("NOTE  agent skill not installed (approval declined)")
        return 0
    force_approved = False
    if plan.exists and not plan.same:
        decision = _approve(
            interactive,
            args.approve_force,
            "Overwrite the existing agent skill?",
            "force approval required: pass --approve-force explicitly",
        )
        if decision is None:
            return 1
        if not decision:
            print("NOTE  agent skill not installed (force declined)")
            return 0
        force_approved = True
    try:
        installed = install_skill(root, args.dir, force=args.force and force_approved)
    except SkillError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    print(f"wrote {installed.path}")
    return 0


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "states":
        sm = active_machine(args.process)
        for state in sm.states:
            print(state)
        return 0
    if args.command == "transitions":
        sm = active_machine(args.process)
        if args.state is not None and args.state not in sm.states:
            print(f"FAIL  unknown state {args.state!r}; allowed: {', '.join(sm.states)}", file=sys.stderr)
            return 1
        for t in sm.transitions:
            if args.state and t.from_state != args.state:
                continue
            actors = ",".join(t.actors)
            checks = ",".join(
                r.check
                + (
                    "=" + ",".join(f"{k}:{v}" for k, v in r.params.items())
                    if r.params
                    else ""
                )
                for r in t.requires
            ) or "-"
            print(
                f"{t.from_state:16} --{t.action:12}--> {t.to_state:16} "
                f"[{actors}] id={t.id} checks={checks}  {t.hint}"
            )
        return 0
    if args.command == "processes":
        port = catalog()
        if args.processes_command == "list":
            for item in load_catalog(port):
                e = item["entry"]
                print(f"{e['slug']:16} {e['title']:26} {e['description']}")
            return 0
        if args.processes_command == "check":
            errors = check_catalog(port)
            if errors:
                for err in errors:
                    print(f"FAIL  {err}", file=sys.stderr)
                return 1
            print("ok    process catalog valid")
            return 0
        print("usage: flow processes {list,check}", file=sys.stderr)
        return 1
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "bootstrap":
        return _cmd_bootstrap(args)
    if args.command == "guard":
        return _cmd_guard(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "permissions":
        return _cmd_permissions(args)
    if args.command == "check-workflow":
        return _cmd_check_workflow()
    if args.command == "check-traceability":
        return _cmd_check_traceability(args)
    if args.command == "start":
        return _cmd_start(args)
    if args.command == "pr":
        return _cmd_pr(args)
    if args.command == "release":
        return _cmd_release(args)
    if args.command == "setup":
        return _cmd_setup(args)
    if args.command == "verify-pr":
        return _cmd_verify_pr(args)
    if args.command == "hooks":
        return _cmd_hooks(args)
    if args.command == "hook":
        return _cmd_hook(args)
    if args.command == "plugin":
        return _cmd_plugin(args)
    if args.command == "skill":
        return _cmd_skill(args)
    if args.command == "auth":
        return _cmd_auth(args)
    build_parser().print_help(sys.stdout)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        if getattr(args, "command", None) == "bootstrap":
            print(
                "Cancelled. Progress saved. Re-run: flow bootstrap --resume",
                file=sys.stderr,
            )
        else:
            print("Cancelled.", file=sys.stderr)
        return 130
    except EOFError:
        if getattr(args, "command", None) == "bootstrap":
            print(
                "Cancelled (input closed). Progress saved. Re-run: flow bootstrap --resume",
                file=sys.stderr,
            )
        else:
            print("Cancelled (input closed).", file=sys.stderr)
        return 130
    except (FlowError, ConfigError, GitHubError, GitError, ForgeUnavailable, PluginError,
            OSError, ValueError, KeyError, RuntimeError, AttributeError, TypeError, ImportError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
