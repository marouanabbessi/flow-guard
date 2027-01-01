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
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from flow import __version__
from flow.adapters.forge.factory import ForgeUnavailable, build_forge
from flow.adapters.forge.github import GitHubError
from flow.adapters.infra.config import (
    ConfigError,
    load_repo_config,
    load_trusted_config,
    repo_config_path,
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


def _doctor_report(root: Path | None, trusted: TrustedConfig, forge, *, strict: bool = False) -> "DoctorReport":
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


def _scaffold_files_to_commit(forge, root: Path, plan) -> dict[str, str]:
    from flow.adapters.infra.safe_path import ensure_within_root

    files: dict[str, str] = {}
    for rel in plan.scaffold_files:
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


def _bootstrap_verify(root: Path, repo: str, trusted_data: dict, token: str, interactive: bool) -> int:
    try:
        from flow.adapters.forge.github import GitHubForge

        trusted = TrustedConfig.from_dict(trusted_data)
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
    cfg_path = trusted_config_path()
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
        token_env = load_trusted_config().token_env or "GITHUB_TOKEN"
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
        trusted = load_trusted_config()
        if not args.repo:
            raise ConfigError("--repo owner/name is required to resolve the authenticated actor")
        forge = build_forge(trusted, args.repo)
        actor = derive_actor(forge.whoami, trusted.human_actors)
        root = repo_root()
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
    if not args.repo:
        print("FAIL  config.repo: --repo owner/name is required", file=sys.stderr)
        return 1
    try:
        trusted = load_trusted_config()
    except ConfigError as exc:
        print(f"FAIL  config.file: {exc}", file=sys.stderr)
        return 1
    try:
        forge = build_forge(trusted, args.repo)
    except ForgeUnavailable as exc:
        print(f"FAIL  config.token: {exc}", file=sys.stderr)
        return 1
    root = repo_root()
    report = _doctor_report(root, trusted, forge, strict=args.strict)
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
    trusted = load_trusted_config()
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
            forge = _forge_for(args.repo)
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
        forge = _forge_for(args.repo)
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
            trusted_cfg = load_trusted_config()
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
    cfg_path = trusted_config_path()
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
        forge = build_forge(trusted, plan.repo)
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
        trusted = load_trusted_config()
        base_url = trusted.base_url
        token_env = trusted.token_env or "GITHUB_TOKEN"
        default_branch = trusted.default_branch
    except ConfigError as exc:
        cfg_path = trusted_config_path()
        path_error = trusted_config_path_error(cfg_path, root)
        if (
            cfg_path.exists()
            or cfg_path.is_symlink()
            or path_error
            or (os.environ.get("FLOW_TRUSTED_CONFIG") and not cfg_path.exists())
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
    build_parser().print_help(sys.stdout)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except (FlowError, ConfigError, GitHubError, GitError, ForgeUnavailable, PluginError,
            OSError, ValueError, KeyError, RuntimeError, AttributeError, TypeError, ImportError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
