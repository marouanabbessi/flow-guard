"""Local git hooks — advisory UX only, never a security boundary.

Hooks invoke the *installed* flow-guard package through an absolute package path and an
isolated Python interpreter (``-I``), so a repo-local ``flow`` package cannot shadow it.
They never read a repo-controlled binary path and can always be bypassed with
``git commit --no-verify`` — the server-side ruleset and required checks remain the real
enforcement boundary.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import flow

from flow.adapters.infra.config import load_repo_config
from flow.application.services.traceability_service import (
    check_traceability,
    check_workflow,
)
from flow.bootstrap import active_machine

HOOK_MARKER = "# flow-guard hook v1 (advisory UX)"
HOOK_STAGES = ("pre-commit", "pre-push")


@dataclass
class HookResult:
    installed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def package_root() -> Path:
    return Path(flow.__file__).resolve().parent.parent


def resolve_flow_command(stage: str) -> str:
    """Return an absolute, cwd-independent command invoking this flow-guard package."""
    code = (
        "import sys; "
        f"sys.path.insert(0, {str(package_root())!r}); "
        "from flow.adapters.cli.main import main; "
        f"raise SystemExit(main(['hook', 'run', {stage!r}]))"
    )
    return f"{shlex.quote(sys.executable)} -I -c {shlex.quote(code)}"


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"):
        env.pop(key, None)
    return env


def git_dir(repo_root: Path) -> Path:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--git-dir"],
        capture_output=True,
        text=True,
        env=_git_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "not a git repository")
    path = Path(proc.stdout.strip())
    return path if path.is_absolute() else (repo_root / path).resolve()


def hooks_dir(repo_root: Path) -> Path:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--git-path", "hooks"],
        capture_output=True,
        text=True,
        env=_git_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "not a git repository")
    path = Path(proc.stdout.strip())
    return path if path.is_absolute() else (repo_root / path).resolve()


def hook_script(stage: str, command: str | None = None) -> str:
    cmd = command or resolve_flow_command(stage)
    return (
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        "# Bypass with --no-verify; server-side rulesets remain the enforcement boundary.\n"
        f"exec {cmd}\n"
    )


def _is_flow_hook(path: Path, stage: str) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != "#!/bin/sh" or HOOK_MARKER not in lines:
        return False
    exec_lines = [line for line in lines if line.startswith("exec ")]
    if len(exec_lines) != 1:
        return False
    allowed = {"#!/bin/sh", HOOK_MARKER, exec_lines[0]}
    for line in lines:
        if line.startswith("#") and line != HOOK_MARKER:
            continue
        if line not in allowed:
            return False
    command = exec_lines[0]
    quoted_python = re.match(r"^exec\s+(?:'[^']+'|\"[^\"]+\"|\S+)\s+-I\s+-c\s+", command)
    if quoted_python:
        return (
            stage in command
            and "flow.adapters.cli.main" in command
            and "hook" in command
            and "run" in command
        )
    direct = re.match(
        rf"^exec\s+(?:flow|\S*python\S*)\s+(?:-m\s+flow\s+)?hook\s+run\s+{re.escape(stage)}$",
        command,
    )
    return direct is not None


def _unique_backup(path: Path) -> Path:
    candidate = path.with_suffix(path.suffix + ".bak")
    index = 1
    while candidate.exists() or candidate.is_symlink():
        candidate = path.with_suffix(path.suffix + f".bak.{index}")
        index += 1
    return candidate


def _iter_scan_dirs(root: Path, max_depth: int = 3, limit: int = 5000) -> list[Path]:
    found: list[Path] = []
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack and len(found) < limit:
        current, depth = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for child in entries:
            if len(found) >= limit:
                break
            if child.is_symlink() or not child.is_dir() or child.name == ".git":
                continue
            found.append(child)
            if depth < max_depth:
                stack.append((child, depth + 1))
    return found


def _duplicate_worktree_pointer(
    target: Path, repo_resolved: Path, common: Path
) -> bool:
    """Detect another directory whose .git file points at the same admin dir."""
    shallow_roots = {
        repo_resolved.parent.parent,
        common.parent,
        common.parent.parent,
    }
    candidates: list[Path] = []
    for root in shallow_roots:
        try:
            candidates.extend(
                child for child in root.iterdir()
                if not child.is_symlink() and child.is_dir()
            )
        except OSError:
            continue
    candidates.extend(_iter_scan_dirs(repo_resolved.parent))
    candidates.extend(_iter_scan_dirs(common.parent))
    target_resolved = target.resolve()
    seen: set[Path] = set()
    for child in candidates:
        try:
            resolved_child = child.resolve()
        except OSError:
            continue
        if resolved_child in seen or resolved_child == repo_resolved:
            continue
        seen.add(resolved_child)
        git_file = child / ".git"
        try:
            if not git_file.is_file() or git_file.is_symlink():
                continue
            match = re.match(r"gitdir:\s*(.+)", git_file.read_text().strip())
        except OSError:
            continue
        if not match:
            continue
        pointer = Path(match.group(1).strip())
        if not pointer.is_absolute():
            pointer = child / pointer
        try:
            if pointer.resolve() == target_resolved:
                return True
        except OSError:
            continue
    return False


def _hooks_dir_safe(repo_root: Path, hooks: Path) -> bool:
    try:
        common_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            env=_git_env(),
        )
        common = (
            Path(common_proc.stdout.strip())
            if common_proc.returncode == 0 and common_proc.stdout.strip()
            else None
        )
        if common is not None and not common.is_absolute():
            common = (repo_root / common).resolve()
        elif common is not None:
            common = common.resolve()
        hooks_resolved = hooks.resolve()
        raw_git = repo_root / ".git"
        raw_hooks = raw_git / "hooks"
        if raw_git.is_symlink() or raw_hooks.is_symlink():
            return False
        repo_resolved = repo_root.resolve()
        if raw_git.is_dir():
            return hooks_resolved.is_relative_to(repo_resolved)
        if raw_git.is_file():
            match = re.match(r"gitdir:\s*(.+)", raw_git.read_text().strip())
            if not match:
                return False
            target = Path(match.group(1).strip())
            if not target.is_absolute():
                target = repo_root / target
            target = target.resolve()
            if target.parent.name != "worktrees":
                return False
            if common is None or target.parent.parent != common:
                return False
            if not hooks_resolved.is_relative_to(common):
                return False
            back = target / "gitdir"
            if not back.is_file():
                return False
            back_path = Path(back.read_text().strip())
            if not back_path.is_absolute():
                back_path = target / back_path
            wt_proc = subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                env=_git_env(),
            )
            if wt_proc.returncode != 0:
                return False
            listed = [
                Path(line[len("worktree "):].strip())
                for line in wt_proc.stdout.splitlines()
                if line.startswith("worktree ")
            ]
            raw_git_resolved = raw_git.resolve()
            for path in listed:
                if not path.exists() or path.resolve() != repo_resolved:
                    continue
                if back_path.resolve() != raw_git_resolved:
                    continue
                if _duplicate_worktree_pointer(target, repo_resolved, common):
                    return False
                return True
            return False
        return False
    except Exception:
        return False


def install_hooks(repo_root: Path, *, force: bool = False) -> HookResult:
    result = HookResult()
    try:
        configured = subprocess.run(
            ["git", "-C", str(repo_root), "config", "--get", "core.hooksPath"],
            capture_output=True,
            text=True,
            env=_git_env(),
        )
    except OSError as exc:
        result.errors.append(f"cannot inspect core.hooksPath: {exc}")
        return result
    if configured.returncode == 0 and configured.stdout.strip():
        result.errors.append(
            "core.hooksPath is set; refusing to install advisory hooks "
            f"into {configured.stdout.strip()!r}"
        )
        return result
    try:
        hooks = hooks_dir(repo_root)
    except (RuntimeError, OSError) as exc:
        result.errors.append(f"cannot resolve hooks directory: {exc}")
        return result
    if not _hooks_dir_safe(repo_root, hooks):
        result.errors.append(
            f"hooks directory {hooks} escapes the repository; refusing to write"
        )
        return result
    hooks.mkdir(parents=True, exist_ok=True)
    # Preflight all stages first: all-or-nothing on foreign hooks.
    for stage in HOOK_STAGES:
        path = hooks / stage
        if path.is_symlink():
            result.errors.append(f"{stage}: hook path is a symlink; refusing to write")
        elif path.exists() and not _is_flow_hook(path, stage) and not force:
            result.errors.append(
                f"{stage}: existing non-flow-guard hook; pass --force to overwrite"
            )
    if result.errors:
        return result
    for stage in HOOK_STAGES:
        path = hooks / stage
        if path.exists() and not _is_flow_hook(path, stage) and force:
            backup = _unique_backup(path)
            backup.write_text(path.read_text(encoding="utf-8", errors="ignore"), encoding="utf-8")
            result.skipped.append(f"{stage}: backed up to {backup.name}")
        path.write_text(hook_script(stage), encoding="utf-8")
        os.chmod(path, 0o755)
        result.installed.append(stage)
    return result


def uninstall_hooks(repo_root: Path) -> HookResult:
    result = HookResult()
    try:
        hooks = hooks_dir(repo_root)
    except (RuntimeError, OSError) as exc:
        result.errors.append(f"cannot resolve hooks directory: {exc}")
        return result
    if not _hooks_dir_safe(repo_root, hooks):
        result.errors.append(
            f"hooks directory {hooks} escapes the repository; refusing to modify"
        )
        return result
    for stage in HOOK_STAGES:
        path = hooks / stage
        if not path.exists() and not path.is_symlink():
            continue
        if path.is_symlink():
            result.skipped.append(f"{stage}: symlink left untouched")
        elif _is_flow_hook(path, stage):
            path.unlink()
            result.removed.append(stage)
        else:
            result.skipped.append(f"{stage}: not a flow-guard hook (left untouched)")
    return result


def hooks_status(repo_root: Path) -> dict[str, str]:
    try:
        hooks = hooks_dir(repo_root)
    except (RuntimeError, OSError):
        return {stage: "unsafe" for stage in HOOK_STAGES}
    if not _hooks_dir_safe(repo_root, hooks):
        return {stage: "unsafe" for stage in HOOK_STAGES}
    status: dict[str, str] = {}
    for stage in HOOK_STAGES:
        path = hooks / stage
        if path.is_symlink():
            status[stage] = "symlink"
        elif not path.exists():
            status[stage] = "missing"
        elif _is_flow_hook(path, stage):
            status[stage] = "installed"
        else:
            status[stage] = "foreign"
    return status


def run_hook(stage: str, repo_root: Path) -> list[str]:
    """Run advisory checks for a git hook stage; returns a list of errors."""
    if stage not in HOOK_STAGES:
        return [f"unknown hook stage {stage!r} (expected one of: {', '.join(HOOK_STAGES)})"]
    try:
        cfg = load_repo_config(repo_root)
        sm = active_machine(repo=repo_root)
    except Exception as exc:
        return [str(exc)]
    errors: list[str] = []
    if stage == "pre-push":
        errors.extend(check_workflow(sm, cfg).errors)
    from flow.adapters.infra.git_repo import GitError, GitRepo

    git = GitRepo(repo_root)
    try:
        branch = git.current_branch()
        base = git.branch_base()
        subjects = git.commit_subjects(base)
    except GitError as exc:
        return [str(exc)]
    errors.extend(check_traceability(branch, subjects, cfg).errors)
    return errors
