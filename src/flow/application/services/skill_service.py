"""Agent-skill install use case — ship the flow-guard nudge as a SKILL.md file.

The skill is a thin, CLI-driven procedure: it tells an agent to read the active machine via
``flow plugin context``, use only legal transitions, run ``flow guard`` before risky actions,
and stop on fail-closed errors. It is advisory UX, not enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

SKILL_NAME = "flow-guard"
DEFAULT_SKILL_DIR = Path(".agents") / "skills" / SKILL_NAME


class SkillError(Exception):
    pass


def skill_text() -> str:
    return (
        resources.files("flow.data")
        .joinpath("skills/flow-guard/SKILL.md")
        .read_text(encoding="utf-8")
    )


def skill_target(repo_root: Path, skill_dir: str | Path | None = None) -> Path:
    if skill_dir is None:
        return repo_root / DEFAULT_SKILL_DIR / "SKILL.md"
    path = Path(skill_dir).expanduser()
    if not path.is_absolute():
        path = repo_root / path
    return path / "SKILL.md"


@dataclass
class SkillPlan:
    path: Path
    content: str
    exists: bool
    same: bool


def plan_skill_install(repo_root: Path, skill_dir: str | Path | None = None) -> SkillPlan:
    from flow.adapters.infra.safe_path import ensure_within_root

    path = skill_target(repo_root, skill_dir)
    try:
        ensure_within_root(repo_root, path)
    except ValueError as exc:
        raise SkillError(str(exc)) from exc
    if path.is_symlink():
        raise SkillError(f"refusing to write through symlink {path}")
    if path.exists() and not path.is_file():
        raise SkillError(f"skill target is not a regular file: {path}")
    content = skill_text()
    exists = path.exists()
    same = exists and path.read_text(encoding="utf-8") == content
    return SkillPlan(path=path, content=content, exists=exists, same=same)


def install_skill(
    repo_root: Path,
    skill_dir: str | Path | None = None,
    *,
    force: bool = False,
    dry_run: bool = False,
) -> SkillPlan:
    plan = plan_skill_install(repo_root, skill_dir)
    if plan.exists and not plan.same and not force:
        raise SkillError(f"{plan.path} already exists; pass --force to overwrite")
    if not dry_run:
        plan.path.parent.mkdir(parents=True, exist_ok=True)
        plan.path.write_text(plan.content, encoding="utf-8")
    return plan
