"""Init use case — write the selected process type and repo selectors."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flow.domain.model.config import DEFAULT_ISSUE_KEY_PATTERN, RepoConfig


@dataclass
class InitResult:
    files: dict[Path, str]
    process: str
    dry_run: bool


def _validate_selectors(
    docs: str,
    docs_path: str,
    issue_key: str,
    branch: str,
    commit_prefix: str,
    state_map: dict[str, str],
    states: list[str] | tuple[str, ...] | None = None,
) -> None:
    if docs not in ("repo", "none"):
        raise ValueError(f"docs backend must be 'repo' or 'none', got {docs!r}")
    if not docs_path:
        raise ValueError("docs_path must not be empty")
    if docs == "repo" and "{key}" not in docs_path:
        raise ValueError("docs_path must contain {key} when docs backend is 'repo'")
    if not issue_key or not issue_key.strip():
        raise ValueError("issue_key pattern must not be empty")
    try:
        re.compile(issue_key)
    except re.error as exc:
        raise ValueError(f"issue_key pattern is not a valid regex: {exc}") from exc
    from flow.application.services.traceability_service import _issue_key_has_anchor

    if _issue_key_has_anchor(issue_key):
        raise ValueError("issue_key pattern must not contain anchors")
    if branch.count("{key}") != 1:
        raise ValueError("branch template must contain exactly one {key}")
    if branch.count("{type}") != 1:
        raise ValueError("branch template must contain exactly one {type}")
    if re.search(r"\{(?!key\}|type\})[^}]*\}", branch):
        raise ValueError("branch template contains unknown placeholders")
    try:
        branch.format(key="1", type="feature")
    except (KeyError, ValueError) as exc:
        raise ValueError(f"branch template is invalid: {exc}") from exc
    from flow.application.services.traceability_service import _template_regex

    try:
        _template_regex(branch, issue_key)
    except (re.error, ValueError) as exc:
        raise ValueError(f"branch template is invalid: {exc}") from exc
    if not commit_prefix or commit_prefix.count("{key}") != 1:
        raise ValueError("commit_prefix must be a non-empty string containing exactly one {key}")
    if re.search(r"\{(?!key\})[^}]*\}", commit_prefix):
        raise ValueError("commit_prefix contains unknown placeholders")
    try:
        commit_prefix.format(key="1")
    except (KeyError, ValueError) as exc:
        raise ValueError(f"commit_prefix template is invalid: {exc}") from exc
    if not isinstance(state_map, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v.strip()
        for k, v in state_map.items()
    ):
        raise ValueError("state_map must be an object of non-empty string labels")
    if states is not None:
        expected = set(states)
        actual = set(state_map)
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        if missing:
            raise ValueError(f"state_map missing states: {', '.join(missing)}")
        if unknown:
            raise ValueError(f"state_map has unknown states: {', '.join(unknown)}")


def plan_init(
    repo_root: Path,
    process: str,
    catalog_index: dict[str, Any],
    catalog_machine: dict[str, Any],
    *,
    docs: str = "repo",
    docs_path: str | None = None,
    issue_key: str | None = None,
    branch: str | None = None,
    commit_prefix: str | None = None,
    state_map: dict[str, str] | None = None,
    force: bool = False,
    dry_run: bool = False,
) -> InitResult:
    entries = {e["slug"]: e for e in catalog_index.get("processes", [])}
    if process not in entries:
        raise ValueError(
            f"unknown process type {process!r}; available: {', '.join(sorted(entries))}"
        )
    entry = entries[process]
    defaults = entry.get("defaults", {}) or {}
    resolved_docs_path = (
        docs_path
        if docs_path is not None
        else str(defaults.get("docs_path", "docs/features/{key}.md"))
    )
    resolved_issue_key = (
        issue_key
        if issue_key is not None
        else str(defaults.get("issue_key_pattern", DEFAULT_ISSUE_KEY_PATTERN))
    )
    resolved_branch = (
        branch if branch is not None else str(defaults.get("branch", "{type}/{key}"))
    )
    resolved_commit_prefix = (
        commit_prefix
        if commit_prefix is not None
        else str(defaults.get("commit_prefix", "[{key}]"))
    )
    resolved_state_map = (
        dict(state_map)
        if state_map is not None
        else dict(defaults.get("state_map", {}) or {})
    )
    _validate_selectors(
        docs,
        resolved_docs_path,
        resolved_issue_key,
        resolved_branch,
        resolved_commit_prefix,
        resolved_state_map,
        states=catalog_machine.get("states", []),
    )
    repo_cfg = RepoConfig(
        process=process,
        docs=docs,
        docs_path=resolved_docs_path,
        issue_key=resolved_issue_key,
        branch=resolved_branch,
        commit_prefix=resolved_commit_prefix,
        state_map=resolved_state_map,
    )
    from flow.adapters.infra.safe_path import ensure_within_root

    machine_path = repo_root / ".agents" / "flow" / "machine.json"
    config_path = repo_root / ".agents" / "flow.json"
    for p in (machine_path, config_path):
        try:
            ensure_within_root(repo_root, p)
        except ValueError as exc:
            raise FileExistsError(str(exc)) from exc
        if p.exists() and not force and not dry_run:
            raise FileExistsError(f"{p} already exists; pass --force to overwrite")
    files = {
        machine_path: json.dumps(catalog_machine, indent=2) + "\n",
        config_path: json.dumps(
            {
                "process": repo_cfg.process,
                "docs": repo_cfg.docs,
                "docs_path": repo_cfg.docs_path,
                "issue_key": repo_cfg.issue_key,
                "branch": repo_cfg.branch,
                "commit_prefix": repo_cfg.commit_prefix,
                "state_map": repo_cfg.state_map,
            },
            indent=2,
        )
        + "\n",
    }
    if not dry_run:
        for path, content in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    return InitResult(files=files, process=process, dry_run=dry_run)
