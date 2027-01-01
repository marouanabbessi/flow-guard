"""Work-item workflow use cases — start a branch and open a pull request.

Both use cases fail closed: the issue must be readable and open, the branch/base must match
the active machine's declared transition requirements, and traceability/closing-keyword
checks must pass. The forge/tracker ports are injected so tests use fakes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from flow.domain.errors import FlowError
from flow.domain.model.config import RepoConfig
from flow.domain.model.issue_key import IssueKey
from flow.domain.services.closing_keywords import closing_keyword_errors
from flow.domain.services.state_machine import StateMachine


class WorkflowError(FlowError):
    """A start/open-pr precondition failed."""


@dataclass
class StartResult:
    issue_key: str
    branch: str
    base: str


def _allowed_bases(sm: StateMachine | None, action: str) -> set[str]:
    if sm is None:
        return set()
    bases: set[str] = set()
    for t in sm.transitions:
        if t.action != action:
            continue
        for req in t.requires:
            if req.check in ("branch.base", "pr.base") and isinstance(req.params.get("branch"), str):
                bases.add(req.params["branch"])
    return bases


def _allowed_bases_for_kind(
    sm: StateMachine | None, action: str, kind: str
) -> set[str]:
    if sm is None:
        return set()
    if sm.name == "git-flow":
        if action == "branch":
            return {"main"} if kind == "hotfix" else {"develop"}
        if action == "open-pr":
            if kind in ("release", "hotfix"):
                return {"main"}
            return {"develop"}
    return _allowed_bases(sm, action)


RELEASE_VERSION_RE = re.compile(r"v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?")


def _branch_for(repo_config: RepoConfig, kind: str, key: str) -> str:
    if kind in ("release", "hotfix") and "{type}" not in repo_config.branch:
        raise WorkflowError(
            f"branch template {repo_config.branch!r} must contain '{{type}}' "
            f"to create {kind} branches"
        )
    return repo_config.branch.format(type=kind, key=key)


def start_work(
    raw_key: str,
    repo_config: RepoConfig,
    git: Any,
    tracker: Any,
    *,
    kind: str = "feature",
    base: str = "main",
    machine: StateMachine | None = None,
) -> StartResult:
    from flow.application.services.traceability_service import ALLOWED_BRANCH_TYPES

    if repo_config.ignored_keys:
        raise WorkflowError(
            "repo config contains trusted-only keys: " + ", ".join(repo_config.ignored_keys)
        )
    if repo_config.docs not in ("repo", "none"):
        raise WorkflowError(f"repo config docs backend {repo_config.docs!r} is not supported")
    if kind not in ALLOWED_BRANCH_TYPES:
        raise WorkflowError(
            f"branch type {kind!r} is not allowed "
            f"(allowed: {', '.join(sorted(ALLOWED_BRANCH_TYPES))})"
        )
    allowed = _allowed_bases_for_kind(machine, "branch", kind)
    if allowed and base not in allowed:
        raise WorkflowError(
            f"base branch {base!r} is not allowed for {kind} branches "
            f"(allowed: {', '.join(sorted(allowed))})"
        )
    if not git.has_ref(base):
        raise WorkflowError(f"base branch {base!r} does not exist")
    if kind == "release":
        if machine is None or machine.name != "git-flow":
            raise WorkflowError("release branches are only supported by the git-flow process")
        version = (raw_key or "").strip()
        if not RELEASE_VERSION_RE.fullmatch(version):
            raise WorkflowError(f"invalid release version {raw_key!r}")
        branch = _branch_for(repo_config, kind, version)
        git.create_branch(branch, base)
        return StartResult(issue_key=version, branch=branch, base=base)
    key = IssueKey.parse(raw_key, repo_config.issue_key).value
    issue = tracker.get_issue(key)
    if not issue:
        raise WorkflowError(f"issue {key} not found")
    if str(issue.get("state", "")).lower() != "open":
        raise WorkflowError(f"issue {key} is not open (state={issue.get('state')!r})")
    branch = _branch_for(repo_config, kind, key)
    git.create_branch(branch, base)
    return StartResult(issue_key=key, branch=branch, base=base)


def open_pr(
    raw_key: str,
    repo_config: RepoConfig,
    git: Any,
    forge: Any,
    *,
    base: str = "main",
    body_extra: str = "",
    machine: StateMachine | None = None,
    tracker: Any | None = None,
    allowed_hosts: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    from flow.application.services.traceability_service import (
        ALLOWED_BRANCH_TYPES,
        branch_parts,
    )

    if repo_config.ignored_keys:
        raise WorkflowError(
            "repo config contains trusted-only keys: " + ", ".join(repo_config.ignored_keys)
        )
    if repo_config.docs not in ("repo", "none"):
        raise WorkflowError(f"repo config docs backend {repo_config.docs!r} is not supported")
    if repo_config.branch.count("{key}") != 1 or repo_config.branch.count("{type}") != 1:
        raise WorkflowError(
            "branch template must contain exactly one {key} and one {type}"
        )
    if re.search(r"\{(?!key\}|type\})[^}]*\}", repo_config.branch):
        raise WorkflowError("branch template contains unknown placeholders")
    if repo_config.commit_prefix.count("{key}") != 1:
        raise WorkflowError("commit_prefix must contain exactly one {key}")
    if re.search(r"\{(?!key\})[^}]*\}", repo_config.commit_prefix):
        raise WorkflowError("commit_prefix contains unknown placeholders")
    branch = git.current_branch()
    parts = branch_parts(branch, repo_config)
    if parts is None:
        raise WorkflowError(
            f"branch {branch!r} does not match configured template "
            f"{repo_config.branch!r}"
        )
    branch_type, branch_key = parts
    if branch_type not in ALLOWED_BRANCH_TYPES:
        raise WorkflowError(
            f"branch type {branch_type!r} is not allowed "
            f"(allowed: {', '.join(sorted(ALLOWED_BRANCH_TYPES))})"
        )
    allowed = _allowed_bases_for_kind(machine, "open-pr", branch_type)
    if allowed and base not in allowed:
        raise WorkflowError(
            f"PR base {base!r} is not allowed for {branch_type} branches "
            f"(allowed: {', '.join(sorted(allowed))})"
        )
    if branch_type == "release":
        if machine is None or machine.name != "git-flow":
            raise WorkflowError("release branches are only supported by the git-flow process")
        if not RELEASE_VERSION_RE.fullmatch(branch_key):
            raise WorkflowError(f"release branch key {branch_key!r} is not a valid version")
        if (raw_key or "").strip() != branch_key:
            raise WorkflowError(
                f"release key {raw_key!r} does not match branch version {branch_key!r}"
            )
        expected_branch = _branch_for(repo_config, branch_type, branch_key)
        if branch != expected_branch:
            raise WorkflowError(
                f"branch {branch!r} does not match configured template "
                f"{repo_config.branch!r} for release {branch_key}"
            )
        messages = (
            git.commit_messages(base) if hasattr(git, "commit_messages")
            else git.commit_subjects(base)
        )
        if not messages:
            raise WorkflowError(
                f"no commits on branch {branch!r} relative to {base!r}; nothing to open"
            )
        title = f"release {branch_key}"
        body = f"Release {branch_key}"
        if body_extra:
            body = f"{body}\n\n{body_extra}"
        errors = closing_keyword_errors("", [title, body, *messages], repo_config.issue_key, allowed_hosts)
        if errors:
            raise WorkflowError("; ".join(errors))
        return forge.create_pr(head=branch, base=base, title=title, body=body)

    key = IssueKey.parse(raw_key, repo_config.issue_key).value
    try:
        branch_issue = IssueKey.parse(branch_key, repo_config.issue_key).value
    except Exception as exc:
        raise WorkflowError(f"branch {branch!r} has no valid issue key: {exc}") from exc
    if branch_issue.casefold() != key.casefold():
        raise WorkflowError(
            f"branch {branch!r} does not match configured template "
            f"{repo_config.branch!r} for issue {key}"
        )
    if tracker is not None:
        issue = tracker.get_issue(key)
        if not issue or str(issue.get("state", "")).lower() != "open":
            raise WorkflowError(f"issue {key} is not open")
    messages = git.commit_messages(base) if hasattr(git, "commit_messages") else git.commit_subjects(base)
    if not messages:
        raise WorkflowError(f"no commits on branch {branch!r} relative to {base!r}; nothing to open")
    subjects = [m.splitlines()[0] if m.splitlines() else "" for m in messages]
    prefix = repo_config.commit_prefix.format(key=key)
    raw_prefix = repo_config.commit_prefix.format(key=branch_key)
    prefixes = {prefix, raw_prefix}
    def _starts(subject: str, pref: str) -> bool:
        return subject.startswith(pref) or (
            not key.isdigit() and subject.casefold().startswith(pref.casefold())
        )
    bad = [s for s in subjects if not any(_starts(s, p) for p in prefixes)]
    if bad:
        raise WorkflowError(f"commit subject missing prefix {prefix}: {bad[0]!r}")
    first = subjects[0] if subjects else ""
    matched = next((p for p in prefixes if _starts(first, p)), prefix)
    title = f"{prefix} {first[len(matched):].strip()}" if subjects else f"{prefix} work"
    body = f"Implements #{key}"
    if body_extra:
        body = f"{body}\n\n{body_extra}"
    errors = closing_keyword_errors(key, [title, body, *messages], repo_config.issue_key, allowed_hosts)
    if errors:
        raise WorkflowError("; ".join(errors))
    return forge.create_pr(head=branch, base=base, title=title, body=body)
