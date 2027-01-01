"""Workflow and traceability checks — consolidate the old bash checkers.

``check_workflow`` validates the active machine, repo config selectors and the catalog.
``check_traceability`` verifies the current branch name and commit subjects against the
configured issue-key pattern, branch template and commit prefix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from flow.domain.model.config import RepoConfig
from flow.domain.model.issue_key import IssueKey
from flow.domain.services.state_machine import StateMachine


ALLOWED_BRANCH_TYPES = frozenset({
    "feature",
    "fix",
    "task",
    "hotfix",
    "docs",
    "chore",
    "refactor",
    "test",
    "perf",
    "build",
    "ci",
    "style",
    "release",
})


@dataclass
class CheckResult:
    errors: list[str]
    checked: int

    @property
    def ok(self) -> bool:
        return not self.errors


def _template_regex(template: str, key_pattern: str) -> re.Pattern[str]:
    parts = template.split("{key}")
    if len(parts) != 2:
        raise ValueError("branch template must contain exactly one {key}")
    before, after = parts
    if template.count("{type}") > 1:
        raise ValueError("branch template may contain at most one {type}")
    if "{type}" in before:
        before = re.escape(before).replace(
            r"\{type\}", r"(?P<type>[A-Za-z0-9_-]+)", 1
        )
        after = re.escape(after).replace(r"\{type\}", r"(?P=type)")
    else:
        before = re.escape(before)
        after = re.escape(after).replace(
            r"\{type\}", r"(?P<type>[A-Za-z0-9_-]+)", 1
        )
    return re.compile(f"^{before}(?P<key>{key_pattern}){after}$", re.IGNORECASE)


def branch_parts(branch: str, repo_config: RepoConfig) -> tuple[str, str] | None:
    version_pattern = r"v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?"
    patterns = [repo_config.issue_key]
    if "release" in (branch or ""):
        patterns.append(version_pattern)
    for pattern in patterns:
        try:
            regex = _template_regex(repo_config.branch, pattern)
        except (re.error, ValueError):
            return None
        match = regex.match(branch or "")
        if not match:
            continue
        groups = match.groupdict()
        branch_type = groups.get("type") or (
            branch.split("/", 1)[0] if "/" in branch else ""
        )
        key = match.group("key")
        return branch_type, key
    return None


def branch_key(branch: str, repo_config: RepoConfig) -> str | None:
    parts = branch_parts(branch, repo_config)
    if parts is None:
        return None
    branch_type, key = parts
    if "{type}" in repo_config.branch and branch_type not in ALLOWED_BRANCH_TYPES:
        return None
    try:
        return IssueKey.parse(key, repo_config.issue_key).value
    except Exception:
        try:
            if re.fullmatch(repo_config.issue_key, key, re.IGNORECASE):
                normalized = key.lstrip("#")
                if normalized.isdigit():
                    candidate = str(int(normalized))
                    if re.fullmatch(repo_config.issue_key, candidate, re.IGNORECASE):
                        normalized = candidate
                return normalized
        except re.error:
            pass
        return None


def release_branch_valid(branch: str, repo_config: RepoConfig) -> bool:
    parts = branch_parts(branch, repo_config)
    if parts is None:
        return False
    branch_type, version = parts
    return branch_type == "release" and bool(
        re.fullmatch(r"v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?", version)
    )


def _issue_key_has_anchor(pattern: str) -> bool:
    in_class = False
    class_start = -1
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            if i + 1 < len(pattern):
                nxt = pattern[i + 1]
                if not in_class and nxt in "AZz":
                    return True
                i += 2
                continue
            i += 1
            continue
        if not in_class and pattern.startswith("(?#", i):
            end = pattern.find(")", i + 3)
            if end == -1:
                return False
            i = end + 1
            continue
        if ch == "[" and not in_class:
            in_class = True
            class_start = i
            i += 1
            if i < len(pattern) and pattern[i] == "^":
                i += 1
            if i < len(pattern) and pattern[i] == "]":
                i += 1
            continue
        if ch == "]" and in_class:
            in_class = False
            class_start = -1
        elif not in_class and ch in "^$":
            return True
        i += 1
    return False

def validate_repo_config(
    repo_config: RepoConfig,
    *,
    states: tuple[str, ...] | list[str] | None = None,
) -> list[str]:
    """Shared repo-config validation used by every entrypoint."""
    errors: list[str] = []
    if repo_config.ignored_keys:
        errors.append(
            "contains trusted-only keys: " + ", ".join(repo_config.ignored_keys)
        )
    if repo_config.docs not in ("repo", "none"):
        errors.append(f"docs backend {repo_config.docs!r} is not supported")
    if not repo_config.docs_path:
        errors.append("docs_path must not be empty")
    elif repo_config.docs == "repo" and "{key}" not in repo_config.docs_path:
        errors.append("docs_path must contain {key} when docs backend is 'repo'")
    if states is None:
        try:
            from flow.bootstrap import active_machine

            states = active_machine(repo_config.process).states
        except Exception:
            errors.append(f"process {repo_config.process!r} is unknown")
            states = None
    if not isinstance(repo_config.state_map, dict) or not repo_config.state_map:
        errors.append("state_map must cover exactly the active machine states")
    else:
        if any(
            not isinstance(k, str) or not isinstance(v, str) or not v.strip()
            for k, v in repo_config.state_map.items()
        ):
            errors.append("state_map labels must be non-empty strings")
        if states is not None:
            missing = [s for s in states if s not in repo_config.state_map]
            unknown = [s for s in repo_config.state_map if s not in states]
            if missing:
                errors.append(f"state_map missing states: {', '.join(missing)}")
            if unknown:
                errors.append(f"state_map has unknown states: {', '.join(unknown)}")
    if repo_config.branch.count("{key}") != 1 or repo_config.branch.count("{type}") != 1:
        errors.append("branch template must contain exactly one {key} and one {type}")
    if re.search(r"\{(?!key\}|type\})[^}]*\}", repo_config.branch):
        errors.append("branch template contains unknown placeholders")
    if not repo_config.commit_prefix or repo_config.commit_prefix.count("{key}") != 1:
        errors.append("commit_prefix must be a non-empty string containing exactly one {key}")
    if re.search(r"\{(?!key\})[^}]*\}", repo_config.commit_prefix):
        errors.append("commit_prefix contains unknown placeholders")
    if not repo_config.issue_key or not repo_config.issue_key.strip():
        errors.append("issue_key pattern must not be empty")
    else:
        try:
            re.compile(repo_config.issue_key)
        except re.error as exc:
            errors.append(f"issue_key pattern is not a valid regex: {exc}")
        if _issue_key_has_anchor(repo_config.issue_key):
            errors.append("issue_key pattern must not contain anchors")
    try:
        _template_regex(repo_config.branch, repo_config.issue_key)
    except (re.error, ValueError) as exc:
        errors.append(f"branch template is invalid: {exc}")
    try:
        repo_config.branch.format(key="1", type="feature")
    except (KeyError, ValueError, IndexError) as exc:
        errors.append(f"branch template is invalid: {exc}")
    try:
        repo_config.commit_prefix.format(key="1")
    except (KeyError, ValueError, IndexError) as exc:
        errors.append(f"commit_prefix template is invalid: {exc}")
    return errors


def check_workflow(sm: StateMachine, repo_config: RepoConfig) -> CheckResult:
    errors: list[str] = []
    if repo_config.process != sm.name:
        errors.append(
            f"repo config selects process {repo_config.process!r} but active machine is {sm.name!r}"
        )
    errors.extend(validate_repo_config(repo_config, states=sm.states))
    return CheckResult(errors=errors, checked=6)


def check_traceability(
    branch: str,
    commit_subjects: list[str],
    repo_config: RepoConfig,
    expected_key: str | None = None,
) -> CheckResult:
    errors: list[str] = validate_repo_config(repo_config)
    if errors:
        return CheckResult(errors=errors, checked=1 + len(commit_subjects))
    parts = branch_parts(branch, repo_config)
    branch_type = parts[0] if parts else (
        branch.split("/", 1)[0] if "/" in (branch or "") else ""
    )
    if branch_type == "release" and repo_config.process != "git-flow":
        errors.append("release branches are only supported by the git-flow process")
        return CheckResult(errors=errors, checked=1 + len(commit_subjects))
    if branch_type == "release" and repo_config.process == "git-flow":
        if not release_branch_valid(branch, repo_config):
            errors.append(
                f"release branch {branch!r} must match template {repo_config.branch!r} "
                "with a valid version"
            )
        if expected_key is not None:
            errors.append("release branches are version-keyed; --issue is not allowed")
        return CheckResult(errors=errors, checked=1 + len(commit_subjects))
    key = branch_key(branch, repo_config)
    if key is None:
        if (
            "{type}" in repo_config.branch
            and "/" in (branch or "")
            and branch.split("/", 1)[0] not in ALLOWED_BRANCH_TYPES
        ):
            errors.append(
                f"branch type {branch.split('/', 1)[0]!r} is not allowed "
                f"(allowed: {', '.join(sorted(ALLOWED_BRANCH_TYPES))})"
            )
        else:
            errors.append(
                f"branch {branch!r} does not match template {repo_config.branch!r} with "
                f"issue-key pattern {repo_config.issue_key!r}"
            )
    if expected_key is not None:
        try:
            expected = IssueKey.parse(expected_key, repo_config.issue_key).value
        except Exception as exc:
            errors.append(f"invalid expected issue key {expected_key!r}: {exc}")
            expected = None
        if expected is not None:
            if key is not None and key.casefold() != expected.casefold():
                errors.append(f"branch key {key!r} does not match expected issue {expected!r}")
            key = expected
    if key is not None:
        raw_key = parts[1] if parts else key
        try:
            prefixes = {
                repo_config.commit_prefix.format(key=key),
                repo_config.commit_prefix.format(key=raw_key),
            }
        except (KeyError, ValueError) as exc:
            errors.append(f"commit_prefix template is invalid: {exc}")
            prefixes = set()
        if prefixes:
            primary = repo_config.commit_prefix.format(key=key)
            for subject in commit_subjects:
                matched = any(subject.startswith(prefix) for prefix in prefixes)
                if not matched and not key.isdigit():
                    matched = any(
                        subject.casefold().startswith(prefix.casefold())
                        for prefix in prefixes
                    )
                if not matched:
                    errors.append(f"commit subject missing prefix {primary}: {subject!r}")
    return CheckResult(errors=errors, checked=1 + len(commit_subjects))
