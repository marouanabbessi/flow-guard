"""Trusted PR verifier use case — checks PR metadata without executing PR code.

Runs from the protected base branch / trusted workflow. Verifies base/type, traceability,
commit prefixes, closing-keyword safety across title/body/all commit messages, and that the
linked issue is open. Repo selectors are read from the PR base commit, not the working tree.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from flow.domain.model.config import RepoConfig
from flow.domain.model.issue_key import IssueKey
from flow.domain.services.closing_keywords import closing_keyword_errors


TRUSTED_BOT_AUTHORS = frozenset({"dependabot[bot]"})


@dataclass
class VerifyResult:
    errors: list[str] = field(default_factory=list)
    issue_key: str = ""
    head: str = ""

    @property
    def ok(self) -> bool:
        return not self.errors


def _repo_config_from_base(forge: Any, base_sha: str, base_ref: str) -> RepoConfig:
    for ref in (base_sha, base_ref):
        if not ref:
            continue
        try:
            raw = forge.get_file_content(".agents/flow.json", ref)
        except Exception:
            raw = None
        if raw:
            try:
                return RepoConfig.from_dict(json.loads(raw))
            except Exception:
                return RepoConfig()
    return RepoConfig()


def verify_pr(
    pr_number: int,
    repo_config: RepoConfig | None,
    forge: Any,
    default_branch: str = "main",
    allowed_bases: set[str] | None = None,
) -> VerifyResult:
    result = VerifyResult()
    pr = forge.get_pr(pr_number)
    if not pr:
        result.errors.append(f"PR #{pr_number} not found")
        return result
    head = str(((pr.get("head") or {}).get("ref")) or "")
    base = str(((pr.get("base") or {}).get("ref")) or "")
    base_sha = str(((pr.get("base") or {}).get("sha")) or "")
    result.head = head
    bases = set(allowed_bases) if allowed_bases else {default_branch}
    if base not in bases:
        result.errors.append(
            f"PR base is {base!r}, expected one of {', '.join(sorted(bases))}"
        )
    if repo_config is None:
        repo_config = _repo_config_from_base(forge, base_sha, base)
    commits = forge.list_pr_commits(pr_number)
    messages: list[str] = []
    subjects: list[str] = []
    for commit in commits:
        message = str(
            ((commit.get("commit") or {}).get("message")) or commit.get("message") or ""
        )
        messages.append(message)
        lines = message.splitlines()
        subjects.append(lines[0] if lines else "")

    texts = [str(pr.get("title") or ""), str(pr.get("body") or ""), *messages]
    author = str(((pr.get("user") or {}).get("login")) or "")
    if author in TRUSTED_BOT_AUTHORS:
        # Dependency bots cannot follow the human branch/issue convention; still reject
        # closing keywords so a bot PR can never auto-close an issue.
        result.errors.extend(closing_keyword_errors("", texts))
        return result
    if "/" not in head:
        result.errors.append(f"head branch {head!r} does not match <type>/<key>")
        return result
    branch_type, branch_key = head.split("/", 1)
    from flow.application.services.traceability_service import ALLOWED_BRANCH_TYPES

    if branch_type not in ALLOWED_BRANCH_TYPES:
        result.errors.append(
            f"head branch type {branch_type!r} is not allowed "
            f"(allowed: {', '.join(sorted(ALLOWED_BRANCH_TYPES))})"
        )
    if pr.get("draft") is True:
        result.errors.append("draft PR is not allowed")
    if not commits:
        result.errors.append("PR has no commits")

    if branch_type == "release":
        if not re.fullmatch(r"[A-Za-z0-9._-]+", branch_key):
            result.errors.append(f"release branch key {branch_key!r} is not a valid version")
        # Release PRs have no issue key; reject any closing keyword to avoid auto-closing issues.
        result.errors.extend(closing_keyword_errors("", texts))
        return result

    try:
        key = IssueKey.parse(branch_key, repo_config.issue_key).value
    except Exception as exc:
        result.errors.append(f"head branch {head!r} has no valid issue key: {exc}")
        return result
    result.issue_key = key
    other_refs = sorted({
        ref for text in texts
        for ref in re.findall(r"(?<![A-Za-z0-9_-])#(\d+)\b", text)
        if ref != key
    })
    if other_refs:
        result.errors.append(
            "PR references other issues: " + ", ".join(f"#{ref}" for ref in other_refs)
        )
    if branch_type not in ("hotfix",):
        from flow.application.services.traceability_service import branch_key as template_key

        if template_key(head, repo_config) != key:
            result.errors.append(
                f"head branch {head!r} does not match configured template {repo_config.branch!r}"
            )

    try:
        issue = forge.get_issue(key)
    except Exception as exc:
        result.errors.append(f"cannot read issue {key}: {exc}")
        issue = None
    if not issue:
        result.errors.append(f"issue {key} not found")
    elif str(issue.get("state", "")).lower() != "open":
        result.errors.append(f"issue {key} is not open (state={issue.get('state')!r})")

    prefix = repo_config.commit_prefix.format(key=key)
    for subject in subjects:
        if not subject.startswith(prefix):
            result.errors.append(f"commit subject missing prefix {prefix}: {subject!r}")

    result.errors.extend(closing_keyword_errors(key, texts))
    return result
