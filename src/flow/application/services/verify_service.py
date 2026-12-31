"""Trusted PR verifier use case — checks PR metadata without executing PR code.

Runs from the protected base branch / trusted workflow. Verifies base/type, traceability,
commit prefixes, closing-keyword safety across title/body/all commit messages, protected
path ownership, branch ancestry and that the linked issue is open. Repo selectors are read
from the PR base commit, not the working tree.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from typing import Any

from flow.domain.model.config import RepoConfig
from flow.domain.model.issue_key import IssueKey
from flow.domain.services.closing_keywords import closing_keyword_errors


TRUSTED_BOT_AUTHORS = frozenset({"dependabot[bot]"})
PROTECTED_PREFIXES = (
    ".github/workflows/",
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".agents/",
)
TECH_KEY_DENY = frozenset({
    "UTF", "SHA", "CVE", "ISO", "RFC", "AES", "HTTP", "HTTPS", "TLS", "SSL",
    "IP", "MD", "X", "T", "U",
})
RELEASE_VERSION_RE = re.compile(r"v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?")


@dataclass
class VerifyResult:
    errors: list[str] = field(default_factory=list)
    issue_key: str = ""
    head: str = ""

    @property
    def ok(self) -> bool:
        return not self.errors


def _repo_config_from_base(
    forge: Any, base_sha: str, base_ref: str
) -> tuple[RepoConfig, str | None]:
    if not hasattr(forge, "get_file_content"):
        return RepoConfig(), None
    refs = [base_sha] if base_sha else ([base_ref] if base_ref else [])
    for ref in refs:
        try:
            raw = forge.get_file_content(".agents/flow.json", ref)
        except Exception as exc:
            return RepoConfig(), f"cannot read repo config from base commit {ref}: {exc}"
        if raw:
            try:
                return RepoConfig.from_dict(json.loads(raw)), None
            except Exception as exc:
                return RepoConfig(), f"invalid repo config on base commit: {exc}"
    return RepoConfig(), None


def extract_issue_refs(
    texts: list[str], repo_config: RepoConfig, *, include_brackets: bool = False
) -> set[str]:
    """Extract issue-like references while ignoring common technical false positives."""
    refs: set[str] = set()
    for text in texts:
        refs.update(
            re.findall(r"https?://github\.com/[^/\s]+/[^/\s]+/issues/(\d+)", text)
        )
        refs.update(
            re.findall(r"\b[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#(\d+)\b", text)
        )
        for match in re.finditer(r"(?<![A-Za-z0-9_-])#(\d+)\b", text):
            number = match.group(1)
            prefix = text[: match.start()].rstrip().lower()
            if prefix.endswith("pr") or prefix.endswith("pull request"):
                continue
            if len(number) == 6 and all(c in "0123456789abcdefABCDEF" for c in number):
                if prefix.endswith(":"):
                    continue
            refs.add(number)
        for match in re.finditer(r"\b([A-Z][A-Z0-9]{1,}-\d+)\b", text):
            ref = match.group(1)
            if ref.split("-", 1)[0] in TECH_KEY_DENY:
                continue
            try:
                if not re.fullmatch(repo_config.issue_key, ref):
                    continue
            except re.error:
                pass
            refs.add(ref)
        if include_brackets:
            refs.update(re.findall(r"\[(\d+)\]", text))
    return refs


def _other_issue_refs(
    pr_texts: list[str],
    commit_messages: list[str],
    key: str,
    repo_config: RepoConfig,
) -> list[str]:
    refs = extract_issue_refs(pr_texts, repo_config)
    refs |= extract_issue_refs(commit_messages, repo_config, include_brackets=True)
    target = key.lstrip("#").lower()
    return sorted(ref for ref in refs if ref.lstrip("#").lower() != target)


def _protected_path(path: str) -> bool:
    normalized = path.lstrip("/")
    return any(
        normalized == prefix.rstrip("/") or normalized.startswith(prefix)
        for prefix in PROTECTED_PREFIXES
    )


def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                i += 2
                if i < len(pattern) and pattern[i] == "/":
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


def _codeowners_match(pattern: str, path: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    anchored = p.startswith("/")
    p = p.lstrip("/")
    dir_only = p.endswith("/")
    if dir_only:
        p = p.rstrip("/")
    if not p:
        return False
    if not anchored and "/" not in p:
        parts = path.split("/")
        if dir_only:
            return any(fnmatch.fnmatch(part, p) for part in parts)
        return any(fnmatch.fnmatch(part, p) for part in parts)
    regex = _glob_to_regex(p)
    # A pattern matching a directory owns everything below it.
    return re.fullmatch(regex + r"(?:/.*)?", path) is not None


def _codeowners_owners(codeowners: str, path: str) -> list[str]:
    owners: list[str] = []
    for raw in codeowners.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if _codeowners_match(parts[0], path):
            owners = [p.lstrip("@") for p in parts[1:]]
    return owners


def _protected_path_errors(
    forge: Any,
    pr_number: int,
    base_sha: str,
    base_ref: str,
    author: str,
    *,
    allow_workflows_for_bot: bool = False,
) -> list[str]:
    lister = getattr(forge, "list_pr_files", None)
    if not callable(lister):
        return ["forge adapter cannot list PR files (fail closed)"]
    try:
        files = lister(pr_number)
    except Exception as exc:
        return [f"cannot list PR files: {exc}"]
    changed: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        for key in ("filename", "path", "previous_filename"):
            value = str(item.get(key) or "")
            if value and value not in changed:
                changed.append(value)
    protected = [p for p in changed if p and _protected_path(p)]
    if not protected:
        return []
    if author in TRUSTED_BOT_AUTHORS and allow_workflows_for_bot:
        protected = [p for p in protected if not p.lstrip("/").startswith(".github/workflows/")]
        if not protected:
            return []
    codeowners: str | None = None
    for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        try:
            content = forge.get_file_content(candidate, base_sha or base_ref)
        except Exception:
            content = None
        if content is not None:
            codeowners = content
            break
    if codeowners is None or not codeowners.strip():
        return [
            "PR modifies protected paths but CODEOWNERS is missing/empty on the base branch: "
            + ", ".join(protected)
        ]
    errors: list[str] = []
    for path in protected:
        owners = _codeowners_owners(codeowners, path)
        if not owners:
            errors.append(f"protected path {path!r} has no CODEOWNERS owner")
        elif author.lower() not in {o.lower() for o in owners}:
            errors.append(
                f"PR modifies protected path {path!r} owned by "
                f"{', '.join('@' + o for o in owners)}; author {author!r} is not an owner"
            )
    return errors


def _allowed_bases_for_branch(
    branch_type: str, process: str, default_branch: str
) -> set[str]:
    if process == "git-flow":
        if branch_type in ("release", "hotfix"):
            return {"main"}
        return {"develop"}
    return {default_branch}


def _check_ancestry(
    forge: Any, base: str, head: str, result: VerifyResult
) -> None:
    comparer = getattr(forge, "compare_branches", None)
    if not callable(comparer):
        result.errors.append("forge adapter cannot compare branches (fail closed)")
        return
    if not base or not head:
        result.errors.append("cannot verify branch ancestry without base/head refs")
        return
    try:
        comparison = comparer(base, head)
    except Exception as exc:
        result.errors.append(f"cannot compare {base}...{head}: {exc}")
        return
    status = str((comparison or {}).get("status") or "")
    if status in ("behind", "diverged"):
        result.errors.append(
            f"head branch {head!r} is not up to date with base {base!r} (status={status})"
        )
    elif status == "identical":
        result.errors.append("PR has no commits")
    elif status != "ahead":
        result.errors.append(
            f"cannot verify branch ancestry for {base}...{head} (status={status or 'missing'})"
        )


def verify_pr(
    pr_number: int,
    repo_config: RepoConfig | None,
    forge: Any,
    default_branch: str = "main",
    allowed_bases: set[str] | None = None,
    process: str | None = None,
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
    if repo_config is None:
        repo_config, config_error = _repo_config_from_base(forge, base_sha, base)
        if config_error:
            result.errors.append(config_error)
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

    pr_texts = [str(pr.get("title") or ""), str(pr.get("body") or "")]
    texts = [*pr_texts, *messages]
    author = str(((pr.get("user") or {}).get("login")) or "")
    if pr.get("draft") is True:
        result.errors.append("draft PR is not allowed")
    if not commits:
        result.errors.append("PR has no commits")

    effective_process = process or repo_config.process

    if author in TRUSTED_BOT_AUTHORS:
        # Dependency bots cannot follow the human branch/issue convention, but base,
        # ancestry, draft/empty, closing keywords and non-workflow protected paths still apply.
        bot_bases = {default_branch}
        if base not in bot_bases:
            result.errors.append(
                f"PR base is {base!r}, expected {default_branch!r} for trusted bots"
            )
        _check_ancestry(forge, base, head, result)
        result.errors.extend(closing_keyword_errors("", texts))
        result.errors.extend(
            _protected_path_errors(
                forge, pr_number, base_sha, base, author,
                allow_workflows_for_bot=True,
            )
        )
        return result

    if effective_process == "git-flow" and head == "main" and base == "develop":
        # Merge-back PR: main -> develop.
        _check_ancestry(forge, base, head, result)
        result.errors.extend(closing_keyword_errors("", texts))
        result.errors.extend(
            _protected_path_errors(forge, pr_number, base_sha, base, author)
        )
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
    bases = (
        set(allowed_bases)
        if allowed_bases
        else _allowed_bases_for_branch(branch_type, effective_process, default_branch)
    )
    if base not in bases:
        result.errors.append(
            f"PR base is {base!r}, expected one of {', '.join(sorted(bases))}"
        )
    result.errors.extend(
        _protected_path_errors(forge, pr_number, base_sha, base, author)
    )
    _check_ancestry(forge, base, head, result)

    if branch_type == "release" and effective_process == "git-flow":
        if not RELEASE_VERSION_RE.fullmatch(branch_key):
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
    other_refs = _other_issue_refs(pr_texts, messages, key, repo_config)
    if other_refs:
        result.errors.append(
            "PR references other issues: "
            + ", ".join(
                f"#{ref}" if ref.isdigit() else ref for ref in other_refs
            )
        )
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
    elif "pull_request" in issue:
        result.errors.append(f"issue key {key} refers to a pull request, not an issue")
    elif str(issue.get("state", "")).lower() != "open":
        result.errors.append(f"issue {key} is not open (state={issue.get('state')!r})")

    prefix = repo_config.commit_prefix.format(key=key)
    for subject in subjects:
        if not subject.startswith(prefix):
            result.errors.append(f"commit subject missing prefix {prefix}: {subject!r}")

    result.errors.extend(closing_keyword_errors(key, texts))
    return result
