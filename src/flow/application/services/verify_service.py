"""Trusted PR verifier use case — checks PR metadata without executing PR code.

Runs from the protected base branch / trusted workflow. Verifies base/type, traceability,
commit prefixes, closing-keyword safety across title/body/all commit messages, protected
path ownership, branch ancestry and that the linked issue is open. Repo selectors are read
from the PR base commit, not the working tree.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from flow.domain.model.config import RepoConfig
from flow.domain.model.issue_key import IssueKey
from flow.domain.services.closing_keywords import (
    DEFAULT_ISSUE_HOSTS,
    TECH_KEY_DENY,
    closing_keyword_errors,
    is_prose_keyed,
    is_technical_key,
    pattern_has_literal_prefix,
)


TRUSTED_BOT_AUTHORS = frozenset({"dependabot[bot]"})
PROTECTED_PREFIXES = (
    ".github/workflows/",
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".agents/",
)

RELEASE_VERSION_RE = re.compile(r"v?\d+(?:\.\d+)+(?:[-+][A-Za-z0-9.-]+)?")


@dataclass
class VerifyResult:
    errors: list[str] = field(default_factory=list)
    issue_key: str = ""
    head: str = ""

    @property
    def ok(self) -> bool:
        return not self.errors


def _repo_config_errors(cfg: RepoConfig) -> list[str]:
    from flow.application.services.traceability_service import validate_repo_config

    return [f"repo config {error}" for error in validate_repo_config(cfg)]


def _repo_config_from_base(
    forge: Any, base_sha: str, base_ref: str
) -> tuple[RepoConfig, str | None]:
    if not hasattr(forge, "get_file_content"):
        return RepoConfig(), "forge adapter cannot read repo config from base commit (fail closed)"
    if not base_sha:
        return RepoConfig(), "cannot read repo config without base commit sha (fail closed)"
    try:
        raw = forge.get_file_content(".agents/flow.json", base_sha)
    except Exception as exc:
        return RepoConfig(), f"cannot read repo config from base commit {base_sha}: {exc}"
    if raw is None:
        return RepoConfig(), "repo config .agents/flow.json missing on base commit"
    if raw == "":
        return RepoConfig(), f"repo config .agents/flow.json is empty on base commit {base_sha}"
    try:
        cfg = RepoConfig.from_dict(json.loads(raw))
    except Exception as exc:
        return RepoConfig(), f"invalid repo config on base commit: {exc}"
    cfg_errors = _repo_config_errors(cfg)
    if cfg_errors:
        return RepoConfig(), "; ".join(cfg_errors)
    return cfg, None


def _normalize_host(host: str) -> str | None:
    text = host.strip()
    if "@" in text:
        return None
    if ":" in text and not text.startswith("["):
        name, port = text.rsplit(":", 1)
        if not port.isdigit():
            return None
        text = name
    text = text.casefold().rstrip(".")
    if text.startswith("www."):
        text = text[4:]
    return text or None


def _issue_host_allowed(host: str, allowed_hosts: tuple[str, ...] | None) -> bool:
    hosts = {
        normalized
        for h in (DEFAULT_ISSUE_HOSTS if allowed_hosts is None else allowed_hosts)
        if (normalized := _normalize_host(h)) is not None
    }
    candidate = _normalize_host(host)
    return candidate is not None and candidate in hosts


_HEX_LOCAL_RE = re.compile(
    r"(?:(?<![A-Za-z-])(?P<kw>background|border|outline|box-shadow|text-shadow|"
    r"text-decoration|column-rule|caret|accent|fill|stroke|color|colour)"
    r"(?:-[a-z]+)*\s*[:=(]\s*"
    r"|(?<![A-Za-z0-9_-])(?P<kw3>--[A-Za-z0-9_-]+)\s*:\s*"
    r"|(?<![A-Za-z-])(?P<kw2>hex)\s+)"
    r"(?P<val>[^;\n]*)$",
    re.IGNORECASE,
)
_PROSE_CUES = frozenset({
    "see", "fix", "fixes", "fixed", "close", "closes", "closed", "resolve",
    "resolves", "resolved", "refs", "references", "related", "issue", "ticket",
    "bug", "duplicate", "implements", "the", "a", "an",
})
_CSS_WORD_RE = re.compile(r"[A-Za-z][A-Za-z-]*")
_CSS_ALLOWED_WORDS = frozenset({
    "red", "blue", "green", "white", "black", "gray", "grey", "yellow", "orange",
    "purple", "pink", "brown", "cyan", "magenta", "silver", "gold", "navy", "teal",
    "olive", "maroon", "lime", "aqua", "fuchsia", "indigo", "violet", "coral",
    "salmon", "tomato", "crimson", "khaki", "beige", "ivory", "linen", "tan",
    "turquoise", "orchid", "plum", "azure", "bisque", "chocolate", "peru", "sienna",
    "transparent", "currentcolor", "inherit", "initial", "unset", "revert",
    "solid", "dashed", "dotted", "double", "groove", "ridge", "inset", "outset",
    "hidden", "center", "left", "right", "repeat", "no-repeat", "repeat-x",
    "repeat-y", "cover", "contain", "url", "var", "calc", "rgb", "rgba", "hsl",
    "hsla", "hwb", "lab", "lch", "oklab", "oklch", "color", "color-mix",
    "light-dark", "clamp", "min", "max", "env", "attr", "circle", "ellipse",
    "polygon", "path", "border-box", "padding-box", "content-box", "ease",
    "ease-in", "ease-out", "ease-in-out", "linear", "infinite", "alternate",
    "forwards", "backwards", "both", "running", "paused", "scroll", "pointer",
    "default", "move", "grab", "grabbing", "crosshair", "help", "wait",
    "progress", "vertical", "horizontal", "stretch", "flex", "grid", "serif",
    "sans-serif", "monospace", "cursive", "fantasy", "system-ui", "ui-serif",
    "ui-sans-serif", "ui-monospace", "ui-rounded", "math", "emoji", "lighter",
    "bolder", "uppercase", "lowercase", "capitalize", "underline", "overline",
    "line-through", "wavy", "visible", "collapse", "separate", "blur", "spread",
    "offset", "alpha", "hue", "saturation", "lightness", "to", "px", "em",
    "rem", "ex", "ch", "vw", "vh", "vmin", "vmax", "cm", "mm", "q", "pt", "pc",
    "in", "fr", "s", "ms", "hz", "khz", "dpi", "dpcm", "dppx", "deg", "rad",
    "grad", "turn", "d", "w", "h", "cqw", "cqh", "cqi", "cqb", "cqmin", "cqmax",
    "svw", "svh", "lvw", "lvh", "dvw", "dvh", "srgb", "srgb-linear",
    "display-p3", "a98-rgb", "prophoto-rgb", "rec2020", "xyz", "xyz-d50",
    "xyz-d65", "from", "in",
})
_CSS_COLOR_FUNCTIONS = frozenset({
    "var", "color-mix", "light-dark", "rgb", "rgba", "hsl", "hsla", "hwb",
    "lab", "lch", "oklab", "oklch", "calc", "clamp", "min", "max", "env", "attr",
})


def _is_css_hex_context(segment: str, previous_line: str = "") -> bool:
    match = _HEX_LOCAL_RE.search(segment)
    if not match:
        return False
    before = segment[: match.start()]
    if re.search(r"""\bstyle\s*=\s*["'][^"']*$""", before):
        before = ""
    else:
        last = max(before.rfind(ch) for ch in ";,{")
        if last >= 0:
            prev_chunk = before[:last]
            prev_words = re.findall(r"[A-Za-z]+", prev_chunk)
            if prev_words and prev_words[-1].lower() in _PROSE_CUES:
                return False
            before = before[last + 1 :]
    if before.strip():
        if not re.fullmatch(
            r"\s*(?:--?[A-Za-z][A-Za-z0-9_-]*\s*:\s*[^;]*;\s*)*", before
        ):
            selector = re.fullmatch(r"\s*([^{}]*?)\{\s*", before)
            if not selector or selector.group(1).strip().lower() in _PROSE_CUES:
                return False
    if previous_line:
        words = re.findall(r"[A-Za-z]+", previous_line)
        if words and words[-1].lower() in _PROSE_CUES:
            return False
    raw_value = match.group("val")
    keyword = (match.group("kw") or match.group("kw2") or "").lower()
    single_color = keyword in ("color", "colour", "fill", "stroke")
    if single_color and "url(" in raw_value.lower():
        return False
    if single_color and "/" in raw_value:
        return False
    value = re.sub(r"#[0-9A-Fa-f]{3,8}\b", " ", raw_value)
    value = re.sub(r"--[A-Za-z0-9_-]+", " ", value)
    if not single_color:
        value = re.sub(r"url\([^)]*\)", " ", value, flags=re.IGNORECASE)
    words = _CSS_WORD_RE.findall(value)
    if single_color and words:
        if words[0].lower() not in _CSS_COLOR_FUNCTIONS:
            return False
        for word in words:
            lowered = word.lower()
            if lowered in _CSS_ALLOWED_WORDS or lowered.endswith("-gradient"):
                continue
            return False
        return True
    for word in words:
        lowered = word.lower()
        if lowered in _CSS_ALLOWED_WORDS or lowered.endswith("-gradient"):
            continue
        return False
    return True


def extract_issue_refs(
    texts: list[str],
    repo_config: RepoConfig,
    *,
    include_brackets: bool = False,
    allowed_hosts: tuple[str, ...] | None = None,
) -> set[str]:
    """Extract issue-like references while ignoring common technical false positives."""
    refs: set[str] = set()
    for text in texts:
        for match in re.finditer(
            r"https?://([^/\s]+)/[^/\s]+/[^/\s]+/issues/(\d+)(?![A-Za-z0-9_-])",
            text,
            re.IGNORECASE,
        ):
            if _issue_host_allowed(match.group(1), allowed_hosts):
                refs.add(match.group(2))
        refs.update(
            re.findall(r"\b[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#(\d+)\b", text)
        )
        for match in re.finditer(r"(?<![A-Za-z0-9_-])#(\d+)(?![A-Za-z0-9_-])", text):
            number = match.group(1)
            prefix = text[: match.start()].rstrip().lower()
            if prefix.endswith("pr") or prefix.endswith("pull request"):
                continue
            if len(number) in (3, 4, 6, 8) and all(
                c in "0123456789abcdefABCDEF" for c in number
            ):
                before_text = text[: match.start()]
                parts = before_text.split("\n")
                segment = parts[-1]
                previous_line = parts[-2].strip() if len(parts) > 1 else ""
                if _is_css_hex_context(segment, previous_line):
                    continue
            refs.add(number)
        keyed_matches: list[tuple[str, int]] = [
            (m.group(1), m.start())
            for m in re.finditer(
                r"(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_.-]*-\d+)(?![A-Za-z0-9_-])",
                text,
            )
        ]
        if pattern_has_literal_prefix(repo_config.issue_key):
            try:
                for m in re.finditer(
                    r"(?<![A-Za-z0-9])([A-Za-z][A-Za-z0-9_.-]*-\d+)(?![A-Za-z0-9_-])",
                    text,
                    re.IGNORECASE,
                ):
                    keyed_matches.append((m.group(1), m.start()))
            except re.error:
                pass
        for ref, start_pos in keyed_matches:
            if start_pos > 0 and text[start_pos - 1] == "#":
                continue
            try:
                if not re.fullmatch(repo_config.issue_key, ref, re.IGNORECASE):
                    if pattern_has_literal_prefix(repo_config.issue_key):
                        inner = re.search(repo_config.issue_key, ref, re.IGNORECASE)
                        if not inner:
                            continue
                        if inner.start() > 0 and ref[inner.start() - 1].isalnum():
                            continue
                        ref = inner.group(0)
                    else:
                        continue
            except re.error:
                pass
            if is_technical_key(ref, repo_config.issue_key):
                continue
            if is_prose_keyed(ref):
                continue
            refs.add(ref)
        if include_brackets:
            # Only a leading subject prefix like "[99] ..." is a traceability ref;
            # bracketed numbers in bodies (footnotes/years) are ignored.
            first_line = text.splitlines()[0] if text.splitlines() else ""
            match = re.match(r"^\s*\[(\d+)\]", first_line)
            if match:
                refs.add(match.group(1))
    return refs


def _other_issue_refs(
    pr_texts: list[str],
    commit_messages: list[str],
    key: str,
    repo_config: RepoConfig,
    allowed_hosts: tuple[str, ...] | None = None,
) -> list[str]:
    refs = extract_issue_refs(pr_texts, repo_config, allowed_hosts=allowed_hosts)
    refs |= extract_issue_refs(
        commit_messages, repo_config, include_brackets=True, allowed_hosts=allowed_hosts
    )
    def normalize(value: str) -> str:
        text = value.lstrip("#").lower()
        return str(int(text)) if text.isdigit() else text
    target = normalize(key)
    return sorted(ref for ref in refs if normalize(ref) != target)


def _protected_path(path: str) -> bool:
    normalized = path.lstrip("/")
    for prefix in PROTECTED_PREFIXES:
        if prefix.endswith("/"):
            if normalized.startswith(prefix):
                return True
        elif normalized == prefix:
            return True
    return False


def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                prev_ok = i == 0 or pattern[i - 1] == "/"
                next_index = i + 2
                next_ok = next_index >= len(pattern) or pattern[next_index] == "/"
                i += 2
                if prev_ok and next_ok:
                    if i < len(pattern) and pattern[i] == "/":
                        out.append("(?:.*/)?")
                        i += 1
                    else:
                        out.append(".*")
                else:
                    out.append("[^/]*")
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


def _codeowners_pattern_valid(pattern: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    if "[" in p or "]" in p or "***" in p:
        return False
    return True


def _codeowners_match(pattern: str, path: str) -> bool:
    p = pattern.strip()
    if not _codeowners_pattern_valid(p):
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
        regex = "^" + _glob_to_regex(p) + "$"
        if dir_only:
            return any(re.fullmatch(regex, part) is not None for part in parts[:-1])
        return any(re.fullmatch(regex, part) is not None for part in parts)
    regex = _glob_to_regex(p)
    if dir_only:
        return re.fullmatch(regex + r"/.+", path) is not None
    descend = p.endswith("**") or not (p.endswith("*") or p.endswith("?"))
    if descend:
        regex = regex + r"(?:/.*)?"
    return re.fullmatch(regex, path) is not None


def _valid_owner_token(token: str) -> bool:
    if token.startswith("@@"):
        return False
    if token.startswith("@"):
        login = token[1:]
        return bool(login) and "/" not in login
    return "@" in token and not token.startswith("@")


def _codeowners_owners(codeowners: str, path: str) -> list[str]:
    owners: list[str] = []
    for raw in codeowners.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if _codeowners_match(parts[0], path):
            owners = list(parts[1:])
    return owners


def _protected_path_errors(
    forge: Any,
    pr_number: int,
    base_sha: str,
    base_ref: str,
    author: str,
    *,
    allow_workflows_for_bot: bool = False,
    human_actors: tuple[str, ...] | None = None,
    files: list[Any] | None = None,
) -> list[str]:
    if files is None:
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
    if not base_sha:
        return ["cannot read CODEOWNERS without base commit sha (fail closed)"]
    codeowners: str | None = None
    for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        try:
            content = forge.get_file_content(candidate, base_sha)
        except Exception as exc:
            return [f"cannot read CODEOWNERS {candidate}: {exc} (fail closed)"]
        if content is not None:
            codeowners = content
            break
    if codeowners is None or not codeowners.strip():
        return [
            "PR modifies protected paths but CODEOWNERS is missing/empty on the base branch: "
            + ", ".join(protected)
        ]
    if not human_actors:
        return [
            "PR modifies protected paths but no human_actors are configured "
            "(trusted config or repo config; fail closed)"
        ]
    humans = {a.lstrip("@").casefold() for a in human_actors}
    errors: list[str] = []
    for path in protected:
        tokens = _codeowners_owners(codeowners, path)
        if not tokens:
            errors.append(f"protected path {path!r} has no CODEOWNERS owner")
            continue
        invalid: list[str] = []
        non_human: list[str] = []
        bot_owner: list[str] = []
        logins: list[str] = []
        for token in tokens:
            if token.startswith("@@"):
                invalid.append(token)
            elif token.startswith("@"):
                login = token[1:]
                if not login or "/" in login:
                    invalid.append(token)
                    continue
                logins.append(login)
                if login.casefold().endswith("[bot]"):
                    bot_owner.append(token)
                elif humans is not None and login.casefold() not in humans:
                    non_human.append(token)
            else:
                invalid.append(token)
        if invalid:
            errors.append(
                f"protected path {path!r} has invalid CODEOWNERS owners: {', '.join(invalid)}"
            )
            continue
        if non_human:
            errors.append(
                f"protected path {path!r} has owners not configured as human actors: "
                + ", ".join(non_human)
            )
            continue
        if bot_owner:
            errors.append(
                f"protected path {path!r} has bot owners: {', '.join(bot_owner)}"
            )
            continue
        if author.casefold() not in {login.casefold() for login in logins}:
            errors.append(
                f"PR modifies protected path {path!r} owned by "
                f"{', '.join('@' + login for login in logins)}; author {author!r} is not an owner"
            )
    return errors


def _allowed_bases_for_branch(
    branch_type: str, process: str, default_branch: str
) -> set[str]:
    if process == "git-flow":
        if branch_type in ("release", "hotfix"):
            return {default_branch}
        return {"develop"}
    return {default_branch}


def _check_ancestry(
    forge: Any,
    base: str,
    head: str,
    result: VerifyResult,
    *,
    base_sha: str = "",
    head_sha: str = "",
) -> None:
    comparer = getattr(forge, "compare_branches", None)
    if not callable(comparer):
        result.errors.append("forge adapter cannot compare branches (fail closed)")
        return
    if not base_sha or not head_sha:
        result.errors.append(
            "cannot verify branch ancestry without base/head commit SHAs (fail closed)"
        )
        return
    left = base_sha
    right = head_sha
    try:
        comparison = comparer(left, right)
    except Exception as exc:
        result.errors.append(f"cannot compare {left}...{right}: {exc}")
        return
    if not isinstance(comparison, dict):
        result.errors.append(
            f"cannot verify branch ancestry for {base}...{head} "
            "(malformed compare result; fail closed)"
        )
        return
    status = str(comparison.get("status") or "")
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
    human_actors: tuple[str, ...] | None = None,
    allowed_hosts: tuple[str, ...] | None = None,
) -> VerifyResult:
    result = VerifyResult()
    get_pr = getattr(forge, "get_pr", None)
    if not callable(get_pr):
        result.errors.append("forge adapter cannot read PR metadata (fail closed)")
        return result
    try:
        pr = get_pr(pr_number)
    except Exception as exc:
        result.errors.append(f"cannot read PR #{pr_number}: {exc} (fail closed)")
        return result
    if not pr:
        result.errors.append(f"PR #{pr_number} not found")
        return result
    if not isinstance(pr, dict):
        result.errors.append(f"PR #{pr_number} metadata is malformed (fail closed)")
        return result
    head_raw = pr.get("head")
    base_raw = pr.get("base")
    if not isinstance(head_raw, dict) or not isinstance(base_raw, dict):
        result.errors.append("PR head/base metadata is malformed (fail closed)")
    head_obj = head_raw if isinstance(head_raw, dict) else {}
    base_obj = base_raw if isinstance(base_raw, dict) else {}
    head = str(head_obj.get("ref") or "")
    base = str(base_obj.get("ref") or "")
    base_sha = str(base_obj.get("sha") or "")
    head_sha = str(head_obj.get("sha") or "")
    result.head = head
    head_repo_obj = head_obj.get("repo")
    base_repo_obj = base_obj.get("repo")
    if not isinstance(head_repo_obj, dict) or not isinstance(base_repo_obj, dict):
        result.errors.append(
            "PR head/base repository metadata is malformed (fail closed)"
        )
        head_repo_obj = head_repo_obj if isinstance(head_repo_obj, dict) else {}
        base_repo_obj = base_repo_obj if isinstance(base_repo_obj, dict) else {}
    head_repo = str(head_repo_obj.get("full_name") or "")
    base_repo = str(base_repo_obj.get("full_name") or "")
    if not head_repo or not base_repo:
        result.errors.append(
            "cannot verify PR head/base repository metadata (fail closed)"
        )
    elif head_repo.casefold() != base_repo.casefold():
        result.errors.append(
            f"fork PRs are not allowed (head repo {head_repo!r} != base repo {base_repo!r})"
        )
    if repo_config is None:
        repo_config, config_error = _repo_config_from_base(forge, base_sha, base)
        if config_error:
            result.errors.append(config_error)
    else:
        result.errors.extend(_repo_config_errors(repo_config))
    if human_actors is None:
        human_actors = repo_config.human_actors or None
    list_commits = getattr(forge, "list_pr_commits", None)
    if not callable(list_commits):
        result.errors.append("forge adapter cannot list PR commits (fail closed)")
        commits = []
    else:
        try:
            raw_commits = list_commits(pr_number)
        except Exception as exc:
            result.errors.append(f"cannot list PR commits: {exc} (fail closed)")
            raw_commits = []
        if not isinstance(raw_commits, list) or any(
            not isinstance(item, dict) for item in raw_commits
        ):
            result.errors.append("PR commit list is invalid (fail closed)")
            commits = []
        else:
            commits = raw_commits
    expected_commits = pr.get("commits")
    if (
        isinstance(expected_commits, bool)
        or not isinstance(expected_commits, int)
        or expected_commits < 0
    ):
        result.errors.append("PR commits count is missing or invalid (fail closed)")
    elif len(commits) != expected_commits:
        label = "is truncated" if len(commits) < expected_commits else "does not match commits count"
        result.errors.append(
            f"PR commit list {label} ({len(commits)} of {expected_commits}); fail closed"
        )
    pr_files: list[Any] = []
    lister = getattr(forge, "list_pr_files", None)
    if callable(lister):
        try:
            raw_files = lister(pr_number)
        except Exception as exc:
            result.errors.append(f"cannot list PR files: {exc}")
        else:
            if isinstance(raw_files, list) and all(
                isinstance(item, dict) for item in raw_files
            ):
                pr_files = raw_files
            else:
                result.errors.append("PR file list is invalid (fail closed)")
    else:
        result.errors.append("cannot list PR files (fail closed)")
    expected_files = pr.get("changed_files")
    if (
        isinstance(expected_files, bool)
        or not isinstance(expected_files, int)
        or expected_files < 0
    ):
        result.errors.append("PR changed_files count is missing or invalid (fail closed)")
    elif len(pr_files) != expected_files:
        label = "is truncated" if len(pr_files) < expected_files else "does not match changed_files count"
        result.errors.append(
            f"PR file list {label} ({len(pr_files)} of {expected_files}); fail closed"
        )
    messages: list[str] = []
    subjects: list[str] = []
    for commit in commits:
        commit_obj = commit.get("commit")
        if commit_obj is not None and not isinstance(commit_obj, dict):
            result.errors.append("PR commit metadata is malformed (fail closed)")
            commit_obj = {}
        message = str(
            ((commit_obj or {}).get("message")) or commit.get("message") or ""
        )
        messages.append(message)
        lines = message.splitlines()
        subjects.append(lines[0] if lines else "")

    pr_texts = [str(pr.get("title") or ""), str(pr.get("body") or "")]
    texts = [*pr_texts, *messages]
    user_obj = pr.get("user")
    if user_obj is not None and not isinstance(user_obj, dict):
        result.errors.append("PR author metadata is malformed (fail closed)")
        user_obj = {}
    author = str(((user_obj or {}).get("login")) or "")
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
        _check_ancestry(forge, base, head, result, base_sha=base_sha, head_sha=head_sha)
        result.errors.extend(closing_keyword_errors("", texts, repo_config.issue_key, allowed_hosts))
        result.errors.extend(
            _protected_path_errors(
                forge, pr_number, base_sha, base, author,
                allow_workflows_for_bot=True,
                human_actors=human_actors,
                files=pr_files,
            )
        )
        return result

    if (
        effective_process == "git-flow"
        and head == default_branch
        and base == "develop"
    ):
        # Merge-back PR: default branch -> develop.
        _check_ancestry(forge, base, head, result, base_sha=base_sha, head_sha=head_sha)
        result.errors.extend(closing_keyword_errors("", texts, repo_config.issue_key, allowed_hosts))
        result.errors.extend(
            _protected_path_errors(
                forge, pr_number, base_sha, base, author, human_actors=human_actors,
                files=pr_files,
            )
        )
        return result

    from flow.application.services.traceability_service import (
        ALLOWED_BRANCH_TYPES,
        branch_key as template_key,
        branch_parts,
        release_branch_valid,
    )

    parts = branch_parts(head, repo_config)
    if parts is None:
        result.errors.append(
            f"head branch {head!r} does not match <type>/<key> or configured template "
            f"{repo_config.branch!r}"
        )
        return result
    branch_type, branch_key = parts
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
        _protected_path_errors(
            forge, pr_number, base_sha, base, author, human_actors=human_actors,
            files=pr_files,
        )
    )
    _check_ancestry(forge, base, head, result, base_sha=base_sha, head_sha=head_sha)

    if branch_type == "release" and effective_process != "git-flow":
        result.errors.append("release branches are only supported by the git-flow process")
        return result
    if branch_type == "release" and effective_process == "git-flow":
        if not release_branch_valid(head, repo_config):
            result.errors.append(
                f"release branch {head!r} must match template {repo_config.branch!r} "
                "with a valid version"
            )
        # Release PRs have no issue key; reject any closing keyword to avoid auto-closing issues.
        result.errors.extend(closing_keyword_errors("", texts, repo_config.issue_key, allowed_hosts))
        return result

    try:
        key = IssueKey.parse(branch_key, repo_config.issue_key).value
    except Exception as exc:
        result.errors.append(f"head branch {head!r} has no valid issue key: {exc}")
        return result
    result.issue_key = key
    other_refs = _other_issue_refs(pr_texts, messages, key, repo_config, allowed_hosts)
    if other_refs:
        result.errors.append(
            "PR references other issues: "
            + ", ".join(
                f"#{ref}" if ref.isdigit() else ref for ref in other_refs
            )
        )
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
    elif not isinstance(issue, dict):
        result.errors.append(f"issue {key} metadata is malformed (fail closed)")
    elif "pull_request" in issue:
        result.errors.append(f"issue key {key} refers to a pull request, not an issue")
    elif str(issue.get("state", "")).lower() != "open":
        result.errors.append(f"issue {key} is not open (state={issue.get('state')!r})")

    try:
        prefix = repo_config.commit_prefix.format(key=key)
        raw_prefix = repo_config.commit_prefix.format(key=branch_key)
    except (KeyError, ValueError, IndexError) as exc:
        result.errors.append(f"commit_prefix template is invalid: {exc}")
        return result
    prefixes = {prefix, raw_prefix}
    for subject in subjects:
        matched = any(subject.startswith(p) for p in prefixes)
        if not matched and not key.isdigit():
            matched = any(
                subject.casefold().startswith(p.casefold()) for p in prefixes
            )
        if not matched:
            result.errors.append(f"commit subject missing prefix {prefix}: {subject!r}")

    result.errors.extend(closing_keyword_errors(key, texts, repo_config.issue_key, allowed_hosts))
    return result
