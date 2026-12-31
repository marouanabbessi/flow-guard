"""Closing-keyword scanner — prevents a PR/commit from auto-closing another issue.

GitHub closes issues on merge when a PR body/title or commit message contains a closing
keyword (``Fixes #N``, ``Closes https://github.com/o/r/issues/N``, ``Resolves #N`` and
variants). A PR for issue A must not carry a closing keyword for issue B.
"""

from __future__ import annotations

import re

_REF = (
    r"\[?"
    r"(?:https?://[^/\s]+/[^/\s]+/[^/\s]+/issues/"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#"
    r"|)"
    r"(?:[A-Za-z0-9_.-]+-[0-9]+|[0-9]+)"
    r"\]?"
)
_CLOSING_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s*:?\s*"
    r"(?P<refs>"
    + _REF
    + r"(?:\s*(?:,\s*(?:and\s+)?|;\s*|and\s+|&\s*)"
    + _REF
    + r")*)",
    re.IGNORECASE,
)
_EXTRACT_RE = re.compile(
    r"(?:https?://[^/\s]+/[^/\s]+/[^/\s]+/issues/|#)?([A-Za-z0-9_.-]+-[0-9]+|[0-9]+)"
)


def closing_references(text: str, issue_key_pattern: str | None = None) -> list[str]:
    """Return issue keys referenced by closing keywords in *text* (in order, deduped)."""
    seen: list[str] = []
    for match in _CLOSING_RE.finditer(text or ""):
        for ref_match in _EXTRACT_RE.finditer(match.group("refs")):
            key = ref_match.group(1)
            if issue_key_pattern and not key.isdigit():
                try:
                    if not re.fullmatch(issue_key_pattern, key):
                        continue
                except re.error:
                    pass
            if key not in seen:
                seen.append(key)
    return seen


def _normalize_key(value: str) -> str:
    key = (value or "").lstrip("#").lower()
    if key.isdigit():
        return str(int(key))
    return key


def closing_keyword_errors(
    key: str, texts: list[str], issue_key_pattern: str | None = None
) -> list[str]:
    """Return errors for any closing keyword that references an issue other than *key*."""
    target = _normalize_key(key)
    errors: list[str] = []
    for text in texts:
        for ref in closing_references(text, issue_key_pattern):
            if _normalize_key(ref) != target:
                errors.append(
                    f"closing keyword references #{ref}, expected only #{target}"
                )
    return errors
