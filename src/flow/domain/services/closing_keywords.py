"""Closing-keyword scanner — prevents a PR/commit from auto-closing another issue.

GitHub closes issues on merge when a PR body/title or commit message contains a closing
keyword (``Fixes #N``, ``Closes https://github.com/o/r/issues/N``, ``Resolves #N`` and
variants). A PR for issue A must not carry a closing keyword for issue B.
"""

from __future__ import annotations

import re

_REF = (
    r"\[?"
    r"(?:https?://github\.com/[^/\s]+/[^/\s]+/issues/"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#"
    r"|)"
    r"(?:[A-Za-z]+-[0-9]+|[0-9]+)"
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
    r"(?:https?://github\.com/[^/\s]+/[^/\s]+/issues/|#)?([A-Za-z]+-[0-9]+|[0-9]+)"
)


def closing_references(text: str) -> list[str]:
    """Return issue keys referenced by closing keywords in *text* (in order, deduped)."""
    seen: list[str] = []
    for match in _CLOSING_RE.finditer(text or ""):
        for ref_match in _EXTRACT_RE.finditer(match.group("refs")):
            key = ref_match.group(1)
            if key not in seen:
                seen.append(key)
    return seen


def closing_keyword_errors(key: str, texts: list[str]) -> list[str]:
    """Return errors for any closing keyword that references an issue other than *key*."""
    target = (key or "").lstrip("#").lower()
    errors: list[str] = []
    for text in texts:
        for ref in closing_references(text):
            if ref.lower() != target:
                errors.append(
                    f"closing keyword references #{ref}, expected only #{target}"
                )
    return errors
