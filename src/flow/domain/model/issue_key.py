"""IssueKey — a backend-agnostic work-item identifier.

Supports numeric keys (``123``, ``#123``) and keyed identifiers (``PROJ-123``), so the
domain no longer assumes an integer id.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from flow.domain.errors import InvalidIssueKey

DEFAULT_PATTERN = r"(?:[A-Z]+-[0-9]+|#?[0-9]+)"


def _literal_pattern_letters(pattern: str) -> list[str]:
    """Alphabetic characters in *pattern* outside escapes, flags and group names."""
    letters: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "(" and i + 1 < len(pattern) and pattern[i + 1] == "?":
            if pattern.startswith("(?P<", i):
                end = pattern.find(">", i)
                i = end + 1 if end != -1 else len(pattern)
                continue
            j = i + 2
            while j < len(pattern) and pattern[j] not in ":)":
                j += 1
            if j < len(pattern) and pattern[j] in ":)":
                i = j + 1
                continue
            i = j + 1
            continue
        if ch.isalpha():
            letters.append(ch)
        i += 1
    return letters


@dataclass(frozen=True)
class IssueKey:
    value: str

    @classmethod
    def parse(cls, raw: str, pattern: str = DEFAULT_PATTERN) -> "IssueKey":
        value = (raw or "").strip()
        if not value or not re.fullmatch(pattern, value, re.IGNORECASE):
            raise InvalidIssueKey(f"invalid issue key: {raw!r}")
        normalized = value.lstrip("#")
        if normalized.isdigit():
            candidate = str(int(normalized))
            if re.fullmatch(pattern, candidate, re.IGNORECASE):
                normalized = candidate
        elif re.search(r"[A-Za-z]", normalized):
            letters = _literal_pattern_letters(pattern)
            if letters and all(c.isupper() for c in letters):
                candidate = normalized.upper()
            elif letters and all(c.islower() for c in letters):
                candidate = normalized.lower()
            else:
                candidate = normalized
            if re.fullmatch(pattern, candidate, re.IGNORECASE):
                normalized = candidate
        return cls(normalized)

    def branch(self, kind: str, template: str = "{type}/{key}") -> str:
        return template.format(type=kind, key=self.value)

    def commit_prefix(self, template: str = "[{key}]") -> str:
        return template.format(key=self.value)

    def __str__(self) -> str:
        return self.value
