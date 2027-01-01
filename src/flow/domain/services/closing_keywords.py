"""Closing-keyword scanner — prevents a PR/commit from auto-closing another issue.

GitHub closes issues on merge when a PR body/title or commit message contains a closing
keyword (``Fixes #N``, ``Closes https://github.com/o/r/issues/N``, ``Resolves #N`` and
variants). A PR for issue A must not carry a closing keyword for issue B.
"""

from __future__ import annotations

import re

TECH_KEY_DENY = frozenset({
    "UTF", "SHA", "CVE", "CWE", "ISO", "RFC", "AES", "DES", "RSA", "DSA", "ECC",
    "HTTP", "HTTPS", "TLS", "SSL", "IP", "TCP", "UDP", "DNS", "URL", "URI",
    "UUID", "MD", "IEEE", "ECMA", "ANSI", "ASCII",
    "X86", "ARM", "AMD", "INTEL", "FIPS", "PCI", "SOC", "GDPR", "HIPAA",
    "PKCS", "W3C", "OASIS", "UNICODE",
})

DEFAULT_ISSUE_HOSTS = ("github.com", "www.github.com")

_REF = (
    r"\[?"
    r"(?:https?://[^/\s]+/[^/\s]+/[^/\s]+/issues/[0-9]+(?![A-Za-z0-9_-])"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#[0-9]+(?![A-Za-z0-9_-])"
    r"|[A-Za-z0-9_.-]+-[0-9]+(?![A-Za-z0-9_-]))"
    r"\]?"
)
_CLOSING_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s*:?\s*"
    r"(?P<refs>"
    + _REF
    + r"(?:\s*(?:,\s*(?:and\s+)?|;\s*|/\s*|and\s+|&\s*)"
    + _REF
    + r")*)",
    re.IGNORECASE,
)
_REF_SCAN = re.compile(
    r"https?://([^/\s]+)/[^/\s]+/[^/\s]+/issues/([0-9]+)(?![A-Za-z0-9_-])"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#([0-9]+)(?![A-Za-z0-9_-])"
    r"|([A-Za-z0-9_.-]+-[0-9]+)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def is_technical_key(key: str, issue_key_pattern: str | None = None) -> bool:
    prefix = key.split("-", 1)[0].upper()
    if prefix not in TECH_KEY_DENY:
        return False
    if issue_key_pattern:
        try:
            if re.search(re.escape(prefix), issue_key_pattern, re.IGNORECASE):
                return False
        except re.error:
            pass
    return True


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


def _host_allowed(host: str, allowed_hosts: tuple[str, ...] | None) -> bool:
    hosts = {
        normalized
        for h in (DEFAULT_ISSUE_HOSTS if allowed_hosts is None else allowed_hosts)
        if (normalized := _normalize_host(h)) is not None
    }
    candidate = _normalize_host(host)
    return candidate is not None and candidate in hosts


def closing_references(
    text: str,
    issue_key_pattern: str | None = None,
    allowed_hosts: tuple[str, ...] | None = None,
) -> list[str]:
    """Return issue keys referenced by closing keywords in *text* (in order, deduped)."""
    seen: list[str] = []
    for match in _CLOSING_RE.finditer(text or ""):
        keyword_match = re.match(r"\s*([A-Za-z]+)", match.group(0))
        keyword = keyword_match.group(1).lower() if keyword_match else ""
        for ref_match in _REF_SCAN.finditer(match.group("refs")):
            host, url_num, hash_num, keyed = ref_match.groups()
            if host is not None:
                if not _host_allowed(host, allowed_hosts):
                    continue
                key = url_num
            elif hash_num is not None:
                key = hash_num
            elif keyed is not None:
                if issue_key_pattern:
                    try:
                        if not re.fullmatch(issue_key_pattern, keyed, re.IGNORECASE):
                            continue
                    except re.error:
                        pass
                if is_technical_key(keyed, issue_key_pattern):
                    continue
                if keyword == "fix" and any(ch.islower() for ch in keyed):
                    continue
                key = keyed
            else:
                continue
            if key not in seen:
                seen.append(key)
    return seen


def _normalize_key(value: str) -> str:
    key = (value or "").lstrip("#").lower()
    if key.isdigit():
        return str(int(key))
    return key


def closing_keyword_errors(
    key: str,
    texts: list[str],
    issue_key_pattern: str | None = None,
    allowed_hosts: tuple[str, ...] | None = None,
) -> list[str]:
    """Return errors for any closing keyword that references an issue other than *key*."""
    target = _normalize_key(key)
    errors: list[str] = []
    for text in texts:
        for ref in closing_references(text, issue_key_pattern, allowed_hosts):
            if _normalize_key(ref) != target:
                errors.append(
                    f"closing keyword references #{ref}, expected only #{target}"
                )
    return errors
