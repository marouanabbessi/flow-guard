"""URL helpers — never print credentials or tokens."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "key", "secret", "password", "sig", "signature",
    "auth", "authorization", "credential", "api_key", "apikey",
})


def redact_url(url: str) -> str:
    """Return *url* with userinfo and sensitive query values removed."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "<invalid-url>"
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc = f"{netloc}:{port}"
    query = ""
    if parts.query:
        pairs = []
        for pair in parts.query.split("&"):
            key, sep, value = pair.partition("=")
            if key.lower() in SENSITIVE_QUERY_KEYS:
                pairs.append(f"{key}=<redacted>" if sep else key)
            else:
                pairs.append(pair)
        query = "&".join(pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
