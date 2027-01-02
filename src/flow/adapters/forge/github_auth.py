"""GitHub authentication helpers: OAuth device flow and GitHub App tokens."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from flow.adapters.infra.auth_store import AuthError


class GitHubAuthError(AuthError):
    pass


def _post_form(url: str, fields: dict[str, str]) -> dict[str, Any]:
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("User-Agent", "flow-guard")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise GitHubAuthError(f"POST {url} -> HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GitHubAuthError(f"cannot reach {url}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GitHubAuthError(f"POST {url} returned non-JSON") from exc
    if not isinstance(payload, dict):
        raise GitHubAuthError(f"POST {url} returned malformed JSON")
    return payload


def device_flow_login(
    client_id: str,
    *,
    base_url: str = "https://github.com",
    scopes: str = "repo workflow read:org",
    print_fn: Callable[[str], None] = print,
    sleep_fn: Callable[[float], None] = time.sleep,
    post_form: Callable[[str, dict[str, str]], dict[str, Any]] | None = None,
) -> str:
    """Run GitHub's OAuth device flow and return a user access token."""
    if not client_id:
        raise GitHubAuthError("OAuth client id is required for device flow")
    post = post_form or _post_form
    base = base_url.rstrip("/")
    start = post(
        f"{base}/login/device/code",
        {"client_id": client_id, "scope": scopes},
    )
    if start.get("error"):
        raise GitHubAuthError(
            f"device flow start failed: {start.get('error_description') or start.get('error')}"
        )
    device_code = start.get("device_code")
    user_code = start.get("user_code")
    verification_uri = start.get("verification_uri") or start.get("verification_url")
    if not device_code or not user_code or not verification_uri:
        raise GitHubAuthError("device flow response is missing required fields")
    try:
        interval = max(1, int(start.get("interval", 5)))
    except (TypeError, ValueError):
        interval = 5
    try:
        expires_in = int(start.get("expires_in", 900))
    except (TypeError, ValueError):
        expires_in = 900
    print_fn(f"Open {verification_uri} and enter code: {user_code}")
    deadline = time.time() + expires_in
    while time.time() < deadline:
        sleep_fn(interval)
        result = post(
            f"{base}/login/oauth/access_token",
            {
                "client_id": client_id,
                "device_code": device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            },
        )
        token = result.get("access_token")
        if isinstance(token, str) and token:
            return token
        error = result.get("error")
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += 5
            continue
        if error in ("expired_token", "access_denied"):
            raise GitHubAuthError(
                f"device flow failed: {result.get('error_description') or error}"
            )
        raise GitHubAuthError(
            f"device flow failed: {result.get('error_description') or error or 'unknown error'}"
        )
    raise GitHubAuthError("device flow timed out")


def _api_request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    body: dict[str, Any] | None = None,
) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "flow-guard")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise GitHubAuthError(f"{method} {url} -> HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GitHubAuthError(f"cannot reach {url}: {exc}") from exc
    try:
        return json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError as exc:
        raise GitHubAuthError(f"{method} {url} returned non-JSON") from exc


def create_app_jwt(app_id: str, private_key_path: str) -> str:
    try:
        import jwt  # type: ignore
    except Exception as exc:
        raise GitHubAuthError(
            "GitHub App authentication requires PyJWT[crypto]; install flow-guard with dependencies"
        ) from exc
    path = Path(private_key_path).expanduser()
    try:
        key = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GitHubAuthError(f"cannot read GitHub App private key {path}: {exc}") from exc
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": str(app_id)}
    try:
        encoded = jwt.encode(payload, key, algorithm="RS256")
    except Exception as exc:
        raise GitHubAuthError(f"cannot sign GitHub App JWT: {exc}") from exc
    return encoded if isinstance(encoded, str) else encoded.decode()


def validate_app(
    app_id: str, private_key_path: str, base_url: str = "https://api.github.com"
) -> dict[str, Any]:
    token = create_app_jwt(app_id, private_key_path)
    data = _api_request("GET", f"{base_url.rstrip('/')}/app", token=token)
    if not isinstance(data, dict):
        raise GitHubAuthError("GitHub /app returned malformed metadata")
    return data


def mint_installation_token(
    app_id: str,
    private_key_path: str,
    repo: str,
    base_url: str = "https://api.github.com",
) -> str:
    jwt_token = create_app_jwt(app_id, private_key_path)
    base = base_url.rstrip("/")
    installation = _api_request(
        "GET", f"{base}/repos/{repo}/installation", token=jwt_token
    )
    if not isinstance(installation, dict) or installation.get("id") is None:
        raise GitHubAuthError(f"GitHub App is not installed on {repo}")
    token_data = _api_request(
        "POST",
        f"{base}/app/installations/{installation['id']}/access_tokens",
        token=jwt_token,
    )
    token = token_data.get("token") if isinstance(token_data, dict) else None
    if not isinstance(token, str) or not token:
        raise GitHubAuthError("GitHub App installation token response is malformed")
    return token


def whoami(token: str, base_url: str = "https://api.github.com") -> str:
    data = _api_request("GET", f"{base_url.rstrip('/')}/user", token=token)
    login = data.get("login") if isinstance(data, dict) else None
    if not isinstance(login, str) or not login:
        raise GitHubAuthError("GitHub /user returned no login")
    return login


def repo_permissions(
    token: str, repo: str, base_url: str = "https://api.github.com"
) -> dict[str, Any]:
    data = _api_request(
        "GET", f"{base_url.rstrip('/')}/repos/{repo}", token=token
    )
    if not isinstance(data, dict):
        raise GitHubAuthError(f"GitHub repository metadata for {repo} is malformed")
    perms = data.get("permissions")
    return perms if isinstance(perms, dict) else {}
