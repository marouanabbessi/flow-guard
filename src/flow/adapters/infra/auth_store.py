"""Credential storage for the human and agent roles.

Credentials are stored separately per role. The OS keyring is preferred when available;
otherwise a 0600 JSON file outside the repository is used. ``FLOW_AUTH_FILE`` forces the
file backend (used by tests and headless environments). Tokens are never printed.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flow.adapters.infra.config import trusted_config_path_error

DEFAULT_AUTH_FILE = Path.home() / ".config" / "flow" / "auth.json"
KEYRING_SERVICE = "flow-guard"
ROLES = ("human", "agent")


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Credential:
    role: str
    kind: str  # "token" | "github_app"
    login: str | None = None
    token: str | None = None
    app_id: str | None = None
    private_key_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"kind": self.kind}
        for key in ("login", "token", "app_id", "private_key_path"):
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        return data

    @classmethod
    def from_dict(cls, raw: Any, role: str) -> "Credential":
        if not isinstance(raw, dict):
            raise AuthError(f"credential for {role!r} is malformed")
        kind = raw.get("kind")
        if kind not in ("token", "github_app"):
            raise AuthError(f"credential for {role!r} has unknown kind {kind!r}")
        return cls(
            role=role,
            kind=kind,
            login=raw.get("login") if isinstance(raw.get("login"), str) else None,
            token=raw.get("token") if isinstance(raw.get("token"), str) else None,
            app_id=str(raw.get("app_id")) if raw.get("app_id") is not None else None,
            private_key_path=(
                raw.get("private_key_path")
                if isinstance(raw.get("private_key_path"), str)
                else None
            ),
        )


def auth_file_path() -> Path:
    env = os.environ.get("FLOW_AUTH_FILE")
    return Path(env) if env else DEFAULT_AUTH_FILE


def _file_only() -> bool:
    return bool(os.environ.get("FLOW_AUTH_FILE"))


def _keyring_module():
    if _file_only():
        return None
    try:
        import keyring  # type: ignore

        return keyring
    except Exception:
        return None


def _keyring_get(role: str) -> Credential | None:
    kr = _keyring_module()
    if kr is None:
        return None
    try:
        raw = kr.get_password(KEYRING_SERVICE, role)
    except Exception:
        return None
    if not raw:
        return None
    try:
        return Credential.from_dict(json.loads(raw), role)
    except Exception:
        return None


def _keyring_set(cred: Credential) -> bool:
    kr = _keyring_module()
    if kr is None:
        return False
    try:
        kr.set_password(
            KEYRING_SERVICE,
            cred.role,
            json.dumps(cred.to_dict(), sort_keys=True),
        )
        return True
    except Exception:
        return False


def _keyring_delete(role: str) -> None:
    kr = _keyring_module()
    if kr is None:
        return
    try:
        kr.delete_password(KEYRING_SERVICE, role)
    except Exception:
        pass


def _read_file() -> dict[str, Any]:
    path = auth_file_path()
    if not path.exists():
        return {}
    if path.is_symlink():
        raise AuthError(f"auth file {path} is a symlink; refusing to read")
    path_error = trusted_config_path_error(path)
    if path_error:
        raise AuthError(path_error)
    try:
        stat = path.stat()
    except OSError as exc:
        raise AuthError(f"cannot stat auth file {path}: {exc}") from exc
    if stat.st_uid != os.getuid():
        raise AuthError(f"auth file {path} is not owned by the current user")
    if stat.st_mode & 0o022:
        raise AuthError(f"auth file {path} is group/world writable; chmod 600 it")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthError(f"cannot read auth file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise AuthError(f"auth file {path} must be a JSON object")
    return raw


def _write_file(data: dict[str, Any]) -> None:
    path = auth_file_path()
    if path.is_symlink():
        raise AuthError(f"auth file {path} is a symlink; refusing to write")
    path_error = trusted_config_path_error(path)
    if path_error:
        raise AuthError(path_error)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_credential(role: str) -> Credential | None:
    if role not in ROLES:
        raise AuthError(f"unknown credential role {role!r}")
    cred = _keyring_get(role)
    if cred is not None:
        return cred
    data = _read_file()
    raw = data.get(role)
    if raw is None:
        return None
    return Credential.from_dict(raw, role)


def save_credential(cred: Credential) -> str:
    if cred.role not in ROLES:
        raise AuthError(f"unknown credential role {cred.role!r}")
    if _keyring_set(cred):
        return "keyring"
    data = _read_file()
    data[cred.role] = cred.to_dict()
    _write_file(data)
    return "file"


def delete_credential(role: str) -> None:
    if role not in ROLES:
        raise AuthError(f"unknown credential role {role!r}")
    _keyring_delete(role)
    data = _read_file()
    if role in data:
        del data[role]
        _write_file(data)


def clear_credentials() -> None:
    for role in ROLES:
        delete_credential(role)


def resolve_token(
    role: str,
    *,
    repo: str | None = None,
    base_url: str | None = None,
    token_env: str | None = None,
) -> str:
    """Resolve a token for a role, falling back to the configured env variable."""
    env_name = token_env or "GITHUB_TOKEN"
    if role == "env":
        token = os.environ.get(env_name, "")
        if not token:
            raise AuthError(f"environment variable {env_name!r} is not set")
        return token
    cred = load_credential(role)
    if cred is not None:
        if cred.kind == "token" and cred.token:
            return cred.token
        if cred.kind == "github_app":
            if not repo:
                raise AuthError(
                    f"{role} credential is a GitHub App; a repository is required to mint a token"
                )
            from flow.adapters.forge.github_auth import mint_installation_token

            return mint_installation_token(
                cred.app_id or "",
                cred.private_key_path or "",
                repo,
                base_url or "https://api.github.com",
            )
    token = os.environ.get(env_name, "")
    if token:
        return token
    raise AuthError(
        f"no {role} credential configured and {env_name!r} is not set; "
        "run flow auth setup"
    )
