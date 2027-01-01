"""Configuration loaders — file I/O lives here; models live in the domain."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from flow.domain.model.config import RepoConfig, TrustedConfig
from flow.domain.model.url import redact_url

DEFAULT_TRUSTED_PATH = Path.home() / ".config" / "flow" / "flow.json"


class ConfigError(Exception):
    """Configuration is missing or invalid."""


def _load_json(p: Path) -> dict[str, Any]:
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read config {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"config {p} must be a JSON object")
    return raw


def repo_config_path(repo_root: Path) -> Path:
    return repo_root / ".agents" / "flow.json"


def load_repo_config(repo_root: Path) -> RepoConfig:
    from flow.adapters.infra.safe_path import ensure_within_root

    p = repo_config_path(repo_root)
    if p.is_symlink():
        raise ConfigError(f"repo config {p} is a symlink; refusing to read")
    try:
        ensure_within_root(repo_root, p)
    except ValueError as exc:
        raise ConfigError(f"repo config {p} is unsafe: {exc}") from exc
    if not p.exists():
        return RepoConfig()
    if not p.is_file():
        raise ConfigError(f"repo config {p} is not a regular file")
    try:
        return RepoConfig.from_dict(_load_json(p))
    except ValueError as exc:
        raise ConfigError(f"invalid repo config {p}: {exc}") from exc


def trusted_config_path() -> Path:
    env = os.environ.get("FLOW_TRUSTED_CONFIG")
    return Path(env) if env else DEFAULT_TRUSTED_PATH


def _git_root_for(path: Path) -> Path | None:
    try:
        current = path.resolve().parent
    except OSError:
        return None
    for parent in [current, *current.parents]:
        if (parent / ".git").exists():
            return parent
    return None


def trusted_config_path_error(
    p: Path, repo_root: Path | None = None
) -> str | None:
    for parent in [p, *p.parents]:
        try:
            if parent.is_symlink():
                return f"trusted config path {p} traverses symlink {parent}"
        except OSError:
            continue
    if repo_root is not None:
        try:
            if p.resolve().is_relative_to(repo_root.resolve()):
                return f"trusted config {p} is inside repository {repo_root}"
        except OSError:
            pass
    repo = _git_root_for(p)
    if repo is not None:
        return f"trusted config {p} is inside a repository ({repo})"
    return None


def load_trusted_config(path: str | Path | None = None) -> TrustedConfig:
    p = Path(path) if path is not None else trusted_config_path()
    path_error = trusted_config_path_error(p)
    if path_error:
        raise ConfigError(path_error)
    if not p.is_file():
        raise ConfigError(
            f"trusted config not found at {p}; create it outside the repository "
            "(backends, base_url, token_env, human_actors live here, never in the repo)"
        )
    repo = _git_root_for(p)
    if repo is not None:
        raise ConfigError(
            f"trusted config {p} is inside a repository ({repo}); "
            "trusted config must live outside the repository"
        )
    try:
        stat = p.stat()
        mode = stat.st_mode & 0o777
    except OSError as exc:
        raise ConfigError(f"cannot stat trusted config {p}: {exc}") from exc
    if stat.st_uid != os.getuid():
        raise ConfigError(
            f"trusted config {p} is not owned by the current user; refusing to use it"
        )
    if mode & 0o022:
        raise ConfigError(
            f"trusted config {p} is group/world writable (mode {mode:o}); "
            "chmod 600 it before use"
        )
    try:
        return TrustedConfig.from_dict(_load_json(p))
    except ValueError as exc:
        raise ConfigError(f"invalid trusted config {p}: {exc}") from exc


def describe_trusted(config: TrustedConfig) -> dict[str, Any]:
    return {
        "tracker": config.tracker,
        "forge": config.forge,
        "base_url": redact_url(config.base_url) if config.base_url else None,
        "token_env": config.token_env,
        "human_actors": list(config.human_actors),
        "required_checks": list(config.required_checks),
        "integration_id": config.integration_id,
        "default_branch": config.default_branch,
    }
