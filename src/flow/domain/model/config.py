"""Configuration models — pure domain (no file I/O).

Trusted configuration (outside the repo) selects backends, base URL, credential source and
human actors. Repo configuration may only choose non-sensitive selectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from flow.domain.model.issue_key import DEFAULT_PATTERN

REPO_CONFIG_ALLOWED = frozenset({
    "process",
    "docs",
    "docs_path",
    "issue_key",
    "branch",
    "commit_prefix",
    "state_map",
    "human_actors",
})

DEFAULT_ISSUE_KEY_PATTERN = DEFAULT_PATTERN

DEFAULT_STATE_MAPS = {
    "minimal": {
        "Backlog": "open",
        "Developing": "status:in-progress",
        "InReview": "status:in-review",
        "Merged": "status:merged",
        "Closed": "closed",
    },
    "github-flow": {
        "Backlog": "open",
        "Developing": "status:in-progress",
        "InReview": "status:in-review",
        "Merged": "status:merged",
        "Closed": "closed",
    },
    "git-flow": {
        "Backlog": "open",
        "Developing": "status:in-progress",
        "InReview": "status:in-review",
        "MergedToDevelop": "status:merged-develop",
        "Release": "status:release",
        "Main": "status:main",
        "Hotfix": "status:hotfix",
        "MergedBack": "status:merged-back",
        "Closed": "closed",
    },
}


def _str(raw: dict[str, Any], key: str, default: str) -> str:
    value = raw.get(key, default)
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return value


def _str_list(raw: dict[str, Any], key: str, default: list[str]) -> tuple[str, ...]:
    value = raw.get(key, default)
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{key} must be a list of non-empty strings")
    return tuple(value)


@dataclass(frozen=True)
class RepoConfig:
    process: str = "minimal"
    docs: str = "repo"
    docs_path: str = "docs/features/{key}.md"
    issue_key: str = DEFAULT_ISSUE_KEY_PATTERN
    branch: str = "{type}/{key}"
    commit_prefix: str = "[{key}]"
    state_map: dict[str, str] | None = None
    human_actors: tuple[str, ...] = ()
    ignored_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.state_map is None:
            default_map = DEFAULT_STATE_MAPS.get(self.process, {})
            object.__setattr__(self, "state_map", dict(default_map))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "RepoConfig":
        if not isinstance(raw, dict):
            raise ValueError("repo config must be a JSON object")
        ignored = tuple(sorted(set(raw) - REPO_CONFIG_ALLOWED))
        data = {k: v for k, v in raw.items() if k in REPO_CONFIG_ALLOWED}
        if "state_map" in data:
            state_map_raw = data["state_map"]
            if not isinstance(state_map_raw, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in state_map_raw.items()
            ):
                raise ValueError("state_map must be an object of string labels")
            state_map = dict(state_map_raw)
        else:
            state_map = None
        return cls(
            process=_str(data, "process", "minimal"),
            docs=_str(data, "docs", "repo"),
            docs_path=_str(data, "docs_path", "docs/features/{key}.md"),
            issue_key=_str(data, "issue_key", DEFAULT_ISSUE_KEY_PATTERN),
            branch=_str(data, "branch", "{type}/{key}"),
            commit_prefix=_str(data, "commit_prefix", "[{key}]"),
            state_map=state_map,
            human_actors=_str_list(data, "human_actors", []),
            ignored_keys=ignored,
        )


@dataclass(frozen=True)
class TrustedConfig:
    tracker: str = "github"
    forge: str = "github"
    base_url: str | None = None
    token_env: str | None = None
    human_actors: tuple[str, ...] = ()
    required_checks: tuple[str, ...] = ("flow-guard/verify",)
    integration_id: int | None = None
    default_branch: str = "main"
    token_attestation: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "TrustedConfig":
        if not isinstance(raw, dict):
            raise ValueError("trusted config must be a JSON object")
        base_url = raw.get("base_url")
        if base_url is not None and not isinstance(base_url, str):
            raise ValueError("base_url must be a string")
        token_env = raw.get("token_env")
        if token_env is not None and not isinstance(token_env, str):
            raise ValueError("token_env must be a string")
        integration_id = raw.get("integration_id")
        if integration_id is not None and (
            not isinstance(integration_id, int) or isinstance(integration_id, bool)
        ):
            raise ValueError("integration_id must be an integer")
        token_attestation = raw.get("token_attestation")
        if token_attestation is not None and not isinstance(token_attestation, str):
            raise ValueError("token_attestation must be a string")
        human_actors = tuple(
            actor.lstrip("@")
            for actor in _str_list(raw, "human_actors", [])
        )
        return cls(
            tracker=_str(raw, "tracker", "github"),
            forge=_str(raw, "forge", "github"),
            base_url=base_url,
            token_env=token_env,
            human_actors=human_actors,
            required_checks=_str_list(raw, "required_checks", ["flow-guard/verify"]),
            integration_id=integration_id,
            default_branch=_str(raw, "default_branch", "main"),
            token_attestation=token_attestation,
        )
