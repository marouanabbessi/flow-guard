"""Forge adapter factory — selects the backend from trusted config only."""

from __future__ import annotations

import os
from typing import Any

from flow.adapters.forge.github import GitHubError, GitHubForge
from flow.domain.model.config import TrustedConfig


class ForgeUnavailable(Exception):
    pass


def build_forge(trusted: TrustedConfig, repo: str) -> Any:
    if trusted.forge != "github":
        raise ForgeUnavailable(
            f"forge backend {trusted.forge!r} is not implemented in v0.1 (GitHub only)"
        )
    if not trusted.token_env:
        raise ForgeUnavailable("trusted config must name token_env for the forge token")
    token = os.environ.get(trusted.token_env, "")
    if not token:
        raise ForgeUnavailable(
            f"environment variable {trusted.token_env!r} is not set"
        )
    try:
        return GitHubForge(
            token=token,
            repo=repo,
            base_url=trusted.base_url or "https://api.github.com",
        )
    except GitHubError as exc:
        raise ForgeUnavailable(str(exc)) from exc
