"""Composition root — locate the active machine and wire adapters/use cases.

The active machine is always loaded from the installed process-type catalog using the
repo's non-sensitive `process` selector. A repo-local machine file is never trusted for
enforcement (a PR could modify it); `flow init` copies the catalog machine into the repo
for visibility and `flow check-workflow` verifies it matches the catalog.
"""

from __future__ import annotations

import os
from pathlib import Path

from flow.adapters.infra.config import ConfigError, load_repo_config
from flow.adapters.infra.package_catalog import PackageCatalog
from flow.application.services.catalog_service import machine_for
from flow.domain.services.state_machine import StateMachine

DEFAULT_PROCESS = "minimal"


def catalog() -> PackageCatalog:
    return PackageCatalog()


def repo_root(path: str | None = None) -> Path | None:
    base = Path(path or os.getcwd())
    for parent in [base, *base.parents]:
        if (parent / ".git").exists():
            return parent
    return None


def active_machine(process: str | None = None, repo: str | None = None) -> StateMachine:
    """Resolve the active machine: explicit process > repo selector > default."""
    slug = process
    if not slug:
        root = repo_root(repo)
        if root is not None:
            slug = load_repo_config(root).process
    slug = slug or DEFAULT_PROCESS
    port = catalog()
    if slug not in port.slugs():
        raise ConfigError(
            f"unknown process type {slug!r}; available: {', '.join(port.slugs())}"
        )
    return machine_for(port, slug)
