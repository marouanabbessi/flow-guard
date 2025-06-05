"""CatalogPort — access to the process-type catalog (index, machine, README)."""

from __future__ import annotations

from typing import Any, Protocol


class CatalogPort(Protocol):
    def index(self) -> dict[str, Any]: ...

    def machine(self, slug: str) -> dict[str, Any]: ...

    def readme(self, slug: str) -> str | None: ...

    def slugs(self) -> list[str]: ...
