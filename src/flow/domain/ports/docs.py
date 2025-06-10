"""DocsPort — the feature-documentation boundary.

Default backend is repo markdown (``docs/features/<key>.md``); wiki and Confluence are optional.
"""

from __future__ import annotations

from typing import Any, Protocol


class DocsPort(Protocol):
    def capabilities(self) -> frozenset[str]:
        """Capabilities this backend supports (pages, sections, ...)."""

    def get_page(self, key: str) -> dict[str, Any] | None: ...

    def put_page(self, key: str, body: str, comment: str | None = None) -> dict[str, Any]: ...

    def check_sections(self, key: str, required: list[str]) -> list[str]: ...

    def list_pages(self) -> list[dict[str, Any]]: ...

    def url(self, key: str) -> str: ...
