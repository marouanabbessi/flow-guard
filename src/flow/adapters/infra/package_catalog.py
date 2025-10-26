"""PackageCatalog — reads the process-type catalog shipped inside the installed package."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any


class PackageCatalog:
    def __init__(self) -> None:
        self._root = resources.files("flow.data").joinpath("processes")

    def index(self) -> dict[str, Any]:
        return json.loads(self._root.joinpath("index.json").read_text(encoding="utf-8"))

    def machine(self, slug: str) -> dict[str, Any]:
        path = self._root.joinpath(slug, "machine.json")
        return json.loads(path.read_text(encoding="utf-8"))

    def readme(self, slug: str) -> str | None:
        path = self._root.joinpath(slug, "README.md")
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

    def slugs(self) -> list[str]:
        return sorted(p.name for p in self._root.iterdir() if p.is_dir())
