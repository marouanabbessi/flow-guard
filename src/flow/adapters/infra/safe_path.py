"""Path safety helpers — refuse writes through symlinked parents or outside a repo."""

from __future__ import annotations

from pathlib import Path


def ensure_within_root(root: Path, target: Path) -> None:
    """Raise ValueError if *target* escapes *root* or traverses a symlink component."""
    root_resolved = root.resolve()
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"refusing to write outside repository: {target}") from exc
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"refusing to write through symlink {current}")
    resolved = target.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(f"refusing to write outside repository: {target}")
