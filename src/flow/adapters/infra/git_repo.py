"""Git repository adapter — read-only facts for traceability and workflow checks."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitError(Exception):
    pass


class GitRepo:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def _run(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise GitError(proc.stderr.strip() or f"git {' '.join(args)} failed")
        return proc.stdout.strip()

    def current_branch(self) -> str:
        return self._run("rev-parse", "--abbrev-ref", "HEAD")

    def remote_url(self, remote: str = "origin") -> str:
        return self._run("remote", "get-url", remote)

    def config(self, key: str) -> str:
        return self._run("config", "--get", key)

    def has_ref(self, ref: str) -> bool:
        proc = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "--verify", "--quiet", ref],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0

    def merge_base(self, other: str) -> str | None:
        if not self.has_ref(other):
            return None
        try:
            return self._run("merge-base", "HEAD", other)
        except GitError:
            return None

    def commit_subjects(self, base: str | None = None) -> list[str]:
        rev_range = f"{base}..HEAD" if base else "HEAD"
        out = self._run("log", "--format=%s", rev_range)
        return [line for line in out.splitlines() if line]

    def commit_messages(self, base: str | None = None) -> list[str]:
        rev_range = f"{base}..HEAD" if base else "HEAD"
        out = self._run("log", "--format=%B%x00", rev_range)
        return [chunk.strip("\n") for chunk in out.split("\x00") if chunk.strip()]

    def changed_paths(self, base: str | None = None) -> list[str]:
        rev_range = f"{base}..HEAD" if base else "HEAD"
        out = self._run("diff", "--name-only", rev_range)
        return [line for line in out.splitlines() if line]

    def create_branch(self, name: str, base: str) -> None:
        if self.has_ref(f"refs/heads/{name}"):
            raise GitError(f"branch {name!r} already exists")
        self._run("checkout", "-b", name, base)

    def branch_base(self, candidates: tuple[str, ...] = ("main", "master", "develop")) -> str | None:
        """Return the closest ancestor base branch (git-flow aware).

        In git-flow ``main`` is usually an ancestor of ``develop``, so simply returning
        the first ancestor would misclassify every feature branch as based on ``main``.
        Pick the candidate with the smallest positive distance from its merge-base to
        HEAD (the most recently cut base).
        """
        best: tuple[int, str] | None = None
        for ref in candidates:
            if not self.has_ref(ref):
                continue
            base = self.merge_base(ref)
            if not base:
                continue
            proc = subprocess.run(
                ["git", "-C", str(self.root), "rev-list", "--count", f"{base}..HEAD"],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                continue
            try:
                distance = int(proc.stdout.strip())
            except ValueError:
                continue
            # Prefer positive distances (a real branch cut from the base) over 0.
            score = distance if distance > 0 else 10**6
            if best is None or score < best[0]:
                best = (score, ref)
        return best[1] if best else None
