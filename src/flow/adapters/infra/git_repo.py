"""Git repository adapter — read-only facts for traceability and workflow checks."""

from __future__ import annotations

import re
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
        current = self.current_branch()
        reflog = subprocess.run(
            ["git", "-C", str(self.root), "reflog", "show", "--format=%gs", current],
            capture_output=True,
            text=True,
        )
        if reflog.returncode == 0:
            for line in reversed(reflog.stdout.splitlines()):
                match = re.match(r"branch: Created from (.+)", line.strip())
                if not match:
                    continue
                source = match.group(1).strip()
                for prefix in ("refs/heads/", "refs/remotes/origin/", "origin/"):
                    if source.startswith(prefix):
                        source = source[len(prefix):]
                if source in candidates:
                    return source
                if source == "HEAD":
                    head_reflog = subprocess.run(
                        ["git", "-C", str(self.root), "reflog", "show", "--format=%gs", "HEAD"],
                        capture_output=True,
                        text=True,
                    )
                    if head_reflog.returncode == 0:
                        for entry in reversed(head_reflog.stdout.splitlines()):
                            m2 = re.match(
                                r"checkout: moving from (.+) to " + re.escape(current) + r"$",
                                entry.strip(),
                            )
                            if not m2:
                                continue
                            src2 = m2.group(1).strip()
                            for prefix in ("refs/heads/", "refs/remotes/origin/", "origin/"):
                                if src2.startswith(prefix):
                                    src2 = src2[len(prefix):]
                            if src2 in candidates:
                                return src2
                            break
                break
        preference = {"develop": 0, "main": 1, "master": 2}
        branch_type = current.split("/", 1)[0]
        if branch_type in ("hotfix", "release"):
            preference = {"main": 0, "master": 1, "develop": 2}
        best: tuple[int, int, int, str] | None = None
        for ref in candidates:
            if not self.has_ref(ref):
                continue
            base = self.merge_base(ref)
            if not base:
                continue
            tip_proc = subprocess.run(
                ["git", "-C", str(self.root), "rev-parse", ref],
                capture_output=True,
                text=True,
            )
            if tip_proc.returncode != 0:
                continue
            ref_tip = tip_proc.stdout.strip()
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
            not_ancestor = 0 if base == ref_tip else 1
            key = (distance, not_ancestor, preference.get(ref, 9), ref)
            if best is None or key < best:
                best = key
        return best[3] if best else None
