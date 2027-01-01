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

    def _reflog_hint(self, current: str, candidates: tuple[str, ...]) -> str | None:
        def normalize(source: str) -> str:
            text = source.strip()
            for prefix in ("refs/heads/", "refs/remotes/origin/", "origin/"):
                if text.startswith(prefix):
                    text = text[len(prefix):]
            return text

        branch_log = subprocess.run(
            [
                "git", "-C", str(self.root), "reflog", "show",
                "--format=%ct%x00%H%x00%gs", current,
            ],
            capture_output=True,
            text=True,
        )
        creation_source: str | None = None
        creation_sha: str | None = None
        creation_ts: int | None = None
        if branch_log.returncode == 0:
            stale_creation = False
            for line in branch_log.stdout.splitlines():
                parts = line.split("\x00")
                if len(parts) != 3:
                    continue
                ct_text, sha, subject = parts
                stripped = subject.strip()
                if re.match(r"branch: Created from (.+)", stripped):
                    break
                if stripped.startswith(("reset:", "rebase", "pull --rebase")) or stripped.lower().startswith("branch: reset"):
                    stale_creation = True
            if stale_creation:
                return None
            for line in reversed(branch_log.stdout.splitlines()):
                parts = line.split("\x00")
                if len(parts) != 3:
                    continue
                ct_text, sha, subject = parts
                match = re.match(r"branch: Created from (.+)", subject.strip())
                if match:
                    creation_source = normalize(match.group(1))
                    creation_sha = sha.strip()
                    try:
                        creation_ts = int(ct_text)
                    except ValueError:
                        creation_ts = None
                    break
            if creation_source in candidates:
                return creation_source
        # "Created from HEAD" / explicit SHA: determine which candidate branch had
        # creation_sha as its tip when the branch was created. Use the HEAD reflog
        # ordering to see whether a candidate advanced after the creation checkout.
        if creation_sha:
            worktree_paths: list[str] = []
            wt = subprocess.run(
                ["git", "-C", str(self.root), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
            )
            if wt.returncode == 0:
                for line in wt.stdout.splitlines():
                    if line.startswith("worktree "):
                        worktree_paths.append(line[len("worktree "):].strip())
            if not worktree_paths:
                worktree_paths = [str(self.root)]
            head_entries: list[tuple[str, str]] = []
            for path in worktree_paths:
                head_log = subprocess.run(
                    [
                        "git", "-C", path, "reflog", "show",
                        "--format=%H%x00%gs", "HEAD",
                    ],
                    capture_output=True,
                    text=True,
                )
                if head_log.returncode != 0:
                    continue
                for entry in reversed(head_log.stdout.splitlines()):
                    bits = entry.split("\x00", 1)
                    if len(bits) == 2:
                        head_entries.append((bits[0].strip(), bits[1].strip()))
            creation_pos: int | None = None
            for pos, (sha, subject) in enumerate(head_entries):
                if sha == creation_sha and subject.endswith(f" to {current}"):
                    creation_pos = pos
                    break
            matches: list[str] = []
            for ref in candidates:
                if not self.has_ref(ref):
                    continue
                tip_proc = subprocess.run(
                    ["git", "-C", str(self.root), "rev-parse", ref],
                    capture_output=True,
                    text=True,
                )
                if tip_proc.returncode != 0:
                    continue
                ref_tip = tip_proc.stdout.strip()
                ref_log = subprocess.run(
                    [
                        "git", "-C", str(self.root), "reflog", "show",
                        "--format=%H", ref,
                    ],
                    capture_output=True,
                    text=True,
                )
                if ref_log.returncode != 0:
                    continue
                history = [line.strip() for line in ref_log.stdout.splitlines() if line.strip()]
                if creation_sha not in history:
                    continue
                if ref_tip == creation_sha:
                    matches.append(ref)
                    continue
                if creation_pos is None:
                    continue
                tip_positions = [
                    pos for pos, (sha, _) in enumerate(head_entries) if sha == ref_tip
                ]
                if tip_positions and max(tip_positions) > creation_pos:
                    matches.append(ref)
            if len(matches) == 1:
                return matches[0]
        # Fallback: inspect the HEAD reflog of every worktree for the creation checkout.
        worktree_paths: list[str] = []
        wt = subprocess.run(
            ["git", "-C", str(self.root), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
        )
        if wt.returncode == 0:
            for line in wt.stdout.splitlines():
                if line.startswith("worktree "):
                    worktree_paths.append(line[len("worktree "):].strip())
        if not worktree_paths:
            worktree_paths = [str(self.root)]
        pattern = re.compile(
            r"checkout: moving from (.+) to " + re.escape(current) + r"$"
        )
        for path in worktree_paths:
            head_log = subprocess.run(
                ["git", "-C", path, "reflog", "show", "--format=%gs", "HEAD"],
                capture_output=True,
                text=True,
            )
            if head_log.returncode != 0:
                continue
            for entry in reversed(head_log.stdout.splitlines()):
                m2 = pattern.match(entry.strip())
                if not m2:
                    continue
                src = normalize(m2.group(1))
                if src in candidates:
                    return src
        return None

    def branch_base(self, candidates: tuple[str, ...] = ("main", "master", "develop")) -> str | None:
        """Return the closest ancestor base branch (git-flow aware).

        Primary signal is ancestry distance from each candidate's merge-base to HEAD
        (so reset/rebase updates the base). The branch creation reflog breaks genuine
        ties (e.g. a feature cut from ``main`` while ``develop`` is ahead).
        """
        current = self.current_branch()
        head_ts_proc = subprocess.run(
            ["git", "-C", str(self.root), "log", "-1", "--format=%ct", "HEAD"],
            capture_output=True,
            text=True,
        )
        try:
            head_ts = int(head_ts_proc.stdout.strip())
        except ValueError:
            head_ts = 0
        branch_type = current.split("/", 1)[0]
        if branch_type in ("hotfix", "release"):
            preference = {"main": 0, "master": 1, "develop": 2}
        else:
            preference = {"develop": 0, "main": 1, "master": 2}
        metrics: list[tuple[int, int, int, int, str]] = []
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
            ts_proc = subprocess.run(
                ["git", "-C", str(self.root), "log", "-1", "--format=%ct", ref_tip],
                capture_output=True,
                text=True,
            )
            try:
                tip_ts = int(ts_proc.stdout.strip())
            except ValueError:
                tip_ts = 0
            newer = 0 if tip_ts > head_ts else 1
            tip_dist_proc = subprocess.run(
                ["git", "-C", str(self.root), "rev-list", "--count", f"{base}..{ref_tip}"],
                capture_output=True,
                text=True,
            )
            try:
                base_to_tip = int(tip_dist_proc.stdout.strip())
            except ValueError:
                base_to_tip = 0
            metrics.append((distance, not_ancestor, newer, base_to_tip, ref))
        if not metrics:
            return None
        min_dist = min(m[0] for m in metrics)
        tied = [m for m in metrics if m[0] == min_dist]
        if len(tied) > 1:
            hint = self._reflog_hint(current, candidates)
            if hint is not None and any(m[4] == hint for m in tied):
                return hint
        min_anc = min(m[1] for m in tied)
        tied = [m for m in tied if m[1] == min_anc]
        if len(tied) > 1:
            hint = self._reflog_hint(current, candidates)
            if hint is not None and any(m[4] == hint for m in tied):
                return hint
        if len(tied) == 1:
            return tied[0][4]
        best_key = min((m[2], m[3]) for m in tied)
        best = [m for m in tied if (m[2], m[3]) == best_key]
        if len(best) == 1:
            return best[0][4]
        return None
