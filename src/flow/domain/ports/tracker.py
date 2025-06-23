"""TrackerPort — the issue-tracker boundary (GitHub, GitLab, Jira, Forgejo, Redmine)."""

from __future__ import annotations

from typing import Any, Protocol


class TrackerPort(Protocol):
    def capabilities(self) -> frozenset[str]:
        """Capabilities this backend supports (issues, states, milestones, docs, ...)."""

    def get_issue(self, key: str) -> dict[str, Any]: ...

    def create_issue(self, title: str, body: str, **fields: Any) -> dict[str, Any]: ...

    def update_issue(self, key: str, **fields: Any) -> dict[str, Any]: ...

    def set_state(self, key: str, state: str, note: str | None = None) -> None: ...

    def list_issues(self, **filters: Any) -> list[dict[str, Any]]: ...

    def whoami(self) -> str: ...
