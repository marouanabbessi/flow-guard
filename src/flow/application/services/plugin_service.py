"""Plugin context — validated JSON for editor/agent plugins.

Plugins must call the installed flow binary and consume this validated JSON instead of
executing repo-local code or injecting raw repo files into prompts.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flow.adapters.infra.config import load_repo_config
from flow.bootstrap import active_machine


class PluginError(Exception):
    pass


def plugin_context(
    repo_root: Path | None,
    *,
    state: str | None = None,
    actor: str = "agent",
) -> dict[str, Any]:
    sm = active_machine(repo=repo_root)
    if actor not in sm.machine.actors:
        raise PluginError(
            f"unknown actor {actor!r}; allowed: {', '.join(sm.machine.actors)}"
        )
    if state is not None and state not in sm.states:
        raise PluginError(
            f"unknown state {state!r}; allowed: {', '.join(sm.states)}"
        )
    cfg = load_repo_config(repo_root) if repo_root is not None else None
    if cfg is not None:
        from flow.application.services.traceability_service import validate_repo_config

        errors = validate_repo_config(cfg, states=sm.states)
        if errors:
            raise PluginError("; ".join(errors))
        if len(cfg.branch) > 120 or len(cfg.commit_prefix) > 120 or len(cfg.issue_key) > 200:
            raise PluginError("repo config selector is too long")
    transitions = []
    for t in sm.transitions:
        if state is not None and t.from_state != state:
            continue
        if not t.allowed_for(actor):
            continue
        transitions.append(
            {
                "id": t.id,
                "action": t.action,
                "from": t.from_state,
                "to": t.to_state,
                "actors": list(t.actors),
                "requires": [{"check": r.check, **r.params} for r in t.requires],
                "hint": t.hint,
            }
        )
    return {
        "schema": 1,
        "process": sm.name,
        "title": sm.machine.title,
        "states": list(sm.states),
        "state": state,
        "actor": actor,
        "repo_config": {
            "process": cfg.process if cfg else sm.name,
            "branch": cfg.branch if cfg else "{type}/{key}",
            "commit_prefix": cfg.commit_prefix if cfg else "[{key}]",
            "issue_key": cfg.issue_key if cfg else None,
        },
        "transitions": transitions,
        "advisory": True,
    }
