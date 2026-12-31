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
        import re

        try:
            re.compile(cfg.issue_key)
        except re.error as exc:
            raise PluginError(f"invalid repo issue_key pattern: {exc}") from exc
        if cfg.branch.count("{key}") != 1 or cfg.branch.count("{type}") != 1:
            raise PluginError("repo branch template must contain exactly one {key} and one {type}")
        if cfg.commit_prefix.count("{key}") != 1:
            raise PluginError("repo commit_prefix template must contain exactly one {key}")
        if re.search(r"\{(?!key\}|type\})[^}]*\}", cfg.branch):
            raise PluginError("repo branch template contains unknown placeholders")
        if re.search(r"\{(?!key\})[^}]*\}", cfg.commit_prefix):
            raise PluginError("repo commit_prefix contains unknown placeholders")
        missing_states = [s for s in sm.states if s not in cfg.state_map]
        unknown_states = [s for s in cfg.state_map if s not in sm.states]
        if missing_states or unknown_states:
            raise PluginError("repo state_map must cover exactly the active machine states")
        if any(not str(v).strip() for v in cfg.state_map.values()):
            raise PluginError("repo state_map labels must be non-empty")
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
