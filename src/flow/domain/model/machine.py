"""Machine model — schema v2: declarative transitions with guards/evidence.

Pure domain: no file or network I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EnforcedBy(str, Enum):
    SERVER = "server"
    CLI = "cli"
    CI = "ci"
    ASSUMPTION = "assumption"


@dataclass(frozen=True)
class Invariant:
    id: str
    description: str
    enforced_by: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, inv_id: str, data: dict[str, Any]) -> "Invariant":
        return cls(
            id=inv_id,
            description=str(data.get("description", "")),
            enforced_by=tuple(data.get("enforced_by", [])),
        )


@dataclass(frozen=True)
class Requirement:
    check: str
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Requirement":
        params = {k: v for k, v in data.items() if k != "check"}
        return cls(check=str(data.get("check", "")), params=params)


@dataclass(frozen=True)
class Transition:
    id: str
    action: str
    from_state: str
    to_state: str
    actors: tuple[str, ...]
    invariants: tuple[str, ...]
    requires: tuple[Requirement, ...]
    hint: str
    legal_next: tuple[str, ...]

    def allowed_for(self, actor: str) -> bool:
        return actor in self.actors

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Transition":
        return cls(
            id=str(data.get("id", "")),
            action=str(data.get("action", "")),
            from_state=str(data.get("from", "")),
            to_state=str(data.get("to", "")),
            actors=tuple(data.get("actors", [])),
            invariants=tuple(data.get("invariants", [])),
            requires=tuple(Requirement.from_dict(r) for r in data.get("requires", [])),
            hint=str(data.get("hint", "")),
            legal_next=tuple(data.get("legal_next", [])),
        )


@dataclass(frozen=True)
class Machine:
    schema: int
    name: str
    title: str
    description: str
    initial: str
    terminal: str
    states: tuple[str, ...]
    actors: tuple[str, ...]
    invariants: dict[str, Invariant]
    transitions: tuple[Transition, ...]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Machine":
        raw_invariants = data.get("invariants", {}) or {}
        invariants = {
            inv_id: Invariant.from_dict(inv_id, inv)
            for inv_id, inv in raw_invariants.items()
        }
        return cls(
            schema=int(data.get("schema", 0)),
            name=str(data.get("name", "")),
            title=str(data.get("title", "")),
            description=str(data.get("description", "")),
            initial=str(data.get("initial", "")),
            terminal=str(data.get("terminal", "")),
            states=tuple(data.get("states", [])),
            actors=tuple(data.get("actors", [])),
            invariants=invariants,
            transitions=tuple(Transition.from_dict(t) for t in data.get("transitions", [])),
        )
