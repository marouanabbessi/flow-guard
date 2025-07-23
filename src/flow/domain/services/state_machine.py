"""StateMachine — pure domain wrapper over a Machine definition.

No file or network I/O: callers hand it a dict (via Machine.from_dict) or a Machine.
"""

from __future__ import annotations

from typing import Any

from flow.domain.errors import ActorNotAllowed, IllegalTransition, UnknownAction
from flow.domain.model.machine import Machine, Transition


class StateMachine:
    def __init__(self, machine: Machine):
        self.machine = machine
        self.name = machine.name
        self.states = machine.states
        self.invariants = {k: v.description for k, v in machine.invariants.items()}
        self.transitions = machine.transitions

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StateMachine":
        return cls(Machine.from_dict(data))

    def transition_for(self, action: str, state: str | None = None,
                       transition_id: str | None = None) -> Transition | None:
        for t in self.transitions:
            if transition_id is not None and t.id != transition_id:
                continue
            if t.action == action and (state is None or t.from_state == state):
                return t
        return None

    def legal_transitions(self, state: str) -> list[Transition]:
        return [t for t in self.transitions if t.from_state == state]

    def require(self, action: str, state: str, actor: str,
                transition_id: str | None = None) -> Transition:
        t = self.transition_for(action, state, transition_id)
        if t is None:
            raise UnknownAction(f"action {action!r} is not legal from {state!r}")
        if not t.allowed_for(actor):
            raise ActorNotAllowed(
                f"actor {actor!r} may not perform {action!r} from {state!r} "
                f"(allowed: {', '.join(t.actors)})"
            )
        return t

    def legal_next(self, state: str, actor: str) -> list[Transition]:
        return [t for t in self.legal_transitions(state) if t.allowed_for(actor)]
