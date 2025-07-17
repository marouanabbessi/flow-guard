"""Process-type validation — pure domain checks for machine definitions (schema v2).

Catalog loading lives in the application/adapter layers; this module only validates a
machine dict.
"""

from __future__ import annotations

from typing import Any

from flow.domain.model.state import KNOWN_ACTORS
from flow.domain.services.guard_registry import CHECK_REGISTRY

ALLOWED_ENFORCEMENT = frozenset({"server", "cli", "ci", "assumption"})
REQUIRED_TRANSITION_KEYS = ("id", "action", "from", "to", "actors", "invariants", "requires", "hint")


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def validate_machine(machine: dict[str, Any]) -> list[str]:
    """Return a list of validation errors (empty = valid)."""
    errors: list[str] = []
    if not isinstance(machine, dict):
        return ["machine must be an object"]

    if machine.get("schema") != 2:
        errors.append("schema must be 2")
    for field in ("name", "title", "description"):
        if not isinstance(machine.get(field), str) or not machine.get(field):
            errors.append(f"{field} must be a non-empty string")

    states = machine.get("states")
    if not _is_str_list(states) or not states:
        return errors + ["states must be a non-empty list of strings"]
    if len(set(states)) != len(states):
        errors.append("states contains duplicates")
    state_set = set(states)

    initial = machine.get("initial")
    terminal = machine.get("terminal")
    if not isinstance(initial, str) or initial not in state_set:
        errors.append(f"initial state {initial!r} is not in states")
    if not isinstance(terminal, str) or terminal not in state_set:
        errors.append(f"terminal state {terminal!r} is not in states")
    if initial == terminal:
        errors.append("initial and terminal must differ")

    actors = machine.get("actors")
    if not _is_str_list(actors) or not actors:
        errors.append("actors must be a non-empty list of strings")
    else:
        bad_actors = sorted(set(actors) - KNOWN_ACTORS)
        if bad_actors:
            errors.append(f"unknown actors: {', '.join(bad_actors)}")

    invariants = machine.get("invariants")
    if not isinstance(invariants, dict) or not invariants:
        errors.append("invariants must be a non-empty object")
        invariants = {}
    referenced_invariants: set[str] = set()
    for inv_id, inv in invariants.items():
        if not isinstance(inv, dict):
            errors.append(f"invariant {inv_id}: must be an object")
            continue
        if not isinstance(inv.get("description"), str) or not inv.get("description"):
            errors.append(f"invariant {inv_id}: description must be a non-empty string")
        enforced = inv.get("enforced_by")
        if not _is_str_list(enforced) or not enforced:
            errors.append(f"invariant {inv_id}: enforced_by must be a non-empty list")
        else:
            bad = sorted(set(enforced) - ALLOWED_ENFORCEMENT)
            if bad:
                errors.append(f"invariant {inv_id}: unknown enforced_by values: {', '.join(bad)}")

    transitions = machine.get("transitions")
    if not isinstance(transitions, list) or not transitions:
        errors.append("transitions must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    seen_action_from: set[tuple[str, str]] = set()
    for t in transitions:
        if not isinstance(t, dict):
            errors.append("transition must be an object")
            continue
        missing = [k for k in REQUIRED_TRANSITION_KEYS if k not in t]
        if missing:
            errors.append(f"transition {t.get('id', '?')} missing keys: {', '.join(missing)}")
            continue
        tid = t["id"]
        if not isinstance(tid, str) or not tid:
            errors.append("transition id must be a non-empty string")
            continue
        if tid in seen_ids:
            errors.append(f"duplicate transition id: {tid}")
        seen_ids.add(tid)
        if not isinstance(t["action"], str) or not t["action"]:
            errors.append(f"transition {tid}: action must be a non-empty string")
        if not isinstance(t["from"], str) or t["from"] not in state_set:
            errors.append(f"transition {tid}: unknown from-state {t['from']!r}")
        if not isinstance(t["to"], str) or t["to"] not in state_set:
            errors.append(f"transition {tid}: unknown to-state {t['to']!r}")
        key = (str(t["action"]), str(t["from"]))
        if key in seen_action_from:
            errors.append(f"transition {tid}: duplicate (action, from) = {key}")
        seen_action_from.add(key)
        if not _is_str_list(t["actors"]) or not t["actors"]:
            errors.append(f"transition {tid}: actors must be a non-empty list")
        else:
            bad = sorted(set(t["actors"]) - KNOWN_ACTORS)
            if bad:
                errors.append(f"transition {tid}: unknown actors: {', '.join(bad)}")
        if not _is_str_list(t["invariants"]):
            errors.append(f"transition {tid}: invariants must be a list of strings")
        else:
            for inv in t["invariants"]:
                if inv not in invariants:
                    errors.append(f"transition {tid}: unknown invariant {inv!r}")
                referenced_invariants.add(inv)
        requires = t["requires"]
        if not isinstance(requires, list):
            errors.append(f"transition {tid}: requires must be a list")
        else:
            for req in requires:
                if not isinstance(req, dict) or not isinstance(req.get("check"), str):
                    errors.append(f"transition {tid}: each requirement must be an object with a check")
                    continue
                check = req["check"]
                if check not in CHECK_REGISTRY:
                    errors.append(f"transition {tid}: unknown check {check!r}")
                    continue
                required_params = CHECK_REGISTRY[check]
                missing_params = sorted(required_params - set(req))
                if missing_params:
                    errors.append(
                        f"transition {tid}: check {check!r} missing params: {', '.join(missing_params)}"
                    )
                for param in required_params:
                    value = req.get(param)
                    if param == "count":
                        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                            errors.append(
                                f"transition {tid}: check {check!r} count must be a positive integer"
                            )
                    elif param in ("branch",):
                        if not isinstance(value, str) or not value:
                            errors.append(
                                f"transition {tid}: check {check!r} {param} must be a non-empty string"
                            )
                    elif param in ("required", "paths"):
                        if not _is_str_list(value):
                            errors.append(
                                f"transition {tid}: check {check!r} {param} must be a list of strings"
                            )
        if not isinstance(t["hint"], str) or not t["hint"]:
            errors.append(f"transition {tid}: hint must be a non-empty string")
        if "legal_next" in t and not _is_str_list(t["legal_next"]):
            errors.append(f"transition {tid}: legal_next must be a list of strings")

    orphan = sorted(set(invariants) - referenced_invariants)
    if orphan:
        errors.append(f"unreferenced invariants: {', '.join(orphan)}")

    # Forward reachability from initial.
    reachable = {initial}
    changed = True
    while changed:
        changed = False
        for t in transitions:
            if isinstance(t, dict) and t.get("from") in reachable and t.get("to") in state_set:
                if t["to"] not in reachable:
                    reachable.add(t["to"])
                    changed = True
    unreachable = [s for s in states if s not in reachable]
    if unreachable:
        errors.append(f"unreachable states: {', '.join(unreachable)}")

    # Reverse reachability: every state must be able to reach the terminal state.
    can_reach_terminal = {terminal}
    changed = True
    while changed:
        changed = False
        for t in transitions:
            if isinstance(t, dict) and t.get("to") in can_reach_terminal and t.get("from") in state_set:
                if t["from"] not in can_reach_terminal:
                    can_reach_terminal.add(t["from"])
                    changed = True
    stuck = [s for s in states if s not in can_reach_terminal]
    if stuck:
        errors.append(f"states that cannot reach terminal {terminal!r}: {', '.join(stuck)}")

    # Non-terminal states need an outgoing transition other than a self-loop only.
    for s in states:
        if s == terminal:
            continue
        outs = [t for t in transitions if isinstance(t, dict) and t.get("from") == s and t.get("to") != s]
        if not outs:
            errors.append(f"dead-end state: {s}")

    return errors
