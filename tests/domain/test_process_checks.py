from flow.application.services.catalog_service import check_catalog
from flow.bootstrap import catalog
from flow.domain.services.process_checks import validate_machine


def test_catalog_is_valid():
    assert check_catalog(catalog()) == []


def test_rejects_unreachable_state():
    machine = {
        "schema": 2,
        "name": "x",
        "title": "X",
        "description": "x",
        "initial": "Backlog",
        "terminal": "Closed",
        "states": ["Backlog", "Developing", "Closed", "Orphan"],
        "actors": ["agent", "human"],
        "invariants": {"i": {"description": "inv", "enforced_by": ["cli"]}},
        "transitions": [
            {"id": "start", "action": "branch", "from": "Backlog", "to": "Developing",
             "actors": ["agent"], "invariants": ["i"], "requires": [], "hint": "h"},
            {"id": "close", "action": "close", "from": "Developing", "to": "Closed",
             "actors": ["human"], "invariants": ["i"], "requires": [], "hint": "h"},
        ],
    }
    errors = validate_machine(machine)
    assert any("unreachable" in e for e in errors)


def test_rejects_orphan_invariant_and_duplicate_action_from():
    machine = {
        "schema": 2,
        "name": "x",
        "title": "X",
        "description": "x",
        "initial": "Backlog",
        "terminal": "Closed",
        "states": ["Backlog", "Closed"],
        "actors": ["agent", "human"],
        "invariants": {
            "used": {"description": "used", "enforced_by": ["cli"]},
            "orphan": {"description": "orphan", "enforced_by": ["cli"]},
        },
        "transitions": [
            {"id": "a", "action": "close", "from": "Backlog", "to": "Closed",
             "actors": ["human"], "invariants": ["used"], "requires": [], "hint": "h"},
            {"id": "b", "action": "close", "from": "Backlog", "to": "Closed",
             "actors": ["human"], "invariants": ["used"], "requires": [], "hint": "h"},
        ],
    }
    errors = validate_machine(machine)
    assert any("unreferenced invariants" in e for e in errors)
    assert any("duplicate (action, from)" in e for e in errors)


def test_rejects_unknown_check_and_missing_param():
    machine = {
        "schema": 2,
        "name": "x",
        "title": "X",
        "description": "x",
        "initial": "Backlog",
        "terminal": "Closed",
        "states": ["Backlog", "Closed"],
        "actors": ["human"],
        "invariants": {"i": {"description": "inv", "enforced_by": ["cli"]}},
        "transitions": [
            {"id": "a", "action": "close", "from": "Backlog", "to": "Closed",
             "actors": ["human"], "invariants": ["i"],
             "requires": [{"check": "nope"}, {"check": "review.approved"}], "hint": "h"},
        ],
    }
    errors = validate_machine(machine)
    assert any("unknown check" in e for e in errors)
    assert any("missing params" in e for e in errors)
