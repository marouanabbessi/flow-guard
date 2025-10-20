"""Machine repository — load a single-machine JSON file into a StateMachine."""

from __future__ import annotations

import json
from pathlib import Path

from flow.domain.services.state_machine import StateMachine


def load_machine_file(path: str | Path) -> StateMachine:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return StateMachine.from_dict(data)
