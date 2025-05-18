"""Actors and state-name helpers.

State names are catalog-defined strings validated against the loaded machine; there is no
hardcoded work-item state enum (different process types have different states).
"""

from enum import Enum


class Actor(str, Enum):
    AGENT = "agent"
    HUMAN = "human"
    OWNER = "owner"
    CUSTOMER = "customer"


KNOWN_ACTORS = frozenset(a.value for a in Actor)
