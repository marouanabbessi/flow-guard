"""Catalog use cases — load and validate the process-type catalog through a CatalogPort."""

from __future__ import annotations

import re
from typing import Any

from flow.domain.ports.catalog import CatalogPort
from flow.domain.services.process_checks import validate_machine
from flow.domain.services.state_machine import StateMachine

REQUIRED_INDEX_FIELDS = ("slug", "title", "description", "guarantees", "assumptions", "defaults")


def load_catalog(port: CatalogPort) -> list[dict[str, Any]]:
    entries = []
    for item in port.index().get("processes", []):
        slug = item.get("slug")
        if not isinstance(slug, str) or not slug:
            continue
        machine = port.machine(slug)
        entries.append({"entry": item, "machine": machine, "slug": slug})
    return entries


def _validate_defaults(slug: str, defaults: Any, machine: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(defaults, dict):
        return [f"{slug}: defaults must be an object"]
    state_map = defaults.get("state_map")
    if not isinstance(state_map, dict) or not state_map:
        errors.append(f"{slug}: defaults.state_map must be a non-empty object")
    elif isinstance(machine, dict) and isinstance(machine.get("states"), list):
        missing = sorted(set(machine["states"]) - set(state_map))
        if missing:
            errors.append(f"{slug}: state_map missing states: {', '.join(missing)}")
        extra = sorted(set(state_map) - set(machine["states"]))
        if extra:
            errors.append(f"{slug}: state_map has unknown states: {', '.join(extra)}")
    pattern = defaults.get("issue_key_pattern", r"(?:[A-Z]+-[0-9]+|#?[0-9]+)")
    if not isinstance(pattern, str) or not pattern:
        errors.append(f"{slug}: defaults.issue_key_pattern must be a non-empty string")
    else:
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"{slug}: invalid issue_key_pattern: {exc}")
    branch = defaults.get("branch", "{type}/{key}")
    if not isinstance(branch, str) or "{key}" not in branch:
        errors.append(f"{slug}: defaults.branch must be a string containing {{key}}")
    prefix = defaults.get("commit_prefix", "[{key}]")
    if not isinstance(prefix, str) or "{key}" not in prefix:
        errors.append(f"{slug}: defaults.commit_prefix must be a string containing {{key}}")
    return errors


def check_catalog(port: CatalogPort) -> list[str]:
    errors: list[str] = []
    index = port.index()
    if index.get("schema") != 2:
        errors.append("index.json: schema must be 2")
    entries = index.get("processes", [])
    if not isinstance(entries, list):
        return errors + ["index.json: processes must be a list"]
    seen: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            errors.append("index.json: each process entry must be an object")
            continue
        slug = item.get("slug", "?")
        if not isinstance(slug, str) or not slug:
            errors.append("index.json: entry missing a valid slug")
            continue
        if slug in seen:
            errors.append(f"{slug}: duplicate slug in index.json")
        seen.add(slug)
        for field in REQUIRED_INDEX_FIELDS:
            if field not in item:
                errors.append(f"{slug}: index entry missing {field!r}")
        for field in ("guarantees", "assumptions"):
            value = item.get(field)
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                errors.append(f"{slug}: {field} must be a list of non-empty strings")
        try:
            machine = port.machine(slug)
        except Exception as exc:  # missing/unreadable machine
            errors.append(f"{slug}: cannot load machine.json: {exc}")
            continue
        if not isinstance(machine, dict):
            errors.append(f"{slug}: machine.json must be a JSON object")
            continue
        for err in validate_machine(machine):
            errors.append(f"{slug}: {err}")
        if machine.get("name") != slug:
            errors.append(f"{slug}: machine name {machine.get('name')!r} does not match slug")
        if port.readme(slug) is None:
            errors.append(f"{slug}: missing README.md")
        errors.extend(_validate_defaults(slug, item.get("defaults"), machine))
    for slug in port.slugs():
        if slug not in seen:
            errors.append(f"{slug}: directory exists but is not listed in index.json")
    return errors


def machine_for(port: CatalogPort, slug: str) -> StateMachine:
    return StateMachine.from_dict(port.machine(slug))
