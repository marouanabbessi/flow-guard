import json

import pytest

from flow.adapters.infra.config import load_repo_config
from flow.application.services.init_service import plan_init
from flow.application.services.traceability_service import (
    check_traceability,
    check_workflow,
)
from flow.bootstrap import active_machine, catalog
from flow.domain.model.config import RepoConfig


def test_init_writes_machine_and_selectors(tmp_path):
    port = catalog()
    result = plan_init(tmp_path, "github-flow", port.index(), port.machine("github-flow"))
    assert result.process == "github-flow"
    machine = json.loads((tmp_path / ".agents/flow/machine.json").read_text())
    assert machine["name"] == "github-flow"
    cfg = load_repo_config(tmp_path)
    assert cfg.process == "github-flow"
    assert cfg.ignored_keys == ()


def test_init_dry_run_writes_nothing(tmp_path):
    port = catalog()
    plan_init(tmp_path, "minimal", port.index(), port.machine("minimal"), dry_run=True)
    assert not (tmp_path / ".agents").exists()


def test_init_applies_selector_overrides(tmp_path):
    port = catalog()
    plan_init(
        tmp_path,
        "minimal",
        port.index(),
        port.machine("minimal"),
        docs="none",
        docs_path="docs/{key}.md",
        issue_key="PROJ-[0-9]+",
        branch="task/{key}",
        commit_prefix="({key})",
        state_map={"Backlog": "open"},
    )
    cfg = load_repo_config(tmp_path)
    assert cfg.docs == "none"
    assert cfg.docs_path == "docs/{key}.md"
    assert cfg.issue_key == "PROJ-[0-9]+"
    assert cfg.branch == "task/{key}"
    assert cfg.commit_prefix == "({key})"
    assert cfg.state_map == {"Backlog": "open"}


def test_init_rejects_invalid_selector_values(tmp_path):
    port = catalog()
    with pytest.raises(ValueError, match="branch template"):
        plan_init(tmp_path, "minimal", port.index(), port.machine("minimal"), branch="feature")
    with pytest.raises(ValueError, match="issue_key"):
        plan_init(tmp_path, "minimal", port.index(), port.machine("minimal"), issue_key="(")
    assert not (tmp_path / ".agents").exists()


def test_traceability_accepts_matching_branch_and_commits():
    cfg = RepoConfig()
    result = check_traceability("feature/42", ["[42] add thing", "[42] fix thing"], cfg)
    assert result.ok, result.errors


def test_traceability_rejects_bad_branch_and_commit():
    cfg = RepoConfig()
    result = check_traceability("feature/42", ["oops"], cfg)
    assert not result.ok
    assert any("prefix" in e for e in result.errors)
    bad = check_traceability("main", [], cfg)
    assert not bad.ok


def test_workflow_flags_trusted_keys_in_repo_config():
    sm = active_machine("minimal")
    cfg = RepoConfig.from_dict({"process": "minimal", "token_env": "X"})
    result = check_workflow(sm, cfg)
    assert not result.ok
    assert any("trusted-only" in e for e in result.errors)
