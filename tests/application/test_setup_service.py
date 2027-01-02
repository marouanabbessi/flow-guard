import json

import pytest

from flow.adapters.cli.main import main
from flow.application.services.setup_service import apply_setup, plan_setup


class FakeForge:
    def __init__(self):
        self.rulesets = {}
        self.settings = None
        self.workflow_permissions = None
        self.labels = []

    def apply_ruleset(self, ruleset):
        name = ruleset["name"]
        action = "updated" if name in self.rulesets else "created"
        self.rulesets[name] = ruleset
        return action

    def update_repo_settings(self, settings):
        self.settings = settings

    def update_workflow_permissions(self, settings):
        self.workflow_permissions = settings

    def ensure_labels(self, labels):
        created = [l["name"] for l in labels if l["name"] not in self.labels]
        self.labels.extend(created)
        return created


def test_plan_builds_branch_and_tag_rulesets_with_pinned_check():
    plan = plan_setup(
        "o/r", "alice", "GITHUB_TOKEN", 15368,
        required_checks=["flow-guard/verify"],
    )
    rules = plan.branch_ruleset["rules"]
    pr = next(r for r in rules if r["type"] == "pull_request")
    assert pr["parameters"]["required_approving_review_count"] == 1
    assert pr["parameters"]["dismiss_stale_reviews_on_push"] is True
    checks = next(r for r in rules if r["type"] == "required_status_checks")
    assert checks["parameters"]["required_status_checks"] == [
        {"context": "flow-guard/verify", "integration_id": 15368}
    ]
    assert plan.branch_ruleset["bypass_actors"] == []
    assert plan.tag_ruleset["target"] == "tag"
    assert plan.tag_ruleset["bypass_actors"] == []
    assert plan.repo_settings["allow_merge_commit"] is False
    assert plan.repo_settings["allow_auto_merge"] is False
    assert plan.trusted_config["human_actors"] == ["alice"]
    assert plan.trusted_config["integration_id"] == 15368
    assert ".github/workflows/flow-guard-verify.yml" in plan.scaffold_files
    assert "pull_request_target" in plan.scaffold_files[".github/workflows/flow-guard-verify.yml"]
    assert "@alice" in plan.scaffold_files[".github/CODEOWNERS"]
    assert plan.workflow_permissions["default_workflow_permissions"] == "read"
    assert any("MANUAL" in n for n in plan.notes)


def test_plan_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        plan_setup("bad", "alice", "GITHUB_TOKEN", 15368)
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice", "GITHUB_TOKEN", 0)
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice\n* @evil", "GITHUB_TOKEN", 15368)
    with pytest.raises(ValueError):
        plan_setup("o/r/x", "alice", "GITHUB_TOKEN", 15368)
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368, required_approvals=0)


def test_trusted_config_path_rejects_symlink_and_inside_repo(tmp_path):
    from flow.adapters.infra.config import trusted_config_path_error

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert trusted_config_path_error(repo / "flow.json", repo)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "link"
    link.symlink_to(outside)
    assert trusted_config_path_error(link / "flow.json", repo)
    assert trusted_config_path_error(tmp_path / "flow.json", repo) is None
    from flow.adapters.infra.config import load_trusted_config, ConfigError

    (outside / "flow.json").write_text('{"human_actors": ["alice"]}')
    (outside / "flow.json").chmod(0o600)
    with pytest.raises(ConfigError):
        load_trusted_config(link / "flow.json")
    from flow.adapters.infra.config import load_repo_config

    repo_cfg_link = repo / ".agents" / "flow.json"
    repo_cfg_link.parent.mkdir(parents=True)
    repo_cfg_link.symlink_to(outside / "flow.json")
    with pytest.raises(ConfigError):
        load_repo_config(repo)


def test_scaffold_files_to_commit_refuses_symlink(tmp_path):
    from flow.adapters.cli.main import _scaffold_files_to_commit

    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET\n")
    root = tmp_path / "repo"
    (root / ".github").mkdir(parents=True)
    (root / ".github" / "CODEOWNERS").symlink_to(outside)
    plan = plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368)

    class Forge:
        def get_file_content(self, rel, ref):
            return None

    files = _scaffold_files_to_commit(Forge(), root, plan)
    assert ".github/CODEOWNERS" not in files


def test_plan_rejects_blank_required_check_and_git_flow_custom_default_branch():
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368, required_checks=[""])
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368, default_branch="trunk")
    with pytest.raises(ValueError):
        plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368, required_checks=["my-check"])
    for bad_repo in ("../..", "o/..", "../o", "./o"):
        with pytest.raises(ValueError):
            plan_setup(bad_repo, "alice", "GITHUB_TOKEN", 15368)
    with pytest.raises(ValueError):
        plan_setup(
            "o/r", "alice", "GITHUB_TOKEN", 15368,
            default_branch="trunk", extra_branches=["develop"],
        )


def test_apply_refuses_scaffold_overwrite_without_force(tmp_path):
    plan = plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368)
    forge = FakeForge()
    apply_setup(forge, plan, repo_root=tmp_path)
    (tmp_path / ".github/CODEOWNERS").write_text("custom\n")
    with pytest.raises(ValueError) as exc:
        apply_setup(forge, plan, repo_root=tmp_path)
    assert "already exists" in str(exc.value)
    apply_setup(forge, plan, repo_root=tmp_path, force_scaffold=True)
    assert "@alice" in (tmp_path / ".github/CODEOWNERS").read_text()


def test_apply_keeps_valid_custom_codeowners_without_force(tmp_path):
    plan = plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368)
    forge = FakeForge()
    (tmp_path / ".github").mkdir()
    custom = (
        "* @alice\n"
        "/.github/workflows/** @alice\n"
        "/.github/CODEOWNERS @alice\n"
        "/.agents/** @alice\n"
        "/src/flow/data/** @alice\n"
        "/pyproject.toml @alice\n"
    )
    (tmp_path / ".github/CODEOWNERS").write_text(custom)
    result = apply_setup(forge, plan, repo_root=tmp_path)
    assert (tmp_path / ".github/CODEOWNERS").read_text() == custom
    assert ".github/CODEOWNERS" not in result.scaffold_written
    assert ".github/workflows/flow-guard-verify.yml" in result.scaffold_written


def test_apply_refuses_symlink_scaffold_and_requires_repo_root(tmp_path):
    plan = plan_setup("o/r", "alice", "GITHUB_TOKEN", 15368)
    forge = FakeForge()
    with pytest.raises(ValueError):
        apply_setup(forge, plan, repo_root=None)
    target = tmp_path / "target"
    target.write_text("x\n")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/CODEOWNERS").symlink_to(target)
    with pytest.raises(ValueError) as exc:
        apply_setup(forge, plan, repo_root=tmp_path)
    assert "symlink" in str(exc.value)


def test_cli_setup_dry_run_redacts_base_url(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(tmp_path / "flow.json"))
    rc = main([
        "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368",
        "--base-url", "https://user:secret@example.com/api?token=abc",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "secret" not in out
    assert "abc" not in out
    assert "example.com" in out


def test_apply_creates_then_updates_rulesets_and_settings(tmp_path):
    plan = plan_setup(
        "o/r", "alice", "GITHUB_TOKEN", 15368,
        state_map={"Backlog": "open", "Developing": "status:in-progress"},
    )
    forge = FakeForge()
    first = apply_setup(forge, plan, repo_root=tmp_path)
    assert sorted(first.created) == ["flow-guard main protection", "flow-guard tag protection"]
    assert first.settings_updated
    assert forge.settings["allow_squash_merge"] is True
    assert forge.workflow_permissions["default_workflow_permissions"] == "read"
    assert sorted(first.labels_created) == ["open", "status:in-progress"]
    assert (tmp_path / ".github/workflows/flow-guard-verify.yml").is_file()
    assert (tmp_path / ".github/CODEOWNERS").is_file()
    second = apply_setup(forge, plan, repo_root=tmp_path)
    assert sorted(second.updated) == ["flow-guard main protection", "flow-guard tag protection"]


def test_cli_setup_dry_run_prints_plan_without_applying(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(tmp_path / "flow.json"))
    rc = main([
        "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out.split("\n\nDRY-RUN")[0])
    assert data["branch_ruleset"]["name"] == "flow-guard main protection"
    assert not (tmp_path / "flow.json").exists()


def test_cli_setup_apply_requires_approval(capsys, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    cfg = tmp_path / "flow.json"
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(cfg))
    monkeypatch.chdir(repo)
    rc = main([
        "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368", "--apply",
    ])
    assert rc == 1
    assert "setup approval required" in capsys.readouterr().err
    assert not cfg.exists()


def test_cli_setup_apply_with_approval_applies_and_writes_config(tmp_path, monkeypatch):
    import flow.adapters.cli.main as cli

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    cfg = tmp_path / "flow.json"
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(cfg))
    monkeypatch.chdir(repo)
    forge = FakeForge()
    monkeypatch.setattr(cli, "build_forge", lambda trusted, repo, **k: forge)
    rc = main([
        "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368",
        "--apply", "--approve-setup",
    ])
    assert rc == 0
    assert (tmp_path / "flow.json").is_file()
    assert "flow-guard main protection" in forge.rulesets


def test_cli_setup_force_config_requires_force_approval(capsys, tmp_path, monkeypatch):
    import flow.adapters.cli.main as cli

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    cfg = tmp_path / "flow.json"
    cfg.write_text("{}\n")
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(cfg))
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cli, "build_forge", lambda trusted, repo: FakeForge())
    rc = main([
        "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368",
        "--apply", "--approve-setup", "--force-config",
    ])
    assert rc == 1
    assert "force-config approval required" in capsys.readouterr().err
    assert cfg.read_text() == "{}\n"
