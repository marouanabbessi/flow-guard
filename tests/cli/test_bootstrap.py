import json
import subprocess
import sys
from pathlib import Path

import flow.adapters.cli.main as cli
import flow.adapters.forge.github as github_module
import flow.adapters.infra.config as config_module


def make_repo(tmp_path, origin="https://github.com/acme/app.git"):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "alice"], cwd=repo, check=True)
    if origin:
        subprocess.run(["git", "remote", "add", "origin", origin], cwd=repo, check=True)
    (repo / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    return repo


def patch_config_paths(monkeypatch, tmp_path):
    base = tmp_path / "config"
    monkeypatch.setattr(config_module, "DEFAULT_TRUSTED_PATH", base / "flow.json")
    monkeypatch.setattr(config_module, "DEFAULT_TRUSTED_REPOS_DIR", base / "repos")
    monkeypatch.delenv("FLOW_TRUSTED_CONFIG", raising=False)
    monkeypatch.setenv("FLOW_AUTH_FILE", str(base / "auth.json"))
    return base


def interactive(monkeypatch, answers, token="tok"):
    prompts = []
    it = iter(answers)

    def fake_input(prompt=""):
        prompts.append(prompt)
        return next(it)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": token)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    return prompts


class FakeForge:
    def __init__(self, identity="alice", admin=True, scopes=None, ruleset=None, merged=False):
        self.identity = identity
        self.admin = admin
        self.scopes = {"repo": "write", "workflow": "write"} if scopes is None else scopes
        self.ruleset = ruleset
        self.merged = merged
        self.base_files = {}
        self.events = []
        self.pr_number = 12
        self.files = {}

    def whoami(self):
        return self.identity

    def is_fine_grained_token(self):
        return False

    def get_token_permissions(self):
        return self.scopes

    def get_repo_settings(self):
        return {
            "permissions": {"admin": self.admin, "push": self.admin},
            "default_branch": "main",
            "private": False,
        }

    def get_workflow_permissions(self):
        return {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        }

    def get_ruleset(self, branch):
        return self.ruleset

    def get_file_content(self, path, ref):
        return self.base_files.get(path)

    def commit_files_to_branch(self, *, base, files, message):
        self.events.append(("commit", sorted(files)))
        self.files.update(files)
        self.base_files.update(files)
        return {"sha": "new"}

    def create_pr_with_files(self, **kwargs):
        self.events.append(("pr", sorted(kwargs["files"])))
        self.files.update(kwargs["files"])
        return {"number": self.pr_number, "html_url": "https://github.com/acme/app/pull/12"}

    def get_pr(self, number):
        return {
            "number": number,
            "state": "closed" if self.merged else "open",
            "merged": self.merged,
            "merged_at": "2027-01-01T00:00:00Z" if self.merged else None,
        }

    def apply_ruleset(self, ruleset):
        self.events.append(("ruleset", ruleset["name"]))
        self.ruleset = ruleset
        return "created"

    def update_repo_settings(self, settings):
        self.events.append(("settings", None))

    def update_workflow_permissions(self, settings):
        self.events.append(("workflow_permissions", None))

    def ensure_actions_event_policy(self, workflow_path):
        self.events.append(("actions_policy", workflow_path))
        return True

    def ensure_labels(self, labels):
        self.events.append(("labels", [l["name"] for l in labels]))
        return [l["name"] for l in labels]


def test_bootstrap_preflight_reports_checks_and_requires_repo(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, origin=None)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    rc = cli.main(["bootstrap", "--preflight"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "Preflight" in out
    assert "FAIL" in out
    rc = cli.main(["bootstrap", "--preflight", "--repo", "acme/app"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ok    preflight passed" in out


def test_bootstrap_interactive_local_only(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    prompts = interactive(monkeypatch, ["", "", "", "", "", "n"])
    rc = cli.main(["bootstrap"])
    assert rc == 0, capsys.readouterr().err
    assert len(prompts) >= 6
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["process"] == "minimal"
    assert cfg["docs"] == "repo"
    assert (repo / ".agents/flow/machine.json").is_file()
    assert (repo / ".git/hooks/pre-commit").is_file()
    assert (repo / ".agents/skills/flow-guard/SKILL.md").is_file()
    assert not (base / "repos/acme/app.json").exists()
    assert not (base / "repos/acme/app.bootstrap.json").exists()
    out = capsys.readouterr().out
    assert "local setup complete" in out


def test_bootstrap_interactive_human_admin_commits_before_ruleset(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    # process, docs, advanced, hooks, skill, enforcement, human actor,
    # integration id, required checks, approvals, apply
    prompts = interactive(monkeypatch, ["", "", "n", "", "", "y", "", "", "", "", "y"])
    rc = cli.main(["bootstrap"])
    assert rc == 0, capsys.readouterr().err
    assert forge.events[0][0] == "commit"
    assert forge.events[1][0] == "ruleset"
    committed = forge.events[0][1]
    assert ".agents/flow.json" in committed
    assert ".agents/flow/machine.json" in committed
    assert ".github/workflows/flow-guard-verify.yml" in committed
    assert ".github/CODEOWNERS" in committed
    cfg_path = base / "repos/acme/app.json"
    assert cfg_path.is_file()
    assert oct(cfg_path.stat().st_mode & 0o777) == "0o600"
    cfg = json.loads(cfg_path.read_text())
    assert cfg["human_actors"] == ["alice"]
    assert cfg["required_checks"] == ["flow-guard/verify"]
    assert not (base / "repos/acme/app.bootstrap.json").exists()
    out = capsys.readouterr().out
    assert "committed repo config + scaffold files to main before ruleset activation" in out
    assert not any("Verify the boundary" in p for p in prompts)
    assert not any("fine-grained" in p for p in prompts)


def test_bootstrap_noninteractive_preflight_failure_writes_nothing(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="alice", admin=False)
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token-xyz")
    rc = cli.main(
        [
            "bootstrap",
            "--yes",
            "--repo",
            "acme/app",
            "--human-actor",
            "alice",
            "--setup",
            "--approve-setup",
        ]
    )
    assert rc == 1
    assert "admin permission" in capsys.readouterr().out
    assert not (repo / ".agents/flow.json").exists()
    assert not (repo / ".agents/flow/machine.json").exists()


def test_bootstrap_bot_token_two_phase_and_resume(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="bot")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token-xyz")
    args = [
        "bootstrap",
        "--yes",
        "--repo",
        "acme/app",
        "--human-actor",
        "alice",
        "--hooks",
        "--approve-hooks",
        "--skill",
        "--approve-skill",
        "--setup",
        "--approve-setup",
    ]
    rc = cli.main(args)
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "opened scaffold PR #12" in out
    assert "flow bootstrap --resume" in out
    assert not any(ev[0] == "ruleset" for ev in forge.events)
    state_path = base / "repos/acme/app.bootstrap.json"
    assert state_path.is_file()
    state = json.loads(state_path.read_text())
    assert state["phase"] == "waiting_for_scaffold_merge"
    assert state["scaffold_pr"] == 12
    assert "secret-token-xyz" not in state_path.read_text()
    # human merges the scaffold PR, then resume
    forge.merged = True
    forge.events.clear()
    rc = cli.main(args + ["--resume"])
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "scaffold PR #12 merged" in out
    assert any(ev[0] == "ruleset" for ev in forge.events)
    assert not state_path.exists()


def test_bootstrap_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    rc = cli.main(["bootstrap", "--yes", "--process", "github-flow", "--dry-run"])
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "DRY-RUN" in out
    assert "github-flow" in out
    assert not (repo / ".agents/flow.json").exists()
    assert not (base / "repos").exists()


def test_bootstrap_attest_read_only_writes_attestation(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token-xyz")
    rc = cli.main(
        [
            "bootstrap",
            "--yes",
            "--repo",
            "acme/app",
            "--human-actor",
            "alice",
            "--setup",
            "--approve-setup",
            "--attest-read-only",
        ]
    )
    assert rc == 0, capsys.readouterr().err
    cfg = json.loads((base / "repos/acme/app.json").read_text())
    assert cfg["token_attestation"] == "read-only"


def test_per_repo_trusted_config_resolution_and_legacy_fallback(tmp_path, monkeypatch):
    base = patch_config_paths(monkeypatch, tmp_path)
    legacy = base / "flow.json"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_text(json.dumps({"human_actors": ["legacy"]}))
    legacy.chmod(0o600)
    assert config_module.load_trusted_config(repo="acme/app").human_actors == ("legacy",)
    per_repo = base / "repos/acme/app.json"
    per_repo.parent.mkdir(parents=True, exist_ok=True)
    per_repo.write_text(json.dumps({"human_actors": ["repo"]}))
    per_repo.chmod(0o600)
    assert config_module.load_trusted_config(repo="acme/app").human_actors == ("repo",)
    assert config_module.load_trusted_config(repo="other/repo").human_actors == ("legacy",)
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(per_repo))
    assert config_module.load_trusted_config(repo="other/repo").human_actors == ("repo",)


def test_doctor_auto_detects_repo_from_origin(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    seen = {}

    def fake_load(repo=None):
        seen["trusted_repo"] = repo
        return object()

    def fake_build(trusted, repo, **kwargs):
        seen["build_repo"] = repo
        seen["build_role"] = kwargs.get("role")
        return object()

    class Report:
        ok = True
        checks = []

    monkeypatch.setattr(cli, "load_trusted_config", fake_load)
    monkeypatch.setattr(cli, "build_forge", fake_build)
    monkeypatch.setattr(cli, "_doctor_report", lambda *a, **k: Report())
    rc = cli.main(["doctor"])
    assert rc == 0
    assert seen == {"trusted_repo": "acme/app", "build_repo": "acme/app", "build_role": "human"}


def test_bootstrap_preflight_setup_requires_valid_admin_token(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rc = cli.main(["bootstrap", "--preflight", "--setup"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "Enforcement preflight" in out
    assert "admin token" in out
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token-xyz")
    rc = cli.main(["bootstrap", "--preflight", "--setup"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ok    preflight passed" in out


def test_bootstrap_preflight_fails_existing_ruleset_without_repo_config(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="alice", ruleset={"name": "existing"})
    forge.base_files = {
        ".github/workflows/flow-guard-verify.yml": "x",
        ".github/CODEOWNERS": "* @alice\n",
    }
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token-xyz")
    rc = cli.main(["bootstrap", "--preflight", "--setup", "--repo", "acme/app"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "active ruleset exists but .agents/flow.json is missing" in out


def test_bootstrap_yes_defaults_local_only(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    rc = cli.main(["bootstrap", "--yes"])
    assert rc == 0, capsys.readouterr().err
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["process"] == "minimal"
    assert not (repo / ".git/hooks/pre-commit").exists()
    assert not (repo / ".agents/skills/flow-guard/SKILL.md").exists()


def test_bootstrap_manual_setup_without_approval_prints_steps(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rc = cli.main(
        [
            "bootstrap",
            "--yes",
            "--repo",
            "acme/app",
            "--human-actor",
            "alice",
            "--setup",
        ]
    )
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "setup not applied" in out
    assert "MANUAL" in out
    assert not (base / "repos/acme/app.json").exists()
    assert (repo / ".agents/flow.json").is_file()


def test_bootstrap_keyboard_interrupt_returns_130(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": (_ for _ in ()).throw(KeyboardInterrupt()))
    rc = cli.main(["bootstrap"])
    assert rc == 130
    err = capsys.readouterr().err
    assert "flow bootstrap --resume" in err


def test_bootstrap_existing_config_kept_when_overwrite_declined(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    (repo / ".agents").mkdir()
    (repo / ".agents/flow.json").write_text(
        json.dumps(
            {
                "process": "github-flow",
                "docs": "none",
                "docs_path": "docs/features/{key}.md",
                "issue_key": "(?:[A-Z]+-[0-9]+|#?[0-9]+)",
                "branch": "{type}/{key}",
                "commit_prefix": "[{key}]",
                "state_map": {
                    "Backlog": "open",
                    "Developing": "status:in-progress",
                    "InReview": "status:in-review",
                    "Merged": "status:merged",
                    "Closed": "closed",
                },
            }
        )
    )
    # process, docs, advanced, hooks, skill, enforcement, overwrite? no
    interactive(monkeypatch, ["minimal", "y", "n", "n", "n", "n", "n"])
    rc = cli.main(["bootstrap"])
    assert rc == 0, capsys.readouterr().err
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["process"] == "github-flow"
    assert "keeping existing flow-guard config files" in capsys.readouterr().out


def test_bootstrap_yes_with_saved_state_requires_resume_or_restart(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    state_path = base / "repos/acme/app.bootstrap.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({"version": 1, "repo": "acme/app", "phase": "local_config", "steps": {}}))
    rc = cli.main(["bootstrap", "--yes"])
    assert rc == 1
    assert "saved bootstrap progress exists" in capsys.readouterr().err
    assert state_path.is_file()


def test_setup_writes_per_repo_trusted_config(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(cli, "build_forge", lambda trusted, repo, **k: forge)
    rc = cli.main(
        [
            "setup",
            "--repo",
            "acme/app",
            "--human-actor",
            "alice",
            "--token-env",
            "GITHUB_TOKEN",
            "--integration-id",
            "15368",
            "--apply",
            "--approve-setup",
        ]
    )
    assert rc == 0, capsys.readouterr().err
    assert (base / "repos/acme/app.json").is_file()
    assert not (base / "flow.json").exists()
