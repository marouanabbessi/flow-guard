import json
import subprocess
import sys

import flow.adapters.cli.main as cli
import flow.adapters.forge.github as github_module
from flow.application.services.doctor_service import DoctorReport
from flow.application.services.setup_service import SetupResult


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "alice"], cwd=repo, check=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/acme/app.git"],
        cwd=repo,
        check=True,
    )
    (repo / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    return repo


def test_init_setup_manual_path_shows_steps_and_rechecks(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    trusted = tmp_path / "trusted.json"
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cli, "trusted_config_path", lambda *a, **k: trusted)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    answers = iter(["n", "n", "", "y", ""])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "tok")

    class FakeForge:
        def __init__(self, token, repo):
            self.token = token
            self.repo = repo

    monkeypatch.setattr(github_module, "GitHubForge", FakeForge)
    reports = iter(
        [
            DoctorReport([("ruleset.active", False, "missing")]),
            DoctorReport([("ruleset.active", True, "ok")]),
        ]
    )
    monkeypatch.setattr(cli, "_doctor_report", lambda *a, **k: next(reports))

    rc = cli.main(["init", "--process", "minimal", "--yes", "--setup"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Manual steps to finish the enforcement boundary:" in out
    assert "Create branch ruleset" in out
    assert "Create tag ruleset" in out
    assert "Write trusted config" in out
    assert "wrote scaffold file .github/workflows/flow-guard-verify.yml" in out
    assert "FAIL  ruleset.active" in out
    assert "ok    enforcement boundary verified" in out
    assert trusted.is_file()
    assert (repo / ".github/workflows/flow-guard-verify.yml").is_file()
    assert (repo / ".github/CODEOWNERS").is_file()
    cfg = json.loads(trusted.read_text())
    assert cfg["human_actors"] == ["alice"]
    assert cfg["required_checks"] == ["flow-guard/verify"]


def test_init_setup_admin_token_applies(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    trusted = tmp_path / "trusted.json"
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cli, "trusted_config_path", lambda *a, **k: trusted)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter(["y", "y", "n"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "admin-token")

    seen = {}

    class FakeForge:
        def __init__(self, token, repo):
            seen["token"] = token
            seen["repo"] = repo

        def whoami(self):
            return "bot"

        def get_file_content(self, path, ref):
            return None

        def create_pr_with_files(self, **kwargs):
            seen["pr_files"] = kwargs["files"]
            return {"number": 9, "html_url": "https://github.com/acme/app/pull/9"}

    monkeypatch.setattr(github_module, "GitHubForge", FakeForge)

    def fake_apply(forge, plan, repo_root=None, force_scaffold=False):
        seen["applied"] = True
        for rel, content in plan.scaffold_files.items():
            path = repo_root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return SetupResult(
            created=["flow-guard main protection"],
            settings_updated=True,
            workflow_permissions_updated=True,
            labels_created=["open"],
            scaffold_written=[".github/workflows/flow-guard-verify.yml", ".github/CODEOWNERS"],
        )

    monkeypatch.setattr(cli, "apply_setup", fake_apply)
    rc = cli.main(["init", "--process", "minimal", "--yes", "--setup"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ok    created ruleset flow-guard main protection" in out
    assert "ok    updated repository merge settings" in out
    assert "ok    wrote scaffold file .github/workflows/flow-guard-verify.yml" in out
    assert "ok    opened scaffold PR #9" in out
    assert "Next: review/merge scaffold files via a human PR" in out
    assert seen["token"] == "admin-token"
    assert seen["repo"] == "acme/app"
    assert seen["applied"] is True
    assert ".github/workflows/flow-guard-verify.yml" in seen["pr_files"]
    assert ".github/CODEOWNERS" in seen["pr_files"]
    assert trusted.is_file()
    assert json.loads(trusted.read_text())["human_actors"] == ["alice"]


def test_init_setup_human_admin_commits_scaffold_before_ruleset(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    trusted = tmp_path / "trusted.json"
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cli, "trusted_config_path", lambda *a, **k: trusted)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter(["y", "y", "n"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "admin-token")

    seen = {}

    class FakeForge:
        def __init__(self, token, repo):
            seen["token"] = token

        def whoami(self):
            return "alice"

        def get_file_content(self, path, ref):
            return None

        def commit_files_to_branch(self, **kwargs):
            seen["direct_commit"] = kwargs["files"]
            return {"sha": "new-commit"}

        def create_pr_with_files(self, **kwargs):
            seen["pr"] = True
            return {"number": 9, "html_url": "https://github.com/acme/app/pull/9"}

    monkeypatch.setattr(github_module, "GitHubForge", FakeForge)

    def fake_apply(forge, plan, repo_root=None, force_scaffold=False):
        seen["applied"] = True
        return SetupResult(created=["flow-guard main protection"])

    monkeypatch.setattr(cli, "apply_setup", fake_apply)
    rc = cli.main(["init", "--process", "minimal", "--yes", "--setup"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ok    committed scaffold files to main before ruleset activation" in out
    assert "opened scaffold PR" not in out
    assert ".github/workflows/flow-guard-verify.yml" in seen["direct_commit"]
    assert "pr" not in seen


def test_init_setup_noninteractive_prints_manual_steps(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    trusted = tmp_path / "trusted.json"
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cli, "trusted_config_path", lambda *a, **k: trusted)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    rc = cli.main(
        [
            "init",
            "--process",
            "minimal",
            "--yes",
            "--setup",
            "--setup-repo",
            "acme/app",
            "--human-actor",
            "alice",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Manual steps to finish the enforcement boundary:" in out
    assert "flow doctor --strict --repo acme/app" in out
    assert trusted.is_file()
    assert (repo / ".github/CODEOWNERS").is_file()
