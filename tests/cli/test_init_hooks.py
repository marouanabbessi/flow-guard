import json
import subprocess
import sys

from flow.adapters.cli.main import main


def make_repo(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    return tmp_path


def _interactive(monkeypatch, answers):
    prompts = []
    it = iter(answers)

    def fake_input(prompt=""):
        prompts.append(prompt)
        return next(it)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    return prompts


def test_init_hooks_requires_explicit_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--hooks"])
    assert rc == 1
    assert "approval required" in capsys.readouterr().err
    assert not (repo / ".git/hooks/pre-commit").exists()


def test_init_hooks_installs_with_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--hooks", "--approve-hooks"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "installed pre-commit hook" in out
    assert (repo / ".git/hooks/pre-commit").is_file()
    assert (repo / ".git/hooks/pre-push").is_file()


def test_init_yes_alone_does_not_install_hooks(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes"])
    assert rc == 0
    assert not (repo / ".git/hooks/pre-commit").exists()


def test_hooks_uninstall_without_hooks_prints_note(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["hooks", "uninstall"]) == 0
    assert "no flow-guard hooks installed" in capsys.readouterr().out


def test_init_skill_overwrite_requires_force_skill(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["init", "--process", "minimal", "--yes", "--skill", "--approve-skill"]) == 0
    skill = repo / ".agents/skills/flow-guard/SKILL.md"
    skill.write_text("custom skill\n")
    rc = main([
        "init", "--process", "minimal", "--yes", "--force", "--approve-force",
        "--skill", "--approve-skill",
    ])
    assert rc == 1
    assert "force-skill" in capsys.readouterr().err
    assert skill.read_text() == "custom skill\n"
    rc = main([
        "init", "--process", "minimal", "--yes", "--force", "--approve-force",
        "--skill", "--approve-skill", "--force-skill",
    ])
    assert rc == 0
    assert skill.read_text() != "custom skill\n"


def test_hook_run_falls_back_to_master_base(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", "-b", "master"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "alice"], cwd=tmp_path, check=True)
    (tmp_path / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    monkeypatch.chdir(tmp_path)
    assert main(["init", "--process", "minimal", "--yes"]) == 0
    subprocess.run(["git", "checkout", "-q", "-b", "feature/1"], cwd=tmp_path, check=True)
    (tmp_path / "x.txt").write_text("x\n")
    subprocess.run(["git", "add", "x.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "[1] add x"], cwd=tmp_path, check=True)
    assert main(["hook", "run", "pre-commit"]) == 0


def test_init_warns_when_token_env_is_not_set(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rc = main(["init", "--process", "minimal", "--yes"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "GITHUB_TOKEN is not set" in out
    assert "never commit them" in out


def test_init_force_requires_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["init", "--process", "minimal", "--yes"]) == 0
    rc = main(["init", "--process", "minimal", "--yes", "--force"])
    assert rc == 1
    assert "force approval required" in capsys.readouterr().err
    rc = main(["init", "--process", "minimal", "--yes", "--force", "--approve-force"])
    assert rc == 0


def test_init_interactive_default_path_asks_at_most_three_questions(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    prompts = _interactive(monkeypatch, ["minimal", "repo", "n"])
    assert main(["init"]) == 0
    assert len(prompts) <= 3
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["process"] == "minimal"
    assert cfg["docs"] == "repo"
    assert not (repo / ".git/hooks/pre-commit").exists()


def test_init_advanced_asks_selector_questions(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    prompts = _interactive(
        monkeypatch,
        [
            "github-flow",
            "repo",
            "docs/spec/{key}.md",
            "PROJ-[0-9]+",
            "feature/{type}/{key}",
            "({key})",
            '{"Backlog":"open","Developing":"status:in-progress","InReview":"status:in-review","Merged":"status:merged","Closed":"closed"}',
            "n",
        ],
    )
    assert main(["init", "--advanced"]) == 0
    assert len(prompts) > 3
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["process"] == "github-flow"
    assert cfg["docs_path"] == "docs/spec/{key}.md"
    assert cfg["issue_key"] == "PROJ-[0-9]+"
    assert cfg["branch"] == "feature/{type}/{key}"
    assert cfg["commit_prefix"] == "({key})"
    assert cfg["state_map"]["Backlog"] == "open"


def test_init_noninteractive_selector_flags(tmp_path, monkeypatch):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(
        [
            "init",
            "--process",
            "minimal",
            "--yes",
            "--docs",
            "none",
            "--docs-path",
            "docs/{key}.md",
            "--issue-key",
            "[0-9]+",
            "--branch-template",
            "task/{type}/{key}",
            "--commit-prefix",
            "({key})",
            "--state-map",
            '{"Backlog":"open","Developing":"status:in-progress","InReview":"status:in-review","Merged":"status:merged","Closed":"closed"}',
        ]
    )
    assert rc == 0
    cfg = json.loads((repo / ".agents/flow.json").read_text())
    assert cfg["docs"] == "none"
    assert cfg["docs_path"] == "docs/{key}.md"
    assert cfg["issue_key"] == "[0-9]+"
    assert cfg["branch"] == "task/{type}/{key}"
    assert cfg["commit_prefix"] == "({key})"
    assert cfg["state_map"]["Backlog"] == "open"


def test_init_rejects_invalid_selectors(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--branch-template", "feature"])
    assert rc == 1
    assert "branch template" in capsys.readouterr().err
    assert not (repo / ".agents/flow.json").exists()
    rc = main(["init", "--process", "minimal", "--yes", "--issue-key", "("])
    assert rc == 1
    assert "issue_key" in capsys.readouterr().err


def test_hooks_install_force_requires_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    foreign = repo / ".git/hooks/pre-commit"
    foreign.parent.mkdir(parents=True, exist_ok=True)
    foreign.write_text("#!/bin/sh\necho custom\n")
    rc = main(["hooks", "install", "--force"])
    assert rc == 1
    assert "hooks approval required" in capsys.readouterr().err
    rc = main(["hooks", "install", "--force", "--approve-hooks"])
    assert rc == 1
    assert "force approval required" in capsys.readouterr().err
    assert "custom" in foreign.read_text()
    rc = main(["hooks", "install", "--force", "--approve-hooks", "--approve-force"])
    assert rc == 0
    assert "flow-guard hook" in foreign.read_text()
