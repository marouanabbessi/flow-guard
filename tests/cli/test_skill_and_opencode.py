import argparse
import json
import re
import subprocess

from flow.adapters.cli.main import build_parser, main
from flow.application.services.skill_service import skill_text


def make_repo(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True)
    (tmp_path / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    return tmp_path


def test_init_skill_requires_explicit_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--skill"])
    assert rc == 1
    assert "skill approval required" in capsys.readouterr().err
    assert not (repo / ".agents/flow.json").exists()
    assert not (repo / ".agents/skills/flow-guard/SKILL.md").exists()


def test_init_skill_installs_with_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--skill", "--approve-skill"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "wrote" in out
    assert (repo / ".agents/flow.json").is_file()
    assert (repo / ".agents/skills/flow-guard/SKILL.md").read_text(encoding="utf-8") == skill_text()


def test_init_skill_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["init", "--process", "minimal", "--yes", "--skill", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "would write" in out
    assert "would ask approval to install the flow-guard agent skill" in out
    assert not (repo / ".agents").exists()


def test_init_skill_overwrite_requires_force_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["init", "--process", "minimal", "--yes", "--skill", "--approve-skill"]) == 0
    skill = repo / ".agents/skills/flow-guard/SKILL.md"
    skill.write_text("custom\n", encoding="utf-8")
    rc = main(
        [
            "init", "--process", "minimal", "--yes", "--skill", "--approve-skill",
            "--force", "--approve-force",
        ]
    )
    assert rc == 1
    assert "force-skill" in capsys.readouterr().err
    rc = main(
        [
            "init",
            "--process",
            "minimal",
            "--yes",
            "--skill",
            "--approve-skill",
            "--force-skill",
        ]
    )
    assert rc == 1
    assert "force-skill approval required" in capsys.readouterr().err
    rc = main(
        [
            "init",
            "--process",
            "minimal",
            "--yes",
            "--skill",
            "--approve-skill",
            "--force",
            "--approve-force",
            "--force-skill",
        ]
    )
    assert rc == 0
    assert skill.read_text(encoding="utf-8") == skill_text()


def test_skill_show_prints_packaged_skill(capsys):
    rc = main(["skill", "show"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("---\n")
    assert "name: flow-guard" in out


def test_skill_install_requires_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["skill", "install"])
    assert rc == 1
    assert "skill approval required" in capsys.readouterr().err
    rc = main(["skill", "install", "--approve-skill"])
    assert rc == 0
    assert (repo / ".agents/skills/flow-guard/SKILL.md").is_file()


def test_skill_install_force_requires_approval(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["skill", "install", "--approve-skill"]) == 0
    skill = repo / ".agents/skills/flow-guard/SKILL.md"
    skill.write_text("custom\n", encoding="utf-8")
    rc = main(["skill", "install", "--approve-skill", "--force"])
    assert rc == 1
    assert "force approval required" in capsys.readouterr().err
    rc = main(["skill", "install", "--approve-skill", "--force", "--approve-force"])
    assert rc == 0
    assert skill.read_text(encoding="utf-8") == skill_text()


def test_skill_install_dry_run(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    rc = main(["skill", "install", "--dry-run"])
    assert rc == 0
    assert "would write" in capsys.readouterr().out
    assert not (repo / ".agents").exists()


def test_skill_commands_exist_in_cli_parser():
    parser = build_parser()
    sub = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    choices = set(sub.choices)
    commands = set(re.findall(r"`flow ([a-z-]+)", skill_text()))
    assert commands
    assert commands <= choices


def test_opencode_session_contract(tmp_path, monkeypatch, capsys):
    """Simulate an OpenCode session: discover the skill, read plugin context, follow the flow."""
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert main(["init", "--process", "github-flow", "--yes", "--skill", "--approve-skill"]) == 0
    capsys.readouterr()

    # OpenCode discovers project skills at .agents/skills/<name>/SKILL.md.
    skill_path = repo / ".agents/skills/flow-guard/SKILL.md"
    assert skill_path.is_file()
    skill = skill_path.read_text(encoding="utf-8")
    assert skill.startswith("---\nname: flow-guard\n")
    assert "description:" in skill

    # The plugin reads validated context; the agent sees only its legal transitions.
    assert main(["plugin", "context", "--state", "Developing", "--actor", "agent"]) == 0
    ctx = json.loads(capsys.readouterr().out)
    assert ctx["schema"] == 1
    assert ctx["process"] == "github-flow"
    assert ctx["state"] == "Developing"
    assert ctx["actor"] == "agent"
    assert ctx["advisory"] is True
    developing_actions = {t["action"] for t in ctx["transitions"]}
    assert "open-pr" in developing_actions
    assert "merge" not in developing_actions

    # InReview: the agent may review/run CI, but merge is human-only.
    assert main(["plugin", "context", "--state", "InReview", "--actor", "agent"]) == 0
    agent_ctx = json.loads(capsys.readouterr().out)
    assert "merge" not in {t["action"] for t in agent_ctx["transitions"]}
    assert "review" in {t["action"] for t in agent_ctx["transitions"]}

    assert main(["plugin", "context", "--state", "InReview", "--actor", "human"]) == 0
    human_ctx = json.loads(capsys.readouterr().out)
    merge = next(t for t in human_ctx["transitions"] if t["action"] == "merge")
    checks = {r["check"] for r in merge["requires"]}
    assert {"review.approved", "no_self_approval", "ci.green", "merge.human"} <= checks

    # Following the skill's traceability step: main fails, feature/42 with [42] passes.
    assert main(["check-traceability"]) == 1
    subprocess.run(["git", "checkout", "-q", "-b", "feature/42"], cwd=repo, check=True)
    (repo / "a.txt").write_text("a\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "[42] add a"], cwd=repo, check=True)
    assert main(["check-traceability"]) == 0


def test_cli_imports_without_optional_yaml_dependency():
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(root / "src")
    proc = subprocess.run(
        [sys.executable, "-S", "-c", "import flow.adapters.cli.main"],
        capture_output=True, text=True, env=env,
    )
    assert proc.returncode == 0, proc.stderr
