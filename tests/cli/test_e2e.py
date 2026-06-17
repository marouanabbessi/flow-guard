import json
import os
import subprocess
import sys
from pathlib import Path

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


def run_flow(cwd, *args):
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_SRC
    env["FLOW_TRUSTED_CONFIG"] = str(Path(cwd) / "no-trusted-config.json")
    return subprocess.run(
        [sys.executable, "-m", "flow", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )


def git(cwd, *args):
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_SRC
    subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    )


def test_cli_end_to_end_in_temp_repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "README.md").write_text("x\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "init")

    r = run_flow(tmp_path, "init", "--process", "minimal", "--yes", "--hooks", "--approve-hooks")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / ".agents/flow.json").is_file()
    assert (tmp_path / ".agents/flow/machine.json").is_file()
    assert (tmp_path / ".git/hooks/pre-commit").is_file()

    r = run_flow(tmp_path, "check-workflow")
    assert r.returncode == 0, r.stderr

    r = run_flow(tmp_path, "hooks", "status")
    assert "installed" in r.stdout

    r = run_flow(tmp_path, "plugin", "context", "--state", "Developing", "--actor", "agent")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["process"] == "minimal"
    assert any(t["action"] == "open-pr" for t in data["transitions"])

    # Traceability fails on main, passes on a properly named branch with prefixed commits.
    r = run_flow(tmp_path, "check-traceability")
    assert r.returncode == 1
    git(tmp_path, "checkout", "-q", "-b", "feature/42")
    (tmp_path / "a.txt").write_text("a\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "[42] add a")
    r = run_flow(tmp_path, "check-traceability")
    assert r.returncode == 0, r.stderr
    r = run_flow(tmp_path, "hook", "run", "pre-commit")
    assert r.returncode == 0, r.stderr

    r = run_flow(
        tmp_path, "setup", "--repo", "o/r", "--human-actor", "alice",
        "--token-env", "GITHUB_TOKEN", "--integration-id", "15368",
    )
    assert r.returncode == 0, r.stderr
    assert "DRY-RUN" in r.stdout
