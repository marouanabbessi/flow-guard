import argparse
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import flow.adapters.cli.main as cli
from flow.domain.model.config import TrustedConfig


def test_parse_repo_from_url_rejects_host_path_spoof():
    assert cli._parse_repo_from_url("https://github.com/victim/repo.git") == "victim/repo"
    assert cli._parse_repo_from_url("git@github.com:victim/repo.git") == "victim/repo"
    assert cli._parse_repo_from_url("ssh://git@github.com/victim/repo.git") == "victim/repo"
    assert cli._parse_repo_from_url("git://github.com/victim/repo.git") == "victim/repo"
    assert cli._parse_repo_from_url("ssh://git@github.com:22/victim/repo.git") == "victim/repo"
    assert cli._parse_repo_from_url("https://evil.com/github.com/victim/repo.git") is None
    assert cli._parse_repo_from_url("git@evil.com:github.com/victim/repo.git") is None
    assert cli._parse_repo_from_url("ssh://git@evil.com/victim/repo.git") is None
    assert cli._parse_repo_from_url("HTTPS://github.com/victim/repo") == "victim/repo"
    assert cli._parse_repo_from_url("git@GitHub.com:victim/repo.git") == "victim/repo"


def test_hooks_uninstall_unsafe_returns_nonzero(tmp_path):
    import shutil

    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    hooks = root / ".git" / "hooks"
    if hooks.exists():
        shutil.rmtree(hooks)
    hooks.symlink_to(outside, target_is_directory=True)
    (outside / "pre-commit").write_text("#!/bin/sh\n# flow-guard-hook\n")
    args = argparse.Namespace(hooks_command="uninstall", repo=None)
    with patch.object(cli, "repo_root", return_value=root):
        assert cli._cmd_hooks(args) == 1
    assert (outside / "pre-commit").exists()
    args = argparse.Namespace(hooks_command="status", repo=None)
    with patch.object(cli, "repo_root", return_value=root):
        assert cli._cmd_hooks(args) == 1


def test_guard_pr_rejects_branch_base_conflict():
    class FakeForge:
        def whoami(self): return "alice"
        def get_pr(self, n):
            return {"number": 1, "title": "[42] x", "body": "Implements #42",
                    "head": {"ref": "feature/42", "sha": "h", "repo": {"full_name": "o/r"}},
                    "base": {"ref": "develop", "sha": "b", "repo": {"full_name": "o/r"}},
                    "user": {"login": "alice"}}
        def list_pr_commits(self, n): return [{"commit": {"message": "[42] x"}}]
        def list_reviews(self, n): return []
        def get_pr_ci_status(self, n, checks, integration): return "success"
        def get_issue(self, k): return {"state": "open"}
        def get_ruleset(self, branch): return {}
        def list_pr_files(self, n): return []

    args = argparse.Namespace(
        action="branch", state="Backlog", issue="42", process="git-flow",
        branch="", branch_base="main", commit=[], pr=1, pr_base=None,
        pr_issue=[], pr_author=None, ci=None, closing_text=[], docs_missing=None,
        delivery=None, changed_path=None, tag_protected=False, dor_complete=False,
        transition_id=None, force_push=None, repo="o/r",
    )
    trusted = TrustedConfig(
        human_actors=("alice",), required_checks=("flow-guard/verify",),
        integration_id=15368, token_env="GITHUB_TOKEN",
    )
    with patch.object(cli, "load_trusted_config", return_value=trusted), \
         patch.object(cli, "build_forge", return_value=FakeForge()), \
         patch.object(cli, "repo_root", return_value=None):
        assert cli._cmd_guard(args) == 1


def test_verify_pr_refuses_trusted_config_inside_repo_when_missing(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    env = {"FLOW_TRUSTED_CONFIG": str(root / "trusted.json"), "GITHUB_TOKEN": "dummy"}
    args = argparse.Namespace(
        pr=1, repo="o/r", token_env="GITHUB_TOKEN", default_branch="main", base_url=None
    )
    old = os.getcwd()
    os.chdir(root)
    try:
        with patch.dict(os.environ, env, clear=False):
            with patch.object(cli, "repo_root", return_value=root):
                assert cli._cmd_verify_pr(args) == 1
    finally:
        os.chdir(old)


def test_guard_rejects_invalid_repo_config(tmp_path):
    root = tmp_path / "repo"
    (root / ".agents").mkdir(parents=True)
    (root / ".agents" / "flow.json").write_text(
        '{"process":"minimal","docs_path":"","state_map":{"Backlog":"open"}}'
    )
    args = argparse.Namespace(
        action="branch", state="Backlog", issue="42", process="minimal",
        branch="", branch_base="main", commit=[], pr=None, pr_base=None,
        pr_issue=[], pr_author=None, ci=None, closing_text=[], docs_missing=None,
        delivery=None, changed_path=None, tag_protected=False, dor_complete=False,
        transition_id=None, force_push=None, repo="o/r",
    )
    trusted = TrustedConfig(
        human_actors=("alice",), required_checks=("flow-guard/verify",),
        integration_id=15368, token_env="GITHUB_TOKEN",
    )
    class FakeForge:
        def whoami(self):
            return "alice"

    with patch.object(cli, "load_trusted_config", return_value=trusted), \
         patch.object(cli, "build_forge", return_value=FakeForge()), \
         patch.object(cli, "repo_root", return_value=root):
        assert cli._cmd_guard(args) == 1


def test_hooks_invalid_git_pointer_returns_clean_error(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").write_text("gitdir: /nonexistent/path/.git\n")
    for command in ("status", "uninstall"):
        args = argparse.Namespace(hooks_command=command, repo=None)
        with patch.object(cli, "repo_root", return_value=root):
            assert cli._cmd_hooks(args) == 1
