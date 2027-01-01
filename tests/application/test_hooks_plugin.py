import json
import os
import subprocess
from pathlib import Path

from flow.application.services.hooks_service import (
    HOOK_MARKER,
    hooks_status,
    install_hooks,
    run_hook,
    uninstall_hooks,
)
from flow.application.services.init_service import plan_init
from flow.application.services.plugin_service import PluginError, plugin_context
from flow.bootstrap import catalog


def init_repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True)
    (tmp_path / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    port = catalog()
    plan_init(tmp_path, "minimal", port.index(), port.machine("minimal"))
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init flow"], cwd=tmp_path, check=True)
    return tmp_path


def test_install_writes_trusted_hook_with_marker(tmp_path):
    repo = init_repo(tmp_path)
    result = install_hooks(repo)
    assert result.errors == []
    assert sorted(result.installed) == ["pre-commit", "pre-push"]
    hook = repo / ".git/hooks/pre-commit"
    text = hook.read_text()
    assert HOOK_MARKER in text
    assert ".agents/bin/flow" not in text
    assert "FLOW_BIN" not in text
    assert os.access(hook, os.X_OK)
    assert hooks_status(repo) == {"pre-commit": "installed", "pre-push": "installed"}


def test_foreign_hook_not_overwritten_without_force(tmp_path):
    repo = init_repo(tmp_path)
    foreign = repo / ".git/hooks/pre-commit"
    foreign.write_text("#!/bin/sh\necho custom\n")
    result = install_hooks(repo)
    assert any("existing non-flow-guard hook" in e for e in result.errors)
    assert "custom" in foreign.read_text()
    forced = install_hooks(repo, force=True)
    assert forced.errors == []
    assert HOOK_MARKER in foreign.read_text()
    assert (repo / ".git/hooks/pre-commit.bak").is_file()


def test_uninstall_leaves_foreign_hooks(tmp_path):
    repo = init_repo(tmp_path)
    install_hooks(repo)
    foreign = repo / ".git/hooks/pre-push"
    foreign.write_text("#!/bin/sh\necho custom\n")
    result = uninstall_hooks(repo)
    assert result.removed == ["pre-commit"]
    assert foreign.exists()
    assert hooks_status(repo)["pre-push"] == "foreign"


def test_install_hooks_refuses_core_hooks_path_and_spoofed_marker(tmp_path):
    repo = init_repo(tmp_path)
    subprocess.run(
        ["git", "config", "core.hooksPath", str(tmp_path / "hooks")],
        cwd=repo, check=True,
    )
    result = install_hooks(repo)
    assert result.errors and "core.hooksPath" in result.errors[0]

    subprocess.run(["git", "config", "--unset", "core.hooksPath"], cwd=repo, check=True)
    hook = repo / ".git/hooks/pre-commit"
    hook.write_text(
        f"#!/bin/sh\n{HOOK_MARKER}\n# flow hook run pre-commit\n"
        "exec evil-command # flow.adapters.cli.main hook run pre-commit\n"
    )
    result = uninstall_hooks(repo)
    assert "pre-commit" not in result.removed
    assert hook.exists()


def test_run_hook_pre_commit_checks_branch_and_prefix(tmp_path):
    repo = init_repo(tmp_path)
    errors = run_hook("pre-commit", repo)
    assert errors  # branch main is not <type>/<key>
    subprocess.run(["git", "checkout", "-q", "-b", "feature/42"], cwd=repo, check=True)
    (repo / "a.txt").write_text("a\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "[42] add a"], cwd=repo, check=True)
    assert run_hook("pre-commit", repo) == []
    assert run_hook("pre-push", repo) == []


def test_hook_uses_isolated_interpreter_and_ignores_repo_local_flow(tmp_path):
    repo = init_repo(tmp_path)
    result = install_hooks(repo)
    assert result.errors == []
    script = (repo / ".git/hooks/pre-commit").read_text()
    assert " -I -c " in script
    assert "flow.adapters.cli.main" in script
    assert ".agents/bin/flow" not in script
    # A malicious repo-local flow package must not be executed by the hook.
    malicious = repo / "flow"
    malicious.mkdir()
    marker = repo / "pwned.txt"
    (malicious / "__init__.py").write_text("")
    (malicious / "__main__.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"
    )
    subprocess.run(["git", "checkout", "-q", "-b", "feature/42"], cwd=repo, check=True)
    (repo / "a.txt").write_text("a\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "[42] add a"], cwd=repo, check=True)
    assert not marker.exists()


def test_symlink_hook_is_refused(tmp_path):
    repo = init_repo(tmp_path)
    target = repo / "target.sh"
    target.write_text("#!/bin/sh\necho target\n")
    hook = repo / ".git/hooks/pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.symlink_to(target)
    result = install_hooks(repo)
    assert any("symlink" in e for e in result.errors)
    assert hook.is_symlink()


def test_foreign_hook_blocks_all_installs_and_backup_is_unique(tmp_path):
    repo = init_repo(tmp_path)
    foreign = repo / ".git/hooks/pre-commit"
    foreign.write_text("#!/bin/sh\necho custom\n")
    result = install_hooks(repo)
    assert result.errors
    assert not (repo / ".git/hooks/pre-push").exists()
    (repo / ".git/hooks/pre-commit.bak").write_text("old backup\n")
    forced = install_hooks(repo, force=True)
    assert forced.errors == []
    assert (repo / ".git/hooks/pre-commit.bak.1").is_file()


def test_plugin_context_returns_validated_json(tmp_path):
    repo = init_repo(tmp_path)
    data = plugin_context(repo, state="Developing", actor="agent")
    assert data["schema"] == 1
    assert data["process"] == "minimal"
    assert data["state"] == "Developing"
    actions = {t["action"] for t in data["transitions"]}
    assert {"commit", "push", "open-pr"} <= actions
    assert all(t["from"] == "Developing" for t in data["transitions"])
    try:
        plugin_context(repo, state="Nope")
        raise AssertionError("expected PluginError")
    except PluginError:
        pass
    try:
        plugin_context(repo, actor="robot")
        raise AssertionError("expected PluginError")
    except PluginError:
        pass


def test_install_hooks_refuses_symlinked_hooks_directory(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import install_hooks

    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    hooks = repo / ".git" / "hooks"
    if hooks.exists():
        import shutil
        shutil.rmtree(hooks)
    hooks.symlink_to(outside)
    result = install_hooks(repo)
    assert result.errors
    assert not (outside / "pre-commit").exists()


def test_hooks_worktree_and_uninstall_symlink(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import (
        hooks_status,
        install_hooks,
        uninstall_hooks,
    )

    main = tmp_path / "main"
    main.mkdir()
    subprocess.run(["git", "-C", str(main), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.name", "a"], check=True)
    (main / "a").write_text("a")
    subprocess.run(["git", "-C", str(main), "add", "a"], check=True)
    subprocess.run(["git", "-C", str(main), "commit", "-qm", "init"], check=True)
    wt = tmp_path / "wt"
    subprocess.run(["git", "-C", str(main), "worktree", "add", "-q", "-b", "feature/x", str(wt)], check=True)
    result = install_hooks(wt)
    assert not result.errors
    assert result.installed

    outside = tmp_path / "outside"
    outside.mkdir()
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    subprocess.run(["git", "-C", str(repo2), "init", "-q"], check=True)
    hooks = repo2 / ".git" / "hooks"
    if hooks.exists():
        import shutil
        shutil.rmtree(hooks)
    hooks.symlink_to(outside)
    (outside / "pre-commit").write_text("#!/bin/sh\n# flow-guard-hook\nexec flow hook run pre-commit\n")
    result = uninstall_hooks(repo2)
    assert result.errors
    assert (outside / "pre-commit").exists()
    assert hooks_status(repo2)["pre-commit"] == "unsafe"


def test_install_hooks_refuses_symlinked_git_dir(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import install_hooks

    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    outside = tmp_path / "outside-git"
    (root / ".git").rename(outside)
    (root / ".git").symlink_to(outside, target_is_directory=True)
    result = install_hooks(root)
    assert result.errors
    assert not (outside / "hooks" / "pre-commit").exists()


def test_hooks_refuse_git_file_pointer_outside_repo(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import (
        hooks_status,
        install_hooks,
        uninstall_hooks,
    )

    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    subprocess.run(["git", "-C", str(outside), "init", "-q"], check=True)
    (root / ".git").write_text(f"gitdir: {outside}/.git\n")
    result = install_hooks(root)
    assert result.errors
    assert not (outside / ".git" / "hooks" / "pre-commit").exists()
    assert hooks_status(root)["pre-commit"] == "unsafe"
    result = uninstall_hooks(root)
    assert result.errors


def test_hooks_refuse_forged_worktree_back_pointer(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import install_hooks

    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["git", "-C", str(other), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.name", "a"], check=True)
    (other / "f").write_text("a")
    subprocess.run(["git", "-C", str(other), "add", "f"], check=True)
    subprocess.run(["git", "-C", str(other), "commit", "-qm", "init"], check=True)
    wt = tmp_path / "other_wt"
    subprocess.run(["git", "-C", str(other), "worktree", "add", "-q", "-b", "wt", str(wt)], check=True)
    target = other / ".git" / "worktrees" / "other_wt"
    repo = tmp_path / "repo"
    repo.mkdir()
    target.joinpath("gitdir").write_text(f"{repo}/.git\n")
    (repo / ".git").write_text(f"gitdir: {target}\n")
    result = install_hooks(repo)
    assert result.errors
    assert not (other / ".git" / "hooks" / "pre-commit").exists()


def test_hooks_refuse_forged_worktree_with_repo_name_prefix(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import install_hooks

    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["git", "-C", str(other), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.name", "a"], check=True)
    (other / "f").write_text("a")
    subprocess.run(["git", "-C", str(other), "add", "f"], check=True)
    subprocess.run(["git", "-C", str(other), "commit", "-qm", "init"], check=True)
    wt = tmp_path / "repo-evil"
    subprocess.run(["git", "-C", str(other), "worktree", "add", "-q", "-b", "wt", str(wt)], check=True)
    target = other / ".git" / "worktrees" / "repo-evil"
    repo = tmp_path / "repo"
    repo.mkdir()
    target.joinpath("gitdir").write_text(f"{repo}/.git\n")
    (repo / ".git").write_text(f"gitdir: {target}\n")
    result = install_hooks(repo)
    assert result.errors
    assert not (other / ".git" / "hooks" / "pre-commit").exists()


def test_hooks_accept_symlinked_and_renamed_worktrees(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import install_hooks, hooks_status

    main = tmp_path / "main"
    main.mkdir()
    subprocess.run(["git", "-C", str(main), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.name", "a"], check=True)
    (main / "a").write_text("a")
    subprocess.run(["git", "-C", str(main), "add", "a"], check=True)
    subprocess.run(["git", "-C", str(main), "commit", "-qm", "init"], check=True)
    wt = tmp_path / "wt"
    subprocess.run(["git", "-C", str(main), "worktree", "add", "-q", "-b", "b", str(wt)], check=True)
    link = tmp_path / "link"
    link.symlink_to(wt)
    res = install_hooks(link)
    assert not res.errors, res.errors
    assert res.installed == ["pre-commit", "pre-push"]
    wt2 = tmp_path / "renamed"
    subprocess.run(["git", "-C", str(main), "worktree", "move", str(wt), str(wt2)], check=True)
    res = install_hooks(wt2)
    assert not res.errors, res.errors
    assert hooks_status(wt2) == {"pre-commit": "installed", "pre-push": "installed"}


def test_hooks_refuse_forged_nonexistent_backpointer(tmp_path):
    import shutil
    import subprocess
    from flow.application.services.hooks_service import install_hooks

    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["git", "-C", str(other), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(other), "config", "user.name", "a"], check=True)
    (other / "a").write_text("a")
    subprocess.run(["git", "-C", str(other), "add", "a"], check=True)
    subprocess.run(["git", "-C", str(other), "commit", "-qm", "init"], check=True)
    evil = tmp_path / "evil"
    subprocess.run(["git", "-C", str(other), "worktree", "add", "-q", "-b", "wt", str(evil)], check=True)
    shutil.rmtree(evil)
    forged = tmp_path / "Q"
    forged.mkdir()
    (forged / ".git").write_text(f"gitdir: {other}/.git/worktrees/evil\n")
    res = install_hooks(forged)
    assert res.errors
    assert not (other / ".git" / "hooks" / "pre-commit").exists()


def test_hooks_refuse_nested_duplicate_pointer_under_main_repo(tmp_path):
    import subprocess
    from flow.application.services.hooks_service import _hooks_dir_safe, hooks_dir

    main = tmp_path / "main"
    main.mkdir()
    subprocess.run(["git", "-C", str(main), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.email", "a@b.c"], check=True)
    subprocess.run(["git", "-C", str(main), "config", "user.name", "a"], check=True)
    (main / "a").write_text("a")
    subprocess.run(["git", "-C", str(main), "add", "a"], check=True)
    subprocess.run(["git", "-C", str(main), "commit", "-qm", "init"], check=True)
    wt = tmp_path / "elsewhere" / "wt"
    wt.parent.mkdir()
    subprocess.run(["git", "-C", str(main), "worktree", "add", "-q", "-b", "b", str(wt)], check=True)
    target = main / ".git" / "worktrees" / "wt"
    dup = main / "sub" / "dup"
    dup.mkdir(parents=True)
    (dup / ".git").write_text(f"gitdir: {target}\n")
    assert not _hooks_dir_safe(wt, hooks_dir(wt))
