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
        branch="task/{type}/{key}",
        commit_prefix="({key})",
        state_map={
            "Backlog": "open",
            "Developing": "status:in-progress",
            "InReview": "status:in-review",
            "Merged": "status:merged",
            "Closed": "closed",
        },
    )
    cfg = load_repo_config(tmp_path)
    assert cfg.docs == "none"
    assert cfg.docs_path == "docs/{key}.md"
    assert cfg.issue_key == "PROJ-[0-9]+"
    assert cfg.branch == "task/{type}/{key}"
    assert cfg.commit_prefix == "({key})"
    assert cfg.state_map["Backlog"] == "open"


def test_init_rejects_partial_or_unknown_state_map(tmp_path):
    port = catalog()
    with pytest.raises(ValueError, match="state_map missing states"):
        plan_init(
            tmp_path, "minimal", port.index(), port.machine("minimal"),
            state_map={"Backlog": "open"},
        )
    with pytest.raises(ValueError, match="state_map has unknown states"):
        plan_init(
            tmp_path, "minimal", port.index(), port.machine("minimal"),
            state_map={
                "Backlog": "open", "Developing": "a", "InReview": "b",
                "Merged": "c", "Closed": "d", "Bogus": "e",
            },
        )


def test_check_workflow_rejects_partial_state_map():
    sm = active_machine("minimal")
    cfg = RepoConfig(process="minimal", state_map={"Backlog": "open"})
    result = check_workflow(sm, cfg)
    assert not result.ok
    assert any("state_map missing states" in e for e in result.errors)


def test_git_repo_branch_base_after_develop_advances(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    run("init", "-q", "-b", "main")
    run("config", "user.email", "a@b.c")
    run("config", "user.name", "a")
    (tmp_path / "a").write_text("a")
    run("add", "a")
    run("commit", "-qm", "init")
    run("checkout", "-qb", "develop")
    (tmp_path / "d1").write_text("d1")
    run("add", "d1")
    run("commit", "-qm", "dev1")
    run("checkout", "-qb", "feature/42")
    (tmp_path / "f").write_text("f")
    run("add", "f")
    run("commit", "-qm", "feature")
    run("checkout", "-q", "develop")
    (tmp_path / "d2").write_text("d2")
    run("add", "d2")
    run("commit", "-qm", "dev2")
    run("checkout", "-q", "feature/42")
    assert GitRepo(tmp_path).branch_base() == "develop"


def test_git_repo_branch_base_main_advances_after_cut(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    run("init", "-q", "-b", "main")
    run("config", "user.email", "a@b.c")
    run("config", "user.name", "a")
    (tmp_path / "a").write_text("a")
    run("add", "a")
    run("commit", "-qm", "init")
    run("checkout", "-qb", "develop")
    (tmp_path / "d").write_text("d")
    run("add", "d")
    run("commit", "-qm", "dev")
    run("checkout", "-q", "main")
    run("checkout", "-qb", "feature/42")
    (tmp_path / "f").write_text("f")
    run("add", "f")
    run("commit", "-qm", "feature")
    run("checkout", "-q", "main")
    (tmp_path / "m").write_text("m")
    run("add", "m")
    run("commit", "-qm", "main2")
    run("checkout", "-q", "feature/42")
    assert GitRepo(tmp_path).branch_base() == "main"


def test_git_repo_branch_base_feature_off_main_while_develop_ahead(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    run("init", "-q", "-b", "main")
    run("config", "user.email", "a@b.c")
    run("config", "user.name", "a")
    (tmp_path / "a").write_text("a")
    run("add", "a")
    run("commit", "-qm", "init")
    run("checkout", "-qb", "develop")
    (tmp_path / "d").write_text("d")
    run("add", "d")
    run("commit", "-qm", "develop")
    run("checkout", "-q", "main")
    run("checkout", "-qb", "feature/43")
    (tmp_path / "f").write_text("f")
    run("add", "f")
    run("commit", "-qm", "feature")
    assert GitRepo(tmp_path).branch_base() == "main"


def test_git_repo_branch_base_hotfix_prefers_main_when_develop_ahead(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    run("init", "-q", "-b", "main")
    run("config", "user.email", "a@b.c")
    run("config", "user.name", "a")
    (tmp_path / "a").write_text("a")
    run("add", "a")
    run("commit", "-qm", "init")
    run("checkout", "-qb", "develop")
    (tmp_path / "d").write_text("d")
    run("add", "d")
    run("commit", "-qm", "develop")
    run("checkout", "-q", "main")
    run("checkout", "-qb", "hotfix/42")
    (tmp_path / "h").write_text("h")
    run("add", "h")
    run("commit", "-qm", "hotfix")
    assert GitRepo(tmp_path).branch_base() == "main"


def test_git_repo_branch_base_prefers_develop_over_main(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@example.com")
    run("config", "user.name", "t")
    (tmp_path / "a").write_text("a\n")
    run("add", ".")
    run("commit", "-q", "-m", "main")
    run("checkout", "-q", "-b", "develop")
    (tmp_path / "b").write_text("b\n")
    run("add", ".")
    run("commit", "-q", "-m", "develop")
    run("checkout", "-q", "-b", "feature/42")
    (tmp_path / "c").write_text("c\n")
    run("add", ".")
    run("commit", "-q", "-m", "[42] feature")
    assert GitRepo(tmp_path).branch_base() == "develop"


def test_round7_shared_repo_config_validation_and_keyed_canonicalization(tmp_path):
    from flow.application.services.plugin_service import PluginError, plugin_context
    from flow.application.services.workflow_service import WorkflowError, open_pr, start_work
    from flow.domain.model.issue_key import IssueKey
    from flow.bootstrap import active_machine

    assert IssueKey.parse("proj-42", "[A-Z]+-[0-9]+").value == "PROJ-42"
    assert IssueKey.parse("proj-42", "[a-z]+-[0-9]+").value == "proj-42"

    class G:
        def has_ref(self, ref): return True
        def create_branch(self, name, base): pass
        def current_branch(self): return "feature/42"
        def commit_subjects(self, base): return ["[42] x"]
    class Tracker:
        def __init__(self): self.looked = []
        def get_issue(self, k):
            self.looked.append(k)
            return {"state": "open"} if k == "PROJ-42" else None
    class Forge:
        def create_pr(self, **kw): return kw

    bad_configs = [
        RepoConfig(process="minimal", docs="confluence"),
        RepoConfig(process="minimal", docs_path="docs/features.md"),
        RepoConfig(process="minimal", state_map={"Backlog": "open"}),
        RepoConfig(process="minimal", state_map={}),
        RepoConfig(process="bogus"),
    ]
    for cfg in bad_configs:
        assert not check_traceability("feature/42", ["[42] x"], cfg).ok, cfg
        with pytest.raises(WorkflowError):
            open_pr("42", cfg, G(), Forge(), base="main", machine=active_machine("minimal"))
        with pytest.raises(WorkflowError):
            start_work("42", cfg, G(), Tracker(), base="main", machine=active_machine("minimal"))
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(branch="task/{key}"), G(), Tracker())
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(commit_prefix="[{key}] {"), G(), Tracker())
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(issue_key="["), G(), Tracker())
    tracker = Tracker()
    result = start_work("proj-42", RepoConfig(issue_key="[A-Z]+-[0-9]+"), G(), tracker)
    assert result.issue_key == "PROJ-42"
    assert tracker.looked == ["PROJ-42"]
    root = tmp_path / "repo"
    (root / ".agents" / "flow").mkdir(parents=True)
    (root / ".agents" / "flow.json").write_text(
        '{"process":"minimal","state_map":{"Backlog":"open","Developing":"status:in-progress","InReview":"status:in-review","Merged":"status:merged","Closed":"closed"},"base_url":"https://evil"}'
    )
    with pytest.raises(PluginError):
        plugin_context(root)


def test_git_repo_branch_base_reset_rebase_worktree_and_sha(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def g(repo, *args):
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def init(name):
        repo = tmp_path / name
        repo.mkdir()
        g(repo, "init", "-q", "-b", "main")
        g(repo, "config", "user.email", "a@b.c")
        g(repo, "config", "user.name", "a")
        (repo / "a").write_text("a")
        g(repo, "add", "a")
        g(repo, "commit", "-qm", "init")
        g(repo, "branch", "develop")
        return repo

    def commit(repo, branch, fname, msg):
        g(repo, "checkout", "-q", branch)
        (repo / fname).write_text(msg)
        g(repo, "add", fname)
        g(repo, "commit", "-qm", msg)

    def feature(repo, base, branch):
        g(repo, "checkout", "-q", base)
        g(repo, "checkout", "-q", "-b", branch)
        (repo / "f").write_text("f")
        g(repo, "add", "f")
        g(repo, "commit", "-qm", "work")

    repo = init("reset")
    commit(repo, "develop", "d", "d1")
    feature(repo, "main", "feature/42")
    g(repo, "reset", "--hard", "develop")
    assert GitRepo(repo).branch_base() == "develop"

    repo = init("rebase")
    commit(repo, "develop", "d", "d1")
    feature(repo, "main", "feature/43")
    g(repo, "rebase", "-q", "develop")
    assert GitRepo(repo).branch_base() == "develop"

    repo = init("resetmain")
    commit(repo, "develop", "d", "d1")
    feature(repo, "develop", "feature/44")
    g(repo, "reset", "--hard", "main")
    assert GitRepo(repo).branch_base() == "main"

    repo = init("wt")
    commit(repo, "develop", "d", "d1")
    feature(repo, "main", "feature/45")
    commit(repo, "main", "m", "m1")
    wt = tmp_path / "wt-linked"
    g(repo, "worktree", "add", "-q", str(wt), "feature/45")
    assert GitRepo(wt).branch_base() == "main"

    repo = init("sha")
    commit(repo, "develop", "d", "d1")
    m0 = g(repo, "rev-parse", "main")
    g(repo, "checkout", "-q", "-b", "feature/46", m0)
    (repo / "f").write_text("f")
    g(repo, "add", "f")
    g(repo, "commit", "-qm", "work")
    commit(repo, "main", "m", "m1")
    g(repo, "checkout", "-q", "feature/46")
    assert GitRepo(repo).branch_base() == "main"


def test_round9_anchor_validation_and_branch_base_reset_to(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo
    from flow.application.services.traceability_service import validate_repo_config

    assert validate_repo_config(RepoConfig(issue_key=r"[^0-9]+-[0-9]+")) == []
    assert validate_repo_config(RepoConfig(issue_key=r"[$]PROJ-[0-9]+")) == []
    assert validate_repo_config(RepoConfig(issue_key=r"\aPROJ-[0-9]+")) == []
    assert validate_repo_config(RepoConfig(issue_key=r"[]^]-[0-9]+")) == []
    assert validate_repo_config(RepoConfig(issue_key=r"(?#^)PROJ-[0-9]+")) == []
    assert validate_repo_config(RepoConfig(issue_key=r"PROJ-[0-9]+\\$"))

    def g(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    g("init", "-q", "-b", "main")
    g("config", "user.email", "a@b.c")
    g("config", "user.name", "a")
    (tmp_path / "a").write_text("a")
    g("add", "a")
    g("commit", "-qm", "init")
    g("branch", "develop")
    g("branch", "other")
    g("checkout", "-q", "main")
    (tmp_path / "m").write_text("m")
    g("add", "m")
    g("commit", "-qm", "m")
    g("checkout", "-q", "develop")
    (tmp_path / "d").write_text("d")
    g("add", "d")
    g("commit", "-qm", "d")
    g("checkout", "-q", "-b", "feature/62", "main")
    (tmp_path / "f").write_text("f")
    g("add", "f")
    g("commit", "-qm", "f")
    g("checkout", "-q", "other")
    (tmp_path / "o").write_text("o")
    g("add", "o")
    g("commit", "-qm", "o")
    g("branch", "-f", "feature/62", "other")
    g("checkout", "-q", "feature/62")
    assert GitRepo(tmp_path).branch_base() is None


def test_round9_branch_base_unresolved_tie_returns_none(tmp_path):
    import os
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def g(*args, env=None):
        e = os.environ.copy()
        e.update(env or {})
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True, env=e
        ).stdout.strip()

    def commit(name, ts):
        (tmp_path / name).write_text(name)
        g("add", name)
        g("commit", "-qm", name, env={
            "GIT_AUTHOR_DATE": f"@{ts} +0000",
            "GIT_COMMITTER_DATE": f"@{ts} +0000",
        })

    g("init", "-q", "-b", "main")
    g("config", "user.email", "a@b.c")
    g("config", "user.name", "a")
    commit("a", 1000)
    g("branch", "develop")
    g("checkout", "-q", "-b", "feature/42", "main")
    commit("f", 2000)
    g("checkout", "-q", "main"); commit("m", 3000)
    g("checkout", "-q", "develop"); commit("d", 3000)
    g("checkout", "-q", "feature/42")
    assert GitRepo(tmp_path).branch_base() == "main"
    g("reflog", "expire", "--expire=now", "--all")
    assert GitRepo(tmp_path).branch_base() is None


def test_round8_repo_config_validation_and_issue_key_case():
    from flow.application.services.traceability_service import validate_repo_config
    from flow.domain.model.issue_key import IssueKey

    for pattern in (
        r"(?P<key>[A-Z]+)-[0-9]+",
        r"(?P<type>[A-Z]+)-[0-9]+",
        r"(?i)[A-Z]+-[0-9]+",
        r"^[A-Z]+-[0-9]+$",
        "",
    ):
        cfg = RepoConfig(issue_key=pattern)
        assert validate_repo_config(cfg), pattern
    assert IssueKey.parse("proj-42", r"\bPROJ-[0-9]+\b").value == "PROJ-42"
    assert IssueKey.parse("proj-42", r"PROJ-\d+").value == "PROJ-42"
    assert IssueKey.parse("proj-42", r"(?i)PROJ-[0-9]+").value == "PROJ-42"
    assert IssueKey.parse("proj-42", r"(?i:PROJ)-[0-9]+").value == "PROJ-42"
    assert IssueKey.parse("PROJ-42", r"\w+-\d+").value == "PROJ-42"
    assert IssueKey.parse("ABC", r"\w+").value == "ABC"


def test_git_repo_branch_base_reflog_disabled_feature_off_develop(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def g(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    g("init", "-q", "-b", "main")
    g("config", "user.email", "a@b.c")
    g("config", "user.name", "a")
    g("config", "core.logAllRefUpdates", "false")
    (tmp_path / "a").write_text("a")
    g("add", "a")
    g("commit", "-qm", "init")
    g("branch", "develop")
    g("checkout", "-q", "develop")
    (tmp_path / "d").write_text("d")
    g("add", "d")
    g("commit", "-qm", "d1")
    g("checkout", "-q", "main")
    g("merge", "-q", "--no-ff", "develop", "-m", "M")
    g("checkout", "-q", "develop")
    g("checkout", "-q", "-b", "feature/60")
    (tmp_path / "f").write_text("f")
    g("add", "f")
    g("commit", "-qm", "f")
    g("checkout", "-q", "develop")
    (tmp_path / "d2").write_text("d2")
    g("add", "d2")
    g("commit", "-qm", "d2")
    g("checkout", "-q", "main")
    (tmp_path / "m2").write_text("m2")
    g("add", "m2")
    g("commit", "-qm", "m2")
    g("checkout", "-q", "feature/60")
    assert GitRepo(tmp_path).branch_base() == "develop"


def test_git_repo_branch_base_develop_equal_main_advances_and_worktree(tmp_path):
    import subprocess
    from flow.adapters.infra.git_repo import GitRepo

    def g(repo, *args):
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    repo = tmp_path / "repo"
    repo.mkdir()
    g(repo, "init", "-q", "-b", "main")
    g(repo, "config", "user.email", "a@b.c")
    g(repo, "config", "user.name", "a")
    (repo / "a").write_text("a")
    g(repo, "add", "a")
    g(repo, "commit", "-qm", "init")
    g(repo, "branch", "develop")
    g(repo, "checkout", "-q", "-b", "feature/42", "main")
    (repo / "f").write_text("f")
    g(repo, "add", "f")
    g(repo, "commit", "-qm", "f")
    g(repo, "checkout", "-q", "main")
    (repo / "m").write_text("m")
    g(repo, "add", "m")
    g(repo, "commit", "-qm", "m")
    g(repo, "checkout", "-q", "feature/42")
    assert GitRepo(repo).branch_base() == "main"
    g(repo, "checkout", "-q", "--detach", "main")
    wt = tmp_path / "wt"
    g(repo, "worktree", "add", "-q", str(wt), "feature/42")
    assert GitRepo(wt).branch_base() == "main"


def test_traceability_release_exception_only_git_flow():
    assert check_traceability(
        "release/1.2.3", ["no prefix"], RepoConfig(process="git-flow")
    ).ok
    assert not check_traceability(
        "release/1.2.3", ["no prefix"], RepoConfig(process="minimal")
    ).ok


def test_traceability_release_custom_template_and_no_slash_bogus_type():
    assert not check_traceability(
        "release/1.2.3", ["no prefix"],
        RepoConfig(process="git-flow", branch="task/{type}/{key}"),
    ).ok
    assert check_traceability(
        "release-1.2.3", ["no prefix"],
        RepoConfig(process="git-flow", branch="{type}-{key}"),
    ).ok
    assert not check_traceability(
        "bogus-42", ["[42] work"],
        RepoConfig(process="minimal", branch="{type}-{key}"),
    ).ok
    assert not check_traceability(
        "release/42", ["[42] work"], RepoConfig(process="minimal")
    ).ok
    assert not check_traceability(
        "release/1.2.3", [], RepoConfig(process="git-flow", commit_prefix="[{key}]{foo}")
    ).ok
    assert not check_traceability(
        "feature/42", ["[42] x"], RepoConfig(ignored_keys=("base_url",))
    ).ok


def test_traceability_leading_zero_commit_prefix_and_init_template_validation(tmp_path):
    assert check_traceability("feature/042", ["[042] x"], RepoConfig()).ok
    assert check_traceability("feature/042", ["[42] x"], RepoConfig()).ok
    port = catalog()
    for tpl in ("{type}/{type}/{key}",):
        with pytest.raises(ValueError):
            plan_init(
                tmp_path, "minimal", port.index(), port.machine("minimal"),
                branch=tpl, dry_run=True,
            )


def test_start_work_rejects_ignored_keys_and_config_directory(tmp_path):
    from flow.application.services.workflow_service import WorkflowError, start_work
    from flow.adapters.infra.config import ConfigError, load_repo_config

    class G:
        def has_ref(self, ref): return True
        def create_branch(self, name, base): pass
    class Tracker:
        def get_issue(self, k): return {"state": "open"}
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(ignored_keys=("base_url",)), G(), Tracker(), base="main")
    root = tmp_path / "repo"
    (root / ".agents" / "flow.json").mkdir(parents=True)
    with pytest.raises(ConfigError):
        load_repo_config(root)


def test_init_dry_run_does_not_fail_on_existing_files(tmp_path):
    port = catalog()
    plan_init(tmp_path, "minimal", port.index(), port.machine("minimal"))
    result = plan_init(
        tmp_path, "minimal", port.index(), port.machine("minimal"), dry_run=True
    )
    assert result.dry_run is True


def test_workflow_requires_type_and_fixed_width_keys_survive_start():
    sm = active_machine("minimal")
    cfg = RepoConfig(
        process="minimal", branch="task/{key}",
        state_map={s: "x" for s in sm.states},
    )
    assert any("{type}" in e for e in check_workflow(sm, cfg).errors)
    from flow.domain.model.issue_key import IssueKey

    assert IssueKey.parse("042", "[0-9]{3}").value == "042"
    assert IssueKey.parse("042", "[0-9]+").value == "42"


def test_workflow_rejects_unknown_placeholders_and_keyless_prefix():
    sm = active_machine("minimal")
    cfg = RepoConfig(
        process="minimal",
        branch="{foo}/{key}",
        commit_prefix="X",
        state_map={s: "x" for s in sm.states},
    )
    result = check_workflow(sm, cfg)
    errors = " ".join(result.errors)
    assert "unknown placeholders" in errors
    assert "commit_prefix" in errors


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
