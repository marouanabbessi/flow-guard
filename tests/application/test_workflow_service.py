import pytest

from flow.application.services.workflow_service import WorkflowError, open_pr, start_work
from flow.domain.model.config import RepoConfig


class FakeGit:
    def __init__(self, branch="feature/42", subjects=None, refs=("main",)):
        self.branch = branch
        self.subjects = subjects if subjects is not None else ["[42] add thing"]
        self.refs = set(refs)
        self.created = []

    def has_ref(self, ref):
        return ref in self.refs

    def create_branch(self, name, base):
        self.created.append((name, base))
        self.refs.add(name)

    def current_branch(self):
        return self.branch

    def commit_subjects(self, base):
        return list(self.subjects)


class FakeTracker:
    def __init__(self, state="open"):
        self.state = state

    def get_issue(self, key):
        return {"key": key, "state": self.state}


class FakeForge:
    def __init__(self):
        self.prs = []

    def create_pr(self, head, base, title, body):
        pr = {"number": len(self.prs) + 1, "head": head, "base": base, "title": title, "body": body}
        self.prs.append(pr)
        return pr


def test_start_creates_branch_for_open_issue():
    git = FakeGit()
    result = start_work("42", RepoConfig(), git, FakeTracker())
    assert result.branch == "feature/42"
    assert git.created == [("feature/42", "main")]


def test_start_rejects_closed_issue_and_missing_base():
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(), FakeGit(), FakeTracker(state="closed"))
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(), FakeGit(refs=()), FakeTracker())


def test_open_pr_creates_traceable_pr():
    forge = FakeForge()
    pr = open_pr("42", RepoConfig(), FakeGit(), forge)
    assert pr["head"] == "feature/42"
    assert pr["title"] == "[42] add thing"
    assert "Implements #42" in pr["body"]


def test_start_and_open_pr_reject_unknown_branch_type_and_empty_pr():
    with pytest.raises(WorkflowError):
        start_work("42", RepoConfig(), FakeGit(), FakeTracker(), kind="wrong")
    with pytest.raises(WorkflowError):
        open_pr("42", RepoConfig(), FakeGit(branch="wrong/42"), FakeForge())
    with pytest.raises(WorkflowError):
        open_pr("42", RepoConfig(), FakeGit(subjects=[]), FakeForge())


def test_git_flow_branch_type_bases_and_release_start():
    from flow.bootstrap import active_machine

    sm = active_machine("git-flow")
    cfg = RepoConfig(process="git-flow", branch="{type}/{key}")
    # feature must come from develop, not main
    with pytest.raises(WorkflowError):
        start_work("42", cfg, FakeGit(refs=("main", "develop")), FakeTracker(), kind="feature", base="main", machine=sm)
    # hotfix comes from main
    result = start_work("42", cfg, FakeGit(refs=("main", "develop")), FakeTracker(), kind="hotfix", base="main", machine=sm)
    assert result.branch == "hotfix/42"
    # release is version-keyed and needs no tracker issue
    result = start_work("1.2.3", cfg, FakeGit(refs=("main", "develop")), None, kind="release", base="develop", machine=sm)
    assert result.branch == "release/1.2.3"


def test_release_branch_only_git_flow_and_bases_are_strict():
    from flow.bootstrap import active_machine

    sm = active_machine("git-flow")
    cfg = RepoConfig(process="git-flow", branch="{type}/{key}")
    with pytest.raises(WorkflowError):
        start_work(
            "1.2.3", RepoConfig(process="minimal"), FakeGit(refs=("main",)),
            None, kind="release", base="main", machine=active_machine("minimal"),
        )
    with pytest.raises(WorkflowError):
        start_work(
            "1.2.3", cfg, FakeGit(refs=("main", "develop")),
            None, kind="release", base="main", machine=sm,
        )
    with pytest.raises(WorkflowError):
        open_pr(
            "1.2.3", cfg, FakeGit(branch="release/1.2.3"), FakeForge(),
            base="develop", machine=sm,
        )
    with pytest.raises(WorkflowError):
        open_pr(
            "9.9.9", cfg, FakeGit(branch="release/1.2.3"), FakeForge(),
            base="main", machine=sm,
        )
    pr = open_pr(
        "1.2.3", cfg, FakeGit(branch="release/1.2.3"), FakeForge(),
        base="main", machine=sm,
    )
    assert pr["head"] == "release/1.2.3"


def test_open_pr_rejects_enterprise_closing_keyword_with_allowed_hosts():
    from flow.bootstrap import active_machine
    from flow.application.services.workflow_service import WorkflowError

    class Git(FakeGit):
        def commit_messages(self, base):
            return ["[42] x"]
    with pytest.raises(WorkflowError):
        open_pr(
            "42", RepoConfig(), Git(), FakeForge(), base="main",
            machine=active_machine("minimal"),
            body_extra="Fixes https://github.enterprise.com/o/r/issues/99",
            allowed_hosts=("github.enterprise.com",),
        )


def test_open_pr_rejects_ignored_keys_and_unknown_placeholders():
    from flow.bootstrap import active_machine
    from flow.application.services.workflow_service import WorkflowError

    class Git(FakeGit):
        def commit_messages(self, base):
            return ["[42] x"]
    with pytest.raises(WorkflowError):
        open_pr(
            "42", RepoConfig(ignored_keys=("base_url",)), Git(), FakeForge(),
            base="main", machine=active_machine("minimal"),
        )
    with pytest.raises(WorkflowError):
        open_pr(
            "42", RepoConfig(commit_prefix="[{key}]{foo}"), Git(), FakeForge(),
            base="main", machine=active_machine("minimal"),
        )


def test_release_empty_key_and_title_uses_newest_commit():
    from flow.bootstrap import active_machine

    sm = active_machine("git-flow")
    cfg = RepoConfig(process="git-flow", branch="{type}/{key}")
    with pytest.raises(WorkflowError):
        open_pr(
            "", cfg, FakeGit(branch="release/1.2.3"), FakeForge(),
            base="main", machine=sm,
        )
    class NewestGit(FakeGit):
        def commit_messages(self, base):
            return ["[42] newest", "[42] oldest"]
    pr = open_pr(
        "42", RepoConfig(), NewestGit(), FakeForge(), base="main",
        machine=active_machine("minimal"),
    )
    assert pr["title"] == "[42] newest"


def test_open_pr_rejects_wrong_branch_and_closing_keyword():
    with pytest.raises(WorkflowError):
        open_pr("42", RepoConfig(), FakeGit(branch="feature/99"), FakeForge())
    with pytest.raises(WorkflowError) as exc:
        open_pr(
            "42",
            RepoConfig(),
            FakeGit(subjects=["[42] add thing"]),
            FakeForge(),
            body_extra="Fixes #99",
        )
    assert "#99" in str(exc.value)
