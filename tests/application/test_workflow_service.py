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
