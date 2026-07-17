import pytest

from flow.domain.errors import InvalidIssueKey
from flow.domain.model.issue_key import IssueKey


def test_parse_numeric_and_hash():
    assert IssueKey.parse("123").value == "123"
    assert IssueKey.parse("#123").value == "123"


def test_parse_jira_style_key():
    assert IssueKey.parse("PROJ-123").value == "PROJ-123"


def test_branch_and_commit_formatting():
    key = IssueKey.parse("42")
    assert key.branch("feature") == "feature/42"
    assert key.commit_prefix() == "[42]"


def test_reject_invalid_key():
    with pytest.raises(InvalidIssueKey):
        IssueKey.parse("not a key")
