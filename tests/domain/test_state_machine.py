import pytest

from flow.bootstrap import active_machine
from flow.domain.errors import ActorNotAllowed, UnknownAction


def test_minimal_states():
    sm = active_machine("minimal")
    assert sm.states == ("Backlog", "Developing", "InReview", "Merged", "Closed")


def test_open_pr_moves_developing_to_in_review():
    sm = active_machine("minimal")
    t = sm.require("open-pr", "Developing", "agent")
    assert t.to_state == "InReview"
    checks = {r.check for r in t.requires}
    assert {"pr.base", "pr.single_issue"} <= checks


def test_merge_is_human_only_and_requires_review():
    sm = active_machine("minimal")
    t = sm.transition_for("merge", "InReview")
    assert t is not None and t.actors == ("human",)
    checks = {r.check for r in t.requires}
    assert "review.approved" in checks and "no_self_approval" in checks
    with pytest.raises(ActorNotAllowed):
        sm.require("merge", "InReview", "agent")


def test_unknown_action_is_illegal():
    sm = active_machine("minimal")
    with pytest.raises(UnknownAction):
        sm.require("merge", "Backlog", "human")


def test_github_flow_requires_ci_and_has_no_developing_ci_loop():
    sm = active_machine("github-flow")
    merge = sm.transition_for("merge", "InReview")
    assert merge is not None
    assert "ci.green" in {r.check for r in merge.requires}
    ci = sm.transition_for("ci", "InReview")
    assert ci is not None and ci.from_state == "InReview"
    assert sm.transition_for("ci", "Developing") is None


def test_git_flow_has_unambiguous_transitions_and_hotfix_path():
    sm = active_machine("git-flow")
    keys = [(t.action, t.from_state) for t in sm.transitions]
    assert len(keys) == len(set(keys))
    assert sm.transition_for("hotfix", "Main") is not None
    assert sm.transition_for("hotfix", "Backlog") is not None
    assert sm.transition_for("merge", "Hotfix") is not None
    assert "MergedToDevelop" in sm.states and "MergedBack" in sm.states
