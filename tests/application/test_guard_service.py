import pytest

from flow.application.services.guard_service import (
    GuardContext,
    IdentityError,
    derive_actor,
    evaluate_transition,
)
from flow.bootstrap import active_machine
from flow.domain.errors import ActorNotAllowed, GuardFailed


def test_actor_is_derived_from_identity_not_flags():
    assert derive_actor(lambda: "alice", ("alice",)) == "human"
    assert derive_actor(lambda: "agent-bot", ("alice",)) == "agent"


def test_identity_failure_fails_closed():
    def boom():
        raise RuntimeError("401")

    with pytest.raises(IdentityError):
        derive_actor(boom, ("alice",))


def test_agent_cannot_merge_even_with_human_actor_flag_gone():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="42",
        pr_base="main",
        reviews=[{"state": "APPROVED", "author": "alice"}],
    )
    with pytest.raises(ActorNotAllowed):
        evaluate_transition(sm, "merge", "InReview", "agent", ctx)


def test_merge_requires_approved_review_and_ci_for_github_flow():
    sm = active_machine("github-flow")
    ctx = GuardContext(
        actor="human",
        issue_key="42",
        pr_base="main",
        pr_author="agent-bot",
        reviews=[{"state": "APPROVED", "author": "alice"}],
        ci_status="failure",
    )
    with pytest.raises(GuardFailed) as exc:
        evaluate_transition(sm, "merge", "InReview", "human", ctx)
    assert "CI" in str(exc.value)


def test_issue_read_error_is_reported_distinctly():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="42",
        issue_open=False,
        issue_error="cannot read issue 42: HTTP 404",
        pr_base="main",
    )
    with pytest.raises(GuardFailed) as exc:
        evaluate_transition(sm, "branch", "Backlog", "agent", ctx)
    assert "cannot read issue 42" in str(exc.value)


def test_self_approval_rejected():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="human",
        issue_key="42",
        pr_author="alice",
        reviews=[{"state": "APPROVED", "author": "alice"}],
    )
    with pytest.raises(GuardFailed):
        evaluate_transition(sm, "merge", "InReview", "human", ctx)


def test_closing_keyword_for_other_issue_rejected_on_open_pr():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="42",
        pr_base="main",
        pr_issue_keys=["42"],
        closing_texts=["Fixes #99"],
    )
    with pytest.raises(GuardFailed) as exc:
        evaluate_transition(sm, "open-pr", "Developing", "agent", ctx)
    assert "#99" in str(exc.value)


def test_open_pr_passes_when_traceable_and_no_foreign_closing_keyword():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="42",
        pr_base="main",
        pr_issue_keys=["42"],
        closing_texts=["Implements #42", "Fixes #42"],
    )
    t = evaluate_transition(sm, "open-pr", "Developing", "agent", ctx)
    assert t.to_state == "InReview"


def test_guard_accepts_github_review_shape_and_rejects_missing_evidence():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="human",
        issue_key="42",
        pr_author="agent-bot",
        reviews=[{"user": {"login": "alice"}, "state": "APPROVED"}],
    )
    t = evaluate_transition(sm, "merge", "InReview", "human", ctx)
    assert t.to_state == "Merged"
    with pytest.raises(GuardFailed):
        evaluate_transition(
            sm, "merge", "InReview", "human",
            GuardContext(actor="human", issue_key="42", pr_author="agent-bot", reviews=[]),
        )


def test_guard_fails_closed_on_missing_docs_or_force_push_evidence():
    sm = active_machine("github-flow")
    ctx = GuardContext(actor="agent", issue_key="42", branch_name="feature/42")
    with pytest.raises(GuardFailed):
        evaluate_transition(sm, "push", "Developing", "agent", ctx)
    ctx2 = GuardContext(
        actor="agent", issue_key="42", branch_name="feature/42", force_push=False
    )
    t = evaluate_transition(sm, "push", "Developing", "agent", ctx2)
    assert t.action == "push"
    # docs.sections with missing evidence fails closed
    from flow.domain.model.machine import Requirement
    from flow.application.services.guard_service import _check

    assert _check(Requirement("docs.sections", {"required": ["Overview"]}), ctx2)


def test_guard_ignores_stale_and_bot_approvals():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="human",
        issue_key="42",
        pr_author="agent-bot",
        reviews=[
            {"state": "APPROVED", "author": "alice"},
            {"state": "CHANGES_REQUESTED", "author": "alice"},
        ],
    )
    with pytest.raises(GuardFailed):
        evaluate_transition(sm, "merge", "InReview", "human", ctx)
    ctx.reviews = [{"state": "APPROVED", "author": "dependabot[bot]"}]
    with pytest.raises(GuardFailed):
        evaluate_transition(sm, "merge", "InReview", "human", ctx)
    ctx.reviews = [{"state": "APPROVED", "author": "alice"}]
    t = evaluate_transition(sm, "merge", "InReview", "human", ctx)
    assert t.to_state == "Merged"


def test_guard_uses_configured_commit_prefix():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="PROJ-1",
        branch_name="feature/PROJ-1",
        branch_template="feature/{key}",
        commit_prefix="[{key}]",
        commit_subjects=["[PROJ-1] add"],
        force_push=False,
    )
    t = evaluate_transition(sm, "push", "Developing", "agent", ctx)
    assert t.action == "push"


def test_guard_commit_requires_evidence_and_issue_key():
    sm = active_machine("minimal")
    with pytest.raises(GuardFailed):
        evaluate_transition(
            sm, "commit", "Developing", "agent",
            GuardContext(actor="agent", issue_key="42"),
        )
    with pytest.raises(GuardFailed):
        evaluate_transition(
            sm, "commit", "Developing", "agent",
            GuardContext(actor="agent", issue_key="", commit_subjects=["[] x"]),
        )


def test_guard_no_self_approval_uses_latest_review_state():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="human",
        issue_key="42",
        pr_author="alice",
        reviews=[
            {"state": "APPROVED", "author": "alice"},
            {"state": "DISMISSED", "author": "alice"},
            {"state": "APPROVED", "author": "bob"},
        ],
    )
    t = evaluate_transition(sm, "merge", "InReview", "human", ctx)
    assert t.to_state == "Merged"


def test_guard_two_person_rule_requires_latest_approval():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    req = Requirement("two_person_rule")
    commented = GuardContext(
        actor="human", issue_key="42", pr_author="alice",
        reviews=[{"state": "COMMENTED", "author": "bob"}],
    )
    assert _check(req, commented)
    dismissed = GuardContext(
        actor="human", issue_key="42", pr_author="alice",
        reviews=[
            {"state": "APPROVED", "author": "bob"},
            {"state": "DISMISSED", "author": "bob"},
        ],
    )
    assert _check(req, dismissed)
    approved = GuardContext(
        actor="human", issue_key="42", pr_author="alice",
        reviews=[{"state": "APPROVED", "author": "bob"}],
    )
    assert _check(req, approved) == []


def test_guard_branch_name_uses_configured_issue_key_pattern():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent",
        issue_key="PROJ-1",
        branch_name="feature/PROJ-1",
        branch_template="feature/{key}",
        issue_key_pattern="PROJ-[0-9]+",
        commit_subjects=["[PROJ-1] x"],
        force_push=False,
    )
    t = evaluate_transition(sm, "push", "Developing", "agent", ctx)
    assert t.action == "push"


def test_guard_extension_checks_fail_closed_and_pass_with_evidence():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    ctx = GuardContext(actor="agent", issue_key="42")
    assert _check(Requirement("issue.dor"), ctx)
    assert _check(Requirement("issue.dor"), GuardContext(
        actor="agent", issue_key="42", extra={"dor_complete": True}
    )) == []
    assert _check(Requirement("delivery.squash"), ctx)
    assert _check(Requirement("delivery.squash"), GuardContext(
        actor="agent", issue_key="42", extra={"delivery": "squash"}
    )) == []
    excludes = Requirement("delivery.excludes", {"paths": [".github/workflows/"]})
    assert _check(excludes, ctx)
    assert _check(excludes, GuardContext(
        actor="agent", issue_key="42",
        extra={"changed_paths": [".github/workflows/ci.yml"]},
    ))
    assert _check(excludes, GuardContext(
        actor="agent", issue_key="42",
        extra={"changed_paths": ["src/app.py"]},
    )) == []


def test_guard_branch_name_normalizes_leading_zero_issue_flag():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    req = Requirement("branch.name", {"template": "{type}/{key}"})
    ctx = GuardContext(
        actor="agent", issue_key="0160", branch_name="feature/0160",
        branch_template="{type}/{key}", issue_key_pattern=r"(?:[A-Z]+-[0-9]+|#?[0-9]+)",
    )
    assert _check(req, ctx) == []
    ctx = GuardContext(
        actor="agent", issue_key="PROJ-42", branch_name="feature/proj-42",
        branch_template="{type}/{key}", issue_key_pattern=r"(?:[A-Z]+-[0-9]+|#?[0-9]+)",
    )
    assert _check(req, ctx) == []
    fixed = GuardContext(
        actor="human", issue_key="42", branch_name="feature/042",
        branch_template="{type}/{key}", issue_key_pattern=r"[0-9]{3}",
    )
    assert _check(req, fixed)


def test_guard_approval_survives_comment_and_branch_key_normalizes():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    approved = Requirement("review.approved", {"count": 1})
    two = Requirement("two_person_rule")
    ctx = GuardContext(
        actor="human", issue_key="42", pr_author="agent-bot",
        reviews=[
            {"author": "alice", "state": "APPROVED"},
            {"author": "alice", "state": "COMMENTED"},
        ],
    )
    assert _check(approved, ctx) == []
    assert _check(two, ctx) == []
    branch_req = Requirement("branch.name", {"template": "{type}/{key}"})
    ctx = GuardContext(
        actor="agent", issue_key="42", branch_name="feature/042",
        branch_template="{type}/{key}", issue_key_pattern=r"(?:[A-Z]+-[0-9]+|#?[0-9]+)",
    )
    assert _check(branch_req, ctx) == []


def test_guard_round4_single_issue_normalization_and_self_approval_comment():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    single = Requirement("pr.single_issue")
    assert _check(single, GuardContext(actor="agent", issue_key="42", pr_issue_keys=["042"])) == []
    assert _check(single, GuardContext(actor="agent", issue_key="PROJ-42", pr_issue_keys=["proj-42"])) == []
    ctx = GuardContext(
        actor="human", pr_author="alice",
        reviews=[
            {"author": "alice", "state": "APPROVED"},
            {"author": "alice", "state": "COMMENTED"},
        ],
    )
    assert _check(Requirement("no_self_approval"), ctx)


def test_guard_ci_green_fails_closed_without_required_checks():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    req = Requirement("ci.green")
    assert _check(req, GuardContext(actor="human", ci_status="success"))
    assert _check(
        req,
        GuardContext(actor="human", ci_status="success", required_checks=("ci-ok",)),
    ) == []


def test_guard_review_identity_normalization_and_empty_author():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    approved = Requirement("review.approved", {"count": 1})
    self_req = Requirement("no_self_approval")
    two = Requirement("two_person_rule")
    ctx = GuardContext(
        actor="human", pr_author="Alice",
        reviews=[{"author": "alice", "state": "APPROVED"}],
    )
    assert _check(approved, ctx)
    assert _check(self_req, ctx)
    assert _check(two, ctx)
    ctx = GuardContext(
        actor="human", pr_author="alice",
        reviews=[{"author": "@alice", "state": "APPROVED"}],
    )
    assert _check(approved, ctx)
    ctx = GuardContext(
        actor="human", pr_author="agent-bot",
        reviews=[
            {"author": "Alice", "state": "APPROVED"},
            {"author": "alice", "state": "CHANGES_REQUESTED"},
        ],
    )
    assert _check(approved, ctx)
    ctx = GuardContext(
        actor="human", pr_author="alice",
        reviews=[{"author": "dependabot[BOT]", "state": "APPROVED"}],
    )
    assert _check(approved, ctx)
    empty = GuardContext(
        actor="human", pr_author="",
        reviews=[{"author": "alice", "state": "APPROVED"}],
    )
    assert _check(approved, empty)
    assert _check(self_req, empty)
    assert _check(two, empty)


def test_guard_commit_validates_issue_key_pattern_and_delivery_boundary():
    from flow.application.services.guard_service import _check
    from flow.domain.model.machine import Requirement

    req = Requirement("commit.issue_prefix")
    assert _check(req, GuardContext(
        actor="agent", issue_key="42", issue_key_pattern="PROJ-[0-9]+",
        commit_subjects=["42: x"],
    ))
    assert _check(req, GuardContext(
        actor="agent", issue_key="PROJ-42", issue_key_pattern="PROJ-[0-9]+",
        commit_subjects=["[PROJ-42] x"],
    )) == []
    excludes = Requirement("delivery.excludes", {"paths": [".github/workflows/"]})
    assert _check(excludes, GuardContext(
        actor="agent", issue_key="42",
        extra={"changed_paths": [".github/workflows"]},
    ))


def test_guard_branch_name_uses_configured_template():
    sm = active_machine("minimal")
    ctx = GuardContext(
        actor="agent", issue_key="42", branch_name="wrong/42", branch_template="feature/{key}",
        force_push=False,
    )
    with pytest.raises(GuardFailed):
        evaluate_transition(sm, "push", "Developing", "agent", ctx)


def test_guard_commit_prefix_invalid_template_returns_error():
    from flow.application.services.guard_service import GuardContext, _check
    from flow.domain.model.machine import Requirement

    ctx = GuardContext(
        actor="human", issue_key="42", issue_open=True,
        branch_name="feature/42", issue_key_pattern=r"[0-9]+",
        commit_prefix="[{key[999]}]", commit_subjects=["[42] x"],
    )
    assert _check(Requirement("commit.issue_prefix"), ctx) == ["commit_prefix template is invalid"]


def test_guard_review_approved_restricted_to_human_actors():
    from flow.application.services.guard_service import GuardContext, _check
    from flow.domain.model.machine import Requirement

    ctx = GuardContext(
        actor="marouanabbessi", pr_author="marouanabbessi",
        reviews=[{"user": {"login": "marouanabbessi-gh-sa-1"}, "state": "APPROVED"}],
        human_actors=("marouanabbessi", "alice"),
    )
    errors = _check(Requirement("review.approved", {"count": 1}), ctx)
    assert errors and "needs 1 approved review" in errors[0]
    ctx = GuardContext(
        actor="marouanabbessi", pr_author="marouanabbessi",
        reviews=[{"user": {"login": "alice"}, "state": "APPROVED"}],
        human_actors=("marouanabbessi", "alice"),
    )
    assert _check(Requirement("review.approved", {"count": 1}), ctx) == []
