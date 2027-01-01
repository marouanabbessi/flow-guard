"""Guard use cases — evaluate declarative transition requirements.

The actor is derived from the authenticated credential (``whoami`` on the forge/tracker),
never from a CLI flag or environment variable. If identity cannot be established the guard
fails closed. Local guard output is advisory UX; the server-side ruleset and required
checks remain the enforcement boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from flow.domain.errors import FlowError, GuardFailed
from flow.domain.model.machine import Requirement, Transition
from flow.domain.services.closing_keywords import DEFAULT_ISSUE_HOSTS, closing_keyword_errors
from flow.domain.services.state_machine import StateMachine


class IdentityError(FlowError):
    """The authenticated identity could not be established (fail closed)."""


@dataclass
class GuardContext:
    """Facts gathered from git/tracker/forge for one transition."""

    actor: str
    issue_key: str = ""
    issue_open: bool | None = None
    issue_error: str | None = None
    branch_name: str = ""
    branch_template: str = "{type}/{key}"
    issue_key_pattern: str = r"(?:[A-Z]+-[0-9]+|#?[0-9]+)"
    commit_prefix: str = "[{key}]"
    branch_base: str | None = None
    commit_subjects: list[str] = field(default_factory=list)
    pr_base: str | None = None
    pr_issue_keys: list[str] = field(default_factory=list)
    pr_author: str | None = None
    reviews: list[dict[str, Any]] = field(default_factory=list)
    ci_status: str | None = None
    docs_missing: list[str] | None = None
    merge_actor: str | None = None
    force_push: bool | None = None
    closing_texts: list[str] = field(default_factory=list)
    required_checks: tuple[str, ...] = ()
    issue_hosts: tuple[str, ...] = DEFAULT_ISSUE_HOSTS
    human_actors: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)


def _normalize_login(value: Any) -> str:
    return str(value or "").strip().lstrip("@").casefold()


def _review_author(review: dict[str, Any]) -> str | None:
    author = review.get("author")
    if author:
        return str(author)
    user = review.get("user")
    if isinstance(user, dict) and user.get("login"):
        return str(user["login"])
    return None


def _is_bot_review(review: dict[str, Any]) -> bool:
    author = _normalize_login(_review_author(review))
    user = review.get("user")
    if isinstance(user, dict) and str(user.get("type", "")).lower() == "bot":
        return True
    return author.endswith("[bot]")


def _latest_reviews(reviews: list[dict[str, Any]]) -> list[dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for review in reviews:
        author = _normalize_login(_review_author(review))
        if not author:
            continue
        if author not in latest:
            order.append(author)
            latest[author] = review
            continue
        state = str(review.get("state", "")).upper()
        previous_state = str(latest[author].get("state", "")).upper()
        if state in ("COMMENTED", "PENDING") and previous_state in (
            "APPROVED", "CHANGES_REQUESTED", "DISMISSED"
        ):
            continue
        latest[author] = review
    return [latest[a] for a in order]


def derive_actor(whoami: Any, human_actors: tuple[str, ...]) -> str:
    """Map an authenticated identity to a process actor, failing closed."""
    try:
        identity = whoami()
    except Exception as exc:  # network/auth error -> cannot trust identity
        raise IdentityError(f"cannot determine authenticated identity: {exc}") from exc
    if not identity:
        raise IdentityError("authenticated identity is empty")
    normalized = {str(a).lstrip("@").casefold() for a in human_actors}
    return "human" if str(identity).lstrip("@").casefold() in normalized else "agent"


def _check(req: Requirement, ctx: GuardContext) -> list[str]:
    check = req.check
    params = req.params
    if check == "issue.open":
        if ctx.issue_error:
            return [ctx.issue_error]
        if ctx.issue_open is not True:
            return ["issue is not open"]
    elif check == "issue.dor":
        if ctx.extra.get("dor_complete") is not True:
            return ["issue definition-of-ready is incomplete"]
    elif check == "branch.base":
        expected = params.get("branch")
        if ctx.branch_base != expected:
            return [f"branch base is {ctx.branch_base!r}, expected {expected!r}"]
    elif check == "branch.name":
        if not ctx.branch_name:
            return ["no branch name"]
        if not ctx.issue_key:
            return ["no issue key to validate branch against"]
        try:
            from flow.application.services.traceability_service import branch_key
            from flow.domain.model.config import RepoConfig

            cfg = RepoConfig(
                branch=ctx.branch_template,
                issue_key=ctx.issue_key_pattern,
            )
            try:
                from flow.domain.model.issue_key import IssueKey

                expected_key = IssueKey.parse(ctx.issue_key, ctx.issue_key_pattern).value
            except Exception as exc:
                return [f"invalid issue key {ctx.issue_key!r}: {exc}"]
            actual_key = branch_key(ctx.branch_name, cfg)
            if actual_key is None or actual_key.casefold() != expected_key.casefold():
                return [
                    f"branch {ctx.branch_name!r} does not match template "
                    f"{ctx.branch_template!r} for issue {ctx.issue_key}"
                ]
        except Exception as exc:
            return [f"cannot validate branch name: {exc}"]
    elif check == "commit.issue_prefix":
        if not ctx.issue_key:
            return ["no issue key supplied"]
        try:
            from flow.domain.model.issue_key import IssueKey

            key = IssueKey.parse(ctx.issue_key, ctx.issue_key_pattern).value
        except Exception as exc:
            return [f"invalid issue key {ctx.issue_key!r}: {exc}"]
        if not ctx.commit_subjects:
            return ["no commit subjects provided"]
        try:
            prefix = ctx.commit_prefix.format(key=key)
            raw_prefix = ctx.commit_prefix.format(key=ctx.issue_key)
        except (KeyError, ValueError, IndexError, AttributeError):
            return ["commit_prefix template is invalid"]
        prefixes = {prefix, raw_prefix}
        for subject in ctx.commit_subjects:
            matched = any(subject.startswith(p) for p in prefixes)
            if not matched and not key.isdigit():
                matched = any(
                    subject.casefold().startswith(p.casefold()) for p in prefixes
                )
            if not matched:
                return [f"commit subject missing prefix {prefix}: {subject!r}"]
    elif check == "pr.base":
        expected = params.get("branch")
        if ctx.pr_base != expected:
            return [f"PR base is {ctx.pr_base!r}, expected {expected!r}"]
    elif check == "pr.single_issue":
        if not ctx.issue_key:
            return ["no issue key supplied"]

        def normalize_key(value: str) -> str:
            text = str(value or "").strip().lstrip("#").casefold()
            return str(int(text)) if text.isdigit() else text

        target = normalize_key(ctx.issue_key)
        others = [k for k in ctx.pr_issue_keys if normalize_key(k) != target]
        if others:
            return [f"PR references other issues: {', '.join(others)}"]
        closing_errors = closing_keyword_errors(
            ctx.issue_key,
            ctx.closing_texts,
            ctx.issue_key_pattern,
            ctx.issue_hosts,
        )
        if closing_errors:
            return closing_errors
    elif check == "review.approved":
        need = int(params.get("count", 1))
        author = _normalize_login(ctx.pr_author)
        if not author:
            return ["PR author is unknown; cannot verify approvals"]
        allowed_reviewers = {
            _normalize_login(actor) for actor in ctx.human_actors if _normalize_login(actor)
        }
        approved = {
            _normalize_login(_review_author(r))
            for r in _latest_reviews(ctx.reviews)
            if str(r.get("state", "")).upper() == "APPROVED"
            and _normalize_login(_review_author(r))
            and _normalize_login(_review_author(r)) != author
            and not _is_bot_review(r)
            and (
                not allowed_reviewers
                or _normalize_login(_review_author(r)) in allowed_reviewers
            )
        }
        if len(approved) < need:
            return [f"needs {need} approved review(s), found {len(approved)}"]
    elif check == "no_self_approval":
        author = _normalize_login(ctx.pr_author)
        if not author:
            return ["PR author is unknown; cannot verify self-approval"]
        self_approved = False
        for review in ctx.reviews:
            if _normalize_login(_review_author(review)) != author:
                continue
            state = str(review.get("state", "")).upper()
            if state == "APPROVED":
                self_approved = True
            elif state in ("DISMISSED", "CHANGES_REQUESTED"):
                self_approved = False
        if self_approved:
            return ["PR author approved their own PR"]
    elif check == "ci.green":
        if not ctx.required_checks:
            return ["required CI checks are not configured"]
        if ctx.ci_status != "success":
            return [f"CI status is {ctx.ci_status!r}, expected 'success'"]
    elif check == "docs.sections":
        if ctx.docs_missing is None:
            return ["docs evidence not provided"]
        required = params.get("required", [])
        if not isinstance(required, list):
            return ["invalid docs.sections parameters"]
        missing = [s for s in required if s in ctx.docs_missing]
        if missing:
            return [f"docs missing sections: {', '.join(missing)}"]
    elif check == "merge.human":
        if ctx.actor != "human" or (ctx.merge_actor is not None and ctx.merge_actor != "human"):
            return ["merge is human-only"]
    elif check == "no_force_push":
        if ctx.force_push is None:
            return ["force-push evidence not provided"]
        if ctx.force_push:
            return ["force push is not allowed"]
    elif check == "delivery.squash":
        if "delivery" not in ctx.extra:
            return ["delivery evidence not provided"]
        if ctx.extra.get("delivery") != "squash":
            return ["delivery must be squash"]
    elif check == "delivery.excludes":
        if "changed_paths" not in ctx.extra:
            return ["changed-paths evidence not provided"]
        paths = params.get("paths", [])
        if not isinstance(paths, list):
            return ["invalid delivery.excludes parameters"]
        changed = ctx.extra.get("changed_paths", [])
        leaked = [
            p for p in changed
            if any(
                p.rstrip("/") == x.rstrip("/")
                or p.startswith(x.rstrip("/") + "/")
                for x in paths
            )
        ]
        if leaked:
            return [f"delivery includes excluded paths: {', '.join(leaked)}"]
    elif check == "tag.protected":
        if "tag_protected" not in ctx.extra:
            return ["tag protection evidence not provided"]
        if ctx.extra.get("tag_protected") is not True:
            return ["release tag is not protected"]
    elif check == "two_person_rule":
        author = _normalize_login(ctx.pr_author)
        if not author:
            return ["PR author is unknown; cannot verify two-person rule"]
        approved = {
            _normalize_login(_review_author(r))
            for r in _latest_reviews(ctx.reviews)
            if _normalize_login(_review_author(r))
            and not _is_bot_review(r)
            and str(r.get("state", "")).upper() == "APPROVED"
            and _normalize_login(_review_author(r)) != author
        }
        if not approved:
            return ["two-person rule requires an approved review from a distinct identity"]
    else:
        return [f"unknown check {check!r} (fail closed)"]
    return []


def evaluate_transition(
    sm: StateMachine,
    action: str,
    state: str,
    actor: str,
    ctx: GuardContext,
    transition_id: str | None = None,
) -> Transition:
    """Return the transition if legal and all requirements pass; raise otherwise."""
    t = sm.require(action, state, actor, transition_id)
    failures: list[str] = []
    for req in t.requires:
        failures.extend(_check(req, ctx))
    if failures:
        raise GuardFailed("; ".join(failures))
    return t
