"""Closed registry of guard/evidence checks that machine transitions may require.

A process type declares *what* must be true (`requires: [{check: "review.approved",
count: 1}]`); the application layer evaluates the checks through ports. Adding a check is
a deliberate core change, not a free-form string.
"""

from __future__ import annotations

# check name -> required parameter names (empty set = no parameters required)
CHECK_REGISTRY: dict[str, frozenset[str]] = {
    "issue.open": frozenset(),
    "issue.dor": frozenset(),
    "branch.base": frozenset({"branch"}),
    "branch.name": frozenset(),
    "commit.issue_prefix": frozenset(),
    "review.approved": frozenset({"count"}),
    "no_self_approval": frozenset(),
    "ci.green": frozenset(),
    "docs.sections": frozenset({"required"}),
    "pr.base": frozenset({"branch"}),
    "pr.single_issue": frozenset(),
    "merge.human": frozenset(),
    "no_force_push": frozenset(),
    "delivery.squash": frozenset(),
    "delivery.excludes": frozenset({"paths"}),
    "tag.protected": frozenset(),
    "two_person_rule": frozenset(),
}
