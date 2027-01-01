"""Setup use case — automate the server-side enforcement boundary.

Automates what a repository-admin token can configure through the forge API:
- branch ruleset (review, required check + pinned integration id, no force push, no delete);
- tag ruleset (block creation/update/deletion for non-bypass actors);
- repository merge settings (squash only, delete head branch on merge);
- trusted config file outside the repository.

What cannot be automated with a repo-scoped token: creating/installing a GitHub App and
issuing least-privilege credentials. Those remain operator steps; `flow doctor --strict`
verifies the result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from flow.domain.model.config import TrustedConfig

LABEL_COLORS = {
    "open": "0e8a16",
    "status:in-progress": "1d76db",
    "status:in-review": "fbca04",
    "status:merged": "5319e7",
    "closed": "cfd3d7",
    "status:merged-develop": "5319e7",
    "status:release": "c2e0c6",
    "status:main": "0e8a16",
    "status:hotfix": "d93f0b",
    "status:merged-back": "5319e7",
}


@dataclass
class SetupPlan:
    repo: str
    default_branch: str
    branch_ruleset: dict[str, Any]
    tag_ruleset: dict[str, Any]
    repo_settings: dict[str, Any]
    workflow_permissions: dict[str, Any]
    trusted_config: dict[str, Any]
    labels: list[dict[str, str]] = field(default_factory=list)
    scaffold_files: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class SetupResult:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    settings_updated: bool = False
    workflow_permissions_updated: bool = False
    actions_policy_updated: bool = False
    labels_created: list[str] = field(default_factory=list)
    scaffold_written: list[str] = field(default_factory=list)


def _verify_template() -> str:
    return resources.files("flow.data").joinpath(
        "templates/flow-guard-verify.yml"
    ).read_text(encoding="utf-8")


def _codeowners_template(human_actor: str) -> str:
    owner = human_actor if human_actor.startswith("@") else f"@{human_actor}"
    return (
        "# Human-only ownership for the enforcement boundary and process definitions.\n"
        f"*                       {owner}\n"
        f"/.github/workflows/**   {owner}\n"
        f"/.github/CODEOWNERS     {owner}\n"
        f"/.agents/**             {owner}\n"
    )


def build_branch_ruleset(
    default_branch: str,
    required_checks: list[str],
    integration_id: int,
    required_approvals: int = 1,
    extra_branches: list[str] | None = None,
) -> dict[str, Any]:
    checks = [
        {"context": name, "integration_id": integration_id}
        for name in required_checks
    ]
    refs = [f"refs/heads/{default_branch}"] + [
        f"refs/heads/{b}" for b in (extra_branches or []) if b != default_branch
    ]
    return {
        "name": "flow-guard main protection",
        "target": "branch",
        "enforcement": "active",
        "conditions": {
            "ref_name": {"include": refs, "exclude": []}
        },
        "rules": [
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": required_approvals,
                    "dismiss_stale_reviews_on_push": True,
                    "require_code_owner_review": True,
                    "require_last_push_approval": True,
                    "required_review_thread_resolution": True,
                    "allowed_merge_methods": ["squash"],
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": checks,
                },
            },
            {"type": "non_fast_forward"},
            {"type": "deletion"},
        ],
        "bypass_actors": [],
    }


def build_tag_ruleset() -> dict[str, Any]:
    return {
        "name": "flow-guard tag protection",
        "target": "tag",
        "enforcement": "active",
        "conditions": {
            "ref_name": {"include": ["refs/tags/**"], "exclude": []}
        },
        "rules": [
            {"type": "creation"},
            {"type": "update"},
            {"type": "deletion"},
        ],
        "bypass_actors": [],
    }


def plan_setup(
    repo: str,
    human_actor: str,
    token_env: str,
    integration_id: int,
    *,
    default_branch: str = "main",
    required_checks: list[str] | None = None,
    base_url: str | None = None,
    required_approvals: int = 1,
    state_map: dict[str, str] | None = None,
    extra_branches: list[str] | None = None,
) -> SetupPlan:
    import re

    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo or ""):
        raise ValueError(f"repo must be owner/name, got {repo!r}")
    if any(part in (".", "..") for part in repo.split("/")):
        raise ValueError(f"repo must be owner/name, got {repo!r}")
    if not re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9-]*", human_actor or ""):
        raise ValueError(f"human_actor is not a valid GitHub login: {human_actor!r}")
    human_actor = human_actor.lstrip("@")
    if not token_env or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token_env):
        raise ValueError("token_env must be a valid environment variable name")
    if integration_id is None or int(integration_id) <= 0:
        raise ValueError("integration_id must be a positive integer")
    if required_approvals < 1:
        raise ValueError("required_approvals must be >= 1")
    if not default_branch or not re.fullmatch(r"[A-Za-z0-9._/-]+", default_branch):
        raise ValueError(f"invalid default_branch: {default_branch!r}")
    if default_branch != "main":
        raise ValueError(
            "built-in process machines require default_branch 'main'"
        )
    raw_checks = list(required_checks or ["flow-guard/verify"])
    checks: list[str] = []
    for check in raw_checks:
        if not isinstance(check, str) or not check.strip():
            raise ValueError("required check names must be non-empty strings")
        name = check.strip()
        if name not in checks:
            checks.append(name)
    if "flow-guard/verify" not in checks:
        raise ValueError(
            "required_checks must include 'flow-guard/verify' (the verifier job name)"
        )
    branch_ruleset = build_branch_ruleset(
        default_branch, checks, int(integration_id), required_approvals, extra_branches
    )
    tag_ruleset = build_tag_ruleset()
    trusted = TrustedConfig(
        tracker="github",
        forge="github",
        base_url=base_url,
        token_env=token_env,
        human_actors=(human_actor,),
        required_checks=tuple(checks),
        integration_id=int(integration_id),
        default_branch=default_branch,
    )
    label_names = sorted(set((state_map or {}).values()))
    labels = [
        {"name": name, "color": LABEL_COLORS.get(name, "1f883d")}
        for name in label_names
    ]
    workflow_template = _verify_template().replace(
        "--default-branch main", f"--default-branch {default_branch}"
    )
    scaffold = {
        ".github/workflows/flow-guard-verify.yml": workflow_template,
        ".github/CODEOWNERS": _codeowners_template(human_actor),
    }
    notes = [
        "MANUAL: review and merge the scaffolded workflow + CODEOWNERS via a human PR "
        "(never let an agent self-approve .github/**).",
        "MANUAL: issue a least-privilege agent credential (deploy key or fine-grained PAT "
        "without merge/close/tag/workflow/admin rights); keep the admin token out of agent runtime.",
        "MANUAL: if you use a custom GitHub App instead of GitHub Actions, create/install it "
        "in the browser and set integration_id to the App ID.",
        "MANUAL: release tags are blocked by the tag ruleset (no bypass actors). A human admin "
        "must temporarily disable the tag ruleset, push the tag, and re-enable it; flow doctor "
        "verifies the tag ruleset is active afterwards.",
        "Then run: flow doctor --strict --repo <owner/name>",
    ]
    return SetupPlan(
        repo=repo,
        default_branch=default_branch,
        branch_ruleset=branch_ruleset,
        tag_ruleset=tag_ruleset,
        repo_settings={
            "allow_squash_merge": True,
            "allow_merge_commit": False,
            "allow_rebase_merge": False,
            "delete_branch_on_merge": True,
            "allow_auto_merge": False,
        },
        workflow_permissions={
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        trusted_config={
            "tracker": trusted.tracker,
            "forge": trusted.forge,
            "base_url": trusted.base_url,
            "token_env": trusted.token_env,
            "human_actors": list(trusted.human_actors),
            "required_checks": list(trusted.required_checks),
            "integration_id": trusted.integration_id,
            "default_branch": trusted.default_branch,
        },
        labels=labels,
        scaffold_files=scaffold,
        notes=notes,
    )


def _existing_scaffold_valid(rel: str, content: str, plan: SetupPlan) -> bool:
    """Accept an existing scaffold file when it already satisfies the doctor checks."""
    from flow.application.services.doctor_service import _codeowners_checks, _workflow_checks

    if rel == ".github/CODEOWNERS":
        checks = _codeowners_checks(
            content, tuple(plan.trusted_config.get("human_actors", []))
        )
        return all(ok for _, ok, _ in checks)
    if rel == ".github/workflows/flow-guard-verify.yml":
        checks = _workflow_checks(content)
        return all(ok for _, ok, _ in checks)
    return False


def apply_setup(
    forge: Any,
    plan: SetupPlan,
    repo_root: Any | None = None,
    *,
    force_scaffold: bool = False,
) -> SetupResult:
    """Apply the plan through a forge admin port; any API error propagates (fail closed)."""
    from pathlib import Path

    result = SetupResult()
    root = Path(repo_root) if repo_root is not None else None
    if root is None:
        raise ValueError("setup --apply must run inside the target git repository (scaffold files)")
    # Validate local scaffold targets before mutating remote state.
    keep: set[str] = set()
    from flow.adapters.infra.safe_path import ensure_within_root

    for rel in plan.scaffold_files:
        path = root / rel
        ensure_within_root(root, path)
        if path.is_symlink():
            raise ValueError(f"refusing to write through symlink {path}")
        if path.exists() and not force_scaffold:
            try:
                existing = path.read_text(encoding="utf-8")
            except OSError:
                existing = None
            if existing == plan.scaffold_files[rel]:
                continue
            if existing is not None and _existing_scaffold_valid(rel, existing, plan):
                keep.add(rel)
                continue
            raise ValueError(
                f"{path} already exists with different content; "
                "pass --force-config --approve-force to overwrite"
            )
    if not hasattr(forge, "update_workflow_permissions") or not hasattr(forge, "ensure_labels"):
        raise ValueError("forge adapter lacks required setup methods (fail closed)")
    # Write local files first so a remote failure can be retried without losing them.
    for rel, content in plan.scaffold_files.items():
        if rel in keep:
            continue
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        result.scaffold_written.append(rel)
    for ruleset in (plan.branch_ruleset, plan.tag_ruleset):
        action = forge.apply_ruleset(ruleset)
        if action == "updated":
            result.updated.append(ruleset["name"])
        else:
            result.created.append(ruleset["name"])
    forge.update_repo_settings(plan.repo_settings)
    result.settings_updated = True
    forge.update_workflow_permissions(plan.workflow_permissions)
    result.workflow_permissions_updated = True
    repo_settings = forge.get_repo_settings() if hasattr(forge, "get_repo_settings") else {}
    if (
        not bool(repo_settings.get("private", False))
        and hasattr(forge, "ensure_actions_event_policy")
    ):
        result.actions_policy_updated = bool(
            forge.ensure_actions_event_policy(
                ".github/workflows/flow-guard-verify.yml"
            )
        )
    if plan.labels:
        result.labels_created = forge.ensure_labels(plan.labels)
    return result
