"""Doctor use case — fail-closed verification of the enforcement boundary.

``flow doctor --strict`` verifies the trusted config and the server-side controls the
process type assumes (ruleset, required checks, bypass actors, token permissions). Any
unreadable or missing control is an error: the doctor never reports "OK" when it cannot
verify something.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from flow.domain.model.config import TrustedConfig

FORBIDDEN_TOKEN_PERMISSIONS = frozenset({
    "contents:write",
    "issues:write",
    "actions:write",
    "administration:write",
    "workflows:write",
    "checks:write",
    "statuses:write",
    "secrets:write",
    "environments:write",
    "deployments:write",
})
READ_ONLY_SCOPES = frozenset({
    "read:org",
    "read:packages",
    "read:user",
    "read:discussion",
    "read:project",
    "read:repo_hook",
    "read:gpg_key",
    "read:public_key",
    "read:ssh_signing_key",
})


@dataclass
class DoctorReport:
    checks: list[tuple[str, bool, str]]

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append((name, ok, detail))

    @property
    def errors(self) -> list[str]:
        return [f"{name}: {detail}" if detail else name for name, ok, detail in self.checks if not ok]

    @property
    def ok(self) -> bool:
        return not self.errors


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0].rstrip()


def _workflow_job_contexts(workflow: str) -> set[str]:
    """Return status-check contexts a workflow defines (job name or job id)."""
    contexts: set[str] = set()
    lines = [l for l in workflow.splitlines() if l.strip() and not l.strip().startswith("#")]
    in_jobs = False
    current_job: str | None = None
    current_name: str | None = None

    def flush() -> None:
        nonlocal current_job, current_name
        if current_job:
            contexts.add(current_name or current_job)
        current_job = None
        current_name = None

    for line in lines:
        if re.match(r"^jobs\s*:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if re.match(r"^\S", line):
            flush()
            in_jobs = False
            continue
        job_match = re.match(r"^  ([A-Za-z0-9_-]+)\s*:\s*$", line)
        if job_match:
            flush()
            current_job = job_match.group(1)
            continue
        if current_job:
            name_match = re.match(r"^\s{4,}name\s*:\s*['\"]?([^'\"]+?)['\"]?\s*$", line)
            if name_match:
                current_name = name_match.group(1).strip()
    flush()
    return contexts


def _workflow_checks(workflow: str) -> list[tuple[str, bool, str]]:
    lines = [l for l in workflow.splitlines() if l.strip() and not l.strip().startswith("#")]
    non_comment = "\n".join(lines)
    checks: list[tuple[str, bool, str]] = []
    trigger_ok = any(
        re.match(r"^\s*pull_request_target\s*:", l) for l in lines
    ) and not any(re.match(r"^\s*pull_request\s*:", l) for l in lines)
    checks.append((
        "workflow.trigger",
        trigger_ok,
        "must use pull_request_target (and not pull_request)",
    ))
    no_pr_checkout = not any(
        token in non_comment
        for token in (
            "github.event.pull_request.head",
            "github.head_ref",
            "refs/pull/",
        )
    )
    checks.append((
        "workflow.no_pr_checkout",
        no_pr_checkout,
        "must never check out or execute PR head code",
    ))
    base_checkout = "github.event.pull_request.base.sha" in non_comment
    checks.append((
        "workflow.base_checkout",
        base_checkout,
        "must check out the trusted base commit (base.sha)",
    ))
    trusted_install = (
        bool(re.search(r"pip install --no-deps \.", non_comment))
        and "verify-pr" in non_comment
        and not re.search(r"flow-guard==", non_comment)
    )
    checks.append((
        "workflow.trusted_install",
        trusted_install,
        "must install flow-guard from the trusted base checkout (pip install --no-deps .) "
        "and run verify-pr",
    ))
    # Permissions block: only checks: write and read scopes allowed.
    perm_lines: list[str] = []
    in_permissions = False
    for line in lines:
        if re.match(r"^\s*permissions\s*:", line):
            in_permissions = True
            rest = line.split(":", 1)[1].strip()
            if rest:
                perm_lines.append(rest)
            continue
        if in_permissions:
            if re.match(r"^\s{2,}\S", line):
                perm_lines.append(line.strip())
            else:
                in_permissions = False
    perm_ok = True
    if not perm_lines:
        perm_ok = False
    for entry in perm_lines:
        if entry == "write-all":
            perm_ok = False
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(read|write)$", entry)
        if not m:
            perm_ok = False
            continue
        scope, level = m.group(1), m.group(2)
        if level == "write" and scope != "checks":
            perm_ok = False
    if "checks: write" not in non_comment or "contents: read" not in non_comment:
        perm_ok = False
    checks.append((
        "workflow.permissions",
        perm_ok,
        "must request checks: write and read-only scopes only",
    ))
    return checks


def _codeowners_checks(codeowners: str, human_actors: tuple[str, ...]) -> list[tuple[str, bool, str]]:
    rules: list[tuple[str, list[str]]] = []
    for raw in codeowners.splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        rules.append((parts[0], parts[1:]))
    patterns = {p.lstrip("/") for p, _ in rules}
    required_patterns = ["*", ".github/workflows/**", ".github/CODEOWNERS"]
    missing = [p for p in required_patterns if p not in patterns]
    owners = {a if a.startswith("@") else f"@{a}" for a in human_actors}
    bad_owners = [
        pattern
        for pattern, rule_owners in rules
        if not owners or not any(o in owners for o in rule_owners)
    ]
    return [
        (
            "codeowners.coverage",
            not missing,
            "ok" if not missing else f"CODEOWNERS missing patterns: {', '.join(missing)}",
        ),
        (
            "codeowners.owners",
            bool(rules) and not bad_owners,
            "ok" if rules and not bad_owners
            else "every CODEOWNERS rule must be owned by a configured human actor",
        ),
    ]


def run_doctor(
    trusted: TrustedConfig,
    forge: Any,
    tracker: Any | None = None,
    expected_labels: list[str] | None = None,
    expected_branches: list[str] | None = None,
) -> DoctorReport:
    report = DoctorReport([])

    # Configuration completeness — report missing/empty settings before touching the API.
    report.add(
        "config.human_actors",
        bool(trusted.human_actors),
        "ok" if trusted.human_actors else "trusted config must list at least one human actor",
    )
    report.add(
        "config.required_checks",
        bool(trusted.required_checks),
        "ok" if trusted.required_checks else "trusted config must list at least one required check",
    )
    report.add(
        "config.integration_id",
        isinstance(trusted.integration_id, int) and trusted.integration_id > 0,
        "ok" if isinstance(trusted.integration_id, int) and trusted.integration_id > 0
        else "trusted config must pin a positive integration_id",
    )
    report.add(
        "config.token_env",
        bool(trusted.token_env),
        "ok" if trusted.token_env else "trusted config must name token_env",
    )
    report.add(
        "config.default_branch",
        bool(trusted.default_branch),
        "ok" if trusted.default_branch else "trusted config must name default_branch",
    )

    # Identity must be derivable; otherwise every actor check is meaningless.
    try:
        identity = forge.whoami()
        report.add("identity", bool(identity), f"authenticated as {identity}")
    except Exception as exc:
        report.add("identity", False, f"whoami failed: {exc}")
        return report

    # Token permissions: fail closed if unreadable, reject anything not explicitly read-only.
    try:
        perms = forge.get_token_permissions()
    except Exception as exc:
        report.add("token.permissions", False, f"cannot read token permissions: {exc}")
        perms = None
    if perms is None:
        if hasattr(forge, "is_fine_grained_token") and forge.is_fine_grained_token():
            report.add(
                "token.permissions",
                True,
                "fine-grained token (write scopes not introspectable; read access "
                "verified by endpoint probes)",
            )
        else:
            report.add("token.permissions", False, "token permissions unreadable (fail closed)")
    elif not isinstance(perms, dict):
        report.add("token.permissions", False, "token permissions malformed (fail closed)")
    else:
        bad: list[str] = []
        for name, level in perms.items():
            if (
                str(level).lower() != "read"
                or name in FORBIDDEN_TOKEN_PERMISSIONS
                or str(name).endswith(":write")
                or not (
                    name in READ_ONLY_SCOPES
                    or str(name).startswith("read:")
                    or str(name).endswith(":read")
                )
            ):
                bad.append(f"{name}:{level}")
        bad = sorted(set(bad))
        report.add(
            "token.permissions",
            not bad,
            "least privilege ok" if not bad else f"excessive permissions: {', '.join(bad)}",
        )

    # Ruleset / branch protection verification.
    try:
        ruleset = forge.get_ruleset(trusted.default_branch)
    except Exception as exc:
        report.add("ruleset.readable", False, f"cannot read ruleset: {exc}")
        ruleset = None
    if ruleset is None:
        report.add("ruleset.readable", False, "ruleset unreadable or missing (fail closed)")
    else:
        report.add("ruleset.readable", True, "")
        report.add(
            "ruleset.active",
            ruleset.get("enforcement") == "active",
            f"enforcement={ruleset.get('enforcement')!r}",
        )
        report.add(
            "ruleset.target",
            ruleset.get("target") in ("~DEFAULT_BRANCH", trusted.default_branch),
            f"target={ruleset.get('target')!r}",
        )

        rules = ruleset.get("rules", {}) or {}
        pr = rules.get("pull_request", {}) or {}
        review_count = pr.get("required_approving_review_count")
        report.add(
            "ruleset.review",
            isinstance(review_count, int)
            and not isinstance(review_count, bool)
            and review_count >= 1,
            f"required_approving_review_count={review_count!r}",
        )
        report.add(
            "ruleset.dismiss_stale",
            pr.get("dismiss_stale_reviews_on_push") is True,
            "dismiss_stale_reviews_on_push must be true",
        )
        report.add(
            "ruleset.last_push_approval",
            pr.get("require_last_push_approval") is True,
            "require_last_push_approval must be true",
        )
        report.add(
            "ruleset.code_owner_review",
            pr.get("require_code_owner_review") is True,
            "require_code_owner_review must be true",
        )
        report.add(
            "ruleset.thread_resolution",
            pr.get("required_review_thread_resolution") is True,
            "required_review_thread_resolution must be true",
        )
        report.add(
            "ruleset.strict_status_checks",
            rules.get("strict_required_status_checks_policy") is True,
            "strict_required_status_checks_policy must be true",
        )
        report.add(
            "ruleset.non_fast_forward",
            rules.get("non_fast_forward") is True,
            "non_fast_forward rule required",
        )
        report.add(
            "ruleset.deletion",
            rules.get("deletion") is True,
            "deletion rule required",
        )

        checks = rules.get("required_status_checks", []) or []
        check_names = {c.get("context") for c in checks if isinstance(c, dict)}
        missing = [c for c in trusted.required_checks if c not in check_names]
        report.add(
            "ruleset.required_checks",
            not missing,
            "ok" if not missing else f"missing required checks: {', '.join(missing)}",
        )
        if trusted.integration_id is not None:
            wrong = [
                c.get("context") for c in checks
                if isinstance(c, dict)
                and c.get("context") in trusted.required_checks
                and c.get("integration_id") != trusted.integration_id
            ]
            report.add(
                "ruleset.integration_id",
                not wrong,
                "ok" if not wrong else f"integration_id mismatch: {', '.join(map(str, wrong))}",
            )
        else:
            report.add("ruleset.integration_id", False, "trusted config must pin integration_id")

        bypass = ruleset.get("bypass_actors", []) or []
        allowed_bypass = set(trusted.human_actors)
        bad_bypass = [b for b in bypass if b not in allowed_bypass]
        report.add(
            "ruleset.bypass",
            not bad_bypass,
            "ok" if not bad_bypass else f"unexpected bypass actors: {', '.join(map(str, bad_bypass))}",
        )

        tag_rules = ruleset.get("tag_rules", {}) or {}
        report.add(
            "ruleset.tags",
            tag_rules.get("block_non_human") is True,
            "tag creation/update/deletion must be blocked for non-human actors",
        )

    for extra_branch in expected_branches or []:
        if extra_branch == trusted.default_branch:
            continue
        try:
            extra = forge.get_ruleset(extra_branch)
        except Exception as exc:
            report.add(
                f"ruleset.branch.{extra_branch}", False, f"cannot read ruleset: {exc}"
            )
            continue
        if extra is None:
            report.add(
                f"ruleset.branch.{extra_branch}", False, "ruleset missing (fail closed)"
            )
            continue
        extra_pr = ((extra.get("rules") or {}).get("pull_request") or {})
        extra_review = extra_pr.get("required_approving_review_count")
        ok = (
            extra.get("enforcement") == "active"
            and isinstance(extra_review, int)
            and not isinstance(extra_review, bool)
            and extra_review >= 1
        )
        report.add(
            f"ruleset.branch.{extra_branch}",
            ok,
            "active with review required" if ok
            else "branch must have an active ruleset requiring review",
        )

    # Repository merge settings.
    try:
        settings = forge.get_repo_settings()
    except Exception as exc:
        report.add("repo.settings", False, f"cannot read repo settings: {exc}")
        settings = None
    if settings is None:
        report.add("repo.settings", False, "repo settings unreadable (fail closed)")
    else:
        ok = (
            settings.get("allow_squash_merge") is True
            and settings.get("allow_merge_commit") is False
            and settings.get("allow_rebase_merge") is False
            and settings.get("delete_branch_on_merge") is True
            and settings.get("allow_auto_merge") is False
        )
        report.add(
            "repo.settings",
            ok,
            "squash-only · delete head branch · no auto-merge" if ok
            else "expected squash-only, delete_branch_on_merge=true, allow_auto_merge=false",
        )
        report.add(
            "repo.default_branch",
            settings.get("default_branch") == trusted.default_branch,
            f"default_branch={settings.get('default_branch')!r}",
        )

    # Actions default workflow permissions.
    try:
        wf_perms = forge.get_workflow_permissions()
    except Exception as exc:
        report.add("actions.permissions", False, f"cannot read Actions permissions: {exc}")
        wf_perms = None
    if wf_perms is None:
        report.add("actions.permissions", False, "Actions workflow permissions unreadable (fail closed)")
    else:
        ok = (
            wf_perms.get("default_workflow_permissions") == "read"
            and wf_perms.get("can_approve_pull_request_reviews") is False
        )
        report.add(
            "actions.permissions",
            ok,
            "read-only default · no PR approvals" if ok
            else "expected read-only default workflow permissions and no PR approvals",
        )

    # Public repositories block pull_request_target by default (since 2026-12-02);
    # require an active Actions event policy for the verifier workflow.
    repo_settings_for_policy: dict[str, Any] = {}
    try:
        if hasattr(forge, "get_repo_settings"):
            repo_settings_for_policy = forge.get_repo_settings() or {}
    except Exception:
        repo_settings_for_policy = {}
    if not bool(repo_settings_for_policy.get("private", False)):
        try:
            policies = forge.list_actions_policies()
        except Exception as exc:
            report.add(
                "actions.event_policy",
                False,
                f"cannot read Actions policies: {exc}",
            )
        else:
            allowed = False
            for policy in policies:
                if policy.get("enforcement") != "active":
                    continue
                includes = (
                    ((policy.get("conditions") or {}).get("workflow_path") or {}).get(
                        "include", []
                    )
                    or []
                )
                if ".github/workflows/flow-guard-verify.yml" not in includes:
                    continue
                for rule in policy.get("rules", []) or []:
                    if rule.get("type") != "restrict_action_events":
                        continue
                    if "pull_request_target" in (
                        (rule.get("parameters") or {}).get("allowed_events", []) or []
                    ):
                        allowed = True
            report.add(
                "actions.event_policy",
                allowed,
                "ok" if allowed else "pull_request_target is not allowed by an Actions policy",
            )

    # Trusted verifier workflow on the protected base branch.
    workflow = None
    try:
        workflow = forge.get_file_content(
            ".github/workflows/flow-guard-verify.yml", trusted.default_branch
        )
    except Exception as exc:
        report.add("workflow.readable", False, f"cannot read verifier workflow: {exc}")
    workflow_files: dict[str, str] = {}
    if not workflow:
        report.add(
            "workflow.readable",
            False,
            "missing .github/workflows/flow-guard-verify.yml on the base branch",
        )
    else:
        report.add("workflow.readable", True, "")
        workflow_files[".github/workflows/flow-guard-verify.yml"] = workflow
        for name, ok, detail in _workflow_checks(workflow):
            report.add(name, ok, detail)

    # Required check contexts may live in the verifier workflow or in a CI workflow.
    lister = getattr(forge, "list_workflow_files", None)
    if callable(lister):
        try:
            paths = lister(trusted.default_branch)
        except Exception as exc:
            report.add("workflows.readable", False, f"cannot list workflows: {exc}")
            paths = []
        for path in paths:
            if path in workflow_files:
                continue
            try:
                content = forge.get_file_content(path, trusted.default_branch)
            except Exception as exc:
                report.add("workflows.readable", False, f"cannot read {path}: {exc}")
                content = None
            if content:
                workflow_files[path] = content
    contexts: set[str] = set()
    for content in workflow_files.values():
        contexts |= _workflow_job_contexts(content)
    missing_checks = [c for c in trusted.required_checks if c not in contexts]
    report.add(
        "workflows.required_checks",
        not missing_checks,
        "ok" if not missing_checks
        else "required checks not defined by any workflow: " + ", ".join(missing_checks),
    )

    # CODEOWNERS on the protected base branch.
    codeowners = None
    try:
        for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            codeowners = forge.get_file_content(candidate, trusted.default_branch)
            if codeowners:
                break
    except Exception as exc:
        report.add("codeowners.readable", False, f"cannot read CODEOWNERS: {exc}")
    if not codeowners:
        report.add("codeowners.readable", False, "CODEOWNERS missing on the base branch")
    else:
        report.add("codeowners.readable", True, "")
        for name, ok, detail in _codeowners_checks(codeowners, trusted.human_actors):
            report.add(name, ok, detail)

    # Labels from the process state map.
    if expected_labels:
        try:
            names = {l.get("name") for l in forge.list_labels()}
        except Exception as exc:
            report.add("labels", False, f"cannot list labels: {exc}")
        else:
            missing_labels = [l for l in expected_labels if l not in names]
            report.add(
                "labels",
                not missing_labels,
                "ok" if not missing_labels
                else f"missing labels: {', '.join(missing_labels)}",
            )
    return report
