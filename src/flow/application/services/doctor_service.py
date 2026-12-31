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


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _strip_inline_comment(value: str) -> str:
    out: list[str] = []
    quote: str | None = None
    for index, char in enumerate(value):
        if quote:
            out.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            out.append(char)
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            break
        else:
            out.append(char)
    return "".join(out).strip()


def _clean_value(value: str) -> str:
    return _unquote(_strip_inline_comment(value))


def _strip_anchor(value: str) -> tuple[str, str | None]:
    text = value.strip()
    if text.startswith("&"):
        parts = text.split(None, 1)
        return (parts[1].strip() if len(parts) > 1 else ""), parts[0][1:]
    return text, None


def _flow_items(value: str) -> list[str]:
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        return [_clean_value(item) for item in text[1:-1].split(",") if item.strip()]
    if text.startswith("{") and text.endswith("}"):
        keys: list[str] = []
        for item in text[1:-1].split(","):
            if ":" in item:
                keys.append(_clean_value(item.split(":", 1)[0]))
        return keys
    return []


def _flow_mapping(value: str) -> dict[str, str] | None:
    text = value.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return None
    mapping: dict[str, str] = {}
    for item in text[1:-1].split(","):
        if ":" not in item:
            continue
        key, val = item.split(":", 1)
        mapping[_clean_value(key)] = _clean_value(val)
    return mapping


def _parse_workflow(workflow: str) -> dict[str, Any]:
    """Indentation-aware parser for the workflow fields doctor checks."""
    raw_lines = workflow.splitlines()
    parsed: dict[str, Any] = {
        "triggers": set(),
        "permissions": {},
        "jobs": {},
        "top_run": [],
        "env": {},
    }
    anchors: dict[str, list[str]] = {}

    def indent_of(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def collect_block(start: int, base_indent: int) -> tuple[str, int]:
        content: list[str] = []
        i = start
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip():
                content.append("")
                i += 1
                continue
            if indent_of(raw) <= base_indent:
                break
            content.append(raw.strip())
            i += 1
        return "\n".join(content), i

    def parse_mapping_block(start: int, base_indent: int) -> tuple[dict[str, str], int]:
        mapping: dict[str, str] = {}
        i = start
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip() or raw.lstrip().startswith("#"):
                i += 1
                continue
            if indent_of(raw) <= base_indent:
                break
            text = raw.strip()
            if ":" in text:
                key, value = text.split(":", 1)
                mapping[_clean_value(key)] = _clean_value(value)
            i += 1
        return mapping, i

    def parse_steps(start: int, steps_indent: int) -> tuple[list[dict[str, Any]], int]:
        steps: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None
        i = start
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip() or raw.lstrip().startswith("#"):
                i += 1
                continue
            indent = indent_of(raw)
            if indent <= steps_indent:
                break
            text = raw.strip()
            if text.startswith("- "):
                if current is not None:
                    steps.append(current)
                current = {
                    "uses": None, "run": None, "with": {}, "env": {},
                    "continue-on-error": None, "if": None,
                }
                rest = text[2:].strip()
                if ":" in rest:
                    key, value = rest.split(":", 1)
                    key = _clean_value(key)
                    value = _strip_inline_comment(value)
                    if key == "run" and value in ("|", ">", "|-", ">-", "|+", ">+"):
                        block, i = collect_block(i + 1, indent)
                        current["run"] = block
                        continue
                    current[key] = _clean_value(value)
                i += 1
                continue
            if current is None:
                i += 1
                continue
            if ":" not in text:
                i += 1
                continue
            key, value = text.split(":", 1)
            key = _clean_value(key)
            value = _strip_inline_comment(value)
            if key in ("with", "env"):
                flow = _flow_mapping(value)
                if flow is not None:
                    current[key] = flow
                    i += 1
                elif value:
                    current[key] = {"__inline__": _clean_value(value)}
                    i += 1
                else:
                    mapping, i = parse_mapping_block(i + 1, indent)
                    current[key] = mapping
                continue
            if value in ("|", ">", "|-", ">-", "|+", ">+"):
                block, i = collect_block(i + 1, indent)
                current[key] = block
                continue
            current[key] = _clean_value(value)
            i += 1
        if current is not None:
            steps.append(current)
        return steps, i

    i = 0
    while i < len(raw_lines):
        raw = raw_lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        indent = indent_of(raw)
        if indent != 0:
            i += 1
            continue
        text = raw.strip()
        if ":" not in text:
            i += 1
            continue
        key, value = text.split(":", 1)
        key = _clean_value(key)
        value = _strip_inline_comment(value)
        if key == "env":
            flow = _flow_mapping(value)
            if flow is not None:
                parsed["env"].update(flow)
                i += 1
            elif value:
                i += 1
            else:
                mapping, i = parse_mapping_block(i + 1, 0)
                parsed["env"].update(mapping)
            continue
        if key.startswith("x-") and value.startswith("&"):
            cleaned, anchor = _strip_anchor(value)
            if anchor:
                items = _flow_items(cleaned)
                anchors[anchor] = items or ([_clean_value(cleaned)] if cleaned else [])
            i += 1
            continue
        if key == "on":
            if value:
                cleaned, anchor = _strip_anchor(value)
                if cleaned.startswith("*"):
                    parsed["triggers"].update(anchors.get(cleaned[1:], []))
                    i += 1
                    continue
                if cleaned in ("|", ">", "|-", ">-", "|+", ">+"):
                    block, i = collect_block(i + 1, 0)
                    for line in block.splitlines():
                        if line.strip():
                            parsed["triggers"].add(_clean_value(line.strip()))
                    continue
                items = _flow_items(cleaned)
                if items:
                    parsed["triggers"].update(items)
                elif cleaned:
                    parsed["triggers"].add(_clean_value(cleaned))
                if anchor:
                    anchors[anchor] = items or ([_clean_value(cleaned)] if cleaned else [])
                i += 1
                continue
            j = i + 1
            block_items: list[str] = []
            while j < len(raw_lines):
                sub = raw_lines[j]
                if not sub.strip() or sub.lstrip().startswith("#"):
                    j += 1
                    continue
                if indent_of(sub) == 0:
                    break
                sub_text = sub.strip()
                if sub_text.startswith("- "):
                    block_items.append(_clean_value(sub_text[2:]))
                elif ":" in sub_text:
                    trigger = _clean_value(sub_text.split(":", 1)[0])
                    if trigger:
                        block_items.append(trigger)
                j += 1
            parsed["triggers"].update(block_items)
            i = j
            continue
        if key == "permissions":
            flow = _flow_mapping(value)
            if flow is not None:
                parsed["permissions"].update(flow)
                i += 1
                continue
            if value:
                parsed["permissions"]["__inline__"] = _clean_value(value)
                i += 1
                continue
            mapping, i = parse_mapping_block(i + 1, 0)
            parsed["permissions"].update(mapping)
            continue
        if key == "jobs":
            j = i + 1
            job_indent: int | None = None
            while j < len(raw_lines):
                sub = raw_lines[j]
                if not sub.strip() or sub.lstrip().startswith("#"):
                    j += 1
                    continue
                sub_indent = indent_of(sub)
                if sub_indent == 0:
                    break
                if job_indent is None:
                    job_indent = sub_indent
                if sub_indent != job_indent:
                    j += 1
                    continue
                sub_text = sub.strip()
                if not sub_text.endswith(":"):
                    j += 1
                    continue
                job_id = _clean_value(sub_text[:-1])
                job: dict[str, Any] = {
                    "name": None, "steps": [], "permissions": None, "env": {},
                    "if": None, "continue-on-error": None,
                }
                j += 1
                direct_indent: int | None = None
                while j < len(raw_lines):
                    prop = raw_lines[j]
                    if not prop.strip() or prop.lstrip().startswith("#"):
                        j += 1
                        continue
                    prop_indent = indent_of(prop)
                    if prop_indent <= job_indent:
                        break
                    if direct_indent is None:
                        direct_indent = prop_indent
                    if prop_indent != direct_indent:
                        j += 1
                        continue
                    prop_text = prop.strip()
                    if ":" not in prop_text:
                        j += 1
                        continue
                    pkey, pvalue = prop_text.split(":", 1)
                    pkey = _clean_value(pkey)
                    pvalue = _strip_inline_comment(pvalue)
                    if pkey == "name":
                        job["name"] = _clean_value(pvalue)
                        j += 1
                        continue
                    if pkey in ("if", "continue-on-error"):
                        if pvalue in ("|", ">", "|-", ">-", "|+", ">+"):
                            block, j = collect_block(j + 1, prop_indent)
                            job[pkey] = block
                        else:
                            job[pkey] = _clean_value(pvalue)
                            j += 1
                        continue
                    if pkey == "permissions":
                        flow = _flow_mapping(pvalue)
                        if flow is not None:
                            job["permissions"] = flow
                            j += 1
                        elif pvalue:
                            job["permissions"] = {"__inline__": _clean_value(pvalue)}
                            j += 1
                        else:
                            mapping, j = parse_mapping_block(j + 1, prop_indent)
                            job["permissions"] = mapping
                        continue
                    if pkey == "env":
                        flow = _flow_mapping(pvalue)
                        if flow is not None:
                            job["env"] = flow
                            j += 1
                        elif pvalue:
                            j += 1
                        else:
                            mapping, j = parse_mapping_block(j + 1, prop_indent)
                            job["env"] = mapping
                        continue
                    if pkey == "steps":
                        steps, j = parse_steps(j + 1, prop_indent)
                        job["steps"] = steps
                        continue
                    j += 1
                parsed["jobs"][job_id] = job
            i = j
            continue
        if key == "run":
            parsed["top_run"].append(_clean_value(value))
            i += 1
            continue
        i += 1
    return parsed


def _workflow_job_contexts(workflow: str) -> set[str]:
    parsed = _parse_workflow(workflow)
    contexts: set[str] = set()
    for job_id, job in parsed["jobs"].items():
        contexts.add(str(job.get("name") or job_id))
    return contexts


def _permissions_ok(perms: dict[str, str], *, require_checks_write: bool) -> bool:
    if not perms:
        return False
    for scope, level in perms.items():
        if scope == "__inline__":
            if level == "read-all" and not require_checks_write:
                continue
            return False
        if level not in ("read", "write"):
            return False
        if level == "write" and scope != "checks":
            return False
    if require_checks_write:
        return perms.get("checks") == "write" and perms.get("contents") == "read"
    return True


def _is_false_value(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in ("", "false", "${{ false }}", "${{false}}")


def _is_true_or_absent(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in ("", "true", "${{ true }}", "${{true}}")


def _workflow_checks(workflow: str) -> list[tuple[str, bool, str]]:
    parsed = _parse_workflow(workflow)
    checks: list[tuple[str, bool, str]] = []
    triggers = parsed["triggers"]
    trigger_ok = "pull_request_target" in triggers and "pull_request" not in triggers
    checks.append((
        "workflow.trigger",
        trigger_ok,
        "must use pull_request_target (and not pull_request)",
    ))
    job_steps = [
        (job_id, job, step)
        for job_id, job in parsed["jobs"].items()
        for step in job.get("steps", [])
    ]
    steps = [step for _, _, step in job_steps]
    base_tokens = (
        "github.event.pull_request.head",
        "github.head_ref",
        "refs/pull",
        "merge_commit_sha",
        "pull/",
    )
    run_tokens = base_tokens + (
        "github.event.pull_request.number",
        "github.event.pull_request.url",
        "github.event.pull_request.html_url",
        "github.event.number",
        "gh pr checkout",
    )
    no_pr_checkout = True
    for step in steps:
        run_value = step.get("run") or ""
        if any(token in run_value for token in run_tokens):
            no_pr_checkout = False
        for value in [
            *[str(v) for v in (step.get("with") or {}).values()],
            *[str(v) for v in (step.get("env") or {}).values()],
        ]:
            if any(token in value for token in base_tokens):
                no_pr_checkout = False
    for job in parsed["jobs"].values():
        for value in [str(v) for v in (job.get("env") or {}).values()]:
            if any(token in value for token in base_tokens):
                no_pr_checkout = False
    for value in [str(v) for v in (parsed.get("env") or {}).values()]:
        if any(token in value for token in base_tokens):
            no_pr_checkout = False
    for value in parsed.get("top_run", []):
        if any(token in value for token in run_tokens):
            no_pr_checkout = False
    checks.append((
        "workflow.no_pr_checkout",
        no_pr_checkout,
        "must never check out or execute PR head code",
    ))
    base_checkout = any(
        str((step.get("with") or {}).get("ref", "")).strip()
        == "${{ github.event.pull_request.base.sha }}"
        and str(step.get("uses") or "").startswith("actions/checkout@")
        for step in steps
    )
    checks.append((
        "workflow.base_checkout",
        base_checkout,
        "must check out the trusted base commit (base.sha) with actions/checkout",
    ))
    run_lines: list[str] = []
    for step in steps:
        script = str(step.get("run") or "")
        joined = script.replace("\\\n", " ")
        for line in joined.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                run_lines.append(line)
    install_re = re.compile(r"^(?:python(?:3)?\s+-m\s+)?pip3?\s+install\s+--no-deps\s+\.$")
    install_ok = any(install_re.match(line) for line in run_lines)
    verify_ok = True
    verify_found = False
    for job_id, job, step in job_steps:
        script = str(step.get("run") or "")
        lines = [line.strip() for line in script.replace("\\\n", " ").splitlines() if line.strip()]
        if not any(line.startswith("flow verify-pr") for line in lines):
            continue
        verify_found = True
        if not _is_false_value(step.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(step.get("if")):
            verify_ok = False
        if not _is_false_value(job.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(job.get("if")):
            verify_ok = False
        for line in lines:
            if line.startswith("set +e") or line.startswith("exit 0"):
                verify_ok = False
            if not line.startswith("flow verify-pr"):
                continue
            if any(token in line for token in ("|", ";", "&", "<", ">", "--help")):
                verify_ok = False
            if not re.match(r"^flow\s+verify-pr(?:\s+--[A-Za-z0-9_-]+(?:\s+\S+)?)*$", line):
                verify_ok = False
    if not verify_found:
        verify_ok = False
    no_pinned = True
    for line in run_lines:
        normalized = line.lower().replace("_", "-").replace(".", "-")
        if "flow-guard" in normalized:
            if install_re.match(line):
                continue
            if line.startswith("flow verify-pr"):
                continue
            no_pinned = False
    checks.append((
        "workflow.trusted_install",
        install_ok and verify_ok and no_pinned,
        "must install flow-guard from the trusted base checkout (pip install --no-deps .) "
        "and run verify-pr without failure suppression",
    ))
    top_perms = parsed["permissions"]
    perm_ok = _permissions_ok(top_perms, require_checks_write=True)
    for job in parsed["jobs"].values():
        job_perms = job.get("permissions")
        if job_perms is None:
            continue
        is_verify_job = any(
            any(
                line.strip().startswith("flow verify-pr")
                for line in str(step.get("run") or "").splitlines()
            )
            for step in job.get("steps", [])
        )
        if not _permissions_ok(job_perms, require_checks_write=is_verify_job):
            perm_ok = False
    checks.append((
        "workflow.permissions",
        perm_ok,
        "must request checks: write and read-only scopes only (workflow and job level)",
    ))
    return checks


def _codeowners_checks(codeowners: str, human_actors: tuple[str, ...]) -> list[tuple[str, bool, str]]:
    from flow.application.services.verify_service import _codeowners_match

    rules: list[tuple[str, list[str]]] = []
    for raw in codeowners.splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        parts = line.split()
        rules.append((parts[0], parts[1:]))
    representative = [
        ".github/workflows/x.yml",
        ".github/CODEOWNERS",
        ".agents/flow.json",
        "README.md",
    ]
    missing = [
        path for path in representative
        if not any(_codeowners_match(pattern, path) for pattern, _ in rules)
    ]
    owners = {a.lstrip("@").casefold() for a in human_actors}
    bad_owners: list[str] = []
    for pattern, rule_owners in rules:
        if not rule_owners:
            bad_owners.append(f"{pattern} (no owner)")
            continue
        for owner in rule_owners:
            if owner.startswith("@@"):
                bad_owners.append(f"{pattern} ({owner}: invalid owner syntax)")
                continue
            if owner.startswith("@"):
                login = owner[1:]
                if not login or "/" in login:
                    bad_owners.append(f"{pattern} ({owner}: team owners unsupported)")
                elif login.casefold() not in owners:
                    bad_owners.append(f"{pattern} ({owner}: not a configured human actor)")
                continue
            if "@" in owner:
                if owner.casefold() not in owners:
                    bad_owners.append(f"{pattern} ({owner}: email owner not a configured human actor)")
                continue
            bad_owners.append(f"{pattern} ({owner}: owner must start with @ or be an email)")
    return [
        (
            "codeowners.coverage",
            not missing,
            "ok" if not missing else f"CODEOWNERS missing coverage for: {', '.join(missing)}",
        ),
        (
            "codeowners.owners",
            bool(rules) and not bad_owners,
            "ok" if rules and not bad_owners
            else "every CODEOWNERS owner must be a configured human user (no teams): "
            + "; ".join(bad_owners),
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
            attestation = (trusted.token_attestation or "").strip().casefold()
            probe = getattr(forge, "probe_fine_grained_permissions", None)
            if not callable(probe):
                report.add(
                    "token.permissions",
                    False,
                    "fine-grained token permissions cannot be probed (fail closed)",
                )
            elif attestation != "read-only":
                report.add(
                    "token.permissions",
                    False,
                    "fine-grained token write scopes are not introspectable; "
                    "set token_attestation to 'read-only' in trusted config after manual verification",
                )
            else:
                try:
                    ok, detail = probe()
                except Exception as exc:
                    report.add(
                        "token.permissions",
                        False,
                        f"fine-grained token probe failed: {exc}",
                    )
                else:
                    report.add("token.permissions", bool(ok), detail)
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
        report.add(
            "ruleset.bypass",
            not bypass,
            "ok" if not bypass else f"bypass actors are not allowed: {', '.join(map(str, bypass))}",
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
        extra_rules = extra.get("rules") or {}
        extra_pr = extra_rules.get("pull_request") or {}
        extra_review = extra_pr.get("required_approving_review_count")
        extra_checks = extra_rules.get("required_status_checks", []) or []
        extra_check_names = {
            c.get("context") for c in extra_checks if isinstance(c, dict)
        }
        extra_missing = [
            c for c in trusted.required_checks if c not in extra_check_names
        ]
        extra_wrong_integration = [
            c.get("context") for c in extra_checks
            if isinstance(c, dict)
            and c.get("context") in trusted.required_checks
            and c.get("integration_id") != trusted.integration_id
        ]
        ok = (
            extra.get("enforcement") == "active"
            and isinstance(extra_review, int)
            and not isinstance(extra_review, bool)
            and extra_review >= 1
            and extra_pr.get("dismiss_stale_reviews_on_push") is True
            and extra_pr.get("require_last_push_approval") is True
            and extra_pr.get("require_code_owner_review") is True
            and extra_pr.get("required_review_thread_resolution") is True
            and extra_rules.get("strict_required_status_checks_policy") is True
            and extra_rules.get("non_fast_forward") is True
            and extra_rules.get("deletion") is True
            and not extra_missing
            and not extra_wrong_integration
            and not (extra.get("bypass_actors") or [])
        )
        report.add(
            f"ruleset.branch.{extra_branch}",
            ok,
            "active with full protection" if ok
            else "branch must have an active ruleset with review, required checks "
            "pinned to integration_id, strict checks, non-fast-forward, deletion and no bypass actors",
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
            if content is None:
                report.add("workflows.readable", False, f"listed workflow {path} is missing/unreadable")
            else:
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
            content = forge.get_file_content(candidate, trusted.default_branch)
            if content is not None:
                codeowners = content
                break
    except Exception as exc:
        report.add("codeowners.readable", False, f"cannot read CODEOWNERS: {exc}")
    if codeowners is None or not codeowners.strip():
        report.add("codeowners.readable", False, "CODEOWNERS missing/empty on the base branch")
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
