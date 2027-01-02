"""Doctor use case — fail-closed verification of the enforcement boundary.

``flow doctor --strict`` verifies the trusted config and the server-side controls the
process type assumes (ruleset, required checks, bypass actors, token permissions). Any
unreadable or missing control is an error: the doctor never reports "OK" when it cannot
verify something.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any

import yaml
from yaml.constructor import ConstructorError
from yaml.events import AliasEvent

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


def _strip_shell_comment(line: str) -> str:
    out: list[str] = []
    quote: str | None = None
    for index, char in enumerate(line):
        if quote:
            out.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            out.append(char)
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            break
        else:
            out.append(char)
    return "".join(out).strip()


def _normalize_expr(value: Any) -> str:
    text = str(value or "")
    return re.sub(r"\[\s*['\"]([^'\"]+)['\"]\s*\]", r".\1", text)


class _WorkflowLoader(yaml.SafeLoader):
    """Safe YAML loader with GitHub-Actions-compatible booleans and no merge keys."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._alias_count = 0
        self._node_count = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(AliasEvent):
            self._alias_count += 1
            if self._alias_count > 20:
                raise ConstructorError(
                    None, None, "too many YAML aliases", self.peek_event().start_mark
                )
        self._node_count += 1
        if self._node_count > 5000:
            raise ConstructorError(None, None, "YAML document too large", self.peek_event().start_mark)
        return super().compose_node(parent, index)


_WorkflowLoader.yaml_implicit_resolvers = {
    key: [
        (tag, regexp)
        for tag, regexp in resolvers
        if tag not in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp")
    ]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_WorkflowLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


def _construct_workflow_mapping(self: Any, node: Any, deep: bool = False) -> Any:
    if not isinstance(node, yaml.MappingNode):
        raise ConstructorError(None, None, "expected a mapping node", node.start_mark)
    seen: set[Any] = set()
    for key_node, _value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise ConstructorError(
                None, None, "YAML merge keys are not supported", key_node.start_mark
            )
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == "<<":
            raise ConstructorError(
                None, None, "YAML merge keys are not supported", key_node.start_mark
            )
        key = self.construct_object(key_node, deep=deep)
        if isinstance(key, (list, dict, set)):
            raise ConstructorError(None, None, "unhashable mapping key", key_node.start_mark)
        normalized_key = str(key)
        if key in seen or normalized_key in seen:
            raise ConstructorError(
                None, None, f"duplicate mapping key {key!r}", key_node.start_mark
            )
        seen.add(key)
        seen.add(normalized_key)
    return yaml.SafeLoader.construct_mapping(self, node, deep=deep)


_WorkflowLoader.construct_mapping = _construct_workflow_mapping


def _yaml_trigger_names(value: Any, parsed: dict[str, Any]) -> list[str]:
    raw_names: list[str] = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                raw_names.extend(str(key) for key in item)
            else:
                raw_names.append(str(item))
    elif isinstance(value, (dict, set)):
        raw_names = [str(key) for key in value]
    elif value is None or value == "":
        return []
    else:
        raw_names = [str(value)]
    names: list[str] = []
    for name in raw_names:
        if name != name.strip():
            parsed["syntax_error"] = True
        names.append(name.strip())
    return names


def _is_yaml_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _scalar_map(
    value: Any, parsed: dict[str, Any]
) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        parsed["syntax_error"] = True
        return {}
    result: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _is_yaml_scalar(item):
            parsed["syntax_error"] = True
            continue
        result[key] = item
    return result


def _normalize_yaml_step(raw_step: Any, parsed: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw_step, dict):
        parsed["syntax_error"] = True
        return None
    for key in raw_step:
        if not isinstance(key, str):
            parsed["syntax_error"] = True
    for field in ("uses", "run", "if", "continue-on-error", "name", "id"):
        value = raw_step.get(field)
        if value is not None and not _is_yaml_scalar(value):
            parsed["syntax_error"] = True
    if not _valid_continue_on_error(raw_step.get("continue-on-error")):
        parsed["syntax_error"] = True
    with_value = raw_step.get("with")
    env_value = raw_step.get("env")
    if with_value is not None and not isinstance(with_value, dict):
        parsed["syntax_error"] = True
    if env_value is not None and not isinstance(env_value, dict):
        parsed["syntax_error"] = True
    step: dict[str, Any] = {
        "uses": raw_step.get("uses"),
        "run": raw_step.get("run"),
        "with": _scalar_map(with_value, parsed),
        "env": _scalar_map(env_value, parsed),
        "continue-on-error": raw_step.get("continue-on-error"),
        "if": raw_step.get("if"),
    }
    for extra_key, extra_val in raw_step.items():
        if extra_key not in step:
            step[str(extra_key)] = extra_val
    return step


def _normalize_yaml_job(raw_job: Any, parsed: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw_job, dict):
        parsed["syntax_error"] = True
        return None
    for key in raw_job:
        if not isinstance(key, str):
            parsed["syntax_error"] = True
    raw_perms = raw_job.get("permissions")
    if isinstance(raw_perms, str):
        perms: Any = {"__inline__": raw_perms}
    elif isinstance(raw_perms, dict):
        perms = raw_perms
    elif raw_perms is None:
        perms = None
    else:
        parsed["syntax_error"] = True
        perms = {"__inline__": str(raw_perms)}
    raw_env = raw_job.get("env")
    if raw_env is not None and not isinstance(raw_env, dict):
        parsed["syntax_error"] = True
    if raw_job.get("name") is not None and not _is_yaml_scalar(raw_job.get("name")):
        parsed["syntax_error"] = True
    if raw_job.get("if") is not None and not _is_yaml_scalar(raw_job.get("if")):
        parsed["syntax_error"] = True
    if raw_job.get("continue-on-error") is not None and not _is_yaml_scalar(
        raw_job.get("continue-on-error")
    ):
        parsed["syntax_error"] = True
    if not _valid_continue_on_error(raw_job.get("continue-on-error")):
        parsed["syntax_error"] = True
    if isinstance(perms, dict):
        perms = _scalar_map(perms, parsed)
    job: dict[str, Any] = {
        "name": raw_job.get("name"),
        "steps": [],
        "permissions": perms,
        "env": _scalar_map(raw_env, parsed),
        "if": raw_job.get("if"),
        "continue-on-error": raw_job.get("continue-on-error"),
    }
    for extra_key in raw_job:
        if extra_key not in (
            "name", "steps", "permissions", "env", "if", "continue-on-error"
        ):
            job.setdefault("__extra_keys__", []).append(str(extra_key))
    raw_steps = raw_job.get("steps")
    if isinstance(raw_steps, list):
        for raw_step in raw_steps:
            step = _normalize_yaml_step(raw_step, parsed)
            if step is not None:
                job["steps"].append(step)
    elif raw_steps is not None:
        parsed["syntax_error"] = True
    return job


def _validate_yaml_tree(
    value: Any, parsed: dict[str, Any], active: set[int] | None = None
) -> bool:
    if active is None:
        active = set()
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            parsed["syntax_error"] = True
            return False
        return True
    if isinstance(value, (int, float, bool)) or value is None:
        return True
    if isinstance(value, (list, tuple, dict, set)):
        ident = id(value)
        if ident in active:
            parsed["syntax_error"] = True
            return False
        active.add(ident)
        try:
            if isinstance(value, dict):
                for key, item in value.items():
                    if not _validate_yaml_tree(key, parsed, active):
                        return False
                    if not _validate_yaml_tree(item, parsed, active):
                        return False
            else:
                for item in value:
                    if not _validate_yaml_tree(item, parsed, active):
                        return False
        finally:
            active.discard(ident)
    return True


def _parse_workflow_inner(workflow: str) -> dict[str, Any]:
    """Parse a GitHub Actions workflow with PyYAML SafeLoader (fail closed)."""
    parsed: dict[str, Any] = {
        "triggers": set(),
        "permissions": {},
        "jobs": {},
        "top_run": [],
        "env": {},
        "top_keys": set(),
        "syntax_error": False,
    }
    try:
        documents = list(yaml.load_all(workflow, Loader=_WorkflowLoader))
    except Exception:
        parsed["syntax_error"] = True
        return parsed
    if not documents:
        parsed["syntax_error"] = True
        return parsed
    for document in documents:
        if not _validate_yaml_tree(document, parsed):
            return parsed
    data = documents[0]
    if not isinstance(data, dict):
        parsed["syntax_error"] = True
        return parsed
    for key in data:
        if not isinstance(key, str):
            parsed["syntax_error"] = True
        else:
            parsed["top_keys"].add(key)
    parsed["triggers"].update(_yaml_trigger_names(data.get("on"), parsed))
    top_perms = data.get("permissions")
    if isinstance(top_perms, dict):
        parsed["permissions"].update(_scalar_map(top_perms, parsed))
    elif isinstance(top_perms, str):
        parsed["permissions"]["__inline__"] = top_perms
    elif top_perms is not None:
        parsed["syntax_error"] = True
    top_env = data.get("env")
    if isinstance(top_env, dict):
        parsed["env"].update(_scalar_map(top_env, parsed))
    elif top_env is not None:
        parsed["syntax_error"] = True
    if "run" in data:
        top_run = data.get("run")
        if isinstance(top_run, (str, int, float, bool)) or top_run is None:
            parsed["top_run"].append("" if top_run is None else str(top_run))
        else:
            parsed["syntax_error"] = True
    jobs = data.get("jobs")
    if jobs is not None and not isinstance(jobs, dict):
        parsed["syntax_error"] = True
    elif isinstance(jobs, dict):
        for job_id, raw_job in jobs.items():
            if not isinstance(job_id, str):
                parsed["syntax_error"] = True
                continue
            job = _normalize_yaml_job(raw_job, parsed)
            if job is not None:
                parsed["jobs"][job_id] = job
    return parsed


def _parse_workflow(workflow: str) -> dict[str, Any]:
    try:
        return _parse_workflow_inner(workflow)
    except (ValueError, OverflowError, RecursionError):
        return {
            "triggers": set(),
            "permissions": {},
            "jobs": {},
            "top_run": [],
            "env": {},
            "top_keys": set(),
            "syntax_error": True,
        }


def _workflow_job_contexts(workflow: str) -> set[str]:
    parsed = _parse_workflow(workflow)
    contexts: set[str] = set()
    for job_id, job in parsed["jobs"].items():
        contexts.add(str(job.get("name") or job_id).strip())
    return contexts


def _permissions_ok(perms: dict[str, str], *, require_checks_write: bool) -> bool:
    if not isinstance(perms, dict) or not perms:
        return False
    for scope, level in perms.items():
        if scope == "__inline__":
            if level == "read-all" and not require_checks_write:
                continue
            return False
        if level not in ("read", "write"):
            return False
        if level == "write" and not (require_checks_write and scope == "checks"):
            return False
    if require_checks_write:
        return perms.get("checks") == "write" and perms.get("contents") == "read"
    return True


def _is_expr(value: Any) -> bool:
    return isinstance(value, str) and bool(
        re.fullmatch(r"\$\{\{.*\}\}", value.strip(), re.DOTALL)
    )


def _valid_continue_on_error(value: Any) -> bool:
    return value is None or isinstance(value, bool) or _is_expr(value)


def _is_false_value(value: Any) -> bool:
    if value is None or value is False:
        return True
    if value is True:
        return False
    if _is_expr(value):
        text = str(value).strip().lower()
        return text in ("${{ false }}", "${{false}}")
    return False


def _is_true_or_absent(value: Any) -> bool:
    if value is None or value is True:
        return True
    if value is False:
        return False
    if _is_expr(value):
        text = str(value).strip().lower()
        return text in ("${{ true }}", "${{true}}")
    return False


_FLOW_GUARD_ARCHIVE_RE = re.compile(
    r"https://github\.com/marouanabbessi/flow-guard/archive/[0-9a-fA-F]{40}\.(?:tar\.gz|zip)"
)
_FLOW_GUARD_RELEASE_RE = re.compile(
    r"https://github\.com/marouanabbessi/flow-guard/releases/download/"
    r"[A-Za-z0-9._+-]+/[A-Za-z0-9._+-]+"
)
_SHA256_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")


def _is_trusted_install(line: str) -> bool:
    normalized = re.sub(r"\s+", " ", line.strip())
    if re.fullmatch(
        r"(?:python(?:3)?\s+-m\s+)?pip3?\s+install\s+--no-deps\s+\.",
        normalized,
    ):
        return True
    try:
        tokens = shlex.split(normalized)
    except ValueError:
        return False
    if not tokens:
        return False
    if tokens[0] in ("python", "python3"):
        if len(tokens) < 4 or tokens[1] != "-m" or tokens[2] not in ("pip", "pip3"):
            return False
        idx = 3
    elif tokens[0] in ("pip", "pip3"):
        idx = 1
    else:
        return False
    if idx >= len(tokens) or tokens[idx] != "install":
        return False
    args = tokens[idx + 1 :]
    if args.count("--no-deps") != 1:
        return False
    rest = [arg for arg in args if arg != "--no-deps"]
    url: str | None = None
    digest: str | None = None
    i = 0
    while i < len(rest):
        token = rest[i]
        if token.startswith("--hash="):
            if digest is not None:
                return False
            digest = token[len("--hash=") :]
            i += 1
        elif token == "--hash":
            if digest is not None or i + 1 >= len(rest):
                return False
            digest = rest[i + 1]
            i += 2
        elif url is None and not token.startswith("-"):
            url = token
            i += 1
        else:
            return False
    if url is None:
        return False
    if _FLOW_GUARD_ARCHIVE_RE.fullmatch(url):
        return digest is None
    if _FLOW_GUARD_RELEASE_RE.fullmatch(url):
        return bool(digest and _SHA256_RE.fullmatch(digest))
    return False


def _workflow_checks(
    workflow: str, expected_default_branch: str = "main"
) -> list[tuple[str, bool, str]]:
    parsed = _parse_workflow(workflow)
    checks: list[tuple[str, bool, str]] = []
    allowed_top = {
        "name", "on", "permissions", "env", "jobs", "concurrency", "run-name",
    }
    unknown_top = sorted(set(parsed.get("top_keys", set())) - allowed_top)
    syntax_error = bool(parsed.get("syntax_error"))
    checks.append((
        "workflow.schema",
        not unknown_top and not syntax_error,
        "ok" if not unknown_top and not syntax_error
        else (
            f"unknown top-level workflow keys: {', '.join(unknown_top)}"
            if unknown_top else "unsupported YAML continuation/nesting in workflow"
        ),
    ))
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
    allowed_step_keys = {
        "name", "uses", "with", "run", "env", "if", "continue-on-error",
        "id", "timeout-minutes", "working-directory",
    }
    allowed_job_keys = {
        "name", "runs-on", "steps", "permissions", "env", "if",
        "continue-on-error", "strategy", "needs", "timeout-minutes", "concurrency",
        "__extra_keys__",
    }
    shell_ok = True
    for job in parsed["jobs"].values():
        if any(key in ("shell", "defaults") for key in job.get("__extra_keys__", [])):
            shell_ok = False
    for step in steps:
        if any(key not in allowed_step_keys for key in step):
            shell_ok = False
    checks.append((
        "workflow.shell",
        shell_ok and "defaults" not in parsed.get("top_keys", set()),
        "custom shell/defaults are not allowed; use the default bash shell with errexit",
    ))
    verify_job_ids = set()
    for job_id, job in parsed["jobs"].items():
        if any(
            any(
                line.strip().startswith("flow verify-pr")
                for line in str(step.get("run") or "").splitlines()
            )
            for step in job.get("steps", [])
        ):
            verify_job_ids.add(job_id)
    verify_contexts = {
        str(parsed["jobs"][job_id].get("name") or job_id).strip()
        for job_id in verify_job_ids
    }
    decoy_contexts = {
        str(job.get("name") or job_id).strip()
        for job_id, job in parsed["jobs"].items()
        if job_id not in verify_job_ids
    }
    dynamic_job_names = any(
        "${{" in str(job.get("name") or "")
        for job in parsed["jobs"].values()
    )
    job_name_ok = (
        "flow-guard/verify" in verify_contexts
        and "flow-guard/verify" not in decoy_contexts
        and not dynamic_job_names
    )
    checks.append((
        "workflow.job_name",
        job_name_ok,
        "the job running verify-pr must be named flow-guard/verify (no decoy job)",
    ))
    allowed_uses_re = re.compile(
        r"^actions/(?:checkout|setup-python)@[0-9a-f]{40}$"
    )
    actions_ok = True
    for step in steps:
        uses = str(step.get("uses") or "")
        if uses and not allowed_uses_re.fullmatch(uses):
            actions_ok = False
    checks.append((
        "workflow.actions",
        actions_ok,
        "only actions/checkout and actions/setup-python are allowed in the verifier workflow",
    ))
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
    gh_pr_re = re.compile(r"\bgh\s+pr\b", re.IGNORECASE)

    bracket_re = re.compile(
        r"github\.event\.pull_request\s*\[\s*['\"]"
        r"(?:head|number|url|html_url|merge_commit_sha)['\"]\s*\]",
        re.IGNORECASE,
    )

    payload_re = re.compile(r"context\.payload\.pull_request", re.IGNORECASE)

    def forbidden_run(value: str) -> bool:
        text = _normalize_expr(str(value).replace("\\\n", " "))
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("flow verify-pr"):
                if any(token in stripped for token in base_tokens) or gh_pr_re.search(stripped):
                    return True
                continue
            if (
                any(token in stripped for token in run_tokens)
                or gh_pr_re.search(stripped)
                or bracket_re.search(stripped)
                or payload_re.search(stripped)
            ):
                return True
        return False

    def forbidden_env(value: str) -> bool:
        text = _normalize_expr(value)
        return (
            any(token in text for token in run_tokens)
            or bool(bracket_re.search(text))
            or bool(payload_re.search(text))
        )

    number_tokens = tuple(
        token for token in run_tokens if token not in base_tokens
    )

    def env_var_used_outside_verify(name: str, run_value: str) -> bool:
        escaped = re.escape(name)
        pattern = re.compile(
            r"\$\{\{\s*env\." + escaped + r"\b"
            r"|\$\{\{\s*env\[\s*['\"]" + escaped + r"['\"]\s*\]"
            r"|\$\{" + escaped + r"\}|\$" + escaped + r"\b"
            r"|\bprintenv\s+" + escaped + r"\b"
        )
        text = _normalize_expr(str(run_value).replace("\\\n", " "))
        for line in text.splitlines():
            if line.strip().startswith("flow verify-pr"):
                continue
            if pattern.search(line):
                return True
        return False

    def check_env_map(env_map: dict[str, Any], run_value: str) -> bool:
        if not isinstance(env_map, dict):
            return False
        tainted = False
        for name, raw in env_map.items():
            value = _normalize_expr(raw)
            if any(token in value for token in base_tokens) or bracket_re.search(value):
                return False
            if any(token in value for token in number_tokens):
                tainted = True
                if env_var_used_outside_verify(str(name), run_value):
                    return False
        if tainted:
            text = _normalize_expr(str(run_value).replace("\\\n", " "))
            for line in text.splitlines():
                if line.strip().startswith("flow verify-pr"):
                    continue
                if re.search(r"\bprintenv\b", line):
                    return False
        return True

    def expand_env_expr(value: str, env_map: dict[str, Any]) -> str:
        def repl(match: re.Match[str]) -> str:
            name = match.group(1) or match.group(2)
            return str(env_map.get(name, ""))
        return re.sub(
            r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"
            r"|\$\{\{\s*env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]\s*\}\}",
            repl,
            value,
        )

    def step_dict(step: dict[str, Any], key: str) -> dict[str, Any]:
        value = step.get(key)
        return value if isinstance(value, dict) else {}

    no_pr_checkout = True
    for step in steps:
        run_value = str(step.get("run") or "").replace("\\\n", " ")
        if forbidden_run(run_value):
            no_pr_checkout = False
        step_env: dict[str, Any] = {}
        for source in (
            parsed.get("env") or {},
            parsed["jobs"].get(next((jid for jid, j in parsed["jobs"].items() if step in j.get("steps", [])), ""), {}).get("env") or {},
            step.get("env") or {},
        ):
            if isinstance(source, dict):
                step_env.update(source)
        for value in [str(v) for v in step_dict(step, "with").values()]:
            if forbidden_env(expand_env_expr(value, step_env)):
                no_pr_checkout = False
        if not check_env_map(step_dict(step, "env"), run_value):
            no_pr_checkout = False
        uses = str(step.get("uses") or "")
        if uses.startswith("actions/checkout@"):
            ref = str(step_dict(step, "with").get("ref", "")).strip()
            if ref != "${{ github.event.pull_request.base.sha }}":
                no_pr_checkout = False
    all_run = "\n".join(str(step.get("run") or "") for step in steps)
    for job in parsed["jobs"].values():
        if not check_env_map(job.get("env") if isinstance(job.get("env"), dict) else {}, all_run):
            no_pr_checkout = False
    if not check_env_map(parsed.get("env") or {}, all_run):
        no_pr_checkout = False
    for value in parsed.get("top_run", []):
        if forbidden_run(value):
            no_pr_checkout = False
    checks.append((
        "workflow.no_pr_checkout",
        no_pr_checkout,
        "must never check out or execute PR head code",
    ))
    base_checkout = any(
        str(step_dict(step, "with").get("ref", "")).strip()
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
    allowed_run_ok = True
    for step in steps:
        if any(key not in allowed_step_keys for key in step):
            allowed_run_ok = False
        script = str(step.get("run") or "")
        if not script:
            continue
        joined = script.replace("\\\n", " ")
        lines = [
            _strip_shell_comment(line.strip())
            for line in joined.splitlines()
        ]
        lines = [line for line in lines if line]
        if len(lines) != 1:
            allowed_run_ok = False
            run_lines.extend(lines)
            continue
        line = lines[0]
        run_lines.append(line)
        if _is_trusted_install(line):
            continue
        if line.startswith("flow verify-pr"):
            continue
        allowed_run_ok = False
    for job in parsed["jobs"].values():
        if any(key not in allowed_job_keys for key in job.get("__extra_keys__", [])):
            allowed_run_ok = False
    install_ok = any(_is_trusted_install(line) for line in run_lines)
    verify_ok = True
    verify_found = False
    for job_id, job, step in job_steps:
        script = str(step.get("run") or "")
        lines = [
            _strip_shell_comment(line.strip())
            for line in script.replace("\\\n", " ").splitlines()
        ]
        lines = [line for line in lines if line]
        if not any(line.startswith("flow verify-pr") for line in lines):
            continue
        verify_found = True
        if len(lines) != 1:
            verify_ok = False
        if not _is_false_value(step.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(step.get("if")):
            verify_ok = False
        if not _is_false_value(job.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(job.get("if")):
            verify_ok = False
        for line in lines:
            if not line.startswith("flow verify-pr"):
                verify_ok = False
                continue
            if any(token in line for token in ("|", ";", "&", "<", ">", "--help", "$(", "`")):
                verify_ok = False
            if re.search(r"\$\(\(|\$\(|`", line):
                verify_ok = False
            env_map: dict[str, str] = {}
            for source in (
                parsed.get("env") or {},
                job.get("env") or {},
                step.get("env") or {},
            ):
                if isinstance(source, dict):
                    env_map.update({str(k): str(v) for k, v in source.items()})
            try:
                tokens = shlex.split(line)
            except ValueError:
                tokens = []
            flags: dict[str, str] = {}
            if tokens[:2] != ["flow", "verify-pr"]:
                verify_ok = False
            idx = 2
            allowed_flags = {"--repo", "--pr", "--token-env", "--default-branch"}
            while idx < len(tokens):
                token = tokens[idx]
                if token.startswith("--"):
                    if token not in allowed_flags or token in flags:
                        verify_ok = False
                    if idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-"):
                        flags[token] = tokens[idx + 1]
                        idx += 2
                    else:
                        flags[token] = ""
                        verify_ok = False
                        idx += 1
                else:
                    verify_ok = False
                    idx += 1

            def resolve_arg(value: str) -> str:
                match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value or "")
                if match:
                    return env_map.get(match.group(1), "")
                return value or ""

            def is_event_expr(value: str, patterns: tuple[str, ...]) -> bool:
                resolved = _normalize_expr(resolve_arg(value)).strip()
                normalized = re.sub(r"\s+", " ", resolved)
                return any(re.fullmatch(pattern, normalized) for pattern in patterns)

            if "--pr" not in flags or not is_event_expr(
                flags.get("--pr", ""),
                (
                    r"\$\{\{\s*github\.event\.pull_request\.number\s*\}\}",
                    r"\$\{\{\s*github\.event\.number\s*\}\}",
                ),
            ):
                verify_ok = False
            if "--repo" not in flags or not is_event_expr(
                flags.get("--repo", ""),
                (r"\$\{\{\s*github\.repository\s*\}\}",),
            ):
                verify_ok = False
            if "--default-branch" in flags:
                if resolve_arg(flags["--default-branch"]) != expected_default_branch:
                    verify_ok = False
            if "--token-env" in flags:
                if not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*", resolve_arg(flags["--token-env"])
                ):
                    verify_ok = False
    if not verify_found:
        verify_ok = False
    no_pinned = True
    for line in run_lines:
        compact = re.sub(r"[-_.\s]+", "", line.lower())
        if "flowguard" in compact:
            if _is_trusted_install(line):
                continue
            if line.startswith("flow verify-pr"):
                continue
            no_pinned = False
    for source in [
        parsed.get("env") or {},
        *[job.get("env") or {} for job in parsed["jobs"].values()],
        *[step.get("env") or {} for step in steps],
        *[step.get("with") or {} for step in steps],
    ]:
        if isinstance(source, dict):
            for value in source.values():
                compact = re.sub(r"[-_.\s]+", "", str(value).lower())
                if "flowguard" in compact:
                    no_pinned = False
    checks.append((
        "workflow.trusted_install",
        install_ok and verify_ok and no_pinned and allowed_run_ok and actions_ok,
        "must install flow-guard from the trusted base checkout (pip install --no-deps .) "
        "or a content-pinned flow-guard commit/release artifact, and run verify-pr as a "
        "single command without failure suppression",
    ))
    top_perms = parsed["permissions"]
    top_has_checks_write = top_perms.get("checks") == "write"
    verify_jobs = []
    non_verify_jobs = []
    for job in parsed["jobs"].values():
        is_verify_job = any(
            any(
                line.strip().startswith("flow verify-pr")
                for line in str(step.get("run") or "").splitlines()
            )
            for step in job.get("steps", [])
        )
        (verify_jobs if is_verify_job else non_verify_jobs).append(job)
    if not top_perms:
        perm_ok = True
    elif top_has_checks_write:
        perm_ok = _permissions_ok(top_perms, require_checks_write=True)
    else:
        perm_ok = _permissions_ok(top_perms, require_checks_write=False)
    verify_job_has_perms = False
    for job in verify_jobs:
        job_perms = job.get("permissions")
        if job_perms is None:
            if not top_has_checks_write:
                perm_ok = False
            continue
        verify_job_has_perms = True
        if not _permissions_ok(job_perms, require_checks_write=True):
            perm_ok = False
    if not verify_job_has_perms and not top_has_checks_write:
        perm_ok = False
    for job in non_verify_jobs:
        job_perms = job.get("permissions")
        if job_perms is None:
            if top_has_checks_write:
                perm_ok = False
            continue
        if not _permissions_ok(job_perms, require_checks_write=False):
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
        ".github/workflows/sub/x.yml",
        ".github/CODEOWNERS",
        "CODEOWNERS",
        "docs/CODEOWNERS",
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
        from flow.application.services.verify_service import _codeowners_pattern_valid

        if not _codeowners_pattern_valid(pattern):
            bad_owners.append(f"{pattern} (invalid pattern)")
            continue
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
                bad_owners.append(f"{pattern} ({owner}: email owners unsupported)")
                continue
            bad_owners.append(f"{pattern} ({owner}: owner must start with @)")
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
    check_token_permissions: bool = True,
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

    if check_token_permissions:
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

    if trusted.default_branch != "main":
        report.add(
            "config.default_branch",
            False,
            "built-in process machines require default_branch 'main'",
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
                workflow_path = (
                    (policy.get("conditions") or {}).get("workflow_path") or {}
                )
                includes = workflow_path.get("include", []) or []
                excludes = workflow_path.get("exclude", []) or []
                import fnmatch

                target = ".github/workflows/flow-guard-verify.yml"
                if not any(fnmatch.fnmatch(target, str(p)) for p in includes):
                    continue
                if any(fnmatch.fnmatch(target, str(p)) for p in excludes):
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
        for name, ok, detail in _workflow_checks(
            workflow, expected_default_branch=trusted.default_branch
        ):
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
            if content is None or not content.strip():
                report.add(
                    "workflows.readable",
                    False,
                    f"listed workflow {path} is missing/empty/unreadable",
                )
            else:
                workflow_files[path] = content
    contexts: set[str] = set()
    for content in workflow_files.values():
        contexts |= _workflow_job_contexts(content)
    extra_decoy = False
    for path, content in workflow_files.items():
        if path == ".github/workflows/flow-guard-verify.yml":
            continue
        parsed_extra = _parse_workflow(content)
        if parsed_extra.get("syntax_error"):
            extra_decoy = True
        if not parsed_extra.get("jobs") and not parsed_extra.get("triggers"):
            extra_decoy = True
        for job_id, job in parsed_extra["jobs"].items():
            name = str(job.get("name") or job_id).strip()
            if name == "flow-guard/verify" or "${{" in name or str(job_id).strip() == "flow-guard/verify":
                extra_decoy = True
    missing_checks = [c for c in trusted.required_checks if c not in contexts]
    report.add(
        "workflows.required_checks",
        not missing_checks and not extra_decoy,
        "ok" if not missing_checks and not extra_decoy
        else (
            "required checks not defined by any workflow: " + ", ".join(missing_checks)
            if missing_checks
            else "flow-guard/verify must be produced only by the verifier workflow job"
        ),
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
