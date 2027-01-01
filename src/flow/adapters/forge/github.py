"""GitHub forge adapter — minimal REST client (stdlib only).

Read-only facts for guard/doctor plus PR creation. Tokens come from the environment
variable named in trusted config; never from repo config or git remotes.
"""

from __future__ import annotations

import base64
import fnmatch
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from flow.domain.model.url import redact_url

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


class GitHubError(Exception):
    pass


class GitHubForge:
    def __init__(self, token: str, repo: str, base_url: str = "https://api.github.com"):
        if not token:
            raise GitHubError("GitHub token is empty")
        if "/" not in repo or repo.count("/") != 1 or any(
            part in ("", ".", "..") for part in repo.split("/")
        ):
            raise GitHubError(f"repo must be owner/name, got {repo!r}")
        self.token = token
        self.repo = repo
        self.base_url = base_url.rstrip("/")

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        allow_404: bool = False,
        api_version: str = "2022-11-28",
    ) -> tuple[Any, dict[str, str]]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", api_version)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode()
                headers = {k.lower(): v for k, v in resp.headers.items()}
                try:
                    payload = json.loads(raw) if raw.strip() else None
                except json.JSONDecodeError as exc:
                    raise GitHubError(
                        f"{method} {redact_url(self.base_url + path)} returned non-JSON"
                    ) from exc
                return payload, headers
        except urllib.error.HTTPError as exc:
            if allow_404 and exc.code == 404:
                return None, {}
            detail = exc.read().decode(errors="replace")[:300]
            raise GitHubError(
                f"{method} {redact_url(self.base_url + path)} -> HTTP {exc.code}: {detail}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise GitHubError(
                f"cannot reach GitHub at {redact_url(self.base_url)}: {reason}"
            ) from exc

    def _get_paginated(self, path: str, per_page: int = 100) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        sep = "&" if "?" in path else "?"
        for page in range(1, 51):
            data, _ = self._request("GET", f"{path}{sep}per_page={per_page}&page={page}")
            if not isinstance(data, list) or not data:
                break
            results.extend(data)
            if len(data) < per_page:
                break
        return results

    def whoami(self) -> str:
        data, _ = self._request("GET", "/user")
        login = (data or {}).get("login")
        if not login:
            raise GitHubError("GitHub /user returned no login")
        return str(login)

    def is_fine_grained_token(self) -> bool:
        return self.token.startswith("github_pat_")

    def get_token_permissions(self) -> dict[str, str] | None:
        """Introspect classic PAT scopes; fail closed (None) when unavailable.

        Only explicitly read-only classic scopes map to ``read``; every other scope is
        classified as ``write``. Fine-grained PATs and App tokens expose no scope header,
        so this returns ``None`` (the doctor probes them separately).
        """
        _, headers = self._request("GET", "/user")
        scopes = headers.get("x-oauth-scopes")
        if scopes is None or not scopes.strip():
            return None
        parsed: dict[str, str] = {}
        for scope in [s.strip() for s in scopes.split(",") if s.strip()]:
            parsed[scope] = "read" if scope in READ_ONLY_SCOPES else "write"
        return parsed

    def probe_fine_grained_permissions(self) -> tuple[bool, str]:
        """Probe a fine-grained PAT without mutating repository state.

        GitHub does not expose fine-grained scopes in headers. We inspect the
        repository ``permissions`` object (write/admin flags) and probe the read-only
        endpoints the doctor needs. A token that cannot be inspected fails closed.
        """
        try:
            data, _ = self._request("GET", f"/repos/{self.repo}")
        except GitHubError as exc:
            return False, f"fine-grained token probe failed: {exc}"
        perms = (data or {}).get("permissions") if isinstance(data, dict) else None
        if not isinstance(perms, dict):
            return False, "fine-grained token: repository permissions unavailable (fail closed)"
        excessive = sorted(
            key for key in ("admin", "maintain", "push", "triage")
            if perms.get(key) is True
        )
        if excessive:
            return False, (
                "fine-grained token has write/admin repository permissions: "
                + ", ".join(excessive)
            )
        for path in (
            f"/repos/{self.repo}/rulesets",
            f"/repos/{self.repo}/actions/permissions/workflow",
        ):
            try:
                self._request("GET", path)
            except GitHubError as exc:
                return False, f"fine-grained token read probe failed for {path}: {exc}"
        return (
            True,
            "fine-grained token: repository permissions read-only; endpoint probes passed",
        )

    def _list_rulesets(self) -> list[dict[str, Any]]:
        return self._get_paginated(f"/repos/{self.repo}/rulesets")

    def _ruleset_detail(self, ruleset_id: int) -> dict[str, Any]:
        data, _ = self._request("GET", f"/repos/{self.repo}/rulesets/{ruleset_id}")
        return data or {}

    def apply_ruleset(self, ruleset: dict[str, Any]) -> str:
        """Create or update a repository ruleset by name; returns 'created' or 'updated'."""
        existing = {r.get("name"): r.get("id") for r in self._list_rulesets()}
        body = {
            "name": ruleset["name"],
            "target": ruleset["target"],
            "enforcement": ruleset["enforcement"],
            "conditions": ruleset["conditions"],
            "rules": ruleset["rules"],
            "bypass_actors": ruleset.get("bypass_actors", []),
        }
        if ruleset["name"] in existing:
            self._request(
                "PUT", f"/repos/{self.repo}/rulesets/{existing[ruleset['name']]}", body
            )
            return "updated"
        self._request("POST", f"/repos/{self.repo}/rulesets", body)
        return "created"

    def _actions_policy_detail(self, policy_id: int | str) -> dict[str, Any]:
        data, _ = self._request(
            "GET",
            f"/repos/{self.repo}/actions/policies/{policy_id}",
            api_version="2026-03-10",
        )
        return data or {}

    def list_actions_policies(self) -> list[dict[str, Any]]:
        data, _ = self._request(
            "GET",
            f"/repos/{self.repo}/actions/policies",
            api_version="2026-03-10",
        )
        summaries = (
            list(data.get("policies") or []) if isinstance(data, dict) else list(data or [])
        )
        policies: list[dict[str, Any]] = []
        for summary in summaries:
            if not isinstance(summary, dict):
                continue
            # GitHub's list endpoint omits conditions/rules; fetch full detail.
            if summary.get("id") is not None and (
                "conditions" not in summary or "rules" not in summary
            ):
                try:
                    policies.append(self._actions_policy_detail(summary["id"]))
                    continue
                except GitHubError:
                    pass
            policies.append(summary)
        return policies

    def ensure_actions_event_policy(
        self, workflow_path: str, event: str = "pull_request_target"
    ) -> bool:
        """Ensure an Actions event policy allows ``event`` for ``workflow_path``."""
        import fnmatch

        for policy in self.list_actions_policies():
            if policy.get("enforcement") != "active":
                continue
            workflow_path_cond = (
                (policy.get("conditions") or {}).get("workflow_path") or {}
            )
            includes = workflow_path_cond.get("include", []) or []
            excludes = workflow_path_cond.get("exclude", []) or []
            if not any(fnmatch.fnmatch(workflow_path, str(p)) for p in includes):
                continue
            if any(fnmatch.fnmatch(workflow_path, str(p)) for p in excludes):
                continue
            for rule in policy.get("rules", []) or []:
                if rule.get("type") != "restrict_action_events":
                    continue
                allowed = (
                    (rule.get("parameters") or {}).get("allowed_events", []) or []
                )
                if event in allowed:
                    return False
        self._request(
            "POST",
            f"/repos/{self.repo}/actions/policies",
            {
                "name": f"Allow {event} for {workflow_path}",
                "enforcement": "active",
                "conditions": {
                    "workflow_path": {"include": [workflow_path], "exclude": []}
                },
                "rules": [
                    {
                        "type": "restrict_action_events",
                        "parameters": {"allowed_events": [event]},
                    }
                ],
            },
            api_version="2026-03-10",
        )
        return True

    def update_repo_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        data, _ = self._request("PATCH", f"/repos/{self.repo}", settings)
        return data or {}

    def get_repo_settings(self) -> dict[str, Any]:
        data, _ = self._request("GET", f"/repos/{self.repo}")
        return data or {}

    def get_workflow_permissions(self) -> dict[str, Any] | None:
        try:
            data, _ = self._request(
                "GET", f"/repos/{self.repo}/actions/permissions/workflow"
            )
        except GitHubError:
            return None
        return data

    def update_workflow_permissions(self, settings: dict[str, Any]) -> dict[str, Any]:
        data, _ = self._request(
            "PUT", f"/repos/{self.repo}/actions/permissions/workflow", settings
        )
        return data or {}

    @staticmethod
    def _parse_rules(rules: list[dict[str, Any]]) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        required_checks: list[dict[str, Any]] = []
        for rule in rules:
            rtype = rule.get("type")
            if rtype == "pull_request":
                params = rule.get("parameters", {}) or {}
                parsed["pull_request"] = {
                    "required_approving_review_count": params.get(
                        "required_approving_review_count"
                    ),
                    "dismiss_stale_reviews_on_push": params.get(
                        "dismiss_stale_reviews_on_push"
                    ),
                    "require_last_push_approval": params.get(
                        "require_last_push_approval"
                    ),
                    "require_code_owner_review": params.get(
                        "require_code_owner_review"
                    ),
                    "required_review_thread_resolution": params.get(
                        "required_review_thread_resolution"
                    ),
                }
            elif rtype == "required_status_checks":
                params = rule.get("parameters", {}) or {}
                parsed["strict_required_status_checks_policy"] = params.get(
                    "strict_required_status_checks_policy"
                )
                for check in params.get("required_status_checks", []) or []:
                    required_checks.append(
                        {
                            "context": check.get("context"),
                            "integration_id": check.get("integration_id"),
                        }
                    )
            elif rtype in ("non_fast_forward", "deletion", "creation", "update"):
                parsed[rtype] = True
        parsed["required_status_checks"] = required_checks
        return parsed

    def _resolve_bypass_actor(self, actor: dict[str, Any]) -> str:
        actor_type = actor.get("actor_type")
        actor_id = actor.get("actor_id")
        if actor_type == "User":
            try:
                data, _ = self._request("GET", f"/user/{actor_id}")
                login = (data or {}).get("login")
                if login:
                    return str(login)
            except GitHubError:
                pass
        return f"{actor_type}:{actor_id}"

    @staticmethod
    def _pattern_matches(pattern: Any, branch: str, default_branch: str) -> bool:
        text = str(pattern)
        if text == "~ALL":
            return True
        if text == "~DEFAULT_BRANCH":
            return branch == default_branch
        ref = f"refs/heads/{branch}"
        if text.startswith("refs/heads/"):
            return fnmatch.fnmatch(ref, text) or fnmatch.fnmatch(
                branch, text[len("refs/heads/"):]
            )
        return fnmatch.fnmatch(branch, text) or fnmatch.fnmatch(ref, text)

    def _default_branch(self) -> str:
        try:
            data, _ = self._request("GET", f"/repos/{self.repo}")
            branch = (data or {}).get("default_branch")
            if branch:
                return str(branch)
        except GitHubError:
            pass
        return "main"

    def get_ruleset(self, branch: str) -> dict[str, Any] | None:
        """Read and conservatively merge active matching branch/tag rulesets."""
        try:
            summaries = self._list_rulesets()
        except GitHubError:
            return None
        default_branch = self._default_branch()
        branch_details: list[dict[str, Any]] = []
        tag_details: list[dict[str, Any]] = []
        for summary in summaries:
            if summary.get("target") not in ("branch", "tag"):
                continue
            # GitHub's list endpoint omits conditions; fetch the full ruleset.
            detail = self._ruleset_detail(summary["id"])
            if detail.get("enforcement") != "active":
                continue
            ref_name = (detail.get("conditions") or {}).get("ref_name", {}) or {}
            includes = ref_name.get("include", []) or []
            excludes = ref_name.get("exclude", []) or []
            if detail.get("target") == "branch":
                included = any(
                    self._pattern_matches(inc, branch, default_branch)
                    for inc in includes
                )
                excluded = any(
                    self._pattern_matches(exc, branch, default_branch)
                    for exc in excludes
                )
                if included and not excluded:
                    branch_details.append(detail)
            elif detail.get("target") == "tag":
                if any(
                    str(inc).startswith("refs/tags") or str(inc) == "~ALL"
                    for inc in includes
                ):
                    tag_details.append(detail)
        if not branch_details:
            return None
        merged_rules: dict[str, Any] = {}
        merged_bypass: list[str] = []
        target = branch
        for detail in branch_details:
            includes = (
                (detail.get("conditions") or {}).get("ref_name", {}).get("include", []) or []
            )
            if "~DEFAULT_BRANCH" in includes:
                target = "~DEFAULT_BRANCH"
            rules = self._parse_rules(detail.get("rules", []) or [])
            for key, value in rules.items():
                if key == "pull_request":
                    current = merged_rules.get("pull_request", {})
                    for pk, pv in value.items():
                        if pk == "required_approving_review_count":
                            if isinstance(pv, int) and not isinstance(pv, bool):
                                current[pk] = max(current.get(pk) or 0, pv)
                            elif pk not in current:
                                current[pk] = pv
                        else:
                            current[pk] = bool(current.get(pk)) or bool(pv)
                    merged_rules["pull_request"] = current
                elif key == "required_status_checks":
                    existing = merged_rules.setdefault("required_status_checks", [])
                    for check in value:
                        if check not in existing:
                            existing.append(check)
                elif key == "strict_required_status_checks_policy":
                    merged_rules[key] = bool(merged_rules.get(key)) or bool(value)
                else:
                    merged_rules[key] = bool(merged_rules.get(key)) or bool(value)
            for actor in detail.get("bypass_actors", []) or []:
                resolved = self._resolve_bypass_actor(actor)
                if resolved not in merged_bypass:
                    merged_bypass.append(resolved)
        tag_rules: dict[str, Any] = {}
        if tag_details:
            block = True
            for detail in tag_details:
                ref_name = (detail.get("conditions") or {}).get("ref_name", {}) or {}
                includes = [str(inc) for inc in (ref_name.get("include", []) or [])]
                excludes = ref_name.get("exclude", []) or []
                covers_all = any(
                    inc in ("refs/tags/**", "~ALL") for inc in includes
                ) and not excludes
                parsed = self._parse_rules(detail.get("rules", []) or [])
                if (
                    not covers_all
                    or not (parsed.get("creation") and parsed.get("update") and parsed.get("deletion"))
                    or (detail.get("bypass_actors") or [])
                ):
                    block = False
            tag_rules = {"block_non_human": block}
        return {
            "enforcement": "active",
            "target": target,
            "rules": merged_rules,
            "bypass_actors": merged_bypass,
            "tag_rules": tag_rules,
        }

    def get_issue(self, key: str) -> dict[str, Any]:
        if not str(key).isdigit():
            raise GitHubError(
                f"GitHub issues require numeric keys; got {key!r} (keyed trackers need an adapter)"
            )
        data, _ = self._request("GET", f"/repos/{self.repo}/issues/{key}")
        if isinstance(data, dict) and data.get("pull_request"):
            raise GitHubError(f"{key} is a pull request, not an issue")
        return data or {}

    def list_prs(self, state: str = "open") -> list[dict[str, Any]]:
        return self._get_paginated(f"/repos/{self.repo}/pulls?state={state}")

    def get_pr(self, number: int) -> dict[str, Any]:
        data, _ = self._request("GET", f"/repos/{self.repo}/pulls/{number}")
        return data or {}

    def list_reviews(self, number: int) -> list[dict[str, Any]]:
        reviews = self._get_paginated(f"/repos/{self.repo}/pulls/{number}/reviews")
        normalized = []
        for review in reviews:
            user = review.get("user") or {}
            normalized.append(
                {
                    **review,
                    "author": review.get("author") or user.get("login"),
                    "state": review.get("state"),
                }
            )
        return normalized

    def list_pr_commits(self, number: int) -> list[dict[str, Any]]:
        return self._get_paginated(f"/repos/{self.repo}/pulls/{number}/commits")

    def list_pr_files(self, number: int) -> list[dict[str, Any]]:
        return self._get_paginated(f"/repos/{self.repo}/pulls/{number}/files")

    def compare_branches(self, base: str, head: str) -> dict[str, Any]:
        quoted = (
            urllib.parse.quote(base, safe="")
            + "..."
            + urllib.parse.quote(head, safe="")
        )
        data, _ = self._request("GET", f"/repos/{self.repo}/compare/{quoted}")
        return data or {}

    def get_pr_ci_status(
        self,
        number: int,
        required_checks: tuple[str, ...] | list[str] | None = None,
        integration_id: int | None = None,
    ) -> str:
        pr = self.get_pr(number)
        sha = str(((pr.get("head") or {}).get("sha")) or "")
        if not sha:
            return "unknown"
        runs: list[dict[str, Any]] = []
        path = f"/repos/{self.repo}/commits/{urllib.parse.quote(sha, safe='')}/check-runs"
        for page in range(1, 51):
            checks, _ = self._request(
                "GET", f"{path}?per_page=100&page={page}"
            )
            batch = (checks or {}).get("check_runs", []) or []
            runs.extend(batch)
            if len(batch) < 100:
                break
        if required_checks is not None:
            if not required_checks:
                return "missing"
            if integration_id is None:
                return "unknown"
        if integration_id is not None:
            runs = [
                r for r in runs
                if isinstance(r.get("app"), dict)
                and r["app"].get("id") == integration_id
            ]
        # Select the newest run per name (highest id, then completed_at).
        latest: dict[str, dict[str, Any]] = {}
        for run in runs:
            name = str(run.get("name"))
            current = latest.get(name)
            if current is None:
                latest[name] = run
                continue
            key_new = (
                int(run.get("id") or 0),
                str(run.get("completed_at") or ""),
            )
            key_old = (
                int(current.get("id") or 0),
                str(current.get("completed_at") or ""),
            )
            if key_new >= key_old:
                latest[name] = run
        if required_checks:
            missing = [c for c in required_checks if c not in latest]
            if missing:
                return "missing"
            selected = [latest[c] for c in required_checks]
            if any(r.get("status") != "completed" for r in selected):
                return "pending"
            if all(r.get("conclusion") == "success" for r in selected):
                return "success"
            return "failure"
        if not latest:
            return "unknown"
        selected = list(latest.values())
        if any(r.get("status") != "completed" for r in selected):
            return "pending"
        if all(r.get("conclusion") == "success" for r in selected):
            return "success"
        return "failure"

    def create_pr(self, head: str, base: str, title: str, body: str) -> dict[str, Any]:
        data, _ = self._request(
            "POST",
            f"/repos/{self.repo}/pulls",
            {"head": head, "base": base, "title": title, "body": body},
        )
        return data or {}

    def _create_commit(
        self,
        *,
        base: str,
        files: dict[str, str],
        message: str,
    ) -> tuple[str, str]:
        ref_path = f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(base, safe='')}"
        ref, _ = self._request("GET", ref_path)
        base_sha = ((ref or {}).get("object") or {}).get("sha")
        if not base_sha:
            raise GitHubError(f"cannot resolve base branch {base!r}")
        commit, _ = self._request(
            "GET", f"/repos/{self.repo}/git/commits/{urllib.parse.quote(base_sha, safe='')}"
        )
        base_tree = ((commit or {}).get("tree") or {}).get("sha")
        if not base_tree:
            raise GitHubError(f"cannot resolve base tree for {base!r}")
        tree_entries = []
        for path, content in files.items():
            blob, _ = self._request(
                "POST",
                f"/repos/{self.repo}/git/blobs",
                {"content": content, "encoding": "utf-8"},
            )
            blob_sha = (blob or {}).get("sha")
            if not blob_sha:
                raise GitHubError(f"cannot create blob for {path}")
            tree_entries.append(
                {"path": path, "mode": "100644", "type": "blob", "sha": blob_sha}
            )
        tree, _ = self._request(
            "POST",
            f"/repos/{self.repo}/git/trees",
            {"base_tree": base_tree, "tree": tree_entries},
        )
        tree_sha = (tree or {}).get("sha")
        if not tree_sha:
            raise GitHubError("cannot create tree")
        new_commit, _ = self._request(
            "POST",
            f"/repos/{self.repo}/git/commits",
            {
                "message": message,
                "tree": tree_sha,
                "parents": [base_sha],
            },
        )
        commit_sha = (new_commit or {}).get("sha")
        if not commit_sha:
            raise GitHubError("cannot create commit")
        return base_sha, commit_sha

    def commit_files_to_branch(
        self,
        *,
        base: str,
        files: dict[str, str],
        message: str,
    ) -> dict[str, Any]:
        """Commit files directly to a branch (used before ruleset activation)."""
        _, commit_sha = self._create_commit(base=base, files=files, message=message)
        data, _ = self._request(
            "PATCH",
            f"/repos/{self.repo}/git/refs/heads/{urllib.parse.quote(base, safe='')}",
            {"sha": commit_sha, "force": False},
        )
        return data or {"sha": commit_sha}

    def create_pr_with_files(
        self,
        *,
        base: str,
        branch: str,
        files: dict[str, str],
        title: str,
        body: str,
        message: str | None = None,
    ) -> dict[str, Any]:
        """Create a branch with one commit adding/updating files, then open a PR (never merge)."""
        _, commit_sha = self._create_commit(
            base=base, files=files, message=message or title
        )
        self._request(
            "POST",
            f"/repos/{self.repo}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": commit_sha},
        )
        return self.create_pr(head=branch, base=base, title=title, body=body)

    def post_review(self, number: int, body: str, event: str = "COMMENT") -> dict[str, Any]:
        data, _ = self._request(
            "POST",
            f"/repos/{self.repo}/pulls/{number}/reviews",
            {"body": body, "event": event},
        )
        return data or {}

    def get_branch(self, name: str) -> dict[str, Any] | None:
        data, _ = self._request(
            "GET", f"/repos/{self.repo}/branches/{urllib.parse.quote(name, safe='')}",
            allow_404=True,
        )
        return data

    def delete_branch(self, name: str) -> None:
        self._request(
            "DELETE",
            f"/repos/{self.repo}/git/refs/heads/{urllib.parse.quote(name, safe='')}",
        )

    def get_protection(self, branch: str) -> dict[str, Any] | None:
        return self.get_ruleset(branch)

    def get_file_content(self, path: str, ref: str) -> str | None:
        quoted_path = urllib.parse.quote(path, safe="/")
        quoted_ref = urllib.parse.quote(ref, safe="")
        data, _ = self._request(
            "GET",
            f"/repos/{self.repo}/contents/{quoted_path}?ref={quoted_ref}",
            allow_404=True,
        )
        if not data or "content" not in data:
            return None
        try:
            return base64.b64decode(data["content"]).decode("utf-8")
        except Exception as exc:
            raise GitHubError(f"cannot decode contents of {path}: {exc}") from exc

    def list_workflow_files(self, ref: str) -> list[str]:
        quoted_ref = urllib.parse.quote(ref, safe="")
        data, _ = self._request(
            "GET",
            f"/repos/{self.repo}/contents/.github/workflows?ref={quoted_ref}",
            allow_404=True,
        )
        if not isinstance(data, list):
            return []
        return sorted(
            item["path"]
            for item in data
            if isinstance(item, dict)
            and item.get("type") == "file"
            and str(item.get("path", "")).endswith((".yml", ".yaml"))
        )

    def list_labels(self) -> list[dict[str, Any]]:
        return self._get_paginated(f"/repos/{self.repo}/labels")

    def ensure_labels(self, labels: list[dict[str, str]]) -> list[str]:
        existing = {l.get("name") for l in self.list_labels()}
        created: list[str] = []
        for label in labels:
            if label["name"] in existing:
                continue
            self._request(
                "POST",
                f"/repos/{self.repo}/labels",
                {"name": label["name"], "color": label.get("color", "1f883d")},
            )
            created.append(label["name"])
        return created
