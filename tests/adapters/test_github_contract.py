import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from flow.adapters.forge.github import GitHubError, GitHubForge
from flow.application.services.doctor_service import run_doctor
from flow.application.services.verify_service import verify_pr
from flow.domain.model.config import RepoConfig, TrustedConfig


class FakeGitHubState:
    def __init__(self):
        self.rulesets = {}
        self.next_id = 1
        self.repo = {
            "default_branch": "main",
            "allow_squash_merge": True,
            "allow_merge_commit": False,
            "allow_rebase_merge": False,
            "delete_branch_on_merge": True,
            "allow_auto_merge": False,
        }
        self.workflow_permissions = {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        }
        self.files = {}
        self.labels = [{"name": "open"}]
        self.prs = {}
        self.pr_commits = {}
        self.pr_reviews = {}
        self.pr_files = {}
        self.check_runs = {}
        self.compare_status = "ahead"
        self.issues = {}
        self.scopes = None


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, payload=None, headers=None):
            body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            length = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(length)) if length else None

        def _auth(self):
            if not self.headers.get("Authorization", "").startswith("Bearer "):
                self._send(401, {"message": "Bad credentials"})
                return False
            return True

        def _query_int(self, u, key, default):
            from urllib.parse import parse_qs

            values = parse_qs(u.query).get(key)
            return int(values[0]) if values else default

        def do_GET(self):
            if not self._auth():
                return
            u = urlsplit(self.path)
            path = u.path
            if path == "/user":
                hdrs = {"X-OAuth-Scopes": state.scopes} if state.scopes is not None else {}
                self._send(200, {"login": "alice"}, hdrs)
                return
            if path.startswith("/user/"):
                self._send(200, {"login": "alice"})
                return
            if path == "/repos/o/r":
                self._send(200, state.repo)
                return
            if path == "/repos/o/r/rulesets":
                self._send(200, [
                    {"id": rid, "name": r["name"], "target": r["target"],
                     "enforcement": r["enforcement"]}
                    for rid, r in state.rulesets.items()
                ])
                return
            if path.startswith("/repos/o/r/rulesets/"):
                rid = int(path.rsplit("/", 1)[1])
                if rid not in state.rulesets:
                    self._send(404, {"message": "Not Found"})
                    return
                self._send(200, {"id": rid, **state.rulesets[rid]})
                return
            if path == "/repos/o/r/actions/permissions/workflow":
                self._send(200, state.workflow_permissions)
                return
            if path.startswith("/repos/o/r/contents/"):
                rel = path[len("/repos/o/r/contents/"):]
                if rel not in state.files:
                    self._send(404, {"message": "Not Found"})
                    return
                content = base64.b64encode(state.files[rel].encode()).decode()
                self._send(200, {"path": rel, "content": content})
                return
            if path == "/repos/o/r/labels":
                self._send(200, state.labels)
                return
            if path.startswith("/repos/o/r/pulls/") and path.endswith("/commits"):
                num = int(path.split("/")[5])
                commits = state.pr_commits.get(num, [])
                per_page = self._query_int(u, "per_page", 100)
                page = self._query_int(u, "page", 1)
                start = (page - 1) * per_page
                self._send(200, commits[start:start + per_page])
                return
            if path.startswith("/repos/o/r/pulls/") and path.endswith("/files"):
                num = int(path.split("/")[5])
                self._send(200, state.pr_files.get(num, []))
                return
            if path.startswith("/repos/o/r/compare/"):
                self._send(200, {"status": state.compare_status})
                return
            if path.startswith("/repos/o/r/commits/") and path.endswith("/check-runs"):
                sha = path.split("/")[5]
                self._send(200, {"check_runs": state.check_runs.get(sha, [])})
                return
            if path.startswith("/repos/o/r/pulls/") and path.endswith("/reviews"):
                num = int(path.split("/")[5])
                reviews = state.pr_reviews.get(num, [])
                per_page = self._query_int(u, "per_page", 100)
                page = self._query_int(u, "page", 1)
                start = (page - 1) * per_page
                self._send(200, reviews[start:start + per_page])
                return
            if path.startswith("/repos/o/r/pulls/"):
                num = int(path.rsplit("/", 1)[1])
                if num not in state.prs:
                    self._send(404, {"message": "Not Found"})
                    return
                self._send(200, state.prs[num])
                return
            if path.startswith("/repos/o/r/issues/"):
                key = path.rsplit("/", 1)[1]
                if key not in state.issues:
                    self._send(404, {"message": "Not Found"})
                    return
                self._send(200, state.issues[key])
                return
            self._send(404, {"message": "Not Found"})

        def do_POST(self):
            if not self._auth():
                return
            path = urlsplit(self.path).path
            body = self._body()
            if path == "/repos/o/r/rulesets":
                rid = state.next_id
                state.next_id += 1
                state.rulesets[rid] = body
                self._send(201, {"id": rid, **body})
                return
            if path == "/repos/o/r/labels":
                state.labels.append(body)
                self._send(201, body)
                return
            self._send(404, {"message": "Not Found"})

        def do_PUT(self):
            if not self._auth():
                return
            path = urlsplit(self.path).path
            body = self._body()
            if path.startswith("/repos/o/r/rulesets/"):
                rid = int(path.rsplit("/", 1)[1])
                state.rulesets[rid] = body
                self._send(200, {"id": rid, **body})
                return
            if path == "/repos/o/r/actions/permissions/workflow":
                state.workflow_permissions = body
                self._send(200, body)
                return
            self._send(404, {"message": "Not Found"})

        def do_PATCH(self):
            if not self._auth():
                return
            path = urlsplit(self.path).path
            body = self._body()
            if path == "/repos/o/r":
                state.repo.update(body)
                self._send(200, state.repo)
                return
            self._send(404, {"message": "Not Found"})

    return Handler


@pytest.fixture
def github():
    state = FakeGitHubState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    forge = GitHubForge(
        token="test-token",
        repo="o/r",
        base_url=f"http://127.0.0.1:{server.server_port}",
    )
    yield forge, state
    server.shutdown()
    server.server_close()


def test_whoami_and_token_permissions(github):
    forge, state = github
    assert forge.whoami() == "alice"
    assert forge.get_token_permissions() is None  # fine-grained / App: unreadable
    state.scopes = ""
    assert forge.get_token_permissions() is None
    state.scopes = "repo, workflow"
    assert forge.get_token_permissions() == {"repo": "write", "workflow": "write"}


def test_ruleset_create_update_and_parse(github):
    forge, state = github
    branch = {
        "name": "flow-guard main protection",
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": True,
                "require_last_push_approval": True,
                "require_code_owner_review": True,
                "required_review_thread_resolution": True,
            }},
            {"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": [
                    {"context": "flow-guard/verify", "integration_id": 15368}
                ],
            }},
            {"type": "non_fast_forward"},
            {"type": "deletion"},
        ],
        "bypass_actors": [],
    }
    tag = {
        "name": "flow-guard tag protection",
        "target": "tag",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/tags/**"], "exclude": []}},
        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
        "bypass_actors": [],
    }
    assert forge.apply_ruleset(branch) == "created"
    assert forge.apply_ruleset(tag) == "created"
    assert forge.apply_ruleset(branch) == "updated"
    parsed = forge.get_ruleset("main")
    assert parsed["enforcement"] == "active"
    assert parsed["target"] == "~DEFAULT_BRANCH"
    assert parsed["rules"]["pull_request"]["require_code_owner_review"] is True
    assert parsed["rules"]["strict_required_status_checks_policy"] is True
    assert parsed["rules"]["required_status_checks"] == [
        {"context": "flow-guard/verify", "integration_id": 15368}
    ]
    assert parsed["tag_rules"]["block_non_human"] is True


def test_settings_files_labels_and_workflow_permissions(github):
    forge, state = github
    forge.update_repo_settings({"allow_squash_merge": True, "allow_auto_merge": False})
    assert forge.get_repo_settings()["allow_auto_merge"] is False
    state.files[".github/CODEOWNERS"] = "* @alice\n"
    assert forge.get_file_content(".github/CODEOWNERS", "main") == "* @alice\n"
    assert forge.get_file_content("missing", "main") is None
    created = forge.ensure_labels([
        {"name": "open", "color": "0e8a16"},
        {"name": "status:in-review", "color": "fbca04"},
    ])
    assert created == ["status:in-review"]
    assert {l["name"] for l in forge.list_labels()} == {"open", "status:in-review"}
    forge.update_workflow_permissions({
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
    })
    assert forge.get_workflow_permissions()["default_workflow_permissions"] == "read"


def test_ensure_actions_event_policy_respects_exclude():
    from flow.adapters.forge.github import GitHubForge

    class Forge(GitHubForge):
        def __init__(self):
            super().__init__("x", "o/r")
            self.calls = []

        def list_actions_policies(self):
            return [{
                "enforcement": "active",
                "conditions": {"workflow_path": {
                    "include": [".github/workflows/flow-guard-verify.yml"],
                    "exclude": [".github/workflows/flow-guard-verify.yml"],
                }},
                "rules": [{"type": "restrict_action_events",
                           "parameters": {"allowed_events": ["pull_request_target"]}}],
            }]

        def _request(self, method, path, body=None, **kw):
            self.calls.append((method, path, body))
            return {}, {}

    forge = Forge()
    assert forge.ensure_actions_event_policy(".github/workflows/flow-guard-verify.yml") is True
    assert forge.calls and forge.calls[0][0] == "POST"


def test_get_issue_rejects_pull_request_and_required_checks_filter(github):
    forge, state = github
    state.issues["7"] = {"state": "open", "pull_request": {"url": "x"}}
    with pytest.raises(GitHubError):
        forge.get_issue("7")
    state.prs[7] = {"head": {"sha": "abc"}}
    state.check_runs["abc"] = [
        {"name": "flow-guard/verify", "status": "completed", "conclusion": "success", "id": 1, "app": {"id": 15368}},
        {"name": "ci-ok", "status": "completed", "conclusion": "failure", "id": 2, "app": {"id": 15368}},
        {"name": "flow-guard/verify", "status": "completed", "conclusion": "failure", "id": 3, "app": {"id": 15368}},
    ]
    assert forge.get_pr_ci_status(7, ("flow-guard/verify",), 15368) == "failure"
    assert forge.get_pr_ci_status(7, ("flow-guard/verify", "ci-ok"), 15368) == "failure"
    assert forge.get_pr_ci_status(7, ("missing",), 15368) == "missing"
    assert forge.get_pr_ci_status(7, ("flow-guard/verify",), 999) == "missing"
    assert forge.get_pr_ci_status(7, ("flow-guard/verify",)) == "unknown"
    assert forge.get_pr_ci_status(7, (), 15368) == "missing"


def test_fine_grained_probe_and_ruleset_filtering(github):
    forge, state = github
    state.repo["permissions"] = {
        "admin": False, "maintain": False, "push": False,
        "triage": False, "pull": True,
    }
    ok, detail = forge.probe_fine_grained_permissions()
    assert ok, detail
    state.repo["permissions"]["push"] = True
    ok, detail = forge.probe_fine_grained_permissions()
    assert not ok and "push" in detail

    # disabled rulesets and excluded branches are ignored; partial tag rules fail coverage
    state.rulesets[1] = {
        "name": "disabled", "target": "branch", "enforcement": "disabled",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [{"type": "deletion"}], "bypass_actors": [],
    }
    state.rulesets[2] = {
        "name": "active", "target": "branch", "enforcement": "active",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": ["refs/heads/develop"]}},
        "rules": [{"type": "deletion"}], "bypass_actors": [],
    }
    state.rulesets[3] = {
        "name": "tag", "target": "tag", "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/tags/*"], "exclude": []}},
        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
        "bypass_actors": [],
    }
    parsed = forge.get_ruleset("main")
    assert parsed["enforcement"] == "active"
    assert parsed["rules"].get("deletion") is True
    assert parsed["tag_rules"]["block_non_human"] is False
    assert forge.get_ruleset("develop") is None
    state.rulesets[3]["conditions"]["ref_name"]["include"] = ["refs/tags/**"]
    assert forge.get_ruleset("main")["tag_rules"]["block_non_human"] is True
    state.rulesets[3]["conditions"]["ref_name"]["include"] = ["~ALL"]
    assert forge.get_ruleset("main")["tag_rules"]["block_non_human"] is True
    state.rulesets[2]["conditions"]["ref_name"]["include"] = ["~ALL"]
    state.rulesets[2]["conditions"]["ref_name"]["exclude"] = []
    assert forge.get_ruleset("develop") is not None


def test_verify_pr_against_fake_github(github):
    forge, state = github
    state.prs[7] = {
        "number": 7, "title": "[42] add thing", "body": "Implements #42",
        "head": {"ref": "feature/42", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "commits": 1, "changed_files": 0,
    }
    state.pr_commits[7] = [{"commit": {"message": "[42] add thing\n"}}]
    state.issues["42"] = {"state": "open"}
    result = verify_pr(7, RepoConfig(), forge, default_branch="main")
    assert result.ok, result.errors
    state.issues["42"] = {"state": "closed"}
    result = verify_pr(7, RepoConfig(), forge, default_branch="main")
    assert any("not open" in e for e in result.errors)


def test_doctor_against_fake_github(github):
    forge, state = github
    # Missing ruleset/files/settings should fail closed with explicit rows.
    trusted = TrustedConfig(
        human_actors=("alice",), required_checks=("flow-guard/verify",),
        integration_id=15368, token_env="GITHUB_TOKEN",
    )
    report = run_doctor(trusted, forge)
    errors = " ".join(report.errors)
    assert "ruleset.readable" in errors
    assert "workflow.readable" in errors
    assert "codeowners.readable" in errors
    assert "token.permissions" in errors


def test_commit_pagination_reads_all_pages(github):
    forge, state = github
    state.pr_commits[7] = [
        {"commit": {"message": f"[42] change {i}"}} for i in range(150)
    ]
    commits = forge.list_pr_commits(7)
    assert len(commits) == 150
    assert commits[-1]["commit"]["message"] == "[42] change 149"


def test_reviews_are_normalized_with_author(github):
    forge, state = github
    state.pr_reviews[7] = [
        {"user": {"login": "alice"}, "state": "APPROVED"},
        {"user": {"login": "bob"}, "state": "CHANGES_REQUESTED"},
    ]
    reviews = forge.list_reviews(7)
    assert [(r["author"], r["state"]) for r in reviews] == [
        ("alice", "APPROVED"), ("bob", "CHANGES_REQUESTED")
    ]


def test_bypass_actor_resolution_and_multiple_rulesets(github):
    forge, state = github
    branch = {
        "name": "strict",
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
        "rules": [
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": True,
                "require_last_push_approval": True,
                "require_code_owner_review": True,
                "required_review_thread_resolution": True,
            }},
            {"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": [
                    {"context": "flow-guard/verify", "integration_id": 15368}
                ],
            }},
            {"type": "non_fast_forward"},
            {"type": "deletion"},
        ],
        "bypass_actors": [{"actor_type": "User", "actor_id": 7}],
    }
    tag = {
        "name": "tags",
        "target": "tag",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/tags/**"], "exclude": []}},
        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
        "bypass_actors": [],
    }
    forge.apply_ruleset(branch)
    forge.apply_ruleset(tag)
    parsed = forge.get_ruleset("main")
    assert parsed["bypass_actors"] == ["alice"]
    assert parsed["rules"]["pull_request"]["required_approving_review_count"] == 1
    assert parsed["tag_rules"]["block_non_human"] is True


def test_token_scopes_default_deny(github):
    forge, state = github
    state.scopes = "public_repo, delete_repo, write:org, read:org"
    perms = forge.get_token_permissions()
    assert perms == {
        "public_repo": "write",
        "delete_repo": "write",
        "write:org": "write",
        "read:org": "read",
    }


def test_error_message_redacts_url_and_token(github):
    forge, state = github
    forge.repo = "o/missing"
    with pytest.raises(GitHubError) as exc:
        forge.get_issue("1")
    assert "test-token" not in str(exc.value)
    assert "127.0.0.1" in str(exc.value)
