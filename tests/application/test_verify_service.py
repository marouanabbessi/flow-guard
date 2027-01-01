from flow.application.services.verify_service import verify_pr
from flow.domain.model.config import RepoConfig


class FakeForge:
    def __init__(self, pr=None, commits=None, issue=None):
        self.pr = pr
        self.commits = commits or []
        self.issue = issue

    def get_pr(self, number):
        return self.pr

    def list_pr_commits(self, number):
        return self.commits

    def get_issue(self, key):
        return self.issue

    def list_pr_files(self, number):
        return []

    def compare_branches(self, base, head):
        return {"status": "ahead"}


def good_pr():
    return {
        "number": 7,
        "title": "[42] add thing",
        "body": "Implements #42",
        "head": {"ref": "feature/42", "sha": "headsha", "repo": {"full_name": "o/r"}},
        "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "commits": 1,
        "changed_files": 0,
    }


def good_commits():
    return [{"commit": {"message": "[42] add thing\n\ndetails"}}]


def test_verify_pr_passes_for_traceable_pr():
    result = verify_pr(7, RepoConfig(), FakeForge(good_pr(), good_commits(), {"state": "open"}))
    assert result.ok, result.errors
    assert result.issue_key == "42"


def test_verify_pr_rejects_foreign_closing_keyword():
    pr = good_pr()
    pr["body"] = "Implements #42\n\nFixes #99"
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert not result.ok
    assert any("#99" in e for e in result.errors)


def test_verify_pr_rejects_wrong_base_and_closed_issue():
    pr = good_pr()
    pr["base"] = {"ref": "develop", "sha": "basesha", "repo": {"full_name": "o/r"}}
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "closed"}))
    errors = " ".join(result.errors)
    assert "expected one of main" in errors
    assert "not open" in errors


def test_verify_pr_rejects_missing_commit_prefix():
    commits = [{"commit": {"message": "add thing"}}]
    result = verify_pr(7, RepoConfig(), FakeForge(good_pr(), commits, {"state": "open"}))
    assert any("prefix" in e for e in result.errors)


def test_verify_pr_scans_commit_bodies_for_closing_keywords():
    commits = [{"commit": {"message": "[42] add thing\n\nFixes #99"}}]
    result = verify_pr(7, RepoConfig(), FakeForge(good_pr(), commits, {"state": "open"}))
    assert any("#99" in e for e in result.errors)


def test_verify_pr_accepts_release_branch_only_in_git_flow():
    pr = {
        "number": 7, "title": "release 1.2.3", "body": "",
        "head": {"ref": "release/1.2.3", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "commits": 1, "changed_files": 0,
    }
    result = verify_pr(
        7, RepoConfig(process="git-flow"),
        FakeForge(pr, [{"commit": {"message": "release 1.2.3"}}], None),
    )
    assert result.ok, result.errors
    result = verify_pr(
        7, RepoConfig(process="minimal"),
        FakeForge(pr, [{"commit": {"message": "release 1.2.3"}}], None),
    )
    assert not result.ok
    pr["base"] = {"ref": "develop", "sha": "basesha", "repo": {"full_name": "o/r"}}
    result = verify_pr(
        7, RepoConfig(process="git-flow"),
        FakeForge(pr, [{"commit": {"message": "release 1.2.3"}}], None),
    )
    assert any("expected one of main" in e for e in result.errors)


def test_verify_pr_allows_dependabot_but_rejects_closing_keywords():
    pr = {
        "number": 2,
        "title": "Bump actions/checkout from 4.2.2 to 7.0.1",
        "body": "Bumps actions/checkout.",
        "head": {"ref": "dependabot/github_actions/actions/checkout-7.0.1", "sha": "headsha", "repo": {"full_name": "o/r"}},
        "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "user": {"login": "dependabot[bot]"},
        "commits": 1, "changed_files": 0,
    }
    commits = [{"commit": {"message": "Bump actions/checkout from 4.2.2 to 7.0.1"}}]
    result = verify_pr(2, RepoConfig(), FakeForge(pr, commits, None))
    assert result.ok, result.errors
    pr["body"] = "Bumps actions/checkout.\n\nFixes #99"
    result = verify_pr(2, RepoConfig(), FakeForge(pr, commits, None))
    assert not result.ok
    assert any("#99" in e for e in result.errors)


def test_verify_pr_rejects_unknown_type_empty_draft_and_other_issue_refs():
    pr = good_pr()
    pr["head"] = {"ref": "wrong/42"}
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("branch type" in e for e in result.errors)

    pr = good_pr()
    pr["draft"] = True
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("draft" in e for e in result.errors)

    pr = good_pr()
    pr["body"] = "Implements #42\n\nAlso relates to #99"
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("#99" in e for e in result.errors)

    result = verify_pr(7, RepoConfig(), FakeForge(good_pr(), [], {"state": "open"}))
    assert any("no commits" in e for e in result.errors)


def test_verify_pr_rejects_keyed_and_bracketed_other_issue_refs():
    pr = good_pr()
    pr["body"] = "Implements #42\n\nSee PROJ-99"
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("other issues" in e for e in result.errors)
    commits = [
        {"commit": {"message": "[42] add thing"}},
        {"commit": {"message": "[99] unrelated"}},
    ]
    result = verify_pr(7, RepoConfig(), FakeForge(good_pr(), commits, {"state": "open"}))
    assert any("other issues" in e for e in result.errors)


def test_verify_pr_rejects_pr_number_as_issue():
    pr = good_pr()
    result = verify_pr(
        7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open", "pull_request": {}})
    )
    assert any("pull request, not an issue" in e for e in result.errors)


def test_verify_pr_protected_paths_require_codeowners_owner():
    class PathForge(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/ci.yml"}]

        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                return "* @alice\n/.github/workflows/** @alice\n"
            return None

    pr = good_pr()
    pr["user"] = {"login": "agent-bot"}
    pr["changed_files"] = 1
    forge = PathForge(pr, good_commits(), {"state": "open"})
    result = verify_pr(7, RepoConfig(), forge, human_actors=("alice",))
    assert any("protected path" in e for e in result.errors)

    pr["user"] = {"login": "alice"}
    result = verify_pr(7, RepoConfig(), PathForge(pr, good_commits(), {"state": "open"}), human_actors=("alice",))
    assert result.ok, result.errors


def test_verify_pr_rejects_stale_branch_and_process_specific_base():
    class CompareForge(FakeForge):
        def compare_branches(self, base, head):
            return {"status": "behind"}

    result = verify_pr(
        7, RepoConfig(), CompareForge(good_pr(), good_commits(), {"state": "open"})
    )
    assert any("not up to date" in e for e in result.errors)

    gitflow = RepoConfig(process="git-flow")
    pr = good_pr()
    pr["base"] = {"ref": "main"}
    result = verify_pr(
        7, gitflow, FakeForge(pr, good_commits(), {"state": "open"})
    )
    assert any("expected one of develop" in e for e in result.errors)

    release_pr = {
        "number": 7, "title": "release 1.2.3", "body": "",
        "head": {"ref": "release/1.2.3", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "commits": 1, "changed_files": 0,
    }
    result = verify_pr(
        7, gitflow,
        FakeForge(release_pr, [{"commit": {"message": "release 1.2.3"}}], None),
    )
    assert result.ok, result.errors


def test_verify_pr_dependabot_still_rejects_draft_and_empty():
    pr = {
        "number": 2, "title": "Bump action", "body": "",
        "head": {"ref": "dependabot/actions/checkout-1", "sha": "headsha", "repo": {"full_name": "o/r"}},
        "base": {"ref": "main", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "user": {"login": "dependabot[bot]"},
        "draft": True,
        "commits": 1, "changed_files": 0,
    }
    result = verify_pr(
        2, RepoConfig(), FakeForge(pr, [{"commit": {"message": "Bump"}}], None)
    )
    assert any("draft" in e for e in result.errors)
    result = verify_pr(2, RepoConfig(), FakeForge(pr, [], None))
    assert any("no commits" in e for e in result.errors)


def test_verify_pr_base_sha_config_failure_does_not_fallback_to_branch_tip():
    class BrokenForge(FakeForge):
        def get_file_content(self, path, ref):
            raise RuntimeError("base sha unavailable")

    pr = {
        "number": 7, "title": "[42] add", "body": "",
        "head": {"ref": "feature/42", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "main", "sha": "deadbeef", "repo": {"full_name": "o/r"}},
        "commits": 1, "changed_files": 0,
    }
    result = verify_pr(7, None, BrokenForge(pr, good_commits(), {"state": "open"}))
    assert any("cannot read repo config from base commit" in e for e in result.errors)


def test_verify_pr_rename_out_of_protected_path_requires_owner():
    class RenameForge(FakeForge):
        def list_pr_files(self, number):
            return [{
                "filename": "disabled.yml",
                "previous_filename": ".github/workflows/x.yml",
                "status": "renamed",
            }]

        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                return (
                    "* @alice\n/.github/workflows/** @alice\n"
                    "/.github/CODEOWNERS @alice\n/.agents/** @alice\n"
                )
            return None

    result = verify_pr(7, RepoConfig(), RenameForge(good_pr(), good_commits(), {"state": "open"}), human_actors=("alice",))
    assert any("protected path" in e for e in result.errors)


def test_verify_pr_codeowners_directory_patterns_and_empty_owner_rule():
    codeowners = (
        "* @alice @attacker\n"
        "/.github/workflows/** @alice\n"
        "/.github/CODEOWNERS @alice\n"
        "/.agents/** @alice\n"
        "/.github/ @alice\n"
    )

    class DirForge(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/x.yml"}]

        def get_file_content(self, path, ref):
            return codeowners if path.endswith("CODEOWNERS") else None

    pr = good_pr()
    pr["user"] = {"login": "attacker"}
    result = verify_pr(7, RepoConfig(), DirForge(pr, good_commits(), {"state": "open"}), human_actors=("alice",))
    assert any("protected path" in e for e in result.errors)

    codeowners2 = (
        "* @alice\n/.github/workflows/**\n/.github/CODEOWNERS @alice\n/.agents/** @alice\n"
    )

    class EmptyOwnerForge(DirForge):
        def get_file_content(self, path, ref):
            return codeowners2 if path.endswith("CODEOWNERS") else None

    result = verify_pr(7, RepoConfig(), EmptyOwnerForge(good_pr(), good_commits(), {"state": "open"}), human_actors=("alice",))
    assert any("no CODEOWNERS owner" in e for e in result.errors)


def test_verify_pr_dependabot_still_checks_base_ancestry_and_protected_paths():
    class BotForge(FakeForge):
        def list_pr_files(self, number):
            return [
                {"filename": ".github/workflows/x.yml"},
                {"filename": ".agents/flow.json"},
            ]

        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                return (
                    "* @alice\n/.github/workflows/** @alice\n"
                    "/.github/CODEOWNERS @alice\n/.agents/** @alice\n"
                )
            return None

        def compare_branches(self, base, head):
            return {"status": "diverged"}

    pr = {
        "number": 2, "title": "Bump", "body": "",
        "head": {"ref": "dependabot/x", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "develop", "sha": "basesha", "repo": {"full_name": "o/r"}},
        "user": {"login": "dependabot[bot]"},
        "commits": 1, "changed_files": 0,
    }
    result = verify_pr(
        2, RepoConfig(process="minimal"),
        BotForge(pr, [{"commit": {"message": "Bump"}}], None),
        human_actors=("alice",),
    )
    errors = " ".join(result.errors)
    assert "expected 'main'" in errors
    assert "not up to date" in errors
    assert ".agents/flow.json" in errors


def test_verify_pr_compare_missing_status_fails_closed():
    class EmptyCompare(FakeForge):
        def compare_branches(self, base, head):
            return {}

    result = verify_pr(7, RepoConfig(), EmptyCompare(good_pr(), good_commits(), {"state": "open"}))
    assert any("cannot verify branch ancestry" in e for e in result.errors)


def test_verify_pr_other_ref_scanner_ignores_technical_tokens_and_catches_urls():
    from flow.application.services.verify_service import _other_issue_refs

    assert _other_issue_refs(["Use UTF-8, SHA-256, CVE-2024-1234, color: #123456, [1], PR #7"], [], "42", RepoConfig()) == []
    refs = _other_issue_refs(
        ["See https://github.com/o/r/issues/99 and owner/repo#98"], [], "42", RepoConfig()
    )
    assert "99" in refs and "98" in refs


def test_verify_pr_round4_scanner_codeowners_and_base_config():
    from flow.application.services.verify_service import _codeowners_match, _other_issue_refs

    assert _other_issue_refs(
        ["Implements #42\n\nFixes UTF-8, SHA-256, HTTP-2, ISO-8601"], [], "42", RepoConfig()
    ) == []
    assert _other_issue_refs(
        ["Implements #42\n\nSee https://bitbucket.org/o/r/issues/99"], [], "42", RepoConfig()
    ) == []
    assert "99" in _other_issue_refs(
        ["Implements #42\n\nSee HTTPS://github.com/o/r/issues/99"], [], "42", RepoConfig()
    )
    assert "B-2" in _other_issue_refs(["Implements #42\n\nSee B-2"], [], "42", RepoConfig())
    assert _other_issue_refs(
        ["Implements #42\n\nborder: 1px solid #123456"], [], "42", RepoConfig()
    ) == []
    assert _other_issue_refs(
        ["Implements #42\n\nuse #123456"], [], "42", RepoConfig()
    ) == ["123456"]
    assert not _codeowners_match("[.]github", ".github/workflows/x.yml")
    assert not _codeowners_match("[a-z]", "a")
    assert not _codeowners_match("***", "x")

    # Empty commit_prefix is rejected when repo_config is passed directly.
    result = verify_pr(7, RepoConfig(commit_prefix=""), FakeForge(good_pr(), good_commits(), {"state": "open"}))
    assert any("commit_prefix" in e for e in result.errors)

    # base.sha missing config must not fall back to base.ref tip.
    pr = good_pr()
    pr["base"]["sha"] = "basesha"
    class FallbackForge(FakeForge):
        def __init__(self, pr, commits, issue):
            super().__init__(pr, commits, issue)
            self.calls = []
        def get_file_content(self, path, ref):
            self.calls.append(ref)
            if path == ".agents/flow.json" and ref != "basesha":
                return '{"commit_prefix": "[{key}]"}'
            return None
    forge = FallbackForge(pr, good_commits(), {"state": "open"})
    result = verify_pr(7, None, forge)
    assert any("missing on base commit" in e for e in result.errors)
    assert forge.calls == ["basesha"]


def test_verify_pr_human_actors_from_repo_config():
    codeowners = "* @my-agent\n/.github/workflows/** @my-agent\n"
    class F(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/x.yml"}]
        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                return codeowners
            return None
    pr = good_pr()
    pr["user"] = {"login": "my-agent"}
    result = verify_pr(
        7, RepoConfig(human_actors=("alice",)),
        F(pr, good_commits(), {"state": "open"}),
    )
    assert any("not configured as human actors" in e for e in result.errors)


def test_verify_pr_round5_scanner_codeowners_and_fail_closed():
    from flow.application.services.verify_service import (
        _codeowners_match,
        _issue_host_allowed,
        _other_issue_refs,
        _protected_path,
        extract_issue_refs,
    )
    from flow.domain.services.closing_keywords import closing_keyword_errors, closing_references

    assert closing_keyword_errors("7", ["Fixes 42 flaky tests"], RepoConfig().issue_key) == []
    assert closing_keyword_errors("X-42", ["Fixes X-99"], "X-[0-9]+") == [
        "closing keyword references #X-99, expected only #x-42"
    ]
    assert closing_references("Fixes #42/#99", RepoConfig().issue_key) == ["42", "99"]
    assert closing_references("Fixes #42-43", RepoConfig().issue_key) == []
    assert extract_issue_refs(["Implements #42\n\nPlease use #123456"], RepoConfig()) == {"42", "123456"}
    assert extract_issue_refs(["Implements #42\n\nSee text #123456"], RepoConfig()) == {"42", "123456"}
    assert extract_issue_refs(["Implements #42\n\nSee #42abc"], RepoConfig()) == {"42"}
    assert extract_issue_refs(["Implements #42\n\nSee #42-43"], RepoConfig()) == {"42"}
    assert _issue_host_allowed("github.com:443", None)
    assert _issue_host_allowed("github.com.", None)
    assert "99" in extract_issue_refs(
        ["Implements #42\n\nSee https://github.com:443/o/r/issues/99"], RepoConfig()
    )
    assert _issue_host_allowed("github.com", ()) is False
    assert not _codeowners_match("foo/", "foo")
    assert _codeowners_match("foo/", "foo/bar")
    assert not _protected_path(".github/CODEOWNERS.bak")
    assert not _protected_path("CODEOWNERS.bak")
    assert _protected_path(".github/CODEOWNERS")

    # Missing SHAs fail closed for ancestry and CODEOWNERS.
    pr = good_pr()
    pr["base"]["sha"] = ""
    result = verify_pr(7, RepoConfig(human_actors=("alice",)), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("SHAs" in e for e in result.errors)

    # release branch outside git-flow rejected.
    pr = good_pr()
    pr["head"] = {"ref": "release/42", "sha": "headsha", "repo": {"full_name": "o/r"}}
    result = verify_pr(7, RepoConfig(process="minimal"), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("only supported by the git-flow process" in e for e in result.errors)


def test_verify_pr_base_loaded_invalid_config_fails_closed():
    class BadConfigForge(FakeForge):
        def get_file_content(self, path, ref):
            if path == ".agents/flow.json":
                return '{"branch": "task/{key}", "commit_prefix": "[{key}]"}'
            return None
    pr = good_pr()
    pr["head"] = {"ref": "task/42", "sha": "headsha", "repo": {"full_name": "o/r"}}
    result = verify_pr(7, None, BadConfigForge(pr, good_commits(), {"state": "open"}))
    assert any("branch template" in e for e in result.errors)


def test_verify_pr_round6_technical_keys_and_invalid_process_docs():
    from flow.application.services.verify_service import _other_issue_refs

    assert _other_issue_refs(
        ["Implements ARM-42\n\nFixes ARM-99"], [], "ARM-42",
        RepoConfig(issue_key="ARM-[0-9]+"),
    ) == ["ARM-99"]
    assert _other_issue_refs(
        ["Implements #42\n\nFixes UTF-8"], [], "42", RepoConfig()
    ) == []
    class BadProcForge(FakeForge):
        def get_file_content(self, path, ref):
            if path == ".agents/flow.json":
                return '{"process": "bogus", "docs": "bogus", "branch": "{type}/{key}", "commit_prefix": "[{key}]"}'
            return None
    result = verify_pr(7, None, BadProcForge(good_pr(), good_commits(), {"state": "open"}))
    errors = " ".join(result.errors)
    assert "process" in errors and "docs" in errors


def test_verify_pr_round6_case_insensitive_keyed_branch_and_format_errors():
    pr = good_pr()
    pr["title"] = "[PROJ-42] x"
    pr["body"] = "Implements PROJ-42"
    pr["head"] = {"ref": "feature/proj-42", "sha": "headsha", "repo": {"full_name": "o/r"}}
    commits = [{"commit": {"message": "[PROJ-42] x"}}]
    cfg = RepoConfig(issue_key="[A-Z]+-[0-9]+")
    result = verify_pr(7, cfg, FakeForge(pr, commits, {"state": "open"}))
    assert result.ok, result.errors
    result = verify_pr(7, RepoConfig(commit_prefix="[{key}] {foo}"), FakeForge(good_pr(), good_commits(), {"state": "open"}))
    assert any("commit_prefix" in e for e in result.errors)


def test_verify_pr_round6_hex_caps_url_boundary_and_case():
    from flow.application.services.verify_service import extract_issue_refs

    for text in ("See (#123456)", '"#123456"', "background: #fff\nSee #123456", "color: red\nFixes #123456"):
        assert "123456" in extract_issue_refs([text], RepoConfig()), text
    assert extract_issue_refs(["https://github.com/o/r/issues/99abc"], RepoConfig()) == set()
    assert extract_issue_refs(["color: #123456"], RepoConfig()) == set()

    class CapForge(FakeForge):
        def __init__(self, pr, commits, files):
            super().__init__(pr, commits, {"state": "open"})
            self._files = files
        def list_pr_files(self, number):
            return self._files
    pr = good_pr()
    pr["commits"] = 251
    pr["changed_files"] = 3001
    commits = [{"commit": {"message": "[42] x"}} for _ in range(250)]
    files = [{"filename": f"src/f{i}.py"} for i in range(3000)]
    result = verify_pr(7, RepoConfig(), CapForge(pr, commits, files))
    errors = " ".join(result.errors)
    assert "truncated" in errors

    from flow.application.services.traceability_service import check_traceability
    cfg = RepoConfig(issue_key="[A-Z]+-[0-9]+")
    assert check_traceability("feature/proj-42", ["[PROJ-42] x"], cfg).ok


def test_verify_pr_round7_hex_caps_and_missing_counts():
    from flow.application.services.verify_service import extract_issue_refs

    for text in ("border: 1px solid red; See #123456", "color: red; See #123456", "the color is red and see #123456"):
        assert "123456" in extract_issue_refs([text], RepoConfig()), text
    for text in ("border: 1px solid #123456", "color: #123456", "Hex #123456", "fill=#abcdef"):
        assert extract_issue_refs([text], RepoConfig()) == set(), text
    assert extract_issue_refs(["color: #123456 then #654321"], RepoConfig()) == {"654321"}

    class NoCommits:
        def get_pr(self, n):
            return {
                "number": n, "title": "[42] x", "body": "Implements #42",
                "head": {"ref": "feature/42", "sha": "h", "repo": {"full_name": "o/r"}},
                "base": {"ref": "main", "sha": "base", "repo": {"full_name": "o/r"}},
                "commits": 1, "changed_files": 0,
            }
        def list_pr_files(self, n): return []
        def compare_branches(self, a, b): return {"status": "ahead"}
        def get_issue(self, k): return {"state": "open"}
    result = verify_pr(1, RepoConfig(), NoCommits())
    assert not result.ok and any("list PR commits" in e for e in result.errors)

    class CountingForge(FakeForge):
        def __init__(self):
            pr = good_pr()
            pr["changed_files"] = 1
            super().__init__(pr, good_commits(), {"state": "open"})
            self.calls = 0
        def list_pr_files(self, n):
            self.calls += 1
            return [{"filename": "src/a.py"}]
    forge = CountingForge()
    assert verify_pr(7, RepoConfig(), forge).ok
    assert forge.calls == 1

    pr = good_pr()
    pr.pop("commits")
    pr.pop("changed_files")
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert not result.ok and any("count" in e for e in result.errors)
    pr = good_pr()
    pr["commits"] = True
    pr["changed_files"] = True
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert not result.ok and any("count" in e for e in result.errors)


def test_verify_pr_round7_adversarial_multi_hyphen_and_css_hex():
    from flow.application.services.verify_service import extract_issue_refs

    cfg = RepoConfig(issue_key=r"[A-Z]+-[A-Z]+-[0-9]+")
    assert extract_issue_refs(["See PROJ-ABC-99"], cfg) == {"PROJ-ABC-99"}
    for text in (
        "background: linear-gradient(#fff, #123456)",
        "box-shadow: 0 0 #fff, 0 0 #123456",
        "color: #fff, #123456",
    ):
        assert extract_issue_refs([text], RepoConfig()) == set(), text
    assert extract_issue_refs(["color: #123456 then #654321"], RepoConfig()) == {"654321"}


def test_verify_pr_round8_prose_keyed_hex_and_adapter_validation():
    from flow.application.services.verify_service import extract_issue_refs

    for text in ("fix round-3 stress-test", "step-2 phase-1 covid-19"):
        assert extract_issue_refs([text], RepoConfig()) == set(), text
    assert extract_issue_refs(["See proj-99"], RepoConfig()) == {"proj-99"}
    cfg = RepoConfig(issue_key="[A-Z]+-[0-9]+")
    assert extract_issue_refs(["See PROJ-99-foo"], cfg) == set()
    assert extract_issue_refs(["See -PROJ-99"], cfg) == set()
    for text in (
        "color: red, issue #123456",
        "color: red, bug #123456",
        "border: 1px solid red related #123456",
        "color: red, duplicate of #123456",
    ):
        assert "123456" in extract_issue_refs([text], RepoConfig()), text
    assert extract_issue_refs(["See color: #123456"], RepoConfig()) == set()
    for text in (
        "color: #12345678",
        "color: #1234",
        "background: linear-gradient(to right, #111111, #222222, #333333, #444444, #555555, #666666, #777777, #888888, #999999, #aaaaaa, #bbbbbb, #cccccc, #dddddd, #eeeeee, #ffffff, #123456)",
    ):
        assert extract_issue_refs([text], RepoConfig()) == set(), text

    class NegForge(FakeForge):
        def get_pr(self, n):
            pr = good_pr()
            pr["commits"] = -1
            pr["changed_files"] = -1
            return pr
    assert not verify_pr(7, RepoConfig(), NegForge(good_pr(), good_commits(), {"state": "open"})).ok

    class ZeroForge(FakeForge):
        def get_pr(self, n):
            pr = good_pr()
            pr["commits"] = 0
            pr["changed_files"] = 0
            return pr
        def list_pr_files(self, n):
            return [{"filename": "src/a.py"}]
    assert not verify_pr(7, RepoConfig(), ZeroForge(good_pr(), good_commits(), {"state": "open"})).ok

    class NoneCommits(FakeForge):
        def list_pr_commits(self, n):
            return None
    result = verify_pr(7, RepoConfig(), NoneCommits(good_pr(), good_commits(), {"state": "open"}))
    assert not result.ok and any("commit list is invalid" in e for e in result.errors)

    class NoneFiles(FakeForge):
        def list_pr_files(self, n):
            return None
    result = verify_pr(7, RepoConfig(), NoneFiles(good_pr(), good_commits(), {"state": "open"}))
    assert not result.ok

    class MissingLister:
        def get_pr(self, n):
            return good_pr()
        def list_pr_commits(self, n):
            return good_commits()
        def get_issue(self, k):
            return {"state": "open"}
        def compare_branches(self, a, b):
            return {"status": "ahead"}
    result = verify_pr(7, RepoConfig(), MissingLister())
    assert sum("list PR files" in e for e in result.errors) == 1


def test_verify_pr_round8_live_keyed_refs_hex_and_url_fragments():
    from flow.application.services.verify_service import extract_issue_refs
    from flow.domain.services.closing_keywords import closing_references

    for text in ("Fixes x-PROJ-99", "Fixes foo.PROJ-99"):
        assert extract_issue_refs([text], RepoConfig(issue_key="PROJ-[0-9]+")) == {"PROJ-99"}, text
        assert closing_references(text, "PROJ-[0-9]+") == ["PROJ-99"], text
    assert extract_issue_refs(["Fixes foo_PROJ-99"], RepoConfig(issue_key="PROJ-[0-9]+")) == set()
    assert closing_references("Fixes foo_PROJ-99", "PROJ-[0-9]+") == []
    assert extract_issue_refs(
        ["Fixes x-PROJ-SUB-99"], RepoConfig(issue_key="PROJ-SUB-[0-9]+")
    ) == {"PROJ-SUB-99"}
    assert extract_issue_refs(
        ["https://github.com/o/r/issues/99#issuecomment-1"], RepoConfig()
    ) == {"99"}
    for text in (
        "color: red or #123456",
        "color: red / #123456",
        "color: red, #123456",
        "color: red: #123456",
        "color: red #123456",
        "color: red fix #123456",
        "fill: url(#abcdef) #123456",
    ):
        assert "123456" in extract_issue_refs([text], RepoConfig()), text
    assert extract_issue_refs(["color: #fff, #123456"], RepoConfig()) == set()
    assert extract_issue_refs(["border: 1px solid #123456"], RepoConfig()) == set()


def test_verify_pr_round9_keyed_prose_css_and_anchors():
    from flow.application.services.verify_service import extract_issue_refs

    cfg = RepoConfig(issue_key="[A-Z]+-[0-9]+")
    assert extract_issue_refs(["See api-99"], cfg) == {"api-99"}
    assert extract_issue_refs(["See Round-3"], cfg) == set()
    assert extract_issue_refs(["x" * 70 + " proj-99"], cfg) == {"proj-99"}
    assert extract_issue_refs(["[PROJ-42] touch proj-99"], cfg) == {"PROJ-42", "proj-99"}
    assert extract_issue_refs(["See xPROJ-99"], RepoConfig(issue_key="PROJ-[0-9]+")) == set()
    assert extract_issue_refs(["See x-PROJ-99"], RepoConfig(issue_key="PROJ-[0-9]+")) == {"PROJ-99"}
    assert extract_issue_refs(
        ["See x-PROJ-99"], RepoConfig(issue_key=r"(?i:PROJ)-[0-9]+")
    ) == {"PROJ-99"}
    for text in (
        "border: 1px solid red, no #123456",
        "border: 1px solid red, text #123456",
        "background: linear-gradient(to right, red, no #123456)",
    ):
        assert "123456" in extract_issue_refs([text], RepoConfig()), text
    for text in (
        "background-color: #123456",
        "border-color: #123456",
        "border-top: 1px solid #123456",
        "background-image: linear-gradient(#fff, #123456)",
        'style="color: #123456"',
        "background: url(x) center / cover no-repeat #123456",
        "color: var(--x, #123456)",
    ):
        assert extract_issue_refs([text], RepoConfig()) == set(), text


def test_verify_pr_round9_css_custom_property():
    from flow.application.services.verify_service import extract_issue_refs
    assert extract_issue_refs(["--color: #123456"], RepoConfig()) == set()


def test_verify_pr_round9_css_prose_and_malformed_metadata():
    from flow.application.services.verify_service import extract_issue_refs

    cfg = RepoConfig()
    for text in (
        "background-color: #123456",
        "border-color: #123456",
        "background-image: linear-gradient(#fff, #123456)",
        "--brand-color: #123456",
        "color: var(--fg, #123456)",
        "color: color-mix(in srgb, #123456 50%, white)",
        "color: light-dark(#123456, #654321)",
        'style="color: #123456"',
        "background: url(x) center / cover no-repeat #123456",
        "See, color: #123456",
        "See; color: #123456",
        "See { color: #123456",
        "See\ncolor: #123456",
        "See color: #123456",
        "color #123456",
        "background #123456",
        "STYLE=\"color: #123456\"",
        "See the\ncolor: #123456",
        "issue: 42\ncolor: #123456",
    ):
        assert extract_issue_refs([text], cfg) == set(), text
    for text in (
        "fill: url(x) #123456",
        "See #123456",
        "Fixes #123456",
        "color: red, issue #123456",
    ):
        assert "123456" in extract_issue_refs([text], cfg), text
    for text in (
        "Adds test-1 coverage",
        "adds table-1",
        "fix bug-1 in parser",
        "v-1 release",
        "Python-3 compatibility",
        "Ubuntu-22 upgrade",
        "Fixes task-43",
        "See bug-43",
    ):
        assert extract_issue_refs([text], cfg) == set(), text
    assert extract_issue_refs(["Fixes round-43"], RepoConfig(issue_key="round-[0-9]+")) == {"round-43"}
    assert extract_issue_refs(["Fixes typo-3"], cfg) == set()
    assert extract_issue_refs(["fix regression-3"], cfg) == set()

    class BadPr:
        def get_pr(self, n):
            return {"number": 1, "title": "x", "body": "", "commits": 0,
                    "changed_files": 0, "head": "x", "base": {"ref": "main"},
                    "user": "alice"}
        def list_pr_commits(self, n):
            return []
        def list_pr_files(self, n):
            return []

    res = verify_pr(1, RepoConfig(human_actors=("alice",)), BadPr())
    assert not res.ok
    assert any("malformed" in e for e in res.errors)


def test_verify_pr_round10_vendor_css_and_configured_prose_prefix():
    from flow.application.services.verify_service import extract_issue_refs
    from flow.domain.services.closing_keywords import closing_references

    for text in ("-webkit-text-fill-color: #123456", "-webkit-box-shadow: #123456"):
        assert extract_issue_refs([text], RepoConfig()) == set(), text
    for pattern in ("note-[0-9]+", "round-[0-9]+", "Round-[0-9]+", "version-[0-9]+"):
        prefix = pattern.split("-", 1)[0]
        key = f"{prefix}-43"
        assert closing_references(f"Fixes {key}", pattern) == [key.lower()], pattern
        assert extract_issue_refs([f"Fixes {key}"], RepoConfig(issue_key=pattern)) == {key}


def test_verify_pr_round11_casing_variants_and_vendor_css():
    from flow.application.services.verify_service import extract_issue_refs
    from flow.domain.services.closing_keywords import closing_references

    for pattern, key in (("Round-[0-9]+", "round-43"), ("note-[0-9]+", "Note-43")):
        assert extract_issue_refs([f"Fixes {key}"], RepoConfig(issue_key=pattern)) == {key}
        assert closing_references(f"Fixes {key}", pattern) == [key.lower()]
    for text in (
        "-webkit-text-stroke: #123456",
        "-webkit-text-stroke-color: #123456",
        "-webkit-tap-highlight-color: #123456",
        "-webkit-text-emphasis-color: #123456",
        "text-stroke: #123456",
        "tap-highlight-color: #123456",
    ):
        assert extract_issue_refs([text], RepoConfig()) == set(), text


def test_verify_pr_review_run1_medium_fixes():
    from flow.application.services.verify_service import extract_issue_refs
    from flow.domain.services.closing_keywords import closing_references

    pat = r"[A-Za-z]+-[0-9]+"
    assert closing_references("Fixes Round-43", pat) == ["round-43"]
    assert extract_issue_refs(["Fixes Round-43"], RepoConfig(issue_key=pat)) == {"Round-43"}
    for text in (
        "-webkit-text-stroke: thin #123456",
        "-webkit-text-emphasis: filled circle #123456",
        "-webkit-text-emphasis: open dot #123456",
    ):
        assert extract_issue_refs([text], RepoConfig()) == set(), text


def test_verify_pr_bare_hex_color_and_missing_repo_metadata():
    pr = good_pr()
    pr["body"] = "Implements #42\n\nHex #123456"
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert result.ok, result.errors
    pr = good_pr()
    pr["head"]["repo"] = None
    result = verify_pr(7, RepoConfig(), FakeForge(pr, good_commits(), {"state": "open"}))
    assert any("repository metadata" in e for e in result.errors)


def test_verify_pr_rejects_fork_prs_and_uses_sha_compare():
    class ForkForge(FakeForge):
        def __init__(self, pr, commits):
            super().__init__(pr, commits, {"state": "open"})
            self.compare_args = None

        def compare_branches(self, base, head):
            self.compare_args = (base, head)
            return {"status": "ahead"}

    pr = good_pr()
    pr["head"]["sha"] = "headsha"
    pr["base"]["sha"] = "basesha"
    pr["head"]["repo"] = {"full_name": "attacker/fork"}
    pr["base"]["repo"] = {"full_name": "o/r"}
    forge = ForkForge(pr, good_commits())
    result = verify_pr(7, RepoConfig(), forge)
    assert any("fork PRs are not allowed" in e for e in result.errors)
    assert forge.compare_args == ("basesha", "headsha")

    pr["head"]["repo"] = {"full_name": "o/r"}
    forge = ForkForge(pr, good_commits())
    result = verify_pr(7, RepoConfig(), forge)
    assert result.ok, result.errors
    assert forge.compare_args == ("basesha", "headsha")


def test_verify_pr_codeowners_dir_star_does_not_descend_and_owner_syntax():
    codeowners = (
        "* @alice\n/.github/workflows/** @alice\n/.github/workflows/* @bob\n"
        "/.github/CODEOWNERS @alice\n/.agents/** @alice\n"
    )

    class StarForge(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/sub/x.yml"}]

        def get_file_content(self, path, ref):
            return codeowners if path.endswith("CODEOWNERS") else None

    pr = good_pr()
    pr["user"] = {"login": "bob"}
    result = verify_pr(7, RepoConfig(), StarForge(pr, good_commits(), {"state": "open"}), human_actors=("alice", "bob"))
    assert any("protected path" in e for e in result.errors)

    bad_owner = (
        "* @alice\n/.github/workflows/** @@alice\n"
        "/.github/CODEOWNERS @alice\n/.agents/** @alice\n"
    )

    class BadOwnerForge(StarForge):
        def get_file_content(self, path, ref):
            return bad_owner if path.endswith("CODEOWNERS") else None

    result = verify_pr(7, RepoConfig(), BadOwnerForge(good_pr(), good_commits(), {"state": "open"}), human_actors=("alice", "bob"))
    assert any("invalid CODEOWNERS owners" in e for e in result.errors)


def test_verify_pr_codeowners_read_error_fails_closed():
    class ReadErrorForge(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/x.yml"}]

        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                raise RuntimeError("HTTP 500")
            if path == "CODEOWNERS":
                return "* @attacker\n/.github/workflows/** @attacker\n"
            return None

    result = verify_pr(7, RepoConfig(), ReadErrorForge(good_pr(), good_commits(), {"state": "open"}))
    assert any("cannot read CODEOWNERS" in e for e in result.errors)


def test_verify_pr_human_actors_and_missing_base_config():
    class HumanForge(FakeForge):
        def list_pr_files(self, number):
            return [{"filename": ".github/workflows/x.yml"}]

        def get_file_content(self, path, ref):
            if path == ".github/CODEOWNERS":
                return "* @my-agent\n/.github/workflows/** @my-agent\n"
            return None

    pr = good_pr()
    pr["user"] = {"login": "my-agent"}
    result = verify_pr(
        7, RepoConfig(), HumanForge(pr, good_commits(), {"state": "open"}),
        human_actors=("alice",),
    )
    assert any("not configured as human actors" in e for e in result.errors)

    class NoConfigForge(FakeForge):
        def get_file_content(self, path, ref):
            return None

    result = verify_pr(7, None, NoConfigForge(good_pr(), good_commits(), {"state": "open"}))
    assert any("missing on base commit" in e for e in result.errors)


def test_verify_pr_leading_zero_issue_keys_normalized():
    pr = good_pr()
    pr["title"] = "[042] x"
    pr["body"] = "Implements #42"
    pr["head"] = {"ref": "feature/042", "sha": "headsha", "repo": {"full_name": "o/r"}}
    commits = [{"commit": {"message": "[042] x"}}]
    result = verify_pr(7, RepoConfig(), FakeForge(pr, commits, {"state": "open"}))
    assert result.ok, result.errors
    assert result.issue_key == "42"


def test_verify_pr_reads_repo_config_from_base_sha():
    class ConfigForge(FakeForge):
        def get_file_content(self, path, ref):
            if path == ".agents/flow.json" and ref == "base-sha":
                return '{"issue_key": "[A-Z]+-[0-9]+", "branch": "task/{type}/{key}", "commit_prefix": "[{key}]"}'
            return None

    pr = {
        "number": 7, "title": "[PROJ-1] add", "body": "",
        "head": {"ref": "task/feature/PROJ-1", "sha": "headsha", "repo": {"full_name": "o/r"}}, "base": {"ref": "main", "sha": "base-sha", "repo": {"full_name": "o/r"}},
        "commits": 1, "changed_files": 0,
    }
    forge = ConfigForge(pr, [{"commit": {"message": "[PROJ-1] add"}}], {"state": "open"})
    result = verify_pr(7, None, forge, default_branch="main")
    assert result.ok, result.errors
    assert result.issue_key == "PROJ-1"
