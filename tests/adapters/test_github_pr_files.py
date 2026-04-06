from flow.adapters.forge.github import GitHubForge


def test_create_pr_with_files_uses_git_data_api(monkeypatch):
    forge = GitHubForge(token="t", repo="o/r")
    calls = []

    def fake_request(method, path, body=None, allow_404=False):
        calls.append((method, path, body))
        if path == "/repos/o/r/git/ref/heads/main":
            return {"object": {"sha": "base-sha"}}, {}
        if path == "/repos/o/r/git/commits/base-sha":
            return {"tree": {"sha": "base-tree"}}, {}
        if path == "/repos/o/r/git/blobs":
            return {"sha": f"blob-{len([c for c in calls if c[1].endswith('/blobs')])}"}, {}
        if path == "/repos/o/r/git/trees":
            return {"sha": "new-tree"}, {}
        if path == "/repos/o/r/git/commits":
            return {"sha": "new-commit"}, {}
        if path == "/repos/o/r/git/refs":
            return {"ref": "refs/heads/chore/flow-guard-scaffold"}, {}
        if path == "/repos/o/r/pulls":
            return {"number": 12, "html_url": "https://github.com/o/r/pull/12"}, {}
        raise AssertionError(f"unexpected call {method} {path}")

    monkeypatch.setattr(forge, "_request", fake_request)
    pr = forge.create_pr_with_files(
        base="main",
        branch="chore/flow-guard-scaffold",
        files={
            ".github/CODEOWNERS": "* @alice\n",
            ".github/workflows/flow-guard-verify.yml": "name: flow-guard verify\n",
        },
        title="chore: scaffold",
        body="human review required",
        message="chore: add scaffold",
    )
    assert pr["number"] == 12
    paths = [c[1] for c in calls]
    assert "/repos/o/r/git/blobs" in paths
    assert "/repos/o/r/git/trees" in paths
    assert "/repos/o/r/git/commits" in paths
    assert "/repos/o/r/git/refs" in paths
    assert "/repos/o/r/pulls" in paths
    tree_call = next(c for c in calls if c[1] == "/repos/o/r/git/trees")
    assert tree_call[2]["base_tree"] == "base-tree"
    assert {e["path"] for e in tree_call[2]["tree"]} == {
        ".github/CODEOWNERS",
        ".github/workflows/flow-guard-verify.yml",
    }
    pr_call = next(c for c in calls if c[1] == "/repos/o/r/pulls")
    assert pr_call[2]["head"] == "chore/flow-guard-scaffold"
    assert pr_call[2]["base"] == "main"


def test_commit_files_to_branch_updates_ref(monkeypatch):
    forge = GitHubForge(token="t", repo="o/r")
    calls = []

    def fake_request(method, path, body=None, allow_404=False):
        calls.append((method, path, body))
        if path == "/repos/o/r/git/ref/heads/main":
            return {"object": {"sha": "base-sha"}}, {}
        if path == "/repos/o/r/git/commits/base-sha":
            return {"tree": {"sha": "base-tree"}}, {}
        if path == "/repos/o/r/git/blobs":
            return {"sha": "blob-sha"}, {}
        if path == "/repos/o/r/git/trees":
            return {"sha": "new-tree"}, {}
        if path == "/repos/o/r/git/commits":
            return {"sha": "new-commit"}, {}
        if path == "/repos/o/r/git/refs/heads/main":
            return {"object": {"sha": "new-commit"}}, {}
        raise AssertionError(f"unexpected call {method} {path}")

    monkeypatch.setattr(forge, "_request", fake_request)
    result = forge.commit_files_to_branch(
        base="main",
        files={".github/CODEOWNERS": "* @alice\n"},
        message="chore: scaffold",
    )
    assert result["object"]["sha"] == "new-commit"
    patch_call = next(c for c in calls if c[0] == "PATCH")
    assert patch_call[1] == "/repos/o/r/git/refs/heads/main"
    assert patch_call[2] == {"sha": "new-commit", "force": False}
