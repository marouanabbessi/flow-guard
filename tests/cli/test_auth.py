import json
import sys
from pathlib import Path

import flow.adapters.cli.main as cli
import flow.adapters.forge.github as github_module
import flow.adapters.forge.github_auth as github_auth
import flow.adapters.infra.auth_store as auth_store
from tests.cli.test_bootstrap import (
    FakeForge,
    interactive,
    make_repo,
    patch_config_paths,
)


def set_auth_file(monkeypatch, tmp_path):
    path = tmp_path / "auth.json"
    monkeypatch.setenv("FLOW_AUTH_FILE", str(path))
    return path


def test_auth_store_file_roundtrip_and_mode(tmp_path, monkeypatch):
    path = set_auth_file(monkeypatch, tmp_path)
    cred = auth_store.Credential(
        role="human", kind="token", login="alice", token="secret-token"
    )
    assert auth_store.save_credential(cred) == "file"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    loaded = auth_store.load_credential("human")
    assert loaded is not None
    assert loaded.login == "alice"
    assert loaded.token == "secret-token"
    auth_store.delete_credential("human")
    assert auth_store.load_credential("human") is None
    assert json.loads(path.read_text()) == {}


def test_device_flow_login_polls_until_token():
    calls = []

    def post(url, fields):
        calls.append((url, fields))
        if url.endswith("/login/device/code"):
            return {
                "device_code": "dev",
                "user_code": "ABCD-1234",
                "verification_uri": "https://github.com/login/device",
                "interval": 1,
                "expires_in": 60,
            }
        token_calls = [c for c in calls if c[0].endswith("/login/oauth/access_token")]
        if len(token_calls) == 1:
            return {"error": "authorization_pending"}
        return {"access_token": "oauth-token"}

    lines = []
    token = github_auth.device_flow_login(
        "client-id",
        print_fn=lines.append,
        sleep_fn=lambda _: None,
        post_form=post,
    )
    assert token == "oauth-token"
    assert any("ABCD-1234" in line for line in lines)
    assert len(calls) == 3


def test_auth_setup_configures_human_and_agent_in_one_flow(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    path = set_auth_file(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("FLOW_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(
        github_auth, "device_flow_login", lambda *a, **k: "human-token"
    )

    def fake_whoami(token, base_url="https://api.github.com"):
        return {"human-token": "alice", "agent-token": "bot"}[token]

    def fake_perms(token, repo, base_url="https://api.github.com"):
        return {"admin": token == "human-token"}

    monkeypatch.setattr(github_auth, "whoami", fake_whoami)
    monkeypatch.setattr(github_auth, "repo_permissions", fake_perms)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "2")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "agent-token")

    rc = cli.main(["auth", "setup"])
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "human login: alice" in out
    assert "agent credential: bot" in out
    assert "human and agent identities are distinct" in out
    assert "human-token" not in out
    assert "agent-token" not in out
    data = json.loads(path.read_text())
    assert data["human"]["login"] == "alice"
    assert data["agent"]["login"] == "bot"
    assert data["human"]["token"] == "human-token"
    assert data["agent"]["token"] == "agent-token"
    assert oct(path.stat().st_mode & 0o777) == "0o600"

    rc = cli.main(["auth", "status"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "human  configured" in out
    assert "agent  configured" in out
    assert "human-token" not in out


def test_auth_setup_rejects_same_human_and_agent_identity(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    path = set_auth_file(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("FLOW_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(
        github_auth, "device_flow_login", lambda *a, **k: "human-token"
    )
    monkeypatch.setattr(
        github_auth, "whoami", lambda token, base_url="https://api.github.com": "alice"
    )
    monkeypatch.setattr(
        github_auth,
        "repo_permissions",
        lambda token, repo, base_url="https://api.github.com": {"admin": token == "human-token"},
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "2")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "agent-token")
    rc = cli.main(["auth", "setup"])
    assert rc == 1
    assert "different identity" in capsys.readouterr().err
    assert not path.exists()


def test_auth_setup_rejects_admin_agent_credential(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    set_auth_file(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("FLOW_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(
        github_auth, "device_flow_login", lambda *a, **k: "human-token"
    )
    monkeypatch.setattr(
        github_auth,
        "whoami",
        lambda token, base_url="https://api.github.com": "alice" if token == "human-token" else "bot",
    )
    monkeypatch.setattr(
        github_auth,
        "repo_permissions",
        lambda token, repo, base_url="https://api.github.com": {"admin": True},
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "2")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "agent-token")
    rc = cli.main(["auth", "setup"])
    assert rc == 1
    assert "admin permission" in capsys.readouterr().err


def test_auth_agent_github_app_stores_app_credential(tmp_path, monkeypatch, capsys):
    path = set_auth_file(monkeypatch, tmp_path)
    monkeypatch.setattr(
        github_auth,
        "validate_app",
        lambda app_id, key, base_url="https://api.github.com": {"slug": "my-app"},
    )
    rc = cli.main(
        ["auth", "agent", "--app-id", "123", "--private-key", "/tmp/key.pem"]
    )
    assert rc == 0, capsys.readouterr().err
    data = json.loads(path.read_text())
    assert data["agent"]["kind"] == "github_app"
    assert data["agent"]["app_id"] == "123"
    assert data["agent"]["login"] == "app:my-app"
    out = capsys.readouterr().out
    assert "app:my-app" in out


def test_resolve_token_uses_stored_roles_and_env_fallback(tmp_path, monkeypatch):
    set_auth_file(monkeypatch, tmp_path)
    auth_store.save_credential(
        auth_store.Credential(role="human", kind="token", login="alice", token="h-token")
    )
    auth_store.save_credential(
        auth_store.Credential(role="agent", kind="token", login="bot", token="a-token")
    )
    assert auth_store.resolve_token("human") == "h-token"
    assert auth_store.resolve_token("agent") == "a-token"
    monkeypatch.setenv("GITHUB_TOKEN", "env-token")
    assert auth_store.resolve_token("env") == "env-token"
    auth_store.delete_credential("agent")
    assert auth_store.resolve_token("agent") == "env-token"


def test_resolve_token_mints_github_app_installation_token(tmp_path, monkeypatch):
    set_auth_file(monkeypatch, tmp_path)
    auth_store.save_credential(
        auth_store.Credential(
            role="agent",
            kind="github_app",
            login="app:my-app",
            app_id="123",
            private_key_path="/tmp/key.pem",
        )
    )
    seen = {}

    def fake_mint(app_id, key, repo, base_url="https://api.github.com"):
        seen.update(app_id=app_id, key=key, repo=repo)
        return "installation-token"

    monkeypatch.setattr(github_auth, "mint_installation_token", fake_mint)
    assert auth_store.resolve_token("agent", repo="acme/app") == "installation-token"
    assert seen == {"app_id": "123", "key": "/tmp/key.pem", "repo": "acme/app"}


def test_build_forge_uses_stored_role_tokens(tmp_path, monkeypatch):
    set_auth_file(monkeypatch, tmp_path)
    auth_store.save_credential(
        auth_store.Credential(role="human", kind="token", login="alice", token="h-token")
    )
    auth_store.save_credential(
        auth_store.Credential(role="agent", kind="token", login="bot", token="a-token")
    )
    seen = []

    class CaptureForge:
        def __init__(self, token, repo, base_url="https://api.github.com"):
            seen.append(token)

    import flow.adapters.forge.factory as factory

    monkeypatch.setattr(factory, "GitHubForge", CaptureForge)
    from flow.domain.model.config import TrustedConfig

    trusted = TrustedConfig(token_env="GITHUB_TOKEN")
    factory.build_forge(trusted, "acme/app", role="human")
    factory.build_forge(trusted, "acme/app", role="agent")
    monkeypatch.setenv("GITHUB_TOKEN", "env-token")
    factory.build_forge(trusted, "acme/app", role="env")
    assert seen == ["h-token", "a-token", "env-token"]


def test_doctor_uses_human_role_and_token_check_is_optional(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    seen = []

    class Report:
        ok = True
        checks = []

    def fake_build(trusted, repo, **kwargs):
        seen.append(kwargs.get("role"))
        return object()

    def fake_report(root, trusted, forge, **kwargs):
        seen.append(("check", kwargs.get("check_token_permissions")))
        return Report()

    monkeypatch.setattr(cli, "load_trusted_config", lambda **k: object())
    monkeypatch.setattr(cli, "build_forge", fake_build)
    monkeypatch.setattr(cli, "_doctor_report", fake_report)
    assert cli.main(["doctor"]) == 0
    assert seen == ["human", ("check", False)]
    seen.clear()
    assert cli.main(["doctor", "--token-check"]) == 0
    assert seen == ["env", ("check", True)]


def test_bootstrap_uses_stored_human_credential_without_token_prompt(
    tmp_path, monkeypatch, capsys
):
    repo = make_repo(tmp_path)
    base = patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    auth_store.save_credential(
        auth_store.Credential(role="human", kind="token", login="alice", token="h-token")
    )
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    prompts = interactive(monkeypatch, ["", "", "n", "", "", "y", "", "", "", "", "y"])
    rc = cli.main(["bootstrap"])
    assert rc == 0, capsys.readouterr().err
    out = capsys.readouterr().out
    assert "Using stored human credential (alice)" in out
    assert not any("GitHub admin token" in p for p in prompts)
    assert forge.events[0][0] == "commit"
    assert (base / "repos/acme/app.json").is_file()


def test_bootstrap_preflight_uses_stored_human_credential(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    patch_config_paths(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    auth_store.save_credential(
        auth_store.Credential(role="human", kind="token", login="alice", token="h-token")
    )
    forge = FakeForge(identity="alice")
    monkeypatch.setattr(github_module, "GitHubForge", lambda **kw: forge)
    rc = cli.main(["bootstrap", "--preflight", "--setup"])
    assert rc == 0, capsys.readouterr().out
    out = capsys.readouterr().out
    assert "Enforcement preflight" in out
    assert "ok    admin token" in out


def test_auth_login_hidden_token_fallback(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    path = set_auth_file(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.delenv("FLOW_OAUTH_CLIENT_ID", raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "human-token")
    monkeypatch.setattr(
        github_auth, "whoami", lambda token, base_url="https://api.github.com": "alice"
    )
    monkeypatch.setattr(
        github_auth,
        "repo_permissions",
        lambda token, repo, base_url="https://api.github.com": {"admin": True},
    )
    rc = cli.main(["auth", "login"])
    assert rc == 0, capsys.readouterr().err
    data = json.loads(path.read_text())
    assert data["human"]["token"] == "human-token"
    assert data["human"]["login"] == "alice"


def test_auth_setup_noninteractive_uses_env_tokens(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    path = set_auth_file(monkeypatch, tmp_path)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("HUMAN_TOKEN", "h-token")
    monkeypatch.setenv("AGENT_TOKEN", "a-token")
    monkeypatch.setattr(
        github_auth,
        "whoami",
        lambda token, base_url="https://api.github.com": "alice" if token == "h-token" else "bot",
    )
    monkeypatch.setattr(
        github_auth,
        "repo_permissions",
        lambda token, repo, base_url="https://api.github.com": {"admin": token == "h-token"},
    )
    rc = cli.main(
        [
            "auth",
            "setup",
            "--yes",
            "--human-token-env",
            "HUMAN_TOKEN",
            "--agent-token-env",
            "AGENT_TOKEN",
        ]
    )
    assert rc == 0, capsys.readouterr().err
    data = json.loads(path.read_text())
    assert data["human"]["login"] == "alice"
    assert data["agent"]["login"] == "bot"


def test_auth_logout_removes_selected_or_all_roles(tmp_path, monkeypatch, capsys):
    set_auth_file(monkeypatch, tmp_path)
    auth_store.save_credential(
        auth_store.Credential(role="human", kind="token", login="alice", token="h")
    )
    auth_store.save_credential(
        auth_store.Credential(role="agent", kind="token", login="bot", token="a")
    )
    assert cli.main(["auth", "logout", "--role", "agent"]) == 0
    assert auth_store.load_credential("human") is not None
    assert auth_store.load_credential("agent") is None
    assert cli.main(["auth", "logout"]) == 0
    assert auth_store.load_credential("human") is None
