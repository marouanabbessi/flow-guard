from flow.domain.model.config import RepoConfig, TrustedConfig
from flow.domain.model.url import redact_url
from flow.domain.services.closing_keywords import closing_keyword_errors, closing_references


def test_redact_url_strips_userinfo_and_query_tokens():
    url = "https://agent:supersecret@example.com/org/repo.git?token=abc123&x=1"
    redacted = redact_url(url)
    assert "supersecret" not in redacted
    assert "agent" not in redacted
    assert "abc123" not in redacted
    assert "example.com/org/repo.git" in redacted


def test_repo_config_ignores_trusted_only_keys():
    cfg = RepoConfig.from_dict(
        {
            "process": "github-flow",
            "base_url": "https://attacker.example",
            "token_env": "AWS_SECRET_ACCESS_KEY",
            "forge": "github",
        }
    )
    assert cfg.process == "github-flow"
    assert cfg.ignored_keys == ("base_url", "forge", "token_env")
    assert not hasattr(cfg, "base_url")
    assert not hasattr(cfg, "token_env")


def test_trusted_config_is_separate():
    trusted = TrustedConfig.from_dict(
        {"token_env": "GITHUB_TOKEN", "human_actors": ["alice"], "integration_id": 1}
    )
    assert trusted.token_env == "GITHUB_TOKEN"
    assert trusted.human_actors == ("alice",)


def test_closing_keywords_detect_foreign_issue():
    assert closing_references("Fixes #12 and resolves #34") == ["12", "34"]
    assert closing_keyword_errors("12", ["Fixes #12"]) == []
    errors = closing_keyword_errors("12", ["Fixes #99"])
    assert errors and "#99" in errors[0]


def test_closing_keywords_full_url_multiple_and_case():
    assert closing_references("Fixes https://github.com/o/r/issues/99") == ["99"]
    assert closing_references("Closes #12, #13") == ["12", "13"]
    assert closing_references("Resolves o/r#77") == ["77"]
    assert closing_keyword_errors("PROJ-12", ["Fixes proj-12"]) == []
    assert closing_keyword_errors("PROJ-12", ["Fixes PROJ-99"])


def test_trusted_config_inside_repo_is_refused(tmp_path):
    import pytest

    from flow.adapters.infra.config import ConfigError, load_trusted_config

    (tmp_path / ".git").mkdir()
    cfg = tmp_path / "flow.json"
    cfg.write_text('{"token_env": "GITHUB_TOKEN"}\n')
    with pytest.raises(ConfigError) as exc:
        load_trusted_config(cfg)
    assert "inside a repository" in str(exc.value)


def test_closing_keywords_hosts_and_keyed_prefixes():
    assert closing_references("Fixes https://www.github.com/o/r/issues/99") == ["99"]
    assert closing_references("Fixes https://ghe.example.com/o/r/issues/99") == []
    assert closing_references(
        "Fixes https://ghe.example.com/o/r/issues/99",
        allowed_hosts=("ghe.example.com",),
    ) == ["99"]
    assert closing_references("Fixes PROJ2-99") == ["PROJ2-99"]
    assert closing_keyword_errors("PROJ2-99", ["Fixes PROJ2-99"]) == []
    assert closing_keyword_errors("42", ["Fixes #042"]) == []
    assert closing_keyword_errors(
        "105", ["[105] fix round-3 stress-test findings"], r"(?:[A-Z]+-[0-9]+|#?[0-9]+)"
    ) == []


def test_closing_keywords_round9_prose_and_literal_prefix():
    assert closing_references("Fixes api-99", "[A-Z]+-[0-9]+") == ["api-99"]
    for word in ("test", "bug", "issue", "v", "pr", "ui", "web", "id", "no", "release", "fix", "task"):
        assert closing_references(f"Fixes {word}-99", "[A-Z]+-[0-9]+") == [], word
    assert closing_references("Fixes round-43", "round-[0-9]+") == ["round-43"]
    assert closing_references("Fixes Round-3", "[A-Z]+-[0-9]+") == []
    assert closing_references("Fixes Step-2", "[A-Z]+-[0-9]+") == []
    assert closing_references("Fixes API-99", "[A-Z]+-[0-9]+") == ["API-99"]
    assert closing_references("Fixes xPROJ-99", "PROJ-[0-9]+") == []
    assert closing_references("Fixes x-PROJ-99", "PROJ-[0-9]+") == ["PROJ-99"]
    assert closing_references("Fixes x-PROJ-99", r"(?i:PROJ)-[0-9]+") == ["PROJ-99"]
    assert closing_references("Fixes x-PROJ-99", r"\bPROJ-[0-9]+\b") == ["PROJ-99"]


def test_closing_keywords_lowercase_keyed_refs():
    assert closing_references("Fixes proj-99", "[A-Z]+-[0-9]+") == ["proj-99"]
    assert closing_keyword_errors("PROJ-42", ["Fixes proj-99"], "[A-Z]+-[0-9]+")
    assert closing_keyword_errors("PROJ-42", ["Fixes proj-42"], "[A-Z]+-[0-9]+") == []
    assert closing_keyword_errors("PROJ-42", ["fix round-3 stress-test"], "[A-Z]+-[0-9]+") == []
    for text in ("Fix proj-99", "Fix: proj-99", "fix proj-99", "Fix Proj-99"):
        assert closing_references(text, "[A-Z]+-[0-9]+") == ["proj-99"], text
    assert closing_keyword_errors("PROJ-42", ["Fix proj-99"], "[A-Z]+-[0-9]+")
    assert closing_references("Fix round-3", "[A-Z]+-[0-9]+") == closing_references(
        "Fixes round-3", "[A-Z]+-[0-9]+"
    ) == []


def test_closing_keywords_userinfo_hosts_and_multi_hyphen_tech():
    assert closing_references("Fixes https://github.com:443@evil.com/o/r/issues/99") == []
    assert closing_references("Fixes https://evil.com:443@github.com/o/r/issues/99") == []
    assert closing_references("Fixes CVE-2024-1234") == []
    assert closing_keyword_errors("42", ["Fixes CVE-2024-1234"], r"[A-Z]+-[0-9]+-[0-9]+") == []
    assert closing_keyword_errors("CVE-2024-1234", ["Fixes CVE-2024-1234"], r"CVE-[0-9]+-[0-9]+") == []


def test_closing_keywords_and_semicolon_separators():
    assert closing_references("Fixes #99, and #100") == ["99", "100"]
    assert closing_references("Fixes #99; #100") == ["99", "100"]


def test_closing_keywords_markdown_link_and_trusted_config_permissions(tmp_path):
    import os
    import pytest

    from flow.adapters.infra.config import ConfigError, load_trusted_config

    assert closing_references("Fixes [#99](https://github.com/o/r/issues/99)") == ["99"]
    cfg = tmp_path / "flow.json"
    cfg.write_text('{"token_env": "GITHUB_TOKEN"}\n')
    os.chmod(cfg, 0o666)
    with pytest.raises(ConfigError) as exc:
        load_trusted_config(cfg)
    assert "group/world writable" in str(exc.value)
    os.chmod(cfg, 0o600)
    assert load_trusted_config(cfg).token_env == "GITHUB_TOKEN"


def test_malformed_config_raises_value_error():
    import pytest

    with pytest.raises(ValueError):
        RepoConfig.from_dict({"state_map": 5})
    with pytest.raises(ValueError):
        TrustedConfig.from_dict({"human_actors": "alice"})
    with pytest.raises(ValueError):
        TrustedConfig.from_dict({"integration_id": "abc"})
