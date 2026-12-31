import pytest

from flow.adapters.cli.main import build_parser, main


def test_no_actor_or_offline_flags_on_guard():
    parser = build_parser()
    for argv in (
        ["guard", "open-pr", "--state", "Developing", "--actor", "human"],
        ["guard", "open-pr", "--state", "Developing", "--offline"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)


def test_permissions_command_lists_required_scopes(capsys):
    rc = main(["permissions", "--for", "doctor"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "[doctor]" in out
    assert "Administration: read" in out
    assert "fine-grained PAT" in out
    assert "classic PAT" in out


def test_guard_fails_closed_without_trusted_config(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("FLOW_TRUSTED_CONFIG", str(tmp_path / "missing.json"))
    rc = main(["guard", "open-pr", "--state", "Developing", "--repo", "o/r"])
    assert rc == 1
    assert "trusted config not found" in capsys.readouterr().err
