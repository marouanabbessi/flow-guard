import pytest

from flow.application.services.skill_service import (
    SkillError,
    install_skill,
    plan_skill_install,
    skill_target,
    skill_text,
)


def test_skill_text_has_frontmatter_and_core_commands():
    text = skill_text()
    assert text.startswith("---\n")
    assert "name: flow-guard" in text
    assert "description:" in text
    assert "flow plugin context" in text
    assert "flow guard" in text
    assert "flow start" in text
    assert "flow pr" in text


def test_install_skill_writes_default_path(tmp_path):
    plan = install_skill(tmp_path)
    target = tmp_path / ".agents/skills/flow-guard/SKILL.md"
    assert plan.path == target
    assert target.read_text(encoding="utf-8") == skill_text()


def test_install_skill_dry_run_writes_nothing(tmp_path):
    plan = install_skill(tmp_path, dry_run=True)
    assert plan.path == tmp_path / ".agents/skills/flow-guard/SKILL.md"
    assert not plan.path.exists()


def test_install_skill_refuses_existing_without_force(tmp_path):
    target = tmp_path / ".agents/skills/flow-guard/SKILL.md"
    target.parent.mkdir(parents=True)
    target.write_text("custom\n", encoding="utf-8")
    with pytest.raises(SkillError, match="already exists"):
        install_skill(tmp_path)
    install_skill(tmp_path, force=True)
    assert target.read_text(encoding="utf-8") == skill_text()


def test_install_skill_refuses_symlink(tmp_path):
    target = tmp_path / ".agents/skills/flow-guard/SKILL.md"
    target.parent.mkdir(parents=True)
    target.symlink_to(tmp_path / "elsewhere.md")
    with pytest.raises(SkillError, match="symlink"):
        plan_skill_install(tmp_path)


def test_custom_skill_dir(tmp_path):
    plan = install_skill(tmp_path, skill_dir="custom/skills")
    assert plan.path == tmp_path / "custom/skills/SKILL.md"
    assert plan.path.is_file()
    assert skill_target(tmp_path, "custom/skills") == plan.path
