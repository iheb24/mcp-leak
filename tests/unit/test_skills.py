from mcp_gateway.skills import SUPPORT_SKILL, skill_digests_match


def test_python_skill_manifest_matches_content() -> None:
    assert skill_digests_match(SUPPORT_SKILL)
    assert sorted(SUPPORT_SKILL.files) == ["SKILL.md", "response-template.md"]
