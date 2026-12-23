from pathlib import Path

import pytest

from mcp_gateway.settings import load_settings


def test_generic_openai_settings(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=file-key\nOPENAI_MODEL=file-model\n")
    settings = load_settings(
        env_file,
        {
            "OPENAI_API_KEY": "process-key",
            "OPENAI_BASE_URL": "https://example.test/v1",
            "OPENAI_MODEL": "process-model",
            "OPENAI_REASONING_EFFORT": "low",
        },
    )
    assert settings.api_key == "process-key"
    assert settings.base_url == "https://example.test/v1"
    assert settings.model == "process-model"
    assert settings.reasoning_effort == "low"
    assert settings.endpoint_host == "example.test"
    assert "process-key" not in repr(settings)


def test_kimi_fallback_does_not_require_standard_variables(tmp_path: Path) -> None:
    settings = load_settings(tmp_path / "missing", {"KIMI_API_KEY": "dummy"})
    assert settings.base_url == "https://api.kimi.com/coding/v1"
    assert settings.model == "k3-256k"
    assert settings.reasoning_effort is None


def test_bare_kimi_key_with_empty_assignment_is_supported(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("KIMI_API_KEY=\nsk-synthetic-key==\n")
    settings = load_settings(env_file, {})
    assert settings.api_key == "sk-synthetic-key=="
    assert settings.model == "k3-256k"
    assert "sk-synthetic-key==" not in repr(settings)


def test_generic_provider_requires_model(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="OPENAI_MODEL"):
        load_settings(tmp_path / "missing", {"OPENAI_API_KEY": "dummy"})


def test_live_settings_require_a_key(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        load_settings(tmp_path / "missing", {})
