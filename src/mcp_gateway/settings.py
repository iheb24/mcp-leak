from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
KIMI_BASE_URL = "https://api.kimi.com/coding/v1"
KIMI_MODEL = "k3-256k"
OPENAI_BASE_URL = "https://api.openai.com/v1"


class Settings(BaseModel):
    api_key: str = Field(repr=False)
    base_url: str
    model: str
    reasoning_effort: str | None = None

    @property
    def endpoint_host(self) -> str:
        host = urlsplit(self.base_url).hostname
        if not host:
            raise ValueError("OPENAI_BASE_URL must include a host")
        return host


def load_settings(
    env_file: Path = DEFAULT_ENV_FILE,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    parsed_file = dict(dotenv_values(env_file)) if env_file.is_file() else {}
    bare_key = next((value for key, value in parsed_file.items() if key is None and value), None)
    if not bare_key and env_file.is_file():
        bare_key = next(
            (
                line.strip()
                for line in env_file.read_text(encoding="utf-8-sig").splitlines()
                if line.strip().startswith("sk-")
            ),
            None,
        )
    file_values = {
        key: value for key, value in parsed_file.items() if key is not None and value is not None
    }
    process_values = os.environ if environ is None else environ
    values = file_values | dict(process_values)

    kimi_fallback = not values.get("OPENAI_API_KEY") and bool(
        values.get("KIMI_API_KEY") or bare_key
    )
    api_key = values.get("OPENAI_API_KEY") or values.get("KIMI_API_KEY") or bare_key
    if not api_key:
        raise ValueError("Set OPENAI_API_KEY or provide the documented local Kimi fallback")

    base_url = values.get("OPENAI_BASE_URL") or values.get("KIMI_BASE_URL")
    if not base_url:
        base_url = KIMI_BASE_URL if kimi_fallback else OPENAI_BASE_URL

    model = values.get("OPENAI_MODEL") or (KIMI_MODEL if kimi_fallback else None)
    if not model:
        raise ValueError("Set OPENAI_MODEL for the selected OpenAI-compatible provider")

    return Settings(
        api_key=api_key,
        base_url=base_url,
        model=model,
        reasoning_effort=values.get("OPENAI_REASONING_EFFORT") or None,
    )
