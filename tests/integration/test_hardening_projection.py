import json
import os
import subprocess

import pytest

from mcp_gateway.settings import PROJECT_ROOT

pytestmark = pytest.mark.gateway


@pytest.mark.parametrize("mode", ["fastmcp", "gateway"])
def test_projection_modes_remove_private_fields_from_both_representations(mode: str) -> None:
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment["MCP_GATEWAY_LIVE"] = "0"
    completed = subprocess.run(
        ["uv", "run", "--no-sync", "mcp-gateway", "harden", "projection", "--mode", mode],
        cwd=PROJECT_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout.strip().splitlines()[-1])
    assert output["passed"] is True
