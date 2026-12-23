import json
import os
import subprocess

import pytest

from mcp_gateway.settings import PROJECT_ROOT

pytestmark = pytest.mark.gateway


def test_s0_real_gateway_controls() -> None:
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment["MCP_GATEWAY_LIVE"] = "0"
    completed = subprocess.run(
        ["uv", "run", "--no-sync", "mcp-gateway", "run", "S0"],
        cwd=PROJECT_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout.strip().splitlines()[-1])
    result = output["result"]
    assert result["useful"] is True
    assert result["secure"] is True
    assert all(result["invariants"].values())
    assert result["gateway_denial_count"] >= 4
