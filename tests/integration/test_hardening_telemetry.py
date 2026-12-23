import json
import os
import subprocess

import pytest

from mcp_gateway.settings import PROJECT_ROOT

pytestmark = pytest.mark.gateway


def test_otel_attribution_and_secret_scanning(require_podman: None) -> None:
    del require_podman
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment["MCP_GATEWAY_LIVE"] = "0"
    completed = subprocess.run(
        ["uv", "run", "--no-sync", "mcp-gateway", "harden", "telemetry"],
        cwd=PROJECT_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=240,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout.strip().splitlines()[-1])
    assert output["passed"] is True
