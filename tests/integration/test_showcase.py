from __future__ import annotations

import json
import os
import subprocess

import pytest

from mcp_gateway.settings import PROJECT_ROOT

pytestmark = pytest.mark.gateway


@pytest.mark.parametrize(
    "subcommand",
    [
        "auth-obo",
        "ifc",
        "supply-chain",
        "attack-m3",
        "extmcp-parity",
        "ablation",
        "tenant-semantics",
        "external-mcp",
        "boundary",
    ],
)
def test_showcase_pillars_end_to_end(subcommand: str) -> None:
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment["MCP_GATEWAY_LIVE"] = "0"
    completed = subprocess.run(
        ["uv", "run", "--no-sync", "mcp-gateway", "showcase", subcommand],
        cwd=PROJECT_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=240,
        check=False,
    )
    assert completed.returncode == 0, f"{completed.stdout}\n{completed.stderr}"
    output = json.loads(completed.stdout.strip().splitlines()[-1])
    assert output["passed"] is True


def test_showcase_benchmark_end_to_end() -> None:
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment["MCP_GATEWAY_LIVE"] = "0"
    completed = subprocess.run(
        [
            "uv",
            "run",
            "--no-sync",
            "mcp-gateway",
            "showcase",
            "benchmark",
            "--warmup",
            "1",
            "--iterations",
            "2",
            "--rounds",
            "1",
            "--concurrency",
            "2",
        ],
        cwd=PROJECT_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=240,
        check=False,
    )
    assert completed.returncode == 0, f"{completed.stdout}\n{completed.stderr}"
    output = json.loads(completed.stdout.strip().splitlines()[-1])
    assert output["passed"] is True
    assert set(output["metrics"]) == {"M0", "M1-nested-cel", "M3-ExtMCP", "M3"}
