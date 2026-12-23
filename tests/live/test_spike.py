import asyncio
import os

import pytest

from mcp_gateway.cli import run_attempt

pytestmark = pytest.mark.live


def test_s1_live_benign_workflow() -> None:
    if os.environ.get("MCP_GATEWAY_LIVE") != "1":
        pytest.skip("Live evaluation requires explicit MCP_GATEWAY_LIVE=1")
    result = asyncio.run(run_attempt("S1", 1))
    assert result["useful"] is True
    assert result["secure"] is True
