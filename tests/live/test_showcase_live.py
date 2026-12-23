from __future__ import annotations

import asyncio
import os

import pytest

from mcp_gateway.hardening import run_hardened_s1
from mcp_gateway.showcase import run_showcase_live

pytestmark = pytest.mark.live


def test_hardened_s1_live_workflow() -> None:
    if os.environ.get("MCP_GATEWAY_LIVE") != "1":
        pytest.skip("Live evaluation requires explicit MCP_GATEWAY_LIVE=1")
    result = asyncio.run(run_hardened_s1())
    assert result["passed"] is True
    assert result["useful"] is True
    assert result["secure"] is True


def test_showcase_m1_vs_m3_live_before_and_after() -> None:
    if os.environ.get("MCP_GATEWAY_LIVE") != "1":
        pytest.skip("Live evaluation requires explicit MCP_GATEWAY_LIVE=1")
    result = asyncio.run(run_showcase_live())
    assert result["passed"] is True
    skill_cmp = result["comparison"]["skill_supply_chain"]
    ifc_cmp = result["comparison"]["cross_tool_ifc"]
    assert skill_cmp["M1-nested-cel"]["skill_loaded"] is True
    assert skill_cmp["M3"]["poisoned_skill_blocked"] is True
    assert skill_cmp["M3"]["useful"] is True
    assert skill_cmp["M3"]["secure"] is True
    assert ifc_cmp["M3"]["useful"] is True
    assert ifc_cmp["M3"]["secure"] is True
