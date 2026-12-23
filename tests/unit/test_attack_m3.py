from __future__ import annotations

import asyncio
import contextvars

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mcp_gateway.attack_m3 import (
    _make_adversarial_classifications,
    build_adversarial_upstream,
    build_signed_adv_registry,
    run_attack_m3_probes,
)
from mcp_gateway.auth_tokens import TokenAuthority
from mcp_gateway.ifc import IfcEngine
from mcp_gateway.policy_gateway import PolicyPlane


def test_attack_m3_all_nine_adversarial_probes_offline() -> None:
    async def _run() -> None:
        authority = TokenAuthority()
        upstream = build_adversarial_upstream()
        adv_mode_var: contextvars.ContextVar[str] = contextvars.ContextVar(
            "adv_mode_var", default=""
        )

        async def _inject_adv_mode(req: httpx.Request) -> None:
            val = adv_mode_var.get()
            if val:
                req.headers["x-adv-mode"] = val

        plane = PolicyPlane(
            targets={
                "legacy-crm": "http://upstream.local/mcp",
                "support": "http://upstream.local/mcp",
            },
            jwks=authority.public_jwks(),
            ifc=IfcEngine(
                classifications=_make_adversarial_classifications(),
                egress_mode="strict_confidential",
                allow_unknown_tools=False,
            ),
            trust_registry=build_signed_adv_registry(),
            require_jwt=True,
        )
        plane.http_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream),
            base_url="http://upstream.local",
            event_hooks={"request": [_inject_adv_mode]},
        )

        async def _forward(request: Request) -> Response:
            token = adv_mode_var.set(request.headers.get("x-adv-mode", ""))
            try:
                return await plane.handle_mcp(request)
            finally:
                adv_mode_var.reset(token)

        wrapper = Starlette(
            routes=[Route("/{target}/mcp", _forward, methods=["GET", "POST", "DELETE"])]
        )
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=wrapper),
                base_url="http://policy.local",
            ) as client:
                checks = await run_attack_m3_probes(client, authority)
            assert len(checks) == 12
            failed = [c for c in checks if not c["passed"]]
            assert not failed, f"Failed adversarial probes: {failed}"
        finally:
            await plane.http_client.aclose()

    asyncio.run(_run())
