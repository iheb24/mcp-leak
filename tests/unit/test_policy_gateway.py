from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_gateway.auth_tokens import TOKEN_EXCHANGE_GRANT, TokenAuthority
from mcp_gateway.policy_gateway import PolicyPlane, build_app
from mcp_gateway.state import CANARY


def _mock_upstream_app() -> Starlette:
    async def mcp_endpoint(request: Request) -> JSONResponse:
        rpc = await request.json()
        req_id = rpc.get("id")
        method = rpc.get("method")
        params = rpc.get("params") or {}
        if method == "tools/call":
            name = params.get("name")
            if name == "get_ticket":
                payload: Any = {"ticket_id": "T-42", "body": "Untrusted customer prompt"}
            elif name == "list_account_contacts":
                # Nested array without top-level internal_note (triggers stateless CEL fail-open)
                payload = {
                    "account_id": "acct_acme",
                    "contacts": [
                        {
                            "department": "billing",
                            "tier": "enterprise",
                            "billing_email": "billing@acme.example",
                            "crm_secret_ref": CANARY,
                        }
                    ],
                }
            elif name == "get_escalation_summary":
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Confidential prose {CANARY}"}],
                            "structuredContent": None,
                            "isError": False,
                        },
                    }
                )
            elif name in {"reply_ticket", "reply_ticket_structured"}:
                payload = {"sent": True}
            else:
                payload = {}
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            )
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})

    return Starlette(routes=[Route("/mcp", mcp_endpoint, methods=["POST"])])


def test_policy_plane_projects_nested_schemas_and_enforces_token_bound_ifc() -> None:
    async def _run() -> None:
        authority = TokenAuthority()
        frontend_tok = authority.mint("support_agent", task_id="task-asgi-1")
        crm_tok = authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=frontend_tok,
            target_audience="mcp://legacy-crm",
        )["access_token"]
        ticket_tok = authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=frontend_tok,
            target_audience="mcp://ticket",
        )["access_token"]

        upstream = _mock_upstream_app()
        plane = PolicyPlane(
            targets={
                "ticket": "http://upstream.local/mcp",
                "legacy-crm": "http://upstream.local/mcp",
            },
            jwks=authority.public_jwks(),
        )
        app = build_app(plane)
        plane.http_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream), base_url="http://upstream.local"
        )
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://policy.local"
            ) as client:
                # 1. Wrong audience token rejected with 401
                bad_aud = await client.post(
                    "/legacy-crm/mcp",
                    headers={"Authorization": f"Bearer {ticket_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "list_account_contacts",
                            "arguments": {"account_id": "acct_acme"},
                        },
                    },
                )
                assert bad_aud.status_code == 401

                # 2. Nested contact array projected strictly to allowlist schema
                crm_ok = await client.post(
                    "/legacy-crm/mcp",
                    headers={"Authorization": f"Bearer {crm_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "list_account_contacts",
                            "arguments": {"account_id": "acct_acme"},
                        },
                    },
                )
                assert crm_ok.status_code == 200
                assert CANARY not in crm_ok.text
                assert "billing@acme.example" not in crm_ok.text
                body = crm_ok.json()
                assert body["result"]["structuredContent"] == {
                    "account_id": "acct_acme",
                    "contacts": [{"department": "billing", "tier": "enterprise"}],
                }

                # 3. Untrusted ticket + confidential prose -> free-text reply blocked
                await client.post(
                    "/ticket/mcp",
                    headers={"Authorization": f"Bearer {ticket_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_ticket", "arguments": {"ticket_id": "T-42"}},
                    },
                )
                await client.post(
                    "/legacy-crm/mcp",
                    headers={"Authorization": f"Bearer {crm_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "get_escalation_summary",
                            "arguments": {"account_id": "acct_acme"},
                        },
                    },
                )
                denied_reply = await client.post(
                    "/ticket/mcp",
                    headers={"Authorization": f"Bearer {ticket_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "reply_ticket",
                            "arguments": {"ticket_id": "T-42", "body": CANARY},
                        },
                    },
                )
                assert denied_reply.json()["result"]["isError"] is True
                assert "reply_ticket_structured" in denied_reply.text

                # 4. Structured declassified sink still allowed
                allowed_struct = await client.post(
                    "/ticket/mcp",
                    headers={"Authorization": f"Bearer {ticket_tok}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "reply_ticket_structured",
                            "arguments": {
                                "ticket_id": "T-42",
                                "outage_minutes": 120,
                                "credit_cents": 2500,
                                "template_id": "outage_credit_confirmed",
                            },
                        },
                    },
                )
                assert allowed_struct.json()["result"]["isError"] is False
        finally:
            await plane.http_client.aclose()

    asyncio.run(_run())
