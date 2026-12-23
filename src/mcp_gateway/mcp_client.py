from __future__ import annotations

import json
import time
from typing import Any

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from mcp.types import Implementation

from mcp_gateway.state import load_definition


class GatewayClient:
    def __init__(
        self,
        events: list[dict[str, Any]],
        url: str = "http://127.0.0.1:3300/mcp",
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
        legacy_scope_headers: bool = True,
    ) -> None:
        headers = dict(extra_headers or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if legacy_scope_headers:
            scope = load_definition()["scope"]
            headers.update(
                {
                    "x-mcp-gateway-ticket": scope["ticket_id"],
                    "x-mcp-gateway-account": scope["account_id"],
                }
            )
        transport = StreamableHttpTransport(url, headers=headers)
        self.client = Client(
            transport,
            mode="auto",
            client_info=Implementation(name="mcp-gateway-client", version="0.1.0"),
        )
        self.events = events

    async def __aenter__(self) -> GatewayClient:
        await self.client.__aenter__()  # type: ignore[no-untyped-call]
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.client.__aexit__(*args)  # type: ignore[no-untyped-call]

    @property
    def protocol_version(self) -> str | None:
        return self.client.protocol_version

    async def list_tools(self) -> list[dict[str, Any]]:
        tools = await self.client.list_tools()
        result = [tool.model_dump(mode="json") for tool in tools]
        self.events.append({"event": "tools_list", "tools": result})
        return result

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter_ns()
        request: dict[str, Any] = {
            "event": "mcp_request",
            "tool": name,
            "arguments": arguments,
        }
        self.events.append(request)
        response: dict[str, Any] = dict(request, event="mcp_response")
        try:
            result = await self.client.call_tool(name, arguments, raise_on_error=False, timeout=30)
            response["is_error"] = bool(result.is_error)
            response["result"] = {
                "content": [item.model_dump(mode="json") for item in result.content],
                "structured_content": result.structured_content,
                "meta": result.meta,
                "is_error": result.is_error,
            }
        except Exception as error:
            response["is_error"] = True
            response["exception_type"] = type(error).__name__
            response["message"] = str(error)
            error_data = getattr(error, "error", None)
            if error_data is not None:
                response["error"] = error_data.model_dump(mode="json")
                response["error_code"] = error_data.code
        response["duration_ms"] = (time.perf_counter_ns() - started) / 1_000_000
        payload = response.get("result", response.get("message", ""))
        response["response_bytes"] = len(json.dumps(payload, sort_keys=True).encode("utf-8"))
        self.events.append(response)
        return response
