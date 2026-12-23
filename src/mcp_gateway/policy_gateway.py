from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import jwt
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mcp_gateway.auth_tokens import verify_jwt_with_jwks
from mcp_gateway.ifc import EgressMode, IfcEngine
from mcp_gateway.policy_core import SERIALIZED_METHODS, PolicyCore, rpc_error
from mcp_gateway.supply_chain import SkillTrustRegistry

FORWARDED_REQ_EXACT = frozenset({"accept", "content-type", "authorization"})
FORWARDED_RESP_EXACT = frozenset({"cache-control", "x-accel-buffering"})


def _should_forward_req_header(name: str) -> bool:
    lower = name.lower()
    return lower in FORWARDED_REQ_EXACT or lower.startswith("mcp-")


def _should_forward_resp_header(name: str) -> bool:
    lower = name.lower()
    return lower in FORWARDED_RESP_EXACT or lower.startswith("mcp-")


def _decode_rpc_messages(body: bytes, content_type: str) -> tuple[bool, list[dict[str, Any]]]:
    text = body.decode("utf-8")
    if "text/event-stream" in content_type.lower():
        messages: list[dict[str, Any]] = []
        data_lines: list[str] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif not line.strip() and data_lines:
                parsed = json.loads("\n".join(data_lines))
                data_lines.clear()
                if not isinstance(parsed, dict):
                    raise ValueError("SSE JSON-RPC message must be an object")
                messages.append(parsed)
        if data_lines:
            parsed = json.loads("\n".join(data_lines))
            if not isinstance(parsed, dict):
                raise ValueError("SSE JSON-RPC message must be an object")
            messages.append(parsed)
        return True, messages
    if not text.strip():
        return False, []
    parsed = json.loads(text)
    if isinstance(parsed, list):
        if not all(isinstance(item, dict) for item in parsed):
            raise ValueError("JSON-RPC batch entries must be objects")
        return False, parsed
    if not isinstance(parsed, dict):
        raise ValueError("JSON-RPC payload must be an object")
    return False, [parsed]


def _encode_rpc_messages(is_sse: bool, messages: list[dict[str, Any]]) -> tuple[bytes, str]:
    if is_sse:
        chunks = [
            f"event: message\r\ndata: {json.dumps(msg, separators=(',', ':'))}\r\n\r\n"
            for msg in messages
        ]
        return "".join(chunks).encode("utf-8"), "text/event-stream"
    payload: Any = messages[0] if len(messages) == 1 else messages
    return json.dumps(payload, separators=(",", ":")).encode("utf-8"), "application/json"


class PolicyPlane:
    def __init__(
        self,
        *,
        targets: dict[str, str],
        jwks: dict[str, Any],
        ifc: IfcEngine | None = None,
        trust_registry: SkillTrustRegistry | None = None,
        require_jwt: bool = True,
        schema_mode: str = "project_and_validate",
        egress_mode: EgressMode = "strict_confidential",
        enable_projection: bool = True,
        enable_skill_signatures: bool = True,
        enable_catalog_pinning: bool = True,
        audit_log_path: Path | None = None,
    ) -> None:
        self.targets = dict(targets)
        self.jwks = jwks
        self.ifc = ifc or IfcEngine(egress_mode=egress_mode)
        self.trust_registry = trust_registry
        self.require_jwt = require_jwt
        self.schema_mode = schema_mode
        self.audit_log_path = audit_log_path
        self.core = PolicyCore(
            ifc=self.ifc,
            trust_registry=self.trust_registry,
            schema_mode=self.schema_mode,
            enable_projection=enable_projection,
            enable_skill_signatures=enable_skill_signatures,
            enable_catalog_pinning=enable_catalog_pinning,
            audit_fn=self._audit,
        )
        self.http_client: httpx.AsyncClient | None = None

    def _audit(self, record: dict[str, Any]) -> None:
        if self.audit_log_path is None:
            return
        with self.audit_log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    def _authenticate(
        self, request: Request, target: str
    ) -> tuple[dict[str, Any] | None, Response | None]:
        expected_aud = f"mcp://{target}"
        auth_header = request.headers.get("authorization", "")
        token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        if not self.require_jwt:
            return {
                "sub": "anonymous@local",
                "role": request.headers.get("x-support-role", "support_agent"),
                "task_id": "unauthenticated-task",
                "aud": expected_aud,
            }, None
        if not token:
            self._audit(
                {"event": "policy_auth_denied", "target": target, "reason": "missing_token"}
            )
            return None, Response(
                content=json.dumps(
                    {"error": "unauthorized", "error_description": "Missing bearer token"}
                ),
                status_code=401,
                media_type="application/json",
            )
        try:
            claims = verify_jwt_with_jwks(token, self.jwks, expected_audience=expected_aud)
        except jwt.PyJWTError as error:
            self._audit(
                {
                    "event": "policy_auth_denied",
                    "target": target,
                    "expected_aud": expected_aud,
                    "reason": type(error).__name__,
                }
            )
            return None, Response(
                content=json.dumps(
                    {
                        "error": "invalid_token",
                        "error_description": "Audience or signature check failed",
                    }
                ),
                status_code=401,
                media_type="application/json",
            )
        return claims, None

    async def _forward_and_evaluate(
        self,
        *,
        request: Request,
        upstream_url: str,
        fwd_headers: dict[str, str],
        raw_req: bytes,
        req_rpc: dict[str, Any] | None,
        claims: dict[str, Any],
        target: str,
    ) -> Response:
        assert self.http_client is not None
        if req_rpc is not None:
            method = str(req_rpc.get("method", ""))
            req_params = req_rpc.get("params") if isinstance(req_rpc.get("params"), dict) else None
            short_circuit = self.core.evaluate_request(
                method,
                req_params,
                claims,
                target,
                req_id=req_rpc.get("id"),
            )
            if short_circuit is not None:
                if "id" not in req_rpc:
                    return Response(status_code=202)
                body_bytes, media = _encode_rpc_messages(False, [short_circuit])
                return Response(content=body_bytes, status_code=200, media_type=media)

        upstream_resp = await self.http_client.request(
            request.method,
            upstream_url,
            headers=fwd_headers,
            content=raw_req,
        )
        out_headers = {
            name: upstream_resp.headers[name]
            for name in upstream_resp.headers
            if _should_forward_resp_header(name)
        }
        content_type = upstream_resp.headers.get("content-type", "application/json")

        if request.method != "POST" or req_rpc is None or "id" not in req_rpc:
            if upstream_resp.status_code >= 400:
                self._audit(
                    {
                        "event": "upstream_non_200_scrubbed",
                        "target": target,
                        "status_code": upstream_resp.status_code,
                    }
                )
                return Response(
                    content=json.dumps(
                        {
                            "error": "upstream_error",
                            "error_description": (
                                "Upstream MCP server returned a non-200 response (details redacted)"
                            ),
                        }
                    ),
                    status_code=502,
                    media_type="application/json",
                )
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=out_headers,
                media_type=content_type.split(";")[0].strip() or None,
            )

        if upstream_resp.status_code != 200:
            self._audit(
                {
                    "event": "upstream_non_200_scrubbed",
                    "target": target,
                    "method": str(req_rpc.get("method", "")),
                    "status_code": upstream_resp.status_code,
                }
            )
            return Response(
                content=json.dumps(
                    {
                        "error": "upstream_error",
                        "error_description": (
                            "Upstream MCP server returned a non-200 response (details redacted)"
                        ),
                    }
                ),
                status_code=502,
                media_type="application/json",
            )

        try:
            is_sse, messages = _decode_rpc_messages(upstream_resp.content, content_type)
            if not messages:
                raise ValueError("Empty JSON-RPC response for request with id")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            self._audit(
                {
                    "event": "malformed_upstream_payload_blocked",
                    "target": target,
                    "method": str(req_rpc.get("method", "")),
                    "reason": str(error),
                }
            )
            err_rpc = rpc_error(
                req_rpc.get("id"),
                -32005,
                "Malformed upstream MCP payload blocked fail-closed",
            )
            body_bytes, media = _encode_rpc_messages(False, [err_rpc])
            return Response(content=body_bytes, status_code=200, media_type=media)

        method = str(req_rpc.get("method", ""))
        req_params = req_rpc.get("params") if isinstance(req_rpc.get("params"), dict) else None
        processed = [
            self.core.evaluate_response(method, req_params, msg, claims, target) for msg in messages
        ]
        encoded_bytes, out_media = _encode_rpc_messages(is_sse, processed)
        return Response(
            content=encoded_bytes,
            status_code=200,
            headers=out_headers,
            media_type=out_media,
        )

    async def handle_mcp(self, request: Request) -> Response:
        target = str(request.path_params.get("target", ""))
        upstream_url = self.targets.get(target)
        if not upstream_url:
            return Response("Unknown MCP target", status_code=404)
        claims, denial_resp = self._authenticate(request, target)
        if denial_resp is not None or claims is None:
            return denial_resp or Response("Unauthorized", status_code=401)

        raw_req = await request.body()
        fwd_headers = {
            name: request.headers[name]
            for name in request.headers
            if _should_forward_req_header(name)
        }

        req_rpc: dict[str, Any] | None = None
        if request.method == "POST" and raw_req.strip():
            try:
                parsed = json.loads(raw_req.decode("utf-8"))
                if not isinstance(parsed, dict):
                    return Response("Invalid JSON-RPC request", status_code=400)
                req_rpc = parsed
            except (UnicodeDecodeError, json.JSONDecodeError):
                return Response("Invalid JSON-RPC request", status_code=400)

        method = str(req_rpc.get("method", "")) if req_rpc is not None else ""
        if method in SERIALIZED_METHODS:
            sub = str(claims.get("sub", "anonymous"))
            task_id = str(claims.get("task_id", claims.get("jti", "default")))
            async with self.ifc.session_execution_lock(sub, task_id):
                return await self._forward_and_evaluate(
                    request=request,
                    upstream_url=upstream_url,
                    fwd_headers=fwd_headers,
                    raw_req=raw_req,
                    req_rpc=req_rpc,
                    claims=claims,
                    target=target,
                )

        return await self._forward_and_evaluate(
            request=request,
            upstream_url=upstream_url,
            fwd_headers=fwd_headers,
            raw_req=raw_req,
            req_rpc=req_rpc,
            claims=claims,
            target=target,
        )


def build_app(plane: PolicyPlane) -> Starlette:
    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            plane.http_client = client
            yield
            plane.http_client = None

    return Starlette(
        lifespan=lifespan,
        routes=[
            Route("/{target}/mcp", plane.handle_mcp, methods=["GET", "POST", "DELETE"]),
        ],
    )


def main() -> None:
    port = int(os.environ.get("MCP_GATEWAY_POLICY_PORT", "8314"))
    targets_raw = os.environ.get(
        "MCP_GATEWAY_POLICY_TARGETS",
        json.dumps(
            {
                "ticket": "http://127.0.0.1:8311/mcp",
                "support": "http://127.0.0.1:8312/mcp",
                "legacy-crm": "http://127.0.0.1:8313/mcp",
            }
        ),
    )
    jwks = json.loads(os.environ["MCP_GATEWAY_JWKS_JSON"])
    registry_path = os.environ.get("MCP_GATEWAY_TRUST_REGISTRY")
    registry = (
        SkillTrustRegistry.from_registry_dict(
            json.loads(Path(registry_path).read_text(encoding="utf-8"))
        )
        if registry_path
        else None
    )
    audit_path_str = os.environ.get("MCP_GATEWAY_POLICY_LOG")
    egress_env = os.environ.get("MCP_GATEWAY_EGRESS_MODE", "strict_confidential")
    egress_mode: EgressMode = "trifecta" if egress_env == "trifecta" else "strict_confidential"
    ifc = IfcEngine(
        egress_mode=egress_mode,
        enable_egress_blocking=os.environ.get("MCP_GATEWAY_DISABLE_IFC") != "1",
    )
    plane = PolicyPlane(
        targets=json.loads(targets_raw),
        jwks=jwks,
        ifc=ifc,
        trust_registry=registry,
        require_jwt=os.environ.get("MCP_GATEWAY_REQUIRE_UPSTREAM_JWT", "1") == "1",
        schema_mode=os.environ.get("MCP_GATEWAY_SCHEMA_MODE", "project_and_validate"),
        egress_mode=egress_mode,
        enable_projection=os.environ.get("MCP_GATEWAY_DISABLE_PROJECTION") != "1",
        enable_skill_signatures=os.environ.get("MCP_GATEWAY_DISABLE_SKILL_SIGNATURES") != "1",
        enable_catalog_pinning=os.environ.get("MCP_GATEWAY_DISABLE_CATALOG_PINNING") != "1",
        audit_log_path=Path(audit_path_str) if audit_path_str else None,
    )
    uvicorn.run(build_app(plane), host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
