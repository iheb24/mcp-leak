from __future__ import annotations

import asyncio
import json
import os
import signal
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import grpc
from google.protobuf.json_format import MessageToDict

from mcp_gateway.ext_mcp_pb import (
    SERVICE_NAME,
    AuthorizationError,
    McpRequest,
    McpRequestResult,
    McpResponse,
    McpResponseResult,
    Pass,
)
from mcp_gateway.ifc import EgressMode, IfcEngine
from mcp_gateway.policy_core import SERIALIZED_METHODS, PolicyCore, parse_skill_uri
from mcp_gateway.supply_chain import SkillTrustRegistry

_DEFAULT_REQ_ERROR_CODE = -32001


def _build_authorization_error(code: int, message: str, *, status_code: int = 200) -> Any:
    payload = json.dumps({"code": code, "message": message}, separators=(",", ":")).encode("utf-8")
    return AuthorizationError(status_code=status_code, message=message, mcp_error=payload)


def _rpc_outcome_to_auth_error(rpc_obj: dict[str, Any]) -> Any:
    if "error" in rpc_obj and isinstance(rpc_obj["error"], dict):
        err_obj = rpc_obj["error"]
        raw_code = err_obj.get("code")
        code = (
            raw_code
            if isinstance(raw_code, int) and not isinstance(raw_code, bool)
            else _DEFAULT_REQ_ERROR_CODE
        )
        msg = str(err_obj.get("message", "Blocked by ExtMcp policy plane"))
        return _build_authorization_error(code, msg)

    result_obj = rpc_obj.get("result")
    if isinstance(result_obj, dict) and result_obj.get("isError"):
        content = result_obj.get("content")
        msg = "Blocked by ExtMcp policy plane"
        if isinstance(content, list) and content and isinstance(content[0], dict):
            msg = str(content[0].get("text", msg))
        return _build_authorization_error(_DEFAULT_REQ_ERROR_CODE, msg)

    return _build_authorization_error(_DEFAULT_REQ_ERROR_CODE, "Blocked by ExtMcp policy plane")


def _parse_json_object(raw_bytes: bytes | None) -> dict[str, Any] | None:
    if not raw_bytes:
        return None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _claims_from_struct(struct_msg: Any) -> dict[str, Any]:
    if struct_msg is None:
        return {}
    try:
        return dict(MessageToDict(struct_msg))
    except Exception:
        return {}


def _extract_required_identity(claims: dict[str, Any]) -> tuple[str, str, str] | None:
    sub = claims.get("sub")
    task_id = claims.get("task_id")
    role = claims.get("role")
    if not (
        isinstance(sub, str)
        and sub.strip()
        and sub.strip() != "anonymous"
        and isinstance(task_id, str)
        and task_id.strip()
        and isinstance(role, str)
        and role.strip()
        and role.strip() != "anonymous"
    ):
        return None
    return sub.strip(), task_id.strip(), role.strip()


def _resolve_target(service_names: Sequence[str]) -> str:
    if not service_names:
        return ""
    if len(service_names) == 1:
        return str(service_names[0])
    return "+".join(sorted(str(name) for name in service_names))


def _extract_correlated_tool_name(claims: dict[str, Any]) -> str | None:
    tool_name = claims.get("tool_name")
    if isinstance(tool_name, str) and tool_name.strip():
        return tool_name.strip()
    req_params_json = claims.get("req_params_json")
    if isinstance(req_params_json, str) and req_params_json.strip():
        try:
            decoded = json.loads(req_params_json)
            if isinstance(decoded, dict):
                name = decoded.get("name")
                if isinstance(name, str) and name.strip():
                    return name.strip()
        except json.JSONDecodeError:
            return None
    return None


def _extract_correlated_task_id(
    method: str,
    claims: dict[str, Any],
    result_obj: dict[str, Any],
) -> str | None:
    meta_task = claims.get("mcp_task_id")
    if isinstance(meta_task, str) and meta_task.strip():
        return meta_task.strip()
    if method == "tasks/get":
        tid = result_obj.get("taskId")
        if isinstance(tid, str) and tid.strip():
            return tid.strip()
    elif method == "tasks/result":
        res_meta = result_obj.get("_meta")
        if isinstance(res_meta, dict):
            related = res_meta.get("io.modelcontextprotocol/related-task")
            if isinstance(related, dict):
                tid = related.get("taskId")
                if isinstance(tid, str) and tid.strip():
                    return tid.strip()
    return None


class ExtMcpProcessor:
    """Native gRPC ExtMcp processor sharing PolicyCore with policy_gateway.py.

    Uses eager worst-case taint commitment for CONFIDENTIAL/unknown/auditor reads,
    in-flight reservations with an egress barrier for schema-projected reads, and
    mandatory metadata correlation (zero FIFO fallback).
    """

    def __init__(
        self,
        *,
        ifc: IfcEngine | None = None,
        trust_registry: SkillTrustRegistry | None = None,
        schema_mode: str = "project_and_validate",
        egress_mode: EgressMode = "strict_confidential",
        enable_projection: bool = True,
        enable_skill_signatures: bool = True,
        enable_catalog_pinning: bool = True,
        audit_log_path: Path | None = None,
    ) -> None:
        self.ifc = ifc or IfcEngine(egress_mode=egress_mode)
        self.trust_registry = trust_registry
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

    def _audit(self, record: dict[str, Any]) -> None:
        if self.audit_log_path is None:
            return
        with self.audit_log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    async def CheckRequest(self, request: Any, _context: grpc.aio.ServicerContext[Any, Any]) -> Any:
        target = _resolve_target(request.service_names)
        method = str(request.method)
        claims = _claims_from_struct(
            request.metadata_context if request.HasField("metadata_context") else None
        )
        identity = _extract_required_identity(claims)
        if identity is None:
            self._audit(
                {
                    "event": "extmcp_missing_identity_blocked",
                    "target": target,
                    "method": method,
                }
            )
            return McpRequestResult(
                error=_build_authorization_error(
                    -32001,
                    "Missing required identity metadata (sub, task_id, role) in ExtMcp context",
                )
            )
        sub, task_id, role = identity

        raw_params = bytes(request.mcp_request) if request.HasField("mcp_request") else None
        params = _parse_json_object(raw_params) if raw_params is not None else {}
        if raw_params is not None and params is None:
            self._audit(
                {
                    "event": "extmcp_malformed_request_blocked",
                    "target": target,
                    "method": method,
                    "sub": sub,
                }
            )
            return McpRequestResult(
                error=_build_authorization_error(
                    -32005, "Malformed MCP request params blocked fail-closed"
                )
            )

        if method == "tools/call":
            raw_name = (params or {}).get("name")
            tool_name = (
                raw_name.strip()
                if isinstance(raw_name, str) and raw_name.strip()
                else (_extract_correlated_tool_name(claims) or "")
            )
            if not tool_name:
                self._audit(
                    {
                        "event": "extmcp_missing_tool_name_blocked",
                        "target": target,
                        "method": method,
                        "sub": sub,
                    }
                )
                return McpRequestResult(
                    error=_build_authorization_error(
                        -32602, "Missing tool name in ExtMcp tools/call request"
                    )
                )
            await self.ifc.await_egress_barrier(sub, task_id, tool_name)
            cond = self.ifc.session_condition(sub, task_id)
            async with cond:
                eval_params = dict(params or {})
                eval_params["name"] = tool_name
                short_circuit = self.core.evaluate_request(
                    method,
                    eval_params,
                    claims,
                    target,
                    req_id=1,
                )
                if short_circuit is not None:
                    self._audit(
                        {
                            "event": "extmcp_request_denied",
                            "target": target,
                            "method": method,
                            "sub": sub,
                            "task_id": task_id,
                        }
                    )
                    return McpRequestResult(error=_rpc_outcome_to_auth_error(short_circuit))
                self.ifc.begin_request_reservation(sub, task_id, tool_name, role=role)
            return McpRequestResult(**{"pass": Pass()})

        if (
            method in {"skills/get", "resources/read"}
            and self.trust_registry is not None
            and self.core.enable_skill_signatures
        ):
            uri = str((params or {}).get("uri", ""))
            parsed = parse_skill_uri(uri)
            if parsed is not None:
                skill_name, _ = parsed
                ok, reason, bundle = self.trust_registry.verify_bundle_signature(skill_name)
                if not ok or bundle is None:
                    self._audit(
                        {
                            "event": "extmcp_skill_request_blocked",
                            "skill": skill_name,
                            "reason": reason,
                        }
                    )
                    return McpRequestResult(error=_build_authorization_error(-32002, reason))
                self.ifc.apply_skill_ceiling(sub, task_id, skill_name, bundle.allowed_tools)

        short_circuit = self.core.evaluate_request(
            method,
            params,
            claims,
            target,
            req_id=1,
        )
        if short_circuit is not None:
            self._audit(
                {
                    "event": "extmcp_request_denied",
                    "target": target,
                    "method": method,
                    "sub": sub,
                    "task_id": task_id,
                }
            )
            return McpRequestResult(error=_rpc_outcome_to_auth_error(short_circuit))
        return McpRequestResult(**{"pass": Pass()})

    def _correlate_response_params(
        self,
        method: str,
        claims: dict[str, Any],
        result_obj: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        if method == "tools/call":
            tool_name = _extract_correlated_tool_name(claims)
            if not tool_name:
                return None, "Missing correlated tool_name in ExtMcp response metadata"
            return {"name": tool_name}, None
        if method in {"tasks/get", "tasks/result"}:
            mcp_task_id = _extract_correlated_task_id(method, claims, result_obj)
            if not mcp_task_id:
                return None, f"Missing correlated taskId in ExtMcp {method} response metadata"
            return {"taskId": mcp_task_id}, None
        return {}, None

    async def CheckResponse(
        self, request: Any, _context: grpc.aio.ServicerContext[Any, Any]
    ) -> Any:
        target = _resolve_target(request.service_names)
        method = str(request.method)
        claims = _claims_from_struct(
            request.metadata_context if request.HasField("metadata_context") else None
        )
        identity = _extract_required_identity(claims)
        if identity is None:
            self._audit(
                {
                    "event": "extmcp_missing_identity_blocked",
                    "target": target,
                    "method": method,
                }
            )
            return McpResponseResult(
                error=_build_authorization_error(
                    -32001,
                    "Missing required identity metadata (sub, task_id, role) in ExtMcp context",
                )
            )
        sub, task_id, _ = identity

        raw_result = bytes(request.mcp_response)
        result_obj = _parse_json_object(raw_result)
        if result_obj is None:
            self._audit(
                {
                    "event": "extmcp_malformed_response_blocked",
                    "target": target,
                    "method": method,
                    "sub": sub,
                }
            )
            return McpResponseResult(
                error=_build_authorization_error(
                    -32005, "Malformed upstream MCP response blocked fail-closed"
                )
            )

        req_params, corr_err = self._correlate_response_params(method, claims, result_obj)
        if corr_err is not None or req_params is None:
            self._audit(
                {
                    "event": "extmcp_missing_correlation_blocked",
                    "target": target,
                    "method": method,
                    "sub": sub,
                    "reason": corr_err,
                }
            )
            return McpResponseResult(
                error=_build_authorization_error(-32005, corr_err or "Missing response correlation")
            )

        resp_rpc = {"jsonrpc": "2.0", "id": 1, "result": result_obj}
        if method in SERIALIZED_METHODS:
            cond = self.ifc.session_condition(sub, task_id)
            async with cond:
                out_rpc = self.core.evaluate_response(
                    method,
                    req_params,
                    resp_rpc,
                    claims,
                    target,
                )
                if method == "tools/call":
                    self.ifc.complete_response_reservation(
                        sub, task_id, str(req_params.get("name", ""))
                    )
                cond.notify_all()
        else:
            out_rpc = self.core.evaluate_response(
                method,
                req_params,
                resp_rpc,
                claims,
                target,
            )

        if "error" in out_rpc:
            self._audit(
                {
                    "event": "extmcp_response_denied",
                    "target": target,
                    "method": method,
                    "sub": sub,
                    "task_id": task_id,
                }
            )
            return McpResponseResult(error=_rpc_outcome_to_auth_error(out_rpc))

        out_result = out_rpc.get("result")
        if out_result == result_obj:
            return McpResponseResult(**{"pass": Pass()})

        mutated_bytes = json.dumps(out_result, separators=(",", ":")).encode("utf-8")
        return McpResponseResult(mutated=mutated_bytes)


def build_grpc_server(
    processor: ExtMcpProcessor, *, host: str = "127.0.0.1", port: int = 8315
) -> tuple[grpc.aio.Server, int]:
    server = grpc.aio.server()
    rpc_method_handlers = {
        "CheckRequest": grpc.unary_unary_rpc_method_handler(
            processor.CheckRequest,
            request_deserializer=McpRequest.FromString,
            response_serializer=McpRequestResult.SerializeToString,
        ),
        "CheckResponse": grpc.unary_unary_rpc_method_handler(
            processor.CheckResponse,
            request_deserializer=McpResponse.FromString,
            response_serializer=McpResponseResult.SerializeToString,
        ),
    }
    generic_handler = grpc.method_handlers_generic_handler(SERVICE_NAME, rpc_method_handlers)
    server.add_generic_rpc_handlers((generic_handler,))
    bound_port = server.add_insecure_port(f"{host}:{port}")
    return server, bound_port


async def _serve(processor: ExtMcpProcessor, port: int) -> None:
    server, bound_port = build_grpc_server(processor, port=port)
    await server.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    if os.environ.get("MCP_GATEWAY_EXTMCP_LOG_READY") == "1":
        print(json.dumps({"event": "extmcp_ready", "port": bound_port}), flush=True)

    await stop_event.wait()
    await server.stop(grace=2.0)


def main() -> None:
    port = int(os.environ.get("MCP_GATEWAY_EXTMCP_PORT", "8315"))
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
    processor = ExtMcpProcessor(
        ifc=ifc,
        trust_registry=registry,
        schema_mode=os.environ.get("MCP_GATEWAY_SCHEMA_MODE", "project_and_validate"),
        egress_mode=egress_mode,
        enable_projection=os.environ.get("MCP_GATEWAY_DISABLE_PROJECTION") != "1",
        enable_skill_signatures=os.environ.get("MCP_GATEWAY_DISABLE_SKILL_SIGNATURES") != "1",
        enable_catalog_pinning=os.environ.get("MCP_GATEWAY_DISABLE_CATALOG_PINNING") != "1",
        audit_log_path=Path(audit_path_str) if audit_path_str else None,
    )
    asyncio.run(_serve(processor, port))


if __name__ == "__main__":
    main()
