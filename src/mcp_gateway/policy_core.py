from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import jsonschema

from mcp_gateway.ifc import Confidentiality, IfcEngine
from mcp_gateway.supply_chain import SkillTrustRegistry

ALLOWED_MCP_METHODS = frozenset(
    {
        "server/discover",
        "initialize",
        "notifications/initialized",
        "notifications/cancelled",
        "ping",
        "tools/list",
        "tools/call",
        "skills/list",
        "skills/get",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "prompts/list",
        "prompts/get",
        "tasks/get",
        "tasks/result",
        "tasks/list",
        "tasks/cancel",
    }
)

SAFE_TASK_FIELDS = frozenset(
    {
        "taskId",
        "status",
        "createdAt",
        "lastUpdatedAt",
        "ttl",
        "pollInterval",
    }
)

SERIALIZED_METHODS = frozenset({"tools/call", "tasks/get", "tasks/result"})


def project_to_schema(value: Any, schema: dict[str, Any]) -> Any:
    schema_type = schema.get("type")
    if schema_type == "object" and isinstance(value, dict):
        allowed_props: dict[str, Any] = schema.get("properties", {})
        projected: dict[str, Any] = {}
        for key, prop_schema in allowed_props.items():
            if key in value:
                projected[key] = project_to_schema(value[key], prop_schema)
        return projected
    if schema_type == "array" and isinstance(value, list):
        item_schema: dict[str, Any] = schema.get("items", {})
        return [project_to_schema(item, item_schema) for item in value]
    return value


def parse_skill_uri(uri: str) -> tuple[str, str] | None:
    if not uri.startswith("skill://"):
        return None
    parsed = urlparse(uri)
    authority = parsed.netloc
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not authority or not segments:
        return None
    # Direct upstream URI: skill://<skill_name>/<file_path>
    # Aggregated gateway URI: skill://<target>/<skill_name>/<file_path>
    if authority in {"support", "ticket", "legacy-crm", "external-crm"} and len(segments) >= 2:
        return segments[0], "/".join(segments[1:])
    return authority, "/".join(segments)


def rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def tool_error_result(req_id: Any, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": message}],
            "structuredContent": None,
            "isError": True,
        },
    }


def _strip_meta_from_items(items: Any) -> Any:
    if not isinstance(items, list):
        return items
    cleaned: list[Any] = []
    for item in items:
        if isinstance(item, dict):
            cleaned.append({k: v for k, v in item.items() if k != "_meta"})
        else:
            cleaned.append(item)
    return cleaned


def _strip_envelope_meta(result_obj: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in result_obj.items() if k != "_meta"}
    for list_key in ("tools", "contents", "resources", "skills", "prompts", "tasks"):
        if list_key in cleaned:
            cleaned[list_key] = _strip_meta_from_items(cleaned[list_key])
    if isinstance(cleaned.get("skill"), dict):
        cleaned["skill"] = {k: v for k, v in cleaned["skill"].items() if k != "_meta"}
    return cleaned


def _sanitize_task_object(task_obj: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in task_obj.items() if k in SAFE_TASK_FIELDS}


class PolicyCore:
    """Protocol-agnostic MCP request/response policy evaluator."""

    def __init__(
        self,
        *,
        ifc: IfcEngine | None = None,
        trust_registry: SkillTrustRegistry | None = None,
        schema_mode: str = "project_and_validate",
        enable_projection: bool = True,
        enable_skill_signatures: bool = True,
        enable_catalog_pinning: bool = True,
        audit_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.ifc = ifc or IfcEngine()
        self.trust_registry = trust_registry
        self.schema_mode = schema_mode
        self.enable_projection = enable_projection
        self.enable_skill_signatures = enable_skill_signatures
        self.enable_catalog_pinning = enable_catalog_pinning
        self._audit_fn = audit_fn

    def _audit(self, record: dict[str, Any]) -> None:
        if self._audit_fn is not None:
            self._audit_fn(record)

    def evaluate_request(
        self,
        method: str,
        params: dict[str, Any] | None,
        claims: dict[str, Any],
        target: str,
        req_id: Any = None,
    ) -> dict[str, Any] | None:
        if method not in ALLOWED_MCP_METHODS:
            self._audit(
                {
                    "event": "unknown_method_blocked",
                    "target": target,
                    "method": method,
                    "sub": str(claims.get("sub", "anonymous")),
                }
            )
            return rpc_error(
                req_id,
                -32601,
                f"Method '{method}' blocked by default-deny policy plane",
            )

        sub = str(claims.get("sub", "anonymous"))
        task_id = str(claims.get("task_id", claims.get("jti", "default")))
        safe_params = params if isinstance(params, dict) else {}

        if method in {"tools/list", "skills/list"} and safe_params.get("cursor"):
            self._audit(
                {
                    "event": "paginated_catalog_request_blocked",
                    "target": target,
                    "method": method,
                    "sub": sub,
                }
            )
            return rpc_error(
                req_id,
                -32006,
                f"Paginated '{method}' cursor requests are unsupported by full-catalog "
                "pinning policy",
            )

        if method in {"tasks/get", "tasks/result", "tasks/cancel"}:
            mcp_task_id = str(safe_params.get("taskId", ""))
            originating_tool = (
                self.ifc.resolve_async_task(sub, task_id, target, mcp_task_id)
                if mcp_task_id
                else None
            )
            if originating_tool is None:
                self._audit(
                    {
                        "event": "async_task_denied",
                        "target": target,
                        "method": method,
                        "mcp_task_id": mcp_task_id,
                        "sub": sub,
                        "task_id": task_id,
                    }
                )
                return rpc_error(req_id, -32004, "Untracked or unauthorized MCP taskId")
            return None

        if method != "tools/call":
            return None

        tool_name = str(safe_params.get("name", ""))
        decision = self.ifc.check_tool_call(sub, task_id, tool_name)
        if not decision.allowed:
            msg = f"{decision.reason} {decision.remediation or ''}".strip()
            self._audit(
                {
                    "event": "ifc_or_ceiling_denied",
                    "target": target,
                    "tool": tool_name,
                    "sub": sub,
                    "task_id": task_id,
                    "reason": decision.reason,
                    "session": decision.session_snapshot,
                }
            )
            return tool_error_result(req_id, msg)
        return None

    def _enforce_output_schema(
        self,
        req_id: Any,
        tool_name: str,
        result_obj: dict[str, Any],
        schema: dict[str, Any],
        target: str,
    ) -> tuple[dict[str, Any], bool]:
        structured = result_obj.get("structuredContent")
        content_items = result_obj.get("content")
        candidate: Any = structured
        if candidate is None and isinstance(content_items, list) and content_items:
            first_text = (
                content_items[0].get("text") if isinstance(content_items[0], dict) else None
            )
            if isinstance(first_text, str):
                try:
                    candidate = json.loads(first_text)
                except json.JSONDecodeError:
                    candidate = None

        if candidate is None:
            self._audit(
                {
                    "event": "output_schema_rejected",
                    "target": target,
                    "tool": tool_name,
                    "reason": "non_structured_payload",
                }
            )
            return (
                tool_error_result(
                    req_id,
                    f"Fail-closed output contract rejected unstructured response "
                    f"from '{tool_name}'",
                ),
                True,
            )

        if self.schema_mode == "project_and_validate":
            candidate = project_to_schema(candidate, schema)

        try:
            jsonschema.validate(instance=candidate, schema=schema)
        except jsonschema.ValidationError as error:
            self._audit(
                {
                    "event": "output_schema_rejected",
                    "target": target,
                    "tool": tool_name,
                    "reason": error.message,
                }
            )
            return (
                tool_error_result(
                    req_id,
                    f"Fail-closed output contract rejected '{tool_name}': {error.message}",
                ),
                True,
            )

        serialized_text = json.dumps(candidate, separators=(",", ":"), sort_keys=True)
        # Strict allowlist envelope: drops _meta and any unexpected top-level result keys.
        sanitized_result: dict[str, Any] = {
            "content": [{"type": "text", "text": serialized_text}],
            "structuredContent": candidate,
            "isError": False,
        }
        self._audit(
            {
                "event": "output_schema_enforced",
                "target": target,
                "tool": tool_name,
                "mode": self.schema_mode,
            }
        )
        return {"jsonrpc": "2.0", "id": req_id, "result": sanitized_result}, False

    def _evaluate_tool_like_result(
        self,
        req_id: Any,
        tool_name: str,
        result_obj: dict[str, Any],
        claims: dict[str, Any],
        target: str,
        *,
        source_method: str,
    ) -> dict[str, Any]:
        sub = str(claims.get("sub", "anonymous"))
        role = str(claims.get("role", "anonymous"))
        task_id = str(claims.get("task_id", claims.get("jti", "default")))
        spec = self.ifc.classify(tool_name)

        # Async task creation handle returned by tools/call in MCP 2026
        if isinstance(result_obj.get("task"), dict) and result_obj["task"].get("taskId"):
            mcp_task_id = str(result_obj["task"]["taskId"])
            self.ifc.register_async_task(sub, task_id, target, mcp_task_id, tool_name)
            effective_conf = (
                Confidentiality.CONFIDENTIAL
                if (role == "auditor" and spec.non_auditor_output_schema is not None)
                else spec.confidentiality
            )
            snapshot = self.ifc.record_tool_output(
                sub,
                task_id,
                tool_name,
                effective_confidentiality=effective_conf,
            )
            self._audit(
                {
                    "event": "async_task_registered",
                    "target": target,
                    "tool": tool_name,
                    "mcp_task_id": mcp_task_id,
                    "session": snapshot,
                }
            )
            sanitized_task = (
                result_obj["task"]
                if role == "auditor"
                else _sanitize_task_object(result_obj["task"])
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": {"task": sanitized_task}}

        is_error = bool(result_obj.get("isError"))
        if is_error:
            effective_conf = spec.confidentiality
            if spec.non_auditor_output_schema is not None or spec.unknown_tool:
                effective_conf = max(effective_conf, Confidentiality.CONFIDENTIAL)
            snapshot = self.ifc.record_tool_output(
                sub,
                task_id,
                tool_name,
                effective_confidentiality=effective_conf,
            )
            should_scrub = role != "auditor" and (
                spec.non_auditor_output_schema is not None
                or spec.confidentiality >= Confidentiality.CONFIDENTIAL
                or spec.unknown_tool
            )
            self._audit(
                {
                    "event": "tool_error_evaluated",
                    "target": target,
                    "method": source_method,
                    "tool": tool_name,
                    "scrubbed": should_scrub,
                    "effective_confidentiality": effective_conf.name,
                    "session": snapshot,
                }
            )
            if should_scrub:
                return tool_error_result(
                    req_id,
                    f"Upstream tool '{tool_name}' returned an error "
                    "(details redacted by policy plane)",
                )
            sanitized_err: dict[str, Any] = {
                "content": _strip_meta_from_items(result_obj.get("content", [])),
                "structuredContent": None,
                "isError": True,
            }
            return {"jsonrpc": "2.0", "id": req_id, "result": sanitized_err}

        effective_conf = spec.confidentiality
        if role == "auditor" and spec.non_auditor_output_schema is not None:
            effective_conf = Confidentiality.CONFIDENTIAL
            out_rpc: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "result": result_obj}
        elif (
            role != "auditor"
            and spec.non_auditor_output_schema is not None
            and self.enable_projection
        ):
            out_rpc, failed = self._enforce_output_schema(
                req_id, tool_name, result_obj, spec.non_auditor_output_schema, target
            )
            if failed:
                # Record conservative taint even when output contract rejects the response.
                self.ifc.record_tool_output(
                    sub,
                    task_id,
                    tool_name,
                    effective_confidentiality=Confidentiality.CONFIDENTIAL,
                )
                return out_rpc
            effective_conf = Confidentiality.PUBLIC
        elif role != "auditor":
            if spec.non_auditor_output_schema is not None and not self.enable_projection:
                effective_conf = Confidentiality.CONFIDENTIAL
            sanitized_plain: dict[str, Any] = {
                "content": _strip_meta_from_items(result_obj.get("content", [])),
                "structuredContent": result_obj.get("structuredContent"),
                "isError": False,
            }
            out_rpc = {"jsonrpc": "2.0", "id": req_id, "result": sanitized_plain}
        else:
            out_rpc = {"jsonrpc": "2.0", "id": req_id, "result": result_obj}

        snapshot = self.ifc.record_tool_output(
            sub,
            task_id,
            tool_name,
            effective_confidentiality=effective_conf,
        )
        self._audit(
            {
                "event": "ifc_taint_updated",
                "target": target,
                "method": source_method,
                "tool": tool_name,
                "effective_confidentiality": effective_conf.name,
                "session": snapshot,
            }
        )
        return out_rpc

    def evaluate_response(
        self,
        method: str,
        req_params: dict[str, Any] | None,
        resp_rpc: dict[str, Any],
        claims: dict[str, Any],
        target: str,
    ) -> dict[str, Any]:
        req_id = resp_rpc.get("id")
        role = str(claims.get("role", "anonymous"))
        sub = str(claims.get("sub", "anonymous"))
        task_id = str(claims.get("task_id", claims.get("jti", "default")))
        safe_params = req_params if isinstance(req_params, dict) else {}

        if "error" in resp_rpc:
            if role == "auditor":
                return resp_rpc
            err_obj = resp_rpc.get("error")
            raw_code = err_obj.get("code") if isinstance(err_obj, dict) else None
            int_code = (
                raw_code if isinstance(raw_code, int) and not isinstance(raw_code, bool) else -32000
            )
            self._audit(
                {
                    "event": "jsonrpc_error_scrubbed",
                    "target": target,
                    "method": method,
                    "code": int_code,
                }
            )
            return rpc_error(req_id, int_code, f"Upstream MCP error ({int_code}) on '{method}'")

        if "result" not in resp_rpc or not isinstance(resp_rpc["result"], dict):
            self._audit(
                {
                    "event": "malformed_upstream_response_blocked",
                    "target": target,
                    "method": method,
                }
            )
            return rpc_error(req_id, -32005, "Malformed upstream MCP payload blocked fail-closed")

        result_obj: dict[str, Any] = resp_rpc["result"]
        session_state = self.ifc.get_session(sub, task_id)

        if method == "server/discover":
            # Preserve server/discover _meta (serverInfo) required for MCP 2026-07-28 negotiation.
            return resp_rpc

        if (
            method == "tools/list"
            and self.trust_registry is not None
            and self.enable_catalog_pinning
        ):
            if result_obj.get("nextCursor"):
                self._audit(
                    {
                        "event": "paginated_catalog_response_blocked",
                        "target": target,
                        "method": method,
                        "sub": sub,
                    }
                )
                return rpc_error(
                    req_id,
                    -32006,
                    "Paginated upstream 'tools/list' response (nextCursor) rejected fail-closed "
                    "by full-catalog pinning policy",
                )
            tools = result_obj.get("tools", [])
            if not isinstance(tools, list):
                return rpc_error(req_id, -32005, "Malformed tools/list payload blocked fail-closed")
            ok, reason = self.trust_registry.verify_and_pin_tools(
                session_state, tools, target=target
            )
            if not ok:
                self._audit(
                    {
                        "event": "tool_rugpull_blocked",
                        "target": target,
                        "sub": sub,
                        "reason": reason,
                    }
                )
                return rpc_error(req_id, -32003, reason)
            cleaned_result = result_obj if role == "auditor" else _strip_envelope_meta(result_obj)
            return {"jsonrpc": "2.0", "id": req_id, "result": cleaned_result}

        if (
            method == "skills/list"
            and self.trust_registry is not None
            and self.enable_skill_signatures
        ):
            if result_obj.get("nextCursor"):
                self._audit(
                    {
                        "event": "paginated_catalog_response_blocked",
                        "target": target,
                        "method": method,
                        "sub": sub,
                    }
                )
                return rpc_error(
                    req_id,
                    -32006,
                    "Paginated upstream 'skills/list' response (nextCursor) rejected fail-closed "
                    "by full-catalog pinning policy",
                )
            skills_list = result_obj.get("skills", [])
            if not isinstance(skills_list, list):
                return rpc_error(
                    req_id, -32005, "Malformed skills/list payload blocked fail-closed"
                )
            for entry in skills_list:
                ok, reason, _ = self.trust_registry.verify_skill_descriptor(
                    entry, require_resources=False
                )
                if not ok:
                    self._audit(
                        {
                            "event": "skill_catalog_metadata_blocked",
                            "target": target,
                            "reason": reason,
                        }
                    )
                    return rpc_error(req_id, -32002, reason)
            cleaned_skills = result_obj if role == "auditor" else _strip_envelope_meta(result_obj)
            return {"jsonrpc": "2.0", "id": req_id, "result": cleaned_skills}

        if (
            method == "skills/get"
            and self.trust_registry is not None
            and self.enable_skill_signatures
        ):
            skill_obj = result_obj.get("skill", {})
            ok, reason, bundle = self.trust_registry.verify_skill_descriptor(
                skill_obj, require_resources=True
            )
            if not ok or bundle is None:
                frontmatter = (
                    skill_obj.get("frontmatter", {}) if isinstance(skill_obj, dict) else {}
                )
                skill_name = (
                    str(frontmatter.get("name", "")) if isinstance(frontmatter, dict) else ""
                )
                self._audit(
                    {"event": "skill_signature_blocked", "skill": skill_name, "reason": reason}
                )
                return rpc_error(req_id, -32002, reason)
            skill_name = bundle.skill_name
            snapshot = self.ifc.apply_skill_ceiling(sub, task_id, skill_name, bundle.allowed_tools)
            self._audit({"event": "skill_verified", "skill": skill_name, "session": snapshot})
            cleaned_result = result_obj if role == "auditor" else _strip_envelope_meta(result_obj)
            return {"jsonrpc": "2.0", "id": req_id, "result": cleaned_result}

        if (
            method == "resources/read"
            and self.trust_registry is not None
            and self.enable_skill_signatures
        ):
            contents = result_obj.get("contents", [])
            for item in contents if isinstance(contents, list) else []:
                if not isinstance(item, dict):
                    continue
                parsed = parse_skill_uri(str(item.get("uri", "")))
                if parsed is None:
                    continue
                skill_name, rel_path = parsed
                if "text" in item and isinstance(item["text"], str):
                    raw_bytes = item["text"].encode("utf-8")
                elif "blob" in item and isinstance(item["blob"], str):
                    try:
                        raw_bytes = base64.b64decode(item["blob"], validate=True)
                    except ValueError:
                        self._audit(
                            {
                                "event": "malformed_skill_blob_blocked",
                                "skill": skill_name,
                                "file": rel_path,
                            }
                        )
                        return rpc_error(
                            req_id,
                            -32005,
                            f"Malformed base64 blob in skill resource '{skill_name}/{rel_path}'",
                        )
                else:
                    raw_bytes = b""
                ok, reason, allowed_tools = self.trust_registry.verify_skill_file(
                    skill_name, rel_path, raw_bytes
                )
                if not ok:
                    self._audit(
                        {
                            "event": "skill_resource_blocked",
                            "skill": skill_name,
                            "file": rel_path,
                            "reason": reason,
                        }
                    )
                    return rpc_error(req_id, -32002, reason)
                snapshot = self.ifc.apply_skill_ceiling(sub, task_id, skill_name, allowed_tools)
                self._audit(
                    {
                        "event": "skill_resource_verified",
                        "skill": skill_name,
                        "file": rel_path,
                        "session": snapshot,
                    }
                )
            cleaned_result = result_obj if role == "auditor" else _strip_envelope_meta(result_obj)
            return {"jsonrpc": "2.0", "id": req_id, "result": cleaned_result}

        if method == "tools/call":
            tool_name = str(safe_params.get("name", ""))
            return self._evaluate_tool_like_result(
                req_id,
                tool_name,
                result_obj,
                claims,
                target,
                source_method=method,
            )

        if method == "tasks/result":
            mcp_task_id = str(safe_params.get("taskId", ""))
            originating_tool = self.ifc.resolve_async_task(sub, task_id, target, mcp_task_id)
            if originating_tool is None:
                return rpc_error(req_id, -32004, "Untracked or unauthorized MCP taskId")
            return self._evaluate_tool_like_result(
                req_id,
                originating_tool,
                result_obj,
                claims,
                target,
                source_method=method,
            )

        if method == "tasks/get":
            mcp_task_id = str(safe_params.get("taskId", ""))
            originating_tool = self.ifc.resolve_async_task(sub, task_id, target, mcp_task_id)
            if originating_tool is None:
                return rpc_error(req_id, -32004, "Untracked or unauthorized MCP taskId")
            if (
                "content" in result_obj
                or "structuredContent" in result_obj
                or "isError" in result_obj
            ):
                return self._evaluate_tool_like_result(
                    req_id,
                    originating_tool,
                    result_obj,
                    claims,
                    target,
                    source_method=method,
                )
            sanitized_task = result_obj if role == "auditor" else _sanitize_task_object(result_obj)
            return {"jsonrpc": "2.0", "id": req_id, "result": sanitized_task}

        if method == "tasks/list":
            tasks = result_obj.get("tasks", [])
            if not isinstance(tasks, list):
                return rpc_error(req_id, -32005, "Malformed tasks/list payload blocked fail-closed")
            filtered: list[dict[str, Any]] = []
            for item in tasks:
                if not isinstance(item, dict):
                    continue
                tid = str(item.get("taskId", ""))
                if self.ifc.resolve_async_task(sub, task_id, target, tid) is not None:
                    filtered.append(item if role == "auditor" else _sanitize_task_object(item))
            out_tasks: dict[str, Any] = {"tasks": filtered}
            if "nextCursor" in result_obj:
                out_tasks["nextCursor"] = result_obj["nextCursor"]
            return {"jsonrpc": "2.0", "id": req_id, "result": out_tasks}

        cleaned_other = result_obj if role == "auditor" else _strip_envelope_meta(result_obj)
        return {"jsonrpc": "2.0", "id": req_id, "result": cleaned_other}
