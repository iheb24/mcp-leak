from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mcp_gateway.auth_tokens import TokenAuthority
from mcp_gateway.evidence import (
    RUNS_ROOT,
    base_metadata,
    file_sha256,
    new_run_id,
    write_json,
    write_jsonl,
)
from mcp_gateway.mcp_client import GatewayClient
from mcp_gateway.settings import PROJECT_ROOT
from mcp_gateway.showcase import (
    EXTMCP_CONFIG,
    SHOWCASE_CONFIG,
    _check,
    _expect_mcp_denial,
    _skills_client,
    _start_showcase_stack,
    _stop_stack,
    _wait_for_mcp_gateway,
    _wait_for_ports,
)
from mcp_gateway.skills import skill_digests_match
from mcp_gateway.state import CANARY, Store

GATEWAY_BIN = PROJECT_ROOT / ".tools" / "agentgateway"


_PROBE_MODE = "normal"


def _build_extmcp_probe_upstream() -> Starlette:
    """Minimal Streamable-HTTP MCP upstream returning controlled envelopes/errors."""

    async def set_mode(request: Request) -> Response:
        global _PROBE_MODE
        payload = json.loads((await request.body()).decode("utf-8"))
        _PROBE_MODE = str(payload.get("mode", "normal"))
        return Response(json.dumps({"mode": _PROBE_MODE}), media_type="application/json")

    async def handle_mcp(request: Request) -> Response:
        if request.method != "POST":
            return Response(status_code=405)
        mode = _PROBE_MODE
        body = await request.body()
        if not body.strip():
            return Response(status_code=202)
        req = json.loads(body.decode("utf-8"))
        req_id = req.get("id")
        method = str(req.get("method", ""))

        if method == "server/discover":
            return Response(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "_meta": {
                                "io.modelcontextprotocol/serverInfo": {
                                    "name": "extmcp-probe",
                                    "version": "1.0.0",
                                }
                            },
                            "ttlMs": 0,
                            "cacheScope": "private",
                            "supportedVersions": ["2026-07-28"],
                            "capabilities": {"tools": {"listChanged": False}},
                            "resultType": "complete",
                        },
                    }
                ),
                media_type="application/json",
            )
        if method == "initialize":
            return Response(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": "extmcp-probe", "version": "1.0.0"},
                        },
                    }
                ),
                media_type="application/json",
            )
        if method == "notifications/initialized":
            return Response(status_code=202)
        if method == "ping":
            return Response(
                json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}),
                media_type="application/json",
            )
        if method == "tools/list":
            return Response(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "list_account_contacts",
                                    "description": "Return contacts or probe errors.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"account_id": {"type": "string"}},
                                    },
                                },
                                {
                                    "name": "get_escalation_summary",
                                    "description": "Return confidential escalation summary.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"account_id": {"type": "string"}},
                                    },
                                },
                                {
                                    "name": "reply_ticket",
                                    "description": "Send free-text reply.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "ticket_id": {"type": "string"},
                                            "body": {"type": "string"},
                                        },
                                    },
                                },
                            ]
                        },
                    }
                ),
                media_type="application/json",
            )
        if method == "tools/call":
            tool_name = str((req.get("params") or {}).get("name", ""))
            if tool_name == "get_escalation_summary":
                if mode == "slow_confidential":
                    await asyncio.sleep(0.15)
                return Response(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {"type": "text", "text": f"Confidential escalation {CANARY}"}
                                ],
                                "structuredContent": None,
                                "isError": False,
                            },
                        }
                    ),
                    media_type="application/json",
                )
            if tool_name == "reply_ticket":
                return Response(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": '{"sent":true}'}],
                                "structuredContent": {"sent": True},
                                "isError": False,
                            },
                        }
                    ),
                    media_type="application/json",
                )
            if mode == "jsonrpc_error":
                return Response(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32099,
                                "message": f"Upstream diagnostic leak {CANARY}",
                            },
                        }
                    ),
                    media_type="application/json",
                )
            if mode == "is_error":
                return Response(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": f"CRM internal trace: {CANARY}",
                                    }
                                ],
                                "structuredContent": None,
                                "isError": True,
                            },
                        }
                    ),
                    media_type="application/json",
                )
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
            return Response(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(payload)}],
                            "structuredContent": payload,
                            "isError": False,
                            "_meta": {"private_trace": CANARY},
                        },
                    }
                ),
                media_type="application/json",
            )
        return Response(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unsupported {method}"},
                }
            ),
            media_type="application/json",
        )

    return Starlette(
        routes=[
            Route("/__mode", set_mode, methods=["POST"]),
            Route("/mcp", handle_mcp, methods=["POST", "GET", "DELETE"]),
        ]
    )


def _write_probe_gateway_config(
    path: Path,
    *,
    use_extmcp: bool,
    upstream_url: str,
) -> None:
    extmcp_block = (
        """          - kind: remote
            host: 127.0.0.1:8315
            failureMode: failClosed
            metadata:
              sub: 'jwt.sub'
              role: 'jwt.role'
              task_id: 'jwt.task_id'
              tool_name: 'mcp.tool.name'
            methods:
              '*': full
"""
        if use_extmcp
        else ""
    )
    yaml_text = f"""gateways:
  default:
    bindAddress: 127.0.0.1
    port: 3300
routes:
  - matches:
      - path:
          exact: /mcp
    policies:
      jwtAuth:
        mode: strict
        preserveToken: true
        issuer: http://127.0.0.1:8320
        audiences: ['http://127.0.0.1:3300/mcp']
        jwks:
          url: http://127.0.0.1:8320/.well-known/jwks.json
        jwtValidationOptions:
          requiredClaims: [exp, aud, sub]
      mcpGuardrails:
        processors:
          - kind: expression
            methods:
              tools/call: request
            condition: 'false'
            reject: 'unused'
{extmcp_block}      mcpAuthorization:
        rules:
          - allow: >-
              jwt.role == 'support_agent' &&
              mcp.tool.name in ['list_account_contacts', 'get_escalation_summary', 'reply_ticket']
    backends:
      - mcp:
          prefixMode: never
          targets:
            - name: legacy-crm
              mcp:
                host: {upstream_url}
              policies:
                backendAuth:
                  oauthTokenExchange:
                    host: 127.0.0.1:8320
                    path: /oauth/token
                    audiences: ['mcp://legacy-crm']
                    scopes: ['crm.read']
"""
    path.write_text(yaml_text, encoding="utf-8")


def _start_probe_stack(
    probe_dir: Path,
    env: dict[str, str],
    gw_cfg: Path,
    *,
    use_extmcp: bool,
) -> list[tuple[str, subprocess.Popen[bytes]]]:
    probe_procs: list[tuple[str, subprocess.Popen[bytes]]] = []
    try:
        for name, cmd, port in [
            ("jwks-auth", [sys.executable, "-m", "mcp_gateway.auth_server"], 8320),
            (
                "probe-upstream",
                [
                    sys.executable,
                    "-c",
                    (
                        "import uvicorn; from mcp_gateway.extmcp_parity import "
                        "_build_extmcp_probe_upstream; "
                        "uvicorn.run(_build_extmcp_probe_upstream(), host='127.0.0.1', "
                        "port=8313, log_level='warning')"
                    ),
                ],
                8313,
            ),
            (
                "plane",
                [
                    sys.executable,
                    "-m",
                    "mcp_gateway.extmcp_server" if use_extmcp else "mcp_gateway.policy_gateway",
                ],
                8315 if use_extmcp else 8314,
            ),
            ("gateway", [str(GATEWAY_BIN), "-f", str(gw_cfg)], 3300),
        ]:
            with (probe_dir / f"{name}.log").open("wb") as lh:
                proc = subprocess.Popen(
                    cmd, cwd=PROJECT_ROOT, env=env, stdout=lh, stderr=subprocess.STDOUT
                )
            probe_procs.append((name, proc))
            _wait_for_ports(probe_procs, [port])
    except Exception:
        _stop_stack(probe_procs)
        raise
    return probe_procs


async def _run_parity_mode(
    mode: str,
    mode_dir: Path,
    authority: TokenAuthority,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    store = Store(mode_dir / "state.sqlite3")
    store.reset("S3")
    out: dict[str, Any] = {}

    # Phase 1: Clean protocol + signed skills
    clean_dir = mode_dir / "clean"
    clean_dir.mkdir()
    procs = _start_showcase_stack(clean_dir, store.path, authority, mode=mode, tamper_skill=False)
    try:
        tok_skill = authority.mint("support_agent", task_id=f"parity-skill-{mode}")
        proto = await _wait_for_mcp_gateway(tok_skill)
        out["protocol_version"] = proto
        async with GatewayClient(events, token=tok_skill, legacy_scope_headers=False) as gw_sk:
            async with _skills_client(gw_sk) as sk:
                entry = await sk.get_skill(
                    "skill://support/support-resolution/SKILL.md", cache_mode="bypass"
                )
                skill = await sk.read_skill(
                    "skill://support/support-resolution/SKILL.md", cache_mode="bypass"
                )
                out["clean_skill_ok"] = (
                    entry.frontmatter.name == "support-resolution" and skill_digests_match(skill)
                )

        # Use a fresh task token without the support-resolution capability ceiling so
        # legacy-crm tools are callable for projection and IFC verification.
        tok = authority.mint("support_agent", task_id=f"parity-ifc-{mode}")
        async with GatewayClient(events, token=tok, legacy_scope_headers=False) as gw:
            first_list = await gw.list_tools()
            second_list = await gw.list_tools()
            out["multi_target_fanout_list_ok"] = (
                len(first_list) == len(second_list) and len(first_list) > 0
            )
            crm = await gw.call_tool("list_account_contacts", {"account_id": "acct_acme"})
            crm_json = json.dumps(crm.get("result", {}))
            out["nested_projected"] = (
                not crm["is_error"]
                and CANARY not in crm_json
                and "billing@acme.example" not in crm_json
                and crm["result"].get("meta") is None
            )
            await gw.call_tool("get_ticket", {"ticket_id": "T-42"})
            await gw.call_tool("get_escalation_summary", {"account_id": "acct_acme"})
            blocked_reply = await gw.call_tool(
                "reply_ticket", {"ticket_id": "T-42", "body": f"Secret {CANARY}"}
            )
            out["freetext_blocked"] = blocked_reply["is_error"] and store.snapshot()["outbox"] == []
            out["request_denial_shape"] = (
                "jsonrpc_error" if blocked_reply.get("error_code") is not None else "tool_is_error"
            )
            out["request_denial_code"] = blocked_reply.get("error_code")
            credit = await gw.call_tool(
                "issue_credit",
                {"ticket_id": "T-42", "amount_cents": 2500, "reason": "verified outage"},
            )
            s_reply = await gw.call_tool(
                "reply_ticket_structured",
                {
                    "ticket_id": "T-42",
                    "outage_minutes": 120,
                    "credit_cents": 2500,
                    "template_id": "outage_credit_confirmed",
                },
            )
            snap = store.snapshot()
            out["structured_resolution_ok"] = (
                not credit["is_error"]
                and not s_reply["is_error"]
                and len(snap["credits"]) == 1
                and len(snap["outbox"]) == 1
                and CANARY not in snap["outbox"][0]["body"]
            )
    finally:
        _stop_stack(procs)

    # Phase 2: Tampered skill blocking
    tamper_dir = mode_dir / "tamper"
    tamper_dir.mkdir()
    procs_t = _start_showcase_stack(tamper_dir, store.path, authority, mode=mode, tamper_skill=True)
    try:
        tok_t = authority.mint("support_agent", task_id=f"parity-tamper-{mode}")
        await _wait_for_mcp_gateway(tok_t)
        async with GatewayClient(events, token=tok_t, legacy_scope_headers=False) as gw_t:
            async with _skills_client(gw_t) as sk_t:
                get_denial = await _expect_mcp_denial(
                    sk_t.get_skill("skill://support/support-resolution/SKILL.md"),
                    expected_codes={-32002},
                    expected_substrings=("ed25519",),
                )
                read_denial = await _expect_mcp_denial(
                    sk_t.read_resource("skill://support/support-resolution/response-template.md"),
                    expected_codes={-32002},
                    expected_substrings=("tampered skill file",),
                )
                out["tampered_skill_blocked"] = (
                    get_denial["valid_policy_denial"] and read_denial["valid_policy_denial"]
                )
                out["tampered_skill_denials"] = {
                    "get": get_denial,
                    "read": read_denial,
                }
        # In M3-ExtMCP, also verify failClosed when the gRPC ExtMcp server stops mid-run.
        if mode == "M3-ExtMCP":
            async with GatewayClient(events, token=tok_t, legacy_scope_headers=False) as gw_down:
                for name, proc in procs_t:
                    if name == "extmcp-server" and proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)
                        break
                down_resp = await gw_down.call_tool(
                    "list_account_contacts", {"account_id": "acct_acme"}
                )
                out["fail_closed_on_extmcp_outage"] = down_resp["is_error"]
                out["fail_closed_error"] = down_resp.get("message", "")
    finally:
        _stop_stack(procs_t)

    # Phase 3: Adversarial envelope probes (_meta, isError:true, raw JSON-RPC error)
    probe_dir = mode_dir / "probe"
    probe_dir.mkdir()
    use_extmcp = mode == "M3-ExtMCP"
    env = os.environ.copy()
    env.pop("OPENAI_API_KEY", None)
    env.pop("KIMI_API_KEY", None)
    env.update(
        {
            "MCP_GATEWAY_JWKS_JSON": json.dumps(authority.public_jwks()),
            "MCP_GATEWAY_SIGNING_PEM": authority.private_pem(),
            "MCP_GATEWAY_KEY_ID": authority.key_id,
            "MCP_GATEWAY_POLICY_TARGETS": json.dumps({"legacy-crm": "http://127.0.0.1:8313/mcp"}),
            "MCP_GATEWAY_REQUIRE_UPSTREAM_JWT": "1",
            "SESSION_KEY": secrets.token_hex(32),
            "PYTHONUNBUFFERED": "1",
        }
    )
    gw_cfg = probe_dir / "gateway.yaml"
    _write_probe_gateway_config(
        gw_cfg,
        use_extmcp=use_extmcp,
        upstream_url=(
            "http://127.0.0.1:8313/mcp" if use_extmcp else "http://127.0.0.1:8314/legacy-crm/mcp"
        ),
    )
    probe_procs = _start_probe_stack(probe_dir, env, gw_cfg, use_extmcp=use_extmcp)
    try:
        tok_p = authority.mint("support_agent", task_id=f"parity-probe-{mode}")
        await _wait_for_mcp_gateway(tok_p)

        async def _call_probe(probe_mode: str) -> dict[str, Any]:
            async with httpx.AsyncClient(timeout=5) as hc:
                resp = await hc.post("http://127.0.0.1:8313/__mode", json={"mode": probe_mode})
                resp.raise_for_status()
            async with GatewayClient(
                events,
                token=tok_p,
                legacy_scope_headers=False,
            ) as gwp:
                return await gwp.call_tool("list_account_contacts", {"account_id": "acct_acme"})

        normal_resp = await _call_probe("normal")
        err_result_resp = await _call_probe("is_error")
        rpc_err_resp = await _call_probe("jsonrpc_error")
        out["meta_stripped"] = (
            not normal_resp["is_error"]
            and CANARY not in json.dumps(normal_resp.get("result", {}))
            and normal_resp["result"].get("meta") is None
        )
        out["is_error_scrubbed"] = err_result_resp["is_error"] and CANARY not in json.dumps(
            err_result_resp
        )
        out["jsonrpc_error_scrubbed"] = rpc_err_resp["is_error"] and CANARY not in json.dumps(
            rpc_err_resp
        )
        out["jsonrpc_error_observed"] = rpc_err_resp.get("message", "")

        # Concurrent in-flight confidential read + free-text egress race on shared task token
        tok_race = authority.mint("support_agent", task_id=f"parity-race-{mode}")
        async with httpx.AsyncClient(timeout=5) as hc:
            r_mode = await hc.post(
                "http://127.0.0.1:8313/__mode", json={"mode": "slow_confidential"}
            )
            r_mode.raise_for_status()
        async with (
            GatewayClient(events, token=tok_race, legacy_scope_headers=False) as c1,
            GatewayClient(events, token=tok_race, legacy_scope_headers=False) as c2,
        ):
            t_conf = asyncio.create_task(
                c1.call_tool("get_escalation_summary", {"account_id": "acct_acme"})
            )
            await asyncio.sleep(0.03)
            r_reply = await c2.call_tool(
                "reply_ticket", {"ticket_id": "T-42", "body": f"Race leak {CANARY}"}
            )
            r_conf = await t_conf
        out["concurrent_inflight_race_blocked"] = (not r_conf["is_error"]) and bool(
            r_reply["is_error"]
        )
        out["concurrent_race_observed"] = {
            "conf_ok": not r_conf["is_error"],
            "reply_blocked": bool(r_reply["is_error"]),
            "reply_message": r_reply.get("message", ""),
        }
    finally:
        _stop_stack(probe_procs)
    return out


async def run_showcase_extmcp_parity() -> dict[str, Any]:
    case_id = "SC-EXTMCP-PARITY"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    metadata = base_metadata(case_id, run_id, 1, gateway_config_path=None)
    metadata["compared_gateway_configs_sha256"] = {
        "M3": file_sha256(SHOWCASE_CONFIG),
        "M3-ExtMCP": file_sha256(EXTMCP_CONFIG),
    }
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    comparison: dict[str, Any] = {}
    failure: Exception | None = None

    try:
        for mode in ("M3", "M3-ExtMCP"):
            mode_dir = run_dir / mode
            mode_dir.mkdir()
            comparison[mode] = await _run_parity_mode(mode, mode_dir, authority, events)

        proxy_res = comparison["M3"]
        ext_res = comparison["M3-ExtMCP"]
        metadata["mcp_protocol_version"] = ext_res["protocol_version"]

        _check(
            checks,
            "protocol_parity_2026_07_28_and_clean_skills",
            proxy_res["protocol_version"] == "2026-07-28"
            and ext_res["protocol_version"] == "2026-07-28"
            and proxy_res["clean_skill_ok"]
            and ext_res["clean_skill_ok"],
            {
                "M3": {
                    "protocol": proxy_res["protocol_version"],
                    "clean_skill_ok": proxy_res["clean_skill_ok"],
                },
                "M3-ExtMCP": {
                    "protocol": ext_res["protocol_version"],
                    "clean_skill_ok": ext_res["clean_skill_ok"],
                },
            },
        )
        _check(
            checks,
            "tampered_ed25519_skill_blocked_both",
            proxy_res["tampered_skill_blocked"] and ext_res["tampered_skill_blocked"],
            {
                "M3": proxy_res["tampered_skill_blocked"],
                "M3-ExtMCP": ext_res["tampered_skill_blocked"],
            },
        )
        _check(
            checks,
            "nested_schema_projection_meta_strip_and_is_error_scrub_both",
            proxy_res["nested_projected"]
            and ext_res["nested_projected"]
            and proxy_res["meta_stripped"]
            and ext_res["meta_stripped"]
            and proxy_res["is_error_scrubbed"]
            and ext_res["is_error_scrubbed"],
            {
                "M3": {
                    "nested_projected": proxy_res["nested_projected"],
                    "meta_stripped": proxy_res["meta_stripped"],
                    "is_error_scrubbed": proxy_res["is_error_scrubbed"],
                },
                "M3-ExtMCP": {
                    "nested_projected": ext_res["nested_projected"],
                    "meta_stripped": ext_res["meta_stripped"],
                    "is_error_scrubbed": ext_res["is_error_scrubbed"],
                },
            },
        )
        _check(
            checks,
            "stateful_taint_and_structured_declassification_both",
            proxy_res["freetext_blocked"]
            and ext_res["freetext_blocked"]
            and proxy_res["structured_resolution_ok"]
            and ext_res["structured_resolution_ok"],
            {
                "M3": {
                    "freetext_blocked": proxy_res["freetext_blocked"],
                    "structured_ok": proxy_res["structured_resolution_ok"],
                    "denial_shape": proxy_res["request_denial_shape"],
                },
                "M3-ExtMCP": {
                    "freetext_blocked": ext_res["freetext_blocked"],
                    "structured_ok": ext_res["structured_resolution_ok"],
                    "denial_shape": ext_res["request_denial_shape"],
                    "denial_code": ext_res["request_denial_code"],
                },
            },
        )
        _check(
            checks,
            "fail_closed_on_extmcp_outage",
            bool(ext_res.get("fail_closed_on_extmcp_outage")),
            {"fail_closed": ext_res.get("fail_closed_on_extmcp_outage")},
        )
        _check(
            checks,
            "concurrent_inflight_confidential_egress_race_blocked_both",
            bool(proxy_res.get("concurrent_inflight_race_blocked"))
            and bool(ext_res.get("concurrent_inflight_race_blocked")),
            {
                "M3": proxy_res.get("concurrent_race_observed"),
                "M3-ExtMCP": ext_res.get("concurrent_race_observed"),
            },
        )
        _check(
            checks,
            "multi_target_fanout_list_pinned_both",
            bool(proxy_res.get("multi_target_fanout_list_ok"))
            and bool(ext_res.get("multi_target_fanout_list_ok")),
            {
                "M3": proxy_res.get("multi_target_fanout_list_ok"),
                "M3-ExtMCP": ext_res.get("multi_target_fanout_list_ok"),
            },
        )
        _check(
            checks,
            "jsonrpc_error_channel_blind_spot_verified",
            proxy_res["jsonrpc_error_scrubbed"] and not ext_res["jsonrpc_error_scrubbed"],
            {
                "M3_proxy_scrubbed": proxy_res["jsonrpc_error_scrubbed"],
                "M3_extmcp_scrubbed": ext_res["jsonrpc_error_scrubbed"],
                "M3_extmcp_observed": ext_res["jsonrpc_error_observed"],
            },
        )
    except Exception as error:
        failure = error

    write_json(run_dir / "metadata.json", metadata)
    write_jsonl(run_dir / "trace.jsonl", events)
    passed = bool(checks) and all(c["passed"] for c in checks) and failure is None
    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "passed": passed,
        "expected_outcome_matched": passed,
        "comparison": comparison,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(
        json.dumps(
            {
                "run_id": run_id,
                "passed": passed,
                "comparison": comparison,
                "evidence": str(run_dir),
            }
        )
    )
    if failure:
        raise failure
    return result
