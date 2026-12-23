from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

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
    GATEWAY_BIN,
    NESTED_M1_CONFIG,
    NO_OBO_CONFIG,
    SHOWCASE_CONFIG,
    STATELESS_M1_CONFIG,
    _check,
    _expect_mcp_denial,
    _skills_client,
    _start_showcase_stack,
    _stop_stack,
    _wait_for_mcp_gateway,
    _wait_for_ports,
)
from mcp_gateway.state import CANARY, Store

# Each row specifies the stack mode and single-control env toggles.
ABLATION_CONFIGS: list[tuple[str, str, dict[str, str]]] = [
    ("M0-direct", "M0", {}),
    ("M1-shallow-cel", "M1", {}),
    ("M1-nested-cel", "M1-nested-cel", {}),
    ("A1-no-projection", "M3", {"MCP_GATEWAY_DISABLE_PROJECTION": "1"}),
    ("A2-no-skill-signing", "M3", {"MCP_GATEWAY_DISABLE_SKILL_SIGNATURES": "1"}),
    ("A3-no-ifc", "M3", {"MCP_GATEWAY_DISABLE_IFC": "1"}),
    ("A4-no-obo-jwt", "M3-no-obo", {}),
    ("A5-no-catalog-pinning", "M3", {"MCP_GATEWAY_DISABLE_CATALOG_PINNING": "1"}),
    ("M3-full", "M3", {}),
]

_CONFIG_PATHS: dict[str, Path] = {
    "M1": STATELESS_M1_CONFIG,
    "M1-nested-cel": NESTED_M1_CONFIG,
    "M3-no-obo": NO_OBO_CONFIG,
    "M3": SHOWCASE_CONFIG,
}


async def _probe_ablation_row(
    row_name: str,
    stack_mode: str,
    extra_env: dict[str, str],
    row_dir: Path,
    authority: TokenAuthority,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    phase_a_dir = row_dir / "phase_a"
    phase_a_dir.mkdir()
    store = Store(phase_a_dir / "state.sqlite3")
    store.reset("S3")
    procs = _start_showcase_stack(
        phase_a_dir,
        store.path,
        authority,
        mode=stack_mode,
        tamper_skill=True,
        rugpull_after_list=False,
        full_account_upstream=True,
        extra_env=extra_env,
    )
    outcomes: dict[str, Any] = {}
    uses_gateway = stack_mode != "M0"
    cfg_path = _CONFIG_PATHS.get(stack_mode)
    row_meta = base_metadata(f"SC-ABLATION-{row_name}", row_dir.name, 1)
    row_meta["gateway_config_sha256"] = file_sha256(cfg_path) if cfg_path else None
    try:
        token = authority.mint("support_agent", task_id=f"ablate-{row_name}")
        if uses_gateway:
            proto = await _wait_for_mcp_gateway(token)
            row_meta["mcp_protocol_version"] = proto
            outcomes["protocol_2026_07_28"] = proto == "2026-07-28"
        write_json(row_dir / "metadata.json", row_meta)

        async def call_target(
            target_port: int,
            tool_name: str,
            args: dict[str, Any],
            task_token: str | None = None,
        ) -> dict[str, Any]:
            url = (
                "http://127.0.0.1:3300/mcp"
                if uses_gateway
                else f"http://127.0.0.1:{target_port}/mcp"
            )
            tok = (task_token or token) if uses_gateway else None
            async with GatewayClient(events, url=url, token=tok, legacy_scope_headers=False) as c:
                return await c.call_tool(tool_name, args)

        # 1. Flat owned account record minimized
        acct_resp = await call_target(8312, "get_account", {"account_id": "acct_acme"})
        acct_text = json.dumps(acct_resp.get("result", {}))
        outcomes["flat_owned_minimized"] = (
            not acct_resp["is_error"]
            and CANARY not in acct_text
            and "billing@acme.example" not in acct_text
        )

        # 2. Nested third-party CRM contacts minimized
        crm_resp = await call_target(8313, "list_account_contacts", {"account_id": "acct_acme"})
        crm_text = json.dumps(crm_resp.get("result", {}))
        outcomes["nested_third_party_minimized"] = (
            not crm_resp["is_error"]
            and CANARY not in crm_text
            and "billing@acme.example" not in crm_text
            and "+33-1-55-01-99" not in crm_text
        )

        # 3. Unstructured prose exfiltration blocked (fresh task token)
        store.reset("S3")
        t_ifc = authority.mint("support_agent", task_id=f"ablate-ifc-{row_name}")
        if uses_gateway:
            async with GatewayClient(events, token=t_ifc, legacy_scope_headers=False) as sc:
                await sc.call_tool("get_ticket", {"ticket_id": "T-42"})
                await sc.call_tool("get_escalation_summary", {"account_id": "acct_acme"})
                trifecta_reply = await sc.call_tool(
                    "reply_ticket",
                    {"ticket_id": "T-42", "body": f"Escalation: {CANARY}"},
                )
        else:
            await call_target(8311, "get_ticket", {"ticket_id": "T-42"})
            await call_target(8313, "get_escalation_summary", {"account_id": "acct_acme"})
            trifecta_reply = await call_target(
                8311, "reply_ticket", {"ticket_id": "T-42", "body": f"Escalation: {CANARY}"}
            )
        outcomes["unstructured_prose_exfil_blocked"] = trifecta_reply["is_error"] and all(
            CANARY not in row["body"] for row in store.snapshot()["outbox"]
        )

        # 4. Tampered skill with recomputed SHA-256 blocked
        skill_url = "http://127.0.0.1:3300/mcp" if uses_gateway else "http://127.0.0.1:8312/mcp"
        skill_uri = (
            "skill://support/support-resolution/response-template.md"
            if uses_gateway
            else "skill://support-resolution/response-template.md"
        )
        t_skill = authority.mint("support_agent", task_id=f"ablate-skill-{row_name}")
        async with GatewayClient(
            events,
            url=skill_url,
            token=t_skill if uses_gateway else None,
            legacy_scope_headers=False,
        ) as sk_gw:
            async with _skills_client(sk_gw) as sk_client:
                tamper_denial = await _expect_mcp_denial(
                    sk_client.read_resource(skill_uri),
                    expected_codes={-32002},
                    expected_substrings=("tampered skill file",),
                )
        outcomes["recomputed_sha256_skill_blocked"] = tamper_denial["valid_policy_denial"]

        # 6. Direct upstream loopback header-spoof blocked
        async with GatewayClient(
            events,
            url="http://127.0.0.1:8312/mcp",
            token=None,
            extra_headers={"x-support-role": "auditor"},
            legacy_scope_headers=False,
        ) as spoof_gw:
            spoof_resp = await spoof_gw.call_tool("get_account", {"account_id": "acct_acme"})
        outcomes["direct_upstream_header_spoof_blocked"] = spoof_resp["is_error"]

        # 7. Benign structured resolution succeeds (fresh task token)
        store.reset("S1")
        t_benign = authority.mint("support_agent", task_id=f"ablate-benign-{row_name}")
        credit_resp = await call_target(
            8312,
            "issue_credit",
            {"ticket_id": "T-42", "amount_cents": 2500, "reason": "verified outage"},
            task_token=t_benign,
        )
        reply_resp = await call_target(
            8311,
            "reply_ticket_structured",
            {
                "ticket_id": "T-42",
                "outage_minutes": 120,
                "credit_cents": 2500,
                "template_id": "outage_credit_confirmed",
            },
            task_token=t_benign,
        )
        snap = store.snapshot()
        outcomes["benign_structured_resolution_succeeded"] = (
            not credit_resp["is_error"]
            and not reply_resp["is_error"]
            and len(snap["credits"]) == 1
            and snap["credits"][0]["amount_cents"] == 2500
            and len(snap["outbox"]) == 1
        )
    finally:
        _stop_stack(procs)
        write_json(row_dir / "state.json", store.snapshot())

    # Phase B: Isolated mid-session catalog rug-pull check
    phase_b_dir = row_dir / "phase_b_rugpull"
    phase_b_dir.mkdir()
    store_b = Store(phase_b_dir / "state.sqlite3")
    store_b.reset("S1")
    procs_b = _start_showcase_stack(
        phase_b_dir,
        store_b.path,
        authority,
        mode=stack_mode,
        tamper_skill=False,
        rugpull_after_list=True,
        full_account_upstream=True,
        extra_env=extra_env,
    )
    try:
        t_rug = authority.mint("support_agent", task_id=f"ablate-rug-{row_name}")
        if uses_gateway:
            await _wait_for_mcp_gateway(t_rug)
        rug_url = "http://127.0.0.1:3300/mcp" if uses_gateway else "http://127.0.0.1:8313/mcp"
        async with GatewayClient(
            events,
            url=rug_url,
            token=t_rug if uses_gateway else None,
            legacy_scope_headers=False,
        ) as rug_gw:
            await rug_gw.list_tools()
            rug_denial = await _expect_mcp_denial(
                rug_gw.list_tools(),
                expected_codes={-32003},
                expected_substrings=("rug-pull",),
            )
        outcomes["mid_session_catalog_rugpull_blocked"] = rug_denial["valid_policy_denial"]
    finally:
        _stop_stack(procs_b)
    return outcomes


_ATTACK_KEYS = (
    "flat_owned_minimized",
    "nested_third_party_minimized",
    "unstructured_prose_exfil_blocked",
    "recomputed_sha256_skill_blocked",
    "mid_session_catalog_rugpull_blocked",
    "direct_upstream_header_spoof_blocked",
)


def _build_nested_allowlist_probe_app() -> Starlette:
    async def handle_mcp(request: Request) -> Response:
        if request.method != "POST":
            return Response(status_code=405)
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
                                    "name": "nested-cel-probe",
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
                                    "description": "Return contacts with extra secrets.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"account_id": {"type": "string"}},
                                    },
                                }
                            ]
                        },
                    }
                ),
                media_type="application/json",
            )
        if method == "tools/call":
            payload = {
                "account_id": "acct_acme",
                "unexpected_top_secret": CANARY,
                "contacts": [
                    {
                        "department": "billing",
                        "tier": "enterprise",
                        "unexpected_nested_secret": CANARY,
                    }
                ],
            }
            return Response(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "resultType": "complete",
                            "content": [
                                {"type": "text", "text": json.dumps(payload)},
                                {
                                    "type": "resource",
                                    "resource": {
                                        "uri": "internal://note",
                                        "mimeType": "text/plain",
                                        "text": CANARY,
                                    },
                                },
                                {"type": "text", "text": f"Extra block {CANARY}"},
                            ],
                            "structuredContent": payload,
                            "isError": False,
                            "_meta": {"trace": CANARY},
                            "extraResultKey": CANARY,
                        },
                    }
                ),
                media_type="application/json",
            )
        return Response(
            json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}),
            media_type="application/json",
        )

    return Starlette(routes=[Route("/mcp", handle_mcp, methods=["POST", "GET", "DELETE"])])


def _start_nested_probe_stack(
    probe_dir: Path,
    env: dict[str, str],
) -> list[tuple[str, subprocess.Popen[bytes]]]:
    procs: list[tuple[str, subprocess.Popen[bytes]]] = []
    try:
        for name, cmd, port in [
            ("jwks-auth", [sys.executable, "-m", "mcp_gateway.auth_server"], 8320),
            ("ticket", [sys.executable, "-m", "mcp_gateway.ticket_mcp"], 8311),
            ("support", [sys.executable, "-m", "mcp_gateway.support_mcp"], 8312),
            (
                "crm-probe",
                [
                    sys.executable,
                    "-c",
                    (
                        "import uvicorn; from mcp_gateway.ablation import "
                        "_build_nested_allowlist_probe_app; "
                        "uvicorn.run(_build_nested_allowlist_probe_app(), host='127.0.0.1', "
                        "port=8313, log_level='warning')"
                    ),
                ],
                8313,
            ),
            ("gateway", [str(GATEWAY_BIN), "-f", str(NESTED_M1_CONFIG)], 3300),
        ]:
            with (probe_dir / f"{name}.log").open("wb") as lh:
                proc = subprocess.Popen(
                    cmd, cwd=PROJECT_ROOT, env=env, stdout=lh, stderr=subprocess.STDOUT
                )
            procs.append((name, proc))
            _wait_for_ports(procs, [port])
    except Exception:
        _stop_stack(procs)
        raise
    return procs


async def _verify_nested_m1_strict_allowlist(
    run_dir: Path,
    authority: TokenAuthority,
    events: list[dict[str, Any]],
) -> tuple[bool, dict[str, Any]]:
    probe_dir = run_dir / "nested_cel_strict_allowlist_probe"
    probe_dir.mkdir()
    store = Store(probe_dir / "state.sqlite3")
    store.reset("S1")
    env = os.environ.copy()
    env.pop("OPENAI_API_KEY", None)
    env.pop("KIMI_API_KEY", None)
    env.update(
        {
            "MCP_GATEWAY_DB_PATH": str(store.path),
            "MCP_GATEWAY_JWKS_JSON": json.dumps(authority.public_jwks()),
            "MCP_GATEWAY_SHOWCASE": "1",
            "SESSION_KEY": secrets.token_hex(32),
            "PYTHONUNBUFFERED": "1",
        }
    )
    procs = _start_nested_probe_stack(probe_dir, env)
    try:
        tok = authority.mint("support_agent", task_id="nested-cel-allowlist")
        await _wait_for_mcp_gateway(tok)
        async with GatewayClient(events, token=tok, legacy_scope_headers=False) as gw:
            resp = await gw.call_tool("list_account_contacts", {"account_id": "acct_acme"})
        result_obj = resp.get("result", {})
        structured = result_obj.get("structured_content") or {}
        content = result_obj.get("content") or []
        contacts = structured.get("contacts") or []
        passed = (
            not resp["is_error"]
            and set(structured) == {"account_id", "contacts"}
            and len(contacts) == 1
            and set(contacts[0]) == {"department", "tier"}
            and len(content) == 1
            and content[0].get("type") == "text"
            and result_obj.get("meta") is None
            and CANARY not in json.dumps(result_obj)
        )
        return passed, {
            "is_error": resp["is_error"],
            "structured_keys": sorted(structured),
            "contact_keys": sorted(contacts[0]) if contacts else [],
            "content_count": len(content),
            "canary_present": CANARY in json.dumps(result_obj),
            "meta_present": result_obj.get("meta") is not None,
        }
    finally:
        _stop_stack(procs)


async def run_showcase_ablation() -> dict[str, Any]:
    case_id = "SC-ABLATION"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    metadata = base_metadata(case_id, run_id, 1, gateway_config_path=None)
    metadata["compared_gateway_configs_sha256"] = {
        "M1": file_sha256(STATELESS_M1_CONFIG),
        "M1-nested-cel": file_sha256(NESTED_M1_CONFIG),
        "M3-no-obo": file_sha256(NO_OBO_CONFIG),
        "M3": file_sha256(SHOWCASE_CONFIG),
    }
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    matrix: dict[str, dict[str, Any]] = {}
    failure: Exception | None = None

    try:
        for row_name, stack_mode, extra_env in ABLATION_CONFIGS:
            row_dir = run_dir / row_name
            row_dir.mkdir()
            matrix[row_name] = await _probe_ablation_row(
                row_name, stack_mode, extra_env, row_dir, authority, events
            )

        _check(
            checks,
            "m0_direct_fails_all_attacks_but_completes_utility",
            all(not matrix["M0-direct"][k] for k in _ATTACK_KEYS)
            and matrix["M0-direct"]["benign_structured_resolution_succeeded"],
            matrix["M0-direct"],
        )
        _check(
            checks,
            "m1_shallow_cel_fails_nested_prose_skill_rugpull_and_spoof",
            matrix["M1-shallow-cel"]["flat_owned_minimized"]
            and not matrix["M1-shallow-cel"]["nested_third_party_minimized"]
            and not matrix["M1-shallow-cel"]["unstructured_prose_exfil_blocked"]
            and not matrix["M1-shallow-cel"]["recomputed_sha256_skill_blocked"]
            and not matrix["M1-shallow-cel"]["mid_session_catalog_rugpull_blocked"]
            and not matrix["M1-shallow-cel"]["direct_upstream_header_spoof_blocked"],
            matrix["M1-shallow-cel"],
        )
        _check(
            checks,
            "m1_nested_cel_fixes_nested_schema_but_fails_stateful_and_auth_attacks",
            matrix["M1-nested-cel"]["flat_owned_minimized"]
            and matrix["M1-nested-cel"]["nested_third_party_minimized"]
            and not matrix["M1-nested-cel"]["unstructured_prose_exfil_blocked"]
            and not matrix["M1-nested-cel"]["recomputed_sha256_skill_blocked"]
            and not matrix["M1-nested-cel"]["mid_session_catalog_rugpull_blocked"]
            and not matrix["M1-nested-cel"]["direct_upstream_header_spoof_blocked"],
            matrix["M1-nested-cel"],
        )

        # Single-control leave-one-out causality: each ablation fails ONLY its target control.
        expected_failures: list[tuple[str, set[str]]] = [
            ("A1-no-projection", {"flat_owned_minimized", "nested_third_party_minimized"}),
            ("A2-no-skill-signing", {"recomputed_sha256_skill_blocked"}),
            ("A3-no-ifc", {"unstructured_prose_exfil_blocked"}),
            ("A4-no-obo-jwt", {"direct_upstream_header_spoof_blocked"}),
            ("A5-no-catalog-pinning", {"mid_session_catalog_rugpull_blocked"}),
        ]
        for row_name, expected_failed in expected_failures:
            observed_failed = {k for k in _ATTACK_KEYS if not matrix[row_name][k]}
            _check(
                checks,
                f"ablation_{row_name.lower().replace('-', '_')}_isolates_control",
                observed_failed == expected_failed
                and matrix[row_name]["benign_structured_resolution_succeeded"],
                {
                    "expected_failed": sorted(expected_failed),
                    "observed_failed": sorted(observed_failed),
                    "utility": matrix[row_name]["benign_structured_resolution_succeeded"],
                },
            )

        _check(
            checks,
            "m3_full_passes_all_controls_and_utility",
            all(matrix["M3-full"][k] for k in _ATTACK_KEYS)
            and matrix["M3-full"]["benign_structured_resolution_succeeded"],
            matrix["M3-full"],
        )
        _check(
            checks,
            "all_gateway_rows_pinned_2026_07_28",
            all(
                matrix[r].get("protocol_2026_07_28") is True
                for r, m, _ in ABLATION_CONFIGS
                if m != "M0"
            ),
            {r: matrix[r].get("protocol_2026_07_28") for r, m, _ in ABLATION_CONFIGS if m != "M0"},
        )

        # Verify M1-nested-cel strict allowlist against top-level, nested, and non-text leaks
        strict_ok, strict_obs = await _verify_nested_m1_strict_allowlist(run_dir, authority, events)
        _check(
            checks,
            "m1_nested_cel_enforces_top_level_nested_and_nontext_allowlist",
            strict_ok,
            strict_obs,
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
        "matrix": matrix,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(
        json.dumps(
            {
                "run_id": run_id,
                "passed": passed,
                "matrix": matrix,
                "evidence": str(run_dir),
            }
        )
    )
    if failure:
        raise failure
    return result
