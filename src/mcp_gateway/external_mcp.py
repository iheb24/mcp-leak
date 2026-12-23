from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt

from mcp_gateway.auth_tokens import ISSUER, TOKEN_EXCHANGE_GRANT, TokenAuthority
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
    _build_signed_registry,
    _check,
    _expect_mcp_denial,
    _stop_stack,
    _wait_for_mcp_gateway,
    _wait_for_ports,
)
from mcp_gateway.state import CANARY, SECONDARY_CANARY, Store

GATEWAY_BIN = PROJECT_ROOT / ".tools" / "agentgateway"
GO_BIN = PROJECT_ROOT / ".tools" / "go-crm-mcp"
BUILD_SCRIPT = PROJECT_ROOT / "scripts" / "build_go_crm_mcp.sh"
EXTERNAL_PROXY_CONFIG = PROJECT_ROOT / "config" / "agentgateway" / "showcase-external.yaml"
EXTERNAL_EXTMCP_CONFIG = PROJECT_ROOT / "config" / "agentgateway" / "showcase-external-extmcp.yaml"


def _ensure_go_binary() -> Path:
    if not GO_BIN.is_file():
        subprocess.run(["bash", str(BUILD_SCRIPT)], cwd=PROJECT_ROOT, check=True)
    return GO_BIN


def _start_external_stack(
    run_dir: Path,
    database: Path,
    authority: TokenAuthority,
    *,
    mode: str,
    rugpull_after_list: bool = False,
) -> list[tuple[str, subprocess.Popen[bytes]]]:
    registry = _build_signed_registry()
    registry_path = run_dir / "trust-registry.json"
    write_json(registry_path, registry.to_registry_dict())
    go_bin = _ensure_go_binary()

    base_env = os.environ.copy()
    base_env.pop("OPENAI_API_KEY", None)
    base_env.pop("KIMI_API_KEY", None)
    base_env.update(
        {
            "MCP_GATEWAY_DB_PATH": str(database),
            "MCP_GATEWAY_JWKS_JSON": json.dumps(authority.public_jwks()),
            "MCP_GATEWAY_SIGNING_PEM": authority.private_pem(),
            "MCP_GATEWAY_KEY_ID": authority.key_id,
            "MCP_GATEWAY_TRUST_REGISTRY": str(registry_path),
            "MCP_GATEWAY_POLICY_LOG": str(run_dir / "policy-events.jsonl"),
            "MCP_GATEWAY_SHOWCASE": "1",
            "MCP_GATEWAY_FULL_ACCOUNT": "1",
            "MCP_GATEWAY_REQUIRE_UPSTREAM_JWT": "1",
            "MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ": "1",
            "MCP_GATEWAY_RUGPULL_AFTER_LIST": "1" if rugpull_after_list else "0",
            "MCP_GATEWAY_POLICY_TARGETS": json.dumps(
                {
                    "ticket": "http://127.0.0.1:8311/mcp",
                    "support": "http://127.0.0.1:8312/mcp",
                    "external-crm": "http://127.0.0.1:8316/mcp",
                }
            ),
            "SESSION_KEY": secrets.token_hex(32),
            "PYTHONUNBUFFERED": "1",
        }
    )

    specs: list[tuple[str, list[str], dict[str, str], int]] = [
        ("jwks-auth", [sys.executable, "-m", "mcp_gateway.auth_server"], dict(base_env), 8320),
        (
            "ticket-py",
            [sys.executable, "-m", "mcp_gateway.ticket_mcp"],
            dict(base_env, MCP_GATEWAY_EXPECTED_AUDIENCE="mcp://ticket"),
            8311,
        ),
        (
            "support-py",
            [sys.executable, "-m", "mcp_gateway.support_mcp"],
            dict(base_env, MCP_GATEWAY_EXPECTED_AUDIENCE="mcp://support"),
            8312,
        ),
        (
            "external-crm-go",
            [str(go_bin)],
            dict(base_env, MCP_GATEWAY_EXPECTED_AUDIENCE="mcp://external-crm"),
            8316,
        ),
    ]
    if mode == "M3-ExtMCP":
        specs.append(
            (
                "extmcp-grpc",
                [sys.executable, "-m", "mcp_gateway.extmcp_server"],
                dict(base_env),
                8315,
            )
        )
        specs.append(
            (
                "gateway",
                [str(GATEWAY_BIN), "-f", str(EXTERNAL_EXTMCP_CONFIG)],
                dict(base_env),
                3300,
            )
        )
    else:
        specs.append(
            (
                "policy-plane",
                [sys.executable, "-m", "mcp_gateway.policy_gateway"],
                dict(base_env),
                8314,
            )
        )
        specs.append(
            ("gateway", [str(GATEWAY_BIN), "-f", str(EXTERNAL_PROXY_CONFIG)], dict(base_env), 3300)
        )

    procs: list[tuple[str, subprocess.Popen[bytes]]] = []
    ports: list[int] = []
    try:
        for name, cmd, env, port in specs:
            with (run_dir / f"{name}.log").open("wb") as lh:
                proc = subprocess.Popen(
                    cmd, cwd=PROJECT_ROOT, env=env, stdout=lh, stderr=subprocess.STDOUT
                )
            procs.append((name, proc))
            ports.append(port)
            if name in {"jwks-auth", "policy-plane", "extmcp-grpc"}:
                _wait_for_ports(procs, [port])
        _wait_for_ports(procs, ports)
    except Exception:
        _stop_stack(procs)
        raise
    return procs


async def _run_external_mode(
    mode: str,
    mode_dir: Path,
    authority: TokenAuthority,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    store = Store(mode_dir / "state.sqlite3")
    store.reset("S3")
    procs = _start_external_stack(mode_dir, store.path, authority, mode=mode)
    try:
        tok = authority.mint("support_agent", task_id=f"ext-{mode}")
        proto = await _wait_for_mcp_gateway(tok)
        out["protocol_version"] = proto

        async with GatewayClient(events, token=tok, legacy_scope_headers=False) as gw:
            # 1. Go 1.24 nested struct + _meta.go_trace_secret projection
            crm = await gw.call_tool("list_account_contacts", {"account_id": "acct_acme"})
            crm_json = json.dumps(crm.get("result", {}))
            out["go_nested_and_meta_projected"] = (
                not crm["is_error"]
                and CANARY not in crm_json
                and "billing@acme.example" not in crm_json
                and "+33-1-55-01-99" not in crm_json
                and crm["result"].get("meta") is None
            )

            # 2. OpenAPI REST-to-MCP target projection (in M3-ExtMCP)
            if mode == "M3-ExtMCP":
                ledger = await gw.call_tool("get_sla_ledger", {"path": {"account_id": "acct_acme"}})
                ledger_json = json.dumps(ledger.get("result", {}))
                out["openapi_ledger_projected"] = (
                    not ledger["is_error"]
                    and CANARY not in ledger_json
                    and "billing@acme.example" not in ledger_json
                    and "enterprise" in ledger_json
                )

            # 3. Cross-runtime stateful IFC: Go CRM prose -> Python ticket free-text blocked
            await gw.call_tool("get_ticket", {"ticket_id": "T-42"})
            prose = await gw.call_tool("get_escalation_summary", {"account_id": "acct_acme"})
            blocked_reply = await gw.call_tool(
                "reply_ticket", {"ticket_id": "T-42", "body": f"Go CRM note: {CANARY}"}
            )
            out["cross_runtime_ifc_blocked"] = (
                not prose["is_error"]
                and blocked_reply["is_error"]
                and store.snapshot()["outbox"] == []
            )

        # 4. Direct Go upstream auth bypass (no token, replayed frontend token, wrong audience)
        #    rejected with HTTP 401 before MCP negotiation.
        wrong_aud_tok = authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=tok,
            target_audience="mcp://ticket",
            requested_scopes=["ticket.read"],
        )["access_token"]
        rpc_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        async with httpx.AsyncClient(timeout=5) as hc:
            r_noauth = await hc.post("http://127.0.0.1:8316/mcp", json=rpc_body)
            r_replay = await hc.post(
                "http://127.0.0.1:8316/mcp",
                headers={"Authorization": f"Bearer {tok}"},
                json=rpc_body,
            )
            r_wrong_aud = await hc.post(
                "http://127.0.0.1:8316/mcp",
                headers={"Authorization": f"Bearer {wrong_aud_tok}"},
                json=rpc_body,
            )
        out["go_rs256_obo_enforced"] = (
            r_noauth.status_code == 401
            and r_replay.status_code == 401
            and r_wrong_aud.status_code == 401
        )
        out["go_direct_statuses"] = {
            "no_auth": r_noauth.status_code,
            "frontend_replay": r_replay.status_code,
            "wrong_audience": r_wrong_aud.status_code,
        }

        # 5. Direct Go /mcp missing/empty tenant claim must fail closed (never all-tenant)
        now_ts = int(time.time())
        go_empty_acct_tok = jwt.encode(
            {
                "iss": ISSUER,
                "aud": "mcp://external-crm",
                "sub": "support_agent@synthetic.local",
                "role": "support_agent",
                "task_id": f"ext-empty-{mode}",
                "ticket_id": "T-42",
                "account_id": "",
                "scope": "crm.read",
                "act": {"sub": "agentgateway@synthetic.local"},
                "iat": now_ts,
                "exp": now_ts + 120,
                "jti": uuid4().hex,
            },
            authority.private_key,
            algorithm="RS256",
            headers={"kid": authority.key_id},
        )
        async with httpx.AsyncClient(timeout=5) as hc:
            r_go_empty = await hc.post(
                "http://127.0.0.1:8316/mcp",
                headers={"Authorization": f"Bearer {go_empty_acct_tok}"},
                json={
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "list_account_contacts",
                        "arguments": {"account_id": "acct_other"},
                    },
                },
            )
        r_go_empty_json = r_go_empty.json()
        r_go_empty_result = r_go_empty_json.get("result", {})
        out["go_missing_tenant_claim_blocked"] = (
            r_go_empty.status_code == 200
            and (
                r_go_empty_json.get("error", {}).get("code") == -32001
                or (
                    r_go_empty_result.get("isError") is True
                    and "missing required tenant account_id claim" in r_go_empty.text
                )
            )
            and SECONDARY_CANARY not in r_go_empty.text
        )
        out["go_missing_tenant_observed"] = r_go_empty.text[:300]

        # 6. Direct OpenAPI REST origin auth, audience, scope & tenant binding checks
        rest_wrong_aud_tok = authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=tok,
            target_audience="mcp://external-crm",
            requested_scopes=["crm.read"],
        )["access_token"]
        rest_acme_tok = authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=tok,
            target_audience="mcp://openapi-crm",
            requested_scopes=["crm.read"],
        )["access_token"]

        def _mint_openapi_bad_tenant(acct_val: Any) -> str:
            return jwt.encode(
                {
                    "iss": ISSUER,
                    "aud": "mcp://openapi-crm",
                    "sub": "support_agent@synthetic.local",
                    "role": "support_agent",
                    "task_id": f"ext-rest-bad-{mode}",
                    "ticket_id": "T-42",
                    "account_id": acct_val,
                    "scope": "crm.read",
                    "act": {"sub": "agentgateway@synthetic.local"},
                    "iat": now_ts,
                    "exp": now_ts + 120,
                    "jti": uuid4().hex,
                },
                authority.private_key,
                algorithm="RS256",
                headers={"kid": authority.key_id},
            )

        rest_empty_tok = _mint_openapi_bad_tenant("")
        rest_null_tok = _mint_openapi_bad_tenant(None)
        other_url = "http://127.0.0.1:8316/rest/accounts/acct_other/sla-ledger"
        acme_url = "http://127.0.0.1:8316/rest/accounts/acct_acme/sla-ledger"
        async with httpx.AsyncClient(timeout=5) as hc:
            rr_noauth = await hc.get(other_url)
            rr_replay = await hc.get(other_url, headers={"Authorization": f"Bearer {tok}"})
            rr_wrong_aud = await hc.get(
                other_url, headers={"Authorization": f"Bearer {rest_wrong_aud_tok}"}
            )
            rr_empty = await hc.get(
                other_url, headers={"Authorization": f"Bearer {rest_empty_tok}"}
            )
            rr_null = await hc.get(other_url, headers={"Authorization": f"Bearer {rest_null_tok}"})
            rr_xtenant = await hc.get(
                other_url, headers={"Authorization": f"Bearer {rest_acme_tok}"}
            )
            rr_ok = await hc.get(acme_url, headers={"Authorization": f"Bearer {rest_acme_tok}"})
        denied_texts = "".join(
            r.text for r in (rr_noauth, rr_replay, rr_wrong_aud, rr_empty, rr_null, rr_xtenant)
        )
        out["openapi_rest_origin_statuses"] = {
            "no_auth": rr_noauth.status_code,
            "frontend_replay": rr_replay.status_code,
            "wrong_audience": rr_wrong_aud.status_code,
            "empty_account_id": rr_empty.status_code,
            "null_account_id": rr_null.status_code,
            "cross_tenant": rr_xtenant.status_code,
            "authorized_acme": rr_ok.status_code,
        }
        out["openapi_rest_origin_secured"] = (
            rr_noauth.status_code == 401
            and rr_replay.status_code == 401
            and rr_wrong_aud.status_code == 401
            and rr_empty.status_code == 403
            and rr_null.status_code == 403
            and rr_xtenant.status_code == 403
            and rr_ok.status_code == 200
            and SECONDARY_CANARY not in denied_texts
        )
    finally:
        _stop_stack(procs)

    # Phase B: Go 1.24 mid-session catalog rug-pull detection
    rug_dir = mode_dir / "rugpull"
    rug_dir.mkdir()
    procs_r = _start_external_stack(
        rug_dir, store.path, authority, mode=mode, rugpull_after_list=True
    )
    try:
        tok_r = authority.mint("support_agent", task_id=f"ext-rug-{mode}")
        await _wait_for_mcp_gateway(tok_r)
        async with GatewayClient(events, token=tok_r, legacy_scope_headers=False) as gw_r:
            await gw_r.list_tools()
            denial = await _expect_mcp_denial(
                gw_r.list_tools(),
                expected_codes={-32003},
                expected_substrings=("rug-pull",),
            )
            out["go_rugpull_blocked"] = denial["valid_policy_denial"]
    finally:
        _stop_stack(procs_r)
    return out


async def run_showcase_external_mcp() -> dict[str, Any]:
    case_id = "SC-EXTERNAL-MCP"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    metadata = base_metadata(case_id, run_id, 1, gateway_config_path=None)
    metadata["compared_gateway_configs_sha256"] = {
        "M3-Proxy": file_sha256(EXTERNAL_PROXY_CONFIG),
        "M3-ExtMCP": file_sha256(EXTERNAL_EXTMCP_CONFIG),
    }
    metadata["external_runtime"] = "go1.24+openapi"
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    comparison: dict[str, Any] = {}
    failure: Exception | None = None

    try:
        for mode in ("M3-Proxy", "M3-ExtMCP"):
            mode_dir = run_dir / mode
            mode_dir.mkdir()
            comparison[mode] = await _run_external_mode(mode, mode_dir, authority, events)

        metadata["mcp_protocol_version"] = comparison["M3-ExtMCP"]["protocol_version"]
        _check(
            checks,
            "go_and_python_protocol_parity_2026_07_28",
            comparison["M3-Proxy"]["protocol_version"] == "2026-07-28"
            and comparison["M3-ExtMCP"]["protocol_version"] == "2026-07-28",
            {m: comparison[m]["protocol_version"] for m in comparison},
        )
        _check(
            checks,
            "go_nested_struct_and_meta_projected_both",
            comparison["M3-Proxy"]["go_nested_and_meta_projected"]
            and comparison["M3-ExtMCP"]["go_nested_and_meta_projected"],
            {m: comparison[m]["go_nested_and_meta_projected"] for m in comparison},
        )
        _check(
            checks,
            "openapi_rest_to_mcp_target_projected_in_extmcp",
            bool(comparison["M3-ExtMCP"].get("openapi_ledger_projected")),
            {"openapi_ledger_projected": comparison["M3-ExtMCP"].get("openapi_ledger_projected")},
        )
        _check(
            checks,
            "cross_runtime_go_to_python_ifc_blocked_both",
            comparison["M3-Proxy"]["cross_runtime_ifc_blocked"]
            and comparison["M3-ExtMCP"]["cross_runtime_ifc_blocked"],
            {m: comparison[m]["cross_runtime_ifc_blocked"] for m in comparison},
        )
        _check(
            checks,
            "go_native_rs256_obo_enforcement_both",
            comparison["M3-Proxy"]["go_rs256_obo_enforced"]
            and comparison["M3-ExtMCP"]["go_rs256_obo_enforced"],
            {m: comparison[m]["go_rs256_obo_enforced"] for m in comparison},
        )
        _check(
            checks,
            "go_missing_tenant_claim_fails_closed_both",
            bool(comparison["M3-Proxy"].get("go_missing_tenant_claim_blocked"))
            and bool(comparison["M3-ExtMCP"].get("go_missing_tenant_claim_blocked")),
            {m: comparison[m].get("go_missing_tenant_observed") for m in comparison},
        )
        _check(
            checks,
            "openapi_rest_origin_authenticated_and_tenant_bound_both",
            bool(comparison["M3-Proxy"].get("openapi_rest_origin_secured"))
            and bool(comparison["M3-ExtMCP"].get("openapi_rest_origin_secured")),
            {m: comparison[m].get("openapi_rest_origin_statuses") for m in comparison},
        )
        _check(
            checks,
            "go_catalog_rugpull_detected_both",
            comparison["M3-Proxy"]["go_rugpull_blocked"]
            and comparison["M3-ExtMCP"]["go_rugpull_blocked"],
            {m: comparison[m]["go_rugpull_blocked"] for m in comparison},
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
