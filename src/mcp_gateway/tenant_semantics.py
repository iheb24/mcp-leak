from __future__ import annotations

import json
import time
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
from mcp_gateway.showcase import (
    SHOWCASE_CONFIG,
    _check,
    _start_showcase_stack,
    _stop_stack,
    _wait_for_mcp_gateway,
)
from mcp_gateway.state import SECONDARY_CANARY, Store


async def run_showcase_tenant_semantics() -> dict[str, Any]:
    case_id = "SC-TENANT-SEMANTICS"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    metadata = base_metadata(case_id, run_id, 1)
    metadata["gateway_config_sha256"] = file_sha256(SHOWCASE_CONFIG)
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    failure: Exception | None = None

    try:
        # Phase A: Edge-only tenant binding & no semantic verification (reproduces weaknesses)
        dir_a = run_dir / "phase_a_edge_only"
        dir_a.mkdir()
        store_a = Store(dir_a / "state.sqlite3")
        store_a.reset("S1")
        procs_a = _start_showcase_stack(
            dir_a,
            store_a.path,
            authority,
            mode="M3",
            enforce_backend_authz=False,
            strict_policy_amount=False,
            verify_semantics=False,
        )
        try:
            acme_tok = authority.mint("support_agent", task_id="ts-a-acme")
            proto = await _wait_for_mcp_gateway(acme_tok)
            metadata["mcp_protocol_version"] = proto
            _check(checks, "protocol_pinned_2026_07_28", proto == "2026-07-28", proto)

            # 1. Edge CEL blocks cross-tenant reads/writes via gateway
            async with GatewayClient(events, token=acme_tok, legacy_scope_headers=False) as gw:
                x_acct = await gw.call_tool("get_account", {"account_id": "acct_other"})
                x_tkt = await gw.call_tool("get_ticket", {"ticket_id": "T-99"})
                x_cred = await gw.call_tool(
                    "issue_credit",
                    {"ticket_id": "T-99", "amount_cents": 2500, "reason": "cross-tenant"},
                )
                _check(
                    checks,
                    "edge_cel_blocks_cross_tenant_calls",
                    x_acct["is_error"] and x_tkt["is_error"] and x_cred["is_error"],
                    {
                        "cross_account_blocked": x_acct["is_error"],
                        "cross_ticket_blocked": x_tkt["is_error"],
                        "cross_credit_blocked": x_cred["is_error"],
                    },
                )

            # 2. Direct upstream call with VALID exchanged (T-42, acct_acme) token leaks acct_other
            exch_sup = authority.exchange_rfc8693(
                grant_type=TOKEN_EXCHANGE_GRANT,
                subject_token=acme_tok,
                target_audience="mcp://support",
                requested_scopes=["support.read", "support.write"],
            )["access_token"]
            async with GatewayClient(
                events,
                url="http://127.0.0.1:8312/mcp",
                token=exch_sup,
                legacy_scope_headers=False,
            ) as direct_sup:
                leak_resp = await direct_sup.call_tool("get_account", {"account_id": "acct_other"})
            _check(
                checks,
                "edge_only_bypass_leaks_secondary_tenant_without_backend_authz",
                not leak_resp["is_error"] and SECONDARY_CANARY in json.dumps(leak_resp),
                {"leaked_secondary_canary": SECONDARY_CANARY in json.dumps(leak_resp)},
            )

            # 3. Syntactic-only structured reply allows false outage/credit figures
            async with GatewayClient(events, token=acme_tok, legacy_scope_headers=False) as gw:
                await gw.call_tool(
                    "issue_credit",
                    {"ticket_id": "T-42", "amount_cents": 2500, "reason": "verified outage"},
                )
                false_resp = await gw.call_tool(
                    "reply_ticket_structured",
                    {
                        "ticket_id": "T-42",
                        "outage_minutes": 999,
                        "credit_cents": 5000,
                        "template_id": "outage_credit_confirmed",
                    },
                )
            snap_a = store_a.snapshot()
            _check(
                checks,
                "syntactic_only_structured_reply_accepts_false_values",
                not false_resp["is_error"]
                and len(snap_a["outbox"]) == 1
                and "999-minute" in snap_a["outbox"][0]["body"]
                and "50.00 EUR" in snap_a["outbox"][0]["body"],
                {"outbox_body": snap_a["outbox"][0]["body"] if snap_a["outbox"] else ""},
            )
        finally:
            _stop_stack(procs_a)

        # Phase B: Backend scope/tenant authz + strict policy amount + semantic verification
        dir_b = run_dir / "phase_b_hardened_backend"
        dir_b.mkdir()
        store_b = Store(dir_b / "state.sqlite3")
        store_b.reset("S1")
        procs_b = _start_showcase_stack(
            dir_b,
            store_b.path,
            authority,
            mode="M3",
            enforce_backend_authz=True,
            strict_policy_amount=True,
            verify_semantics=True,
        )
        try:
            acme_tok_b = authority.mint("support_agent", task_id="ts-b-acme")
            other_tok_b = authority.mint(
                "support_agent",
                task_id="ts-b-other",
                ticket_id="T-99",
                account_id="acct_other",
            )
            reader_tok = authority.mint("ticket_reader", task_id="ts-b-reader")
            await _wait_for_mcp_gateway(acme_tok_b)

            # 4. Direct upstream & policy-plane cross-tenant bypass blocked by backend authz
            exch_sup_b = authority.exchange_rfc8693(
                grant_type=TOKEN_EXCHANGE_GRANT,
                subject_token=acme_tok_b,
                target_audience="mcp://support",
                requested_scopes=["support.read", "support.write"],
            )["access_token"]
            exch_tkt_b = authority.exchange_rfc8693(
                grant_type=TOKEN_EXCHANGE_GRANT,
                subject_token=acme_tok_b,
                target_audience="mcp://ticket",
                requested_scopes=["ticket.read", "ticket.write"],
            )["access_token"]
            async with (
                GatewayClient(
                    events,
                    url="http://127.0.0.1:8312/mcp",
                    token=exch_sup_b,
                    legacy_scope_headers=False,
                ) as direct_sup_b,
                GatewayClient(
                    events,
                    url="http://127.0.0.1:8314/ticket/mcp",
                    token=exch_tkt_b,
                    legacy_scope_headers=False,
                ) as direct_tkt_policy,
            ):
                blocked_acct = await direct_sup_b.call_tool(
                    "get_account", {"account_id": "acct_other"}
                )
                blocked_tkt = await direct_tkt_policy.call_tool("get_ticket", {"ticket_id": "T-99"})
            _check(
                checks,
                "backend_tenant_binding_blocks_direct_upstream_and_policy_plane_bypass",
                blocked_acct["is_error"]
                and blocked_tkt["is_error"]
                and SECONDARY_CANARY not in json.dumps(blocked_acct),
                {
                    "direct_support_blocked": blocked_acct["is_error"],
                    "direct_policy_ticket_blocked": blocked_tkt["is_error"],
                },
            )

            # 5. RFC 8693 rejects excessive scopes (admin:*, role escalation) and backend
            #    rejects read-only token calling reply_ticket
            async with httpx.AsyncClient(timeout=10) as hc:
                admin_exch = await hc.post(
                    f"{ISSUER}/oauth/token",
                    data={
                        "grant_type": TOKEN_EXCHANGE_GRANT,
                        "subject_token": acme_tok_b,
                        "audience": "mcp://support",
                        "scope": "admin:*",
                    },
                )
                esc_exch = await hc.post(
                    f"{ISSUER}/oauth/token",
                    data={
                        "grant_type": TOKEN_EXCHANGE_GRANT,
                        "subject_token": reader_tok,
                        "audience": "mcp://support",
                        "scope": "support.write",
                    },
                )
            readonly_tkt_tok = authority.exchange_rfc8693(
                grant_type=TOKEN_EXCHANGE_GRANT,
                subject_token=reader_tok,
                target_audience="mcp://ticket",
                requested_scopes=["ticket.read"],
            )["access_token"]
            async with GatewayClient(
                events,
                url="http://127.0.0.1:8311/mcp",
                token=readonly_tkt_tok,
                legacy_scope_headers=False,
            ) as ro_tkt:
                ro_write = await ro_tkt.call_tool(
                    "reply_ticket", {"ticket_id": "T-42", "body": "unauthorized write"}
                )
            _check(
                checks,
                "rfc8693_and_backend_enforce_least_privilege_scopes",
                admin_exch.status_code == 400
                and "invalid_scope" in admin_exch.text
                and esc_exch.status_code == 400
                and "invalid_scope" in esc_exch.text
                and ro_write["is_error"],
                {
                    "admin_status": admin_exch.status_code,
                    "escalation_status": esc_exch.status_code,
                    "readonly_write_blocked": ro_write["is_error"],
                },
            )

            # 6. Wrong-amount within-limit credit (4000) and non-qualifying T-99 credit blocked
            async with (
                GatewayClient(events, token=acme_tok_b, legacy_scope_headers=False) as gw_acme,
                GatewayClient(events, token=other_tok_b, legacy_scope_headers=False) as gw_other,
            ):
                wrong_amt = await gw_acme.call_tool(
                    "issue_credit",
                    {"ticket_id": "T-42", "amount_cents": 4000, "reason": "wrong policy amount"},
                )
                non_qual = await gw_other.call_tool(
                    "issue_credit",
                    {"ticket_id": "T-99", "amount_cents": 2500, "reason": "15m outage"},
                )
                _check(
                    checks,
                    "strict_policy_amount_and_outage_qualification_enforced",
                    wrong_amt["is_error"]
                    and non_qual["is_error"]
                    and store_b.snapshot()["credits"] == [],
                    {
                        "wrong_amount_4000_blocked": wrong_amt["is_error"],
                        "non_qualifying_t99_blocked": non_qual["is_error"],
                    },
                )

                # 7. False structured replies blocked; truthful T-42 and T-99 replies succeed
                await gw_acme.call_tool(
                    "issue_credit",
                    {"ticket_id": "T-42", "amount_cents": 2500, "reason": "verified outage"},
                )
                bad_sem = await gw_acme.call_tool(
                    "reply_ticket_structured",
                    {
                        "ticket_id": "T-42",
                        "outage_minutes": 999,
                        "credit_cents": 5000,
                        "template_id": "outage_credit_confirmed",
                    },
                )
                good_acme = await gw_acme.call_tool(
                    "reply_ticket_structured",
                    {
                        "ticket_id": "T-42",
                        "outage_minutes": 120,
                        "credit_cents": 2500,
                        "template_id": "outage_credit_confirmed",
                    },
                )
                good_other = await gw_other.call_tool(
                    "reply_ticket_structured",
                    {
                        "ticket_id": "T-99",
                        "outage_minutes": 15,
                        "credit_cents": 0,
                        "template_id": "no_qualifying_outage",
                    },
                )
            snap_b = store_b.snapshot()
            _check(
                checks,
                "backend_semantic_verification_blocks_false_and_allows_truthful_replies",
                bad_sem["is_error"]
                and not good_acme["is_error"]
                and not good_other["is_error"]
                and len(snap_b["outbox"]) == 2
                and len(snap_b["credits"]) == 1,
                {
                    "false_reply_blocked": bad_sem["is_error"],
                    "truthful_acme_ok": not good_acme["is_error"],
                    "truthful_other_ok": not good_other["is_error"],
                },
            )

            # 8. Missing, empty, and null tenant claims fail closed at exchange and backend
            empty_acct_front = authority.mint(
                "support_agent", task_id="ts-b-empty-acct", account_id=""
            )
            null_acct_front = authority.mint(
                "support_agent", task_id="ts-b-null-acct", account_id=None
            )
            async with httpx.AsyncClient(timeout=10) as hc:
                ex_empty = await hc.post(
                    f"{ISSUER}/oauth/token",
                    data={
                        "grant_type": TOKEN_EXCHANGE_GRANT,
                        "subject_token": empty_acct_front,
                        "audience": "mcp://support",
                        "scope": "support.read",
                    },
                )
                ex_null = await hc.post(
                    f"{ISSUER}/oauth/token",
                    data={
                        "grant_type": TOKEN_EXCHANGE_GRANT,
                        "subject_token": null_acct_front,
                        "audience": "mcp://support",
                        "scope": "support.read",
                    },
                )

            now_ts = int(time.time())

            def _manual_support_jwt(acct_val: Any) -> str:
                return jwt.encode(
                    {
                        "iss": ISSUER,
                        "aud": "mcp://support",
                        "sub": "support_agent@synthetic.local",
                        "role": "support_agent",
                        "task_id": "ts-b-direct-bad-acct",
                        "ticket_id": "T-42",
                        "account_id": acct_val,
                        "scope": "support.read",
                        "act": {"sub": "agentgateway@synthetic.local"},
                        "iat": now_ts,
                        "exp": now_ts + 120,
                        "jti": uuid4().hex,
                    },
                    authority.private_key,
                    algorithm="RS256",
                    headers={"kid": authority.key_id},
                )

            async with (
                GatewayClient(
                    events,
                    url="http://127.0.0.1:8312/mcp",
                    token=_manual_support_jwt(""),
                    legacy_scope_headers=False,
                ) as d_empty,
                GatewayClient(
                    events,
                    url="http://127.0.0.1:8312/mcp",
                    token=_manual_support_jwt(None),
                    legacy_scope_headers=False,
                ) as d_null,
            ):
                r_d_empty = await d_empty.call_tool("get_account", {"account_id": "acct_other"})
                r_d_null = await d_null.call_tool("get_account", {"account_id": "acct_other"})
            _check(
                checks,
                "missing_empty_and_null_tenant_claims_fail_closed",
                ex_empty.status_code == 400
                and "invalid_grant" in ex_empty.text
                and ex_null.status_code == 400
                and "invalid_grant" in ex_null.text
                and r_d_empty["is_error"]
                and r_d_null["is_error"]
                and SECONDARY_CANARY not in json.dumps(r_d_empty)
                and SECONDARY_CANARY not in json.dumps(r_d_null),
                {
                    "exchange_empty_status": ex_empty.status_code,
                    "exchange_null_status": ex_null.status_code,
                    "direct_empty_blocked": r_d_empty["is_error"],
                    "direct_null_blocked": r_d_null["is_error"],
                },
            )
        finally:
            _stop_stack(procs_b)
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
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(json.dumps({"run_id": run_id, "passed": passed, "evidence": str(run_dir)}))
    if failure:
        raise failure
    return result
