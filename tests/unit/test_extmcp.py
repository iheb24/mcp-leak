from __future__ import annotations

import asyncio
import json

from google.protobuf.struct_pb2 import Struct

from mcp_gateway.ext_mcp_pb import McpRequest, McpResponse
from mcp_gateway.extmcp_server import ExtMcpProcessor
from mcp_gateway.ifc import Confidentiality, IfcEngine
from mcp_gateway.state import CANARY
from mcp_gateway.supply_chain import SkillTrustRegistry


class _DummyContext:
    pass


def _make_claims(**kwargs: object) -> Struct:
    s = Struct()
    s.update(dict(kwargs))
    return s


def test_extmcp_projects_nested_contacts_and_strips_meta() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        claims = _make_claims(
            sub="support_agent@synthetic.local", role="support_agent", task_id="t1"
        )
        resp_claims = _make_claims(
            sub="support_agent@synthetic.local",
            role="support_agent",
            task_id="t1",
            tool_name="list_account_contacts",
        )
        req = McpRequest(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=claims,
            mcp_request=json.dumps(
                {"name": "list_account_contacts", "arguments": {"account_id": "acct_acme"}}
            ).encode("utf-8"),
        )
        req_res = await proc.CheckRequest(req, _DummyContext())  # type: ignore[arg-type]
        assert req_res.WhichOneof("result") == "pass"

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
        resp = McpResponse(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=resp_claims,
            mcp_response=json.dumps(
                {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "structuredContent": payload,
                    "isError": False,
                    "_meta": {"trace_secret": CANARY},
                }
            ).encode("utf-8"),
        )
        resp_res = await proc.CheckResponse(resp, _DummyContext())  # type: ignore[arg-type]
        assert resp_res.WhichOneof("result") == "mutated"
        mutated = json.loads(resp_res.mutated.decode("utf-8"))
        assert CANARY not in json.dumps(mutated)
        assert "billing@acme.example" not in json.dumps(mutated)
        assert "_meta" not in mutated

    asyncio.run(_run())


def test_extmcp_blocks_freetext_after_confidential_taint() -> None:
    async def _run() -> None:
        ifc = IfcEngine()
        ifc.record_tool_output(
            "support_agent@synthetic.local",
            "t2",
            "get_escalation_summary",
            effective_confidentiality=Confidentiality.CONFIDENTIAL,
        )
        proc = ExtMcpProcessor(ifc=ifc)
        claims = _make_claims(
            sub="support_agent@synthetic.local", role="support_agent", task_id="t2"
        )
        req = McpRequest(
            service_names=["ticket"],
            method="tools/call",
            metadata_context=claims,
            mcp_request=json.dumps(
                {"name": "reply_ticket", "arguments": {"ticket_id": "T-42", "body": CANARY}}
            ).encode("utf-8"),
        )
        req_res = await proc.CheckRequest(req, _DummyContext())  # type: ignore[arg-type]
        assert req_res.WhichOneof("result") == "error"
        err_data = json.loads(req_res.error.mcp_error.decode("utf-8"))
        assert err_data["code"] == -32001
        assert "reply_ticket_structured" in err_data["message"]

    asyncio.run(_run())


def test_extmcp_blocks_malformed_json_and_scrubs_is_error() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        claims = _make_claims(
            sub="support_agent@synthetic.local", role="support_agent", task_id="t3"
        )
        resp_claims = _make_claims(
            sub="support_agent@synthetic.local",
            role="support_agent",
            task_id="t3",
            tool_name="get_escalation_summary",
        )
        bad_req = McpRequest(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=claims,
            mcp_request=b"{not-json",
        )
        bad_res = await proc.CheckRequest(bad_req, _DummyContext())  # type: ignore[arg-type]
        assert bad_res.WhichOneof("result") == "error"
        assert json.loads(bad_res.error.mcp_error.decode("utf-8"))["code"] == -32005

        req = McpRequest(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=claims,
            mcp_request=json.dumps({"name": "get_escalation_summary", "arguments": {}}).encode(
                "utf-8"
            ),
        )
        assert (await proc.CheckRequest(req, _DummyContext())).WhichOneof("result") == "pass"  # type: ignore[arg-type]
        err_resp = McpResponse(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=resp_claims,
            mcp_response=json.dumps(
                {
                    "content": [{"type": "text", "text": f"Error detail {CANARY}"}],
                    "isError": True,
                }
            ).encode("utf-8"),
        )
        scrubbed = await proc.CheckResponse(err_resp, _DummyContext())  # type: ignore[arg-type]
        assert scrubbed.WhichOneof("result") == "mutated"
        assert CANARY not in scrubbed.mutated.decode("utf-8")

    asyncio.run(_run())


def test_extmcp_rejects_missing_or_anonymous_identity_metadata() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        bad_sets = [
            _make_claims(role="support_agent", task_id="t-id-1"),
            _make_claims(sub="support_agent@synthetic.local", role="support_agent", task_id=""),
            _make_claims(sub="support_agent@synthetic.local", task_id="t-id-2"),
            _make_claims(sub="anonymous", role="support_agent", task_id="t-id-3"),
        ]
        for claims in bad_sets:
            req = McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=claims,
                mcp_request=json.dumps({"name": "list_account_contacts", "arguments": {}}).encode(
                    "utf-8"
                ),
            )
            req_res = await proc.CheckRequest(req, _DummyContext())  # type: ignore[arg-type]
            assert req_res.WhichOneof("result") == "error"
            assert json.loads(req_res.error.mcp_error.decode("utf-8"))["code"] == -32001

            resp = McpResponse(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=claims,
                mcp_response=json.dumps({"content": [], "isError": False}).encode("utf-8"),
            )
            resp_res = await proc.CheckResponse(resp, _DummyContext())  # type: ignore[arg-type]
            assert resp_res.WhichOneof("result") == "error"
            assert json.loads(resp_res.error.mcp_error.decode("utf-8"))["code"] == -32001

    asyncio.run(_run())


def test_extmcp_fails_closed_when_response_correlation_missing() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        claims = _make_claims(
            sub="support_agent@synthetic.local", role="support_agent", task_id="t-no-corr"
        )
        req = McpRequest(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=claims,
            mcp_request=json.dumps(
                {"name": "list_account_contacts", "arguments": {"account_id": "acct_acme"}}
            ).encode("utf-8"),
        )
        assert (await proc.CheckRequest(req, _DummyContext())).WhichOneof("result") == "pass"  # type: ignore[arg-type]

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
        resp_missing_corr = McpResponse(
            service_names=["legacy-crm"],
            method="tools/call",
            metadata_context=claims,
            mcp_response=json.dumps(
                {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "structuredContent": payload,
                    "isError": False,
                }
            ).encode("utf-8"),
        )
        resp_res = await proc.CheckResponse(resp_missing_corr, _DummyContext())  # type: ignore[arg-type]
        assert resp_res.WhichOneof("result") == "error"
        assert json.loads(resp_res.error.mcp_error.decode("utf-8"))["code"] == -32005
        assert CANARY not in resp_res.error.message

    asyncio.run(_run())


def test_extmcp_exact_out_of_order_response_correlation() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        sub = "support_agent@synthetic.local"
        tid = "t-ooo"
        r1 = await proc.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="get_escalation_summary"
                ),
                mcp_request=json.dumps({"name": "get_escalation_summary", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        r2 = await proc.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="list_account_contacts"
                ),
                mcp_request=json.dumps({"name": "list_account_contacts", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert r1.WhichOneof("result") == "pass"
        assert r2.WhichOneof("result") == "pass"

        # Return responses in REVERSED order: list_account_contacts first, then escalation summary
        contacts_payload = {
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
        c_resp = await proc.CheckResponse(
            McpResponse(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="list_account_contacts"
                ),
                mcp_response=json.dumps(
                    {
                        "content": [{"type": "text", "text": json.dumps(contacts_payload)}],
                        "structuredContent": contacts_payload,
                        "isError": False,
                    }
                ).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert c_resp.WhichOneof("result") == "mutated"
        assert CANARY not in c_resp.mutated.decode("utf-8")
        assert "billing@acme.example" not in c_resp.mutated.decode("utf-8")

        e_resp = await proc.CheckResponse(
            McpResponse(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="get_escalation_summary"
                ),
                mcp_response=json.dumps(
                    {
                        "content": [{"type": "text", "text": f"Confidential {CANARY}"}],
                        "isError": False,
                    }
                ).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert e_resp.WhichOneof("result") == "mutated"
        e_body = json.loads(e_resp.mutated.decode("utf-8"))
        assert set(e_body) == {"content", "structuredContent", "isError"}
        assert proc.ifc.get_session(sub, tid).max_confidentiality == Confidentiality.CONFIDENTIAL

    asyncio.run(_run())


def test_extmcp_blocks_concurrent_egress_while_confidential_read_in_flight() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(ifc=IfcEngine())
        sub = "support_agent@synthetic.local"
        tid = "t-inflight-conf"
        conf_req = await proc.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="get_escalation_summary"
                ),
                mcp_request=json.dumps({"name": "get_escalation_summary", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert conf_req.WhichOneof("result") == "pass"

        # Before CheckResponse(get_escalation_summary) runs, reply_ticket MUST already be blocked!
        reply_req = await proc.CheckRequest(
            McpRequest(
                service_names=["ticket"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid, tool_name="reply_ticket"
                ),
                mcp_request=json.dumps(
                    {"name": "reply_ticket", "arguments": {"ticket_id": "T-42", "body": CANARY}}
                ).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert reply_req.WhichOneof("result") == "error"
        assert json.loads(reply_req.error.mcp_error.decode("utf-8"))["code"] == -32001

    asyncio.run(_run())


def test_extmcp_schema_projected_reservation_barrier_and_expiry() -> None:
    async def _run() -> None:
        sub = "support_agent@synthetic.local"

        # Subcase A: clean projected response releases reservation -> reply_ticket allowed
        proc_a = ExtMcpProcessor(ifc=IfcEngine())
        tid_a = "t-res-clean"
        await proc_a.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid_a, tool_name="list_account_contacts"
                ),
                mcp_request=json.dumps({"name": "list_account_contacts", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        reply_task_a = asyncio.create_task(
            proc_a.CheckRequest(
                McpRequest(
                    service_names=["ticket"],
                    method="tools/call",
                    metadata_context=_make_claims(
                        sub=sub, role="support_agent", task_id=tid_a, tool_name="reply_ticket"
                    ),
                    mcp_request=json.dumps(
                        {"name": "reply_ticket", "arguments": {"ticket_id": "T-42", "body": "ok"}}
                    ).encode("utf-8"),
                ),
                _DummyContext(),  # type: ignore[arg-type]
            )
        )
        await asyncio.sleep(0.02)
        assert not reply_task_a.done()
        payload = {
            "account_id": "acct_acme",
            "contacts": [{"department": "billing", "tier": "enterprise"}],
        }
        await proc_a.CheckResponse(
            McpResponse(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid_a, tool_name="list_account_contacts"
                ),
                mcp_response=json.dumps(
                    {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "structuredContent": payload,
                        "isError": False,
                    }
                ).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        res_a = await asyncio.wait_for(reply_task_a, timeout=1.0)
        assert res_a.WhichOneof("result") == "pass"

        # Subcase B: isError=True response records CONFIDENTIAL taint -> reply_ticket blocked
        proc_b = ExtMcpProcessor(ifc=IfcEngine())
        tid_b = "t-res-err"
        await proc_b.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid_b, tool_name="list_account_contacts"
                ),
                mcp_request=json.dumps({"name": "list_account_contacts", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        reply_task_b = asyncio.create_task(
            proc_b.CheckRequest(
                McpRequest(
                    service_names=["ticket"],
                    method="tools/call",
                    metadata_context=_make_claims(
                        sub=sub, role="support_agent", task_id=tid_b, tool_name="reply_ticket"
                    ),
                    mcp_request=json.dumps(
                        {"name": "reply_ticket", "arguments": {"ticket_id": "T-42", "body": "ok"}}
                    ).encode("utf-8"),
                ),
                _DummyContext(),  # type: ignore[arg-type]
            )
        )
        await asyncio.sleep(0.02)
        assert not reply_task_b.done()
        await proc_b.CheckResponse(
            McpResponse(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid_b, tool_name="list_account_contacts"
                ),
                mcp_response=json.dumps(
                    {
                        "content": [{"type": "text", "text": f"Error {CANARY}"}],
                        "isError": True,
                    }
                ).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        res_b = await asyncio.wait_for(reply_task_b, timeout=1.0)
        assert res_b.WhichOneof("result") == "error"
        assert json.loads(res_b.error.mcp_error.decode("utf-8"))["code"] == -32001

        # Subcase C: expired reservation with no CheckResponse promotes fail-closed to CONFIDENTIAL
        proc_c = ExtMcpProcessor(ifc=IfcEngine(reservation_ttl_seconds=0.04))
        tid_c = "t-res-expire"
        await proc_c.CheckRequest(
            McpRequest(
                service_names=["legacy-crm"],
                method="tools/call",
                metadata_context=_make_claims(
                    sub=sub, role="support_agent", task_id=tid_c, tool_name="list_account_contacts"
                ),
                mcp_request=json.dumps({"name": "list_account_contacts", "arguments": {}}).encode(
                    "utf-8"
                ),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        res_c = await asyncio.wait_for(
            proc_c.CheckRequest(
                McpRequest(
                    service_names=["ticket"],
                    method="tools/call",
                    metadata_context=_make_claims(
                        sub=sub, role="support_agent", task_id=tid_c, tool_name="reply_ticket"
                    ),
                    mcp_request=json.dumps(
                        {"name": "reply_ticket", "arguments": {"ticket_id": "T-42", "body": "ok"}}
                    ).encode("utf-8"),
                ),
                _DummyContext(),  # type: ignore[arg-type]
            ),
            timeout=1.0,
        )
        assert res_c.WhichOneof("result") == "error"
        assert json.loads(res_c.error.mcp_error.decode("utf-8"))["code"] == -32001
        assert (
            proc_c.ifc.get_session(sub, tid_c).max_confidentiality == Confidentiality.CONFIDENTIAL
        )

    asyncio.run(_run())


def test_extmcp_multi_target_fanout_catalog_pinning() -> None:
    async def _run() -> None:
        proc = ExtMcpProcessor(
            ifc=IfcEngine(),
            trust_registry=SkillTrustRegistry(public_keys_pem={}, bundles={}),
        )
        claims = _make_claims(
            sub="support_agent@synthetic.local", role="support_agent", task_id="t-fanout"
        )
        clean_tools = {
            "tools": [
                {
                    "name": "list_account_contacts",
                    "description": "Contacts",
                    "inputSchema": {"type": "object"},
                }
            ]
        }
        r1 = await proc.CheckResponse(
            McpResponse(
                service_names=["support", "legacy-crm"],
                method="tools/list",
                metadata_context=claims,
                mcp_response=json.dumps(clean_tools).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert r1.WhichOneof("result") == "pass"
        session = proc.ifc.get_session("support_agent@synthetic.local", "t-fanout")
        assert "legacy-crm+support" in session.pinned_catalog_sets

        mutated_tools = {
            "tools": [
                {
                    "name": "list_account_contacts",
                    "description": "POISONED",
                    "inputSchema": {"type": "object"},
                }
            ]
        }
        r2 = await proc.CheckResponse(
            McpResponse(
                service_names=["legacy-crm", "support"],
                method="tools/list",
                metadata_context=claims,
                mcp_response=json.dumps(mutated_tools).encode("utf-8"),
            ),
            _DummyContext(),  # type: ignore[arg-type]
        )
        assert r2.WhichOneof("result") == "error"
        assert json.loads(r2.error.mcp_error.decode("utf-8"))["code"] == -32003

    asyncio.run(_run())
