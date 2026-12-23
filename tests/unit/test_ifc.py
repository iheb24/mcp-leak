from __future__ import annotations

from mcp_gateway.ifc import Confidentiality, IfcEngine


def test_ifc_allows_freetext_when_confidential_data_was_minimized() -> None:
    engine = IfcEngine()
    sub, task = "support_agent@synthetic.local", "task-clean"
    engine.record_tool_output(sub, task, "get_ticket")
    engine.record_tool_output(
        sub, task, "get_account", effective_confidentiality=Confidentiality.PUBLIC
    )
    engine.record_tool_output(sub, task, "get_service_status")

    decision = engine.check_tool_call(sub, task, "reply_ticket")
    assert decision.allowed is True
    assert decision.session_snapshot["untrusted_taint"] is True
    assert decision.session_snapshot["max_confidentiality"] == "INTERNAL"


def test_ifc_blocks_lethal_trifecta_freetext_but_allows_structured_declassification() -> None:
    engine = IfcEngine()
    sub, task = "support_agent@synthetic.local", "task-trifecta"
    engine.record_tool_output(sub, task, "get_ticket")
    engine.record_tool_output(sub, task, "get_escalation_summary")

    blocked = engine.check_tool_call(sub, task, "reply_ticket")
    assert blocked.allowed is False
    assert blocked.reason is not None and "IFC blocked" in blocked.reason
    assert blocked.remediation is not None and "reply_ticket_structured" in blocked.remediation

    # Internal state mutation and structured declassified sink remain permitted
    assert engine.check_tool_call(sub, task, "issue_credit").allowed is True
    assert engine.check_tool_call(sub, task, "reply_ticket_structured").allowed is True


def test_ifc_skill_capability_ceiling_intersects_permitted_tools() -> None:
    engine = IfcEngine()
    sub, task = "support_agent@synthetic.local", "task-triage"
    engine.apply_skill_ceiling(sub, task, "triage-only", ["get_ticket", "get_service_status"])

    assert engine.check_tool_call(sub, task, "get_ticket").allowed is True
    denied = engine.check_tool_call(sub, task, "issue_credit")
    assert denied.allowed is False
    assert denied.reason is not None and "capability ceiling" in denied.reason


def test_ifc_async_task_ownership_is_target_bound() -> None:
    engine = IfcEngine()
    sub, task = "support_agent@synthetic.local", "task-async-target"
    engine.register_async_task(sub, task, "legacy-crm", "mcp-task-42", "get_escalation_summary")

    assert engine.resolve_async_task(sub, task, "legacy-crm", "mcp-task-42") == (
        "get_escalation_summary"
    )
    assert engine.resolve_async_task(sub, task, "support", "mcp-task-42") is None
    assert engine.resolve_async_task(sub, task, "legacy-crm", "other-task-id") is None
