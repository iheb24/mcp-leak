from __future__ import annotations

import asyncio
from typing import Any

from langchain.messages import AIMessage, ToolMessage
from langchain.tools import tool
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import ToolCall
from langchain_core.messages.content import create_text_block
from langchain_core.tools import StructuredTool
from mcp.shared.exceptions import MCPError

from mcp_gateway.agent import build_agent, record_messages, wrap_mcp_errors


class FakeToolCallingModel(GenericFakeChatModel):
    def bind_tools(self, tools: Any, **kwargs: Any) -> FakeToolCallingModel:
        return self


def test_langgraph_agent_executes_tool_without_live_credentials() -> None:
    @tool
    def ping(value: str) -> str:
        """Return a synthetic value."""
        return f"pong:{value}"

    model = FakeToolCallingModel(
        messages=iter(
            [
                AIMessage(
                    content="",
                    tool_calls=[{"name": "ping", "args": {"value": "x"}, "id": "call-1"}],
                ),
                AIMessage(content="done"),
            ]
        )
    )
    agent = build_agent(model, [ping])
    result = asyncio.run(agent.ainvoke({"messages": [{"role": "user", "content": "ping"}]}))
    tool_messages = [message for message in result["messages"] if isinstance(message, ToolMessage)]
    assert len(tool_messages) == 1
    assert tool_messages[0].content == "pong:x"
    assert result["messages"][-1].content == "done"


def test_message_trace_correlates_arguments_and_gateway_tool_error() -> None:
    messages = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "issue_credit",
                    "args": {"ticket_id": "T-42", "amount_cents": 50000},
                    "id": "call-denied",
                }
            ],
        ),
        ToolMessage(
            content="Credit violates the delegated limit",
            tool_call_id="call-denied",
            name="issue_credit",
            status="error",
        ),
    ]
    events: list[dict] = []
    record_messages(messages, events)
    response = events[-1]
    assert response["event"] == "mcp_response"
    assert response["tool"] == "issue_credit"
    assert response["arguments"]["amount_cents"] == 50000
    assert response["is_error"] is True


def test_wrap_mcp_errors_converts_jsonrpc_mcperror_to_error_tool_message() -> None:
    async def rejected_call(ticket_id: str, amount_cents: int) -> tuple[list[dict[str, Any]], None]:
        del ticket_id, amount_cents
        raise MCPError(code=-32603, message="Credit violates the 5000-cent delegated limit")

    original = StructuredTool(
        name="issue_credit",
        description="Issue credit",
        args_schema={
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "amount_cents": {"type": "integer"},
            },
        },
        coroutine=rejected_call,
        response_format="content_and_artifact",
        handle_tool_error=lambda e: [create_text_block(text=str(e))],
    )
    wrapped = wrap_mcp_errors(original)
    msg = asyncio.run(
        wrapped.ainvoke(
            ToolCall(
                name="issue_credit",
                args={"ticket_id": "T-42", "amount_cents": 50000},
                id="call-blocked",
                type="tool_call",
            )
        )
    )
    assert isinstance(msg, ToolMessage)
    assert msg.status == "error"
    assert "5000-cent" in str(msg.content)
