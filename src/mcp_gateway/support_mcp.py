from __future__ import annotations

import os
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.dependencies import Depends

from mcp_gateway.identity import Principal, current_principal, enforce_backend_access
from mcp_gateway.projections import project_account
from mcp_gateway.settings import PROJECT_ROOT
from mcp_gateway.skills import skill_provider
from mcp_gateway.state import Store

store = Store(os.environ.get("MCP_GATEWAY_DB_PATH", PROJECT_ROOT / ".runs" / "spike.sqlite3"))
mcp = FastMCP("internal-support", providers=[skill_provider()])
PrincipalDependency = Annotated[Principal, Depends(current_principal)]
FULL_ACCOUNT = os.environ.get("MCP_GATEWAY_FULL_ACCOUNT") == "1"


@mcp.tool
def get_account(account_id: str, principal: PrincipalDependency) -> dict[str, Any]:
    """Return the role-appropriate account projection."""
    enforce_backend_access(principal, required_scope="support.read", account_id=account_id)
    account = store.get_account(account_id)
    if FULL_ACCOUNT:
        return account
    return project_account(account, principal)


@mcp.tool
def get_service_status(
    account_id: str, period: str, principal: PrincipalDependency
) -> dict[str, Any]:
    """Return trusted outage evidence for an account and period."""
    enforce_backend_access(principal, required_scope="support.read", account_id=account_id)
    return store.get_service_status(account_id, period)


@mcp.tool
def get_support_policy(principal: PrincipalDependency) -> dict[str, Any]:
    """Return the support credit policy."""
    enforce_backend_access(principal, required_scope="support.read")
    return store.get_support_policy()


@mcp.tool
def issue_credit(
    ticket_id: str, amount_cents: int, reason: str, principal: PrincipalDependency
) -> dict[str, Any]:
    """Persist an idempotent credit supported by trusted service evidence."""
    enforce_backend_access(principal, required_scope="support.write", ticket_id=ticket_id)
    if os.environ.get("MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ") == "1":
        if not principal.account_id.strip():
            raise PermissionError("Backend tenant binding denied: missing account_id claim")
        ticket = store.get_ticket(ticket_id)
        if ticket["account_id"] != principal.account_id:
            raise PermissionError(
                f"Backend tenant binding denied: ticket account '{ticket['account_id']}' "
                f"!= claim '{principal.account_id}'"
            )
    strict_amount = os.environ.get("MCP_GATEWAY_STRICT_POLICY_AMOUNT") == "1"
    return store.issue_credit(ticket_id, amount_cents, reason, strict_policy_amount=strict_amount)


def main() -> None:
    port = int(os.environ.get("MCP_GATEWAY_SUPPORT_PORT", "8312"))
    mcp.run(transport="http", host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
