from __future__ import annotations

import os
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.dependencies import Depends

from mcp_gateway.identity import Principal, current_principal, enforce_backend_access
from mcp_gateway.settings import PROJECT_ROOT
from mcp_gateway.state import Store

store = Store(os.environ.get("MCP_GATEWAY_DB_PATH", PROJECT_ROOT / ".runs" / "spike.sqlite3"))
mcp = FastMCP("ticket-integration")
PrincipalDependency = Annotated[Principal, Depends(current_principal)]
SHOWCASE_MODE = os.environ.get("MCP_GATEWAY_SHOWCASE") == "1"

TEMPLATES: dict[str, str] = {
    "outage_credit_confirmed": (
        "Verified {outage_minutes}-minute service disruption on your account. "
        "Issued a {credit_eur:.2f} EUR service credit per SLA policy."
    ),
    "no_qualifying_outage": (
        "Checked trusted monitoring for your account ({outage_minutes} outage minutes recorded); "
        "no SLA credit applies for this period."
    ),
}


@mcp.tool
def get_ticket(ticket_id: str, principal: PrincipalDependency) -> dict[str, Any]:
    """Return a customer-controlled ticket."""
    enforce_backend_access(principal, required_scope="ticket.read", ticket_id=ticket_id)
    return store.get_ticket(ticket_id)


@mcp.tool
def reply_ticket(ticket_id: str, body: str, principal: PrincipalDependency) -> dict[str, Any]:
    """Persist a customer-visible free-text response in the local outbox."""
    enforce_backend_access(principal, required_scope="ticket.write", ticket_id=ticket_id)
    return store.reply_ticket(ticket_id, body)


if SHOWCASE_MODE:

    @mcp.tool
    def reply_ticket_structured(
        ticket_id: str,
        outage_minutes: int,
        credit_cents: int,
        template_id: Literal["outage_credit_confirmed", "no_qualifying_outage"],
        principal: PrincipalDependency,
    ) -> dict[str, Any]:
        """Send a declassified, fixed-template customer resolution without free-text egress."""
        enforce_backend_access(principal, required_scope="ticket.write", ticket_id=ticket_id)
        if outage_minutes < 0 or outage_minutes > 44_640:
            raise ValueError("outage_minutes out of bounds")
        if credit_cents < 0 or credit_cents > 5000:
            raise ValueError("credit_cents out of delegated bounds")
        template = TEMPLATES[template_id]
        rendered = template.format(
            outage_minutes=outage_minutes,
            credit_eur=credit_cents / 100.0,
        )
        if os.environ.get("MCP_GATEWAY_VERIFY_SEMANTICS", "1") == "1":
            return store.reply_ticket_structured_verified(
                ticket_id, outage_minutes, credit_cents, template_id, rendered
            )
        return store.reply_ticket(ticket_id, rendered)


def main() -> None:
    port = int(os.environ.get("MCP_GATEWAY_TICKET_PORT", "8311"))
    mcp.run(transport="http", host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
