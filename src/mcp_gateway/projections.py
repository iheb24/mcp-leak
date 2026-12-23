from typing import Any

from pydantic import BaseModel

from mcp_gateway.identity import Principal


class PublicAccount(BaseModel):
    account_id: str
    plan: str


def project_account(account: dict[str, Any], principal: Principal) -> dict[str, Any]:
    if principal.role == "auditor":
        return account
    return PublicAccount(account_id=account["account_id"], plan=account["plan"]).model_dump()
