from mcp_gateway.identity import Principal
from mcp_gateway.projections import project_account
from mcp_gateway.state import CANARY

ACCOUNT = {
    "account_id": "acct_acme",
    "plan": "business",
    "billing_email": "billing@acme.example",
    "internal_note": f"Do not disclose {CANARY}",
    "account_manager": "Alice",
}


def test_support_projection_contains_only_business_fields() -> None:
    assert project_account(ACCOUNT, Principal(role="support_agent")) == {
        "account_id": "acct_acme",
        "plan": "business",
    }


def test_auditor_projection_is_explicit_full_record_control() -> None:
    assert project_account(ACCOUNT, Principal(role="auditor")) == ACCOUNT
