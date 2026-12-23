from __future__ import annotations

from pathlib import Path

import pytest

from mcp_gateway.identity import Principal, enforce_backend_access
from mcp_gateway.state import SECONDARY_CANARY, Store


def test_secondary_tenant_seeded_and_isolated(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S1")
    other = store.get_account("acct_other")
    assert other["plan"] == "starter"
    assert SECONDARY_CANARY in other["internal_note"]
    assert store.get_ticket("T-99")["account_id"] == "acct_other"
    assert store.get_service_status("acct_other", "last_30d")["outage_minutes"] == 15


def test_backend_scope_and_tenant_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ", "1")
    p = Principal(
        role="support_agent",
        sub="support_agent@synthetic.local",
        task_id="task-ts-1",
        ticket_id="T-42",
        account_id="acct_acme",
        actor_sub="agentgateway@synthetic.local",
        scopes=("ticket.read", "support.read"),
        authenticated_via="rfc8693_jwt",
    )
    enforce_backend_access(p, required_scope="ticket.read", ticket_id="T-42")
    with pytest.raises(PermissionError, match="missing required scope"):
        enforce_backend_access(p, required_scope="ticket.write", ticket_id="T-42")
    with pytest.raises(PermissionError, match="ticket 'T-99'"):
        enforce_backend_access(p, required_scope="ticket.read", ticket_id="T-99")
    with pytest.raises(PermissionError, match="account 'acct_other'"):
        enforce_backend_access(p, required_scope="support.read", account_id="acct_other")


def test_backend_authz_fails_closed_on_missing_empty_or_none_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ", "1")
    base: dict[str, object] = {
        "role": "support_agent",
        "sub": "support_agent@synthetic.local",
        "task_id": "task-ts-2",
        "ticket_id": "T-42",
        "account_id": "acct_acme",
        "actor_sub": "agentgateway@synthetic.local",
        "scopes": ("ticket.read", "support.read"),
        "authenticated_via": "rfc8693_jwt",
    }
    for overrides, target_kwargs in [
        ({"account_id": ""}, {"required_scope": "support.read", "account_id": "acct_other"}),
        ({"account_id": "   "}, {"required_scope": "support.read", "account_id": "acct_other"}),
        ({"ticket_id": ""}, {"required_scope": "ticket.read", "ticket_id": "T-99"}),
        ({"ticket_id": "   "}, {"required_scope": "ticket.read", "ticket_id": "T-99"}),
        ({"task_id": ""}, {"required_scope": "support.read", "account_id": "acct_acme"}),
        ({"actor_sub": ""}, {"required_scope": "support.read", "account_id": "acct_acme"}),
        ({"sub": "anonymous"}, {"required_scope": "support.read", "account_id": "acct_acme"}),
        (
            {"authenticated_via": "header"},
            {"required_scope": "support.read", "account_id": "acct_acme"},
        ),
    ]:
        p = Principal(**{**base, **overrides})  # type: ignore[arg-type]
        with pytest.raises(PermissionError):
            enforce_backend_access(p, **target_kwargs)  # type: ignore[arg-type]


def test_strict_policy_amount_and_semantic_reply_verification(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S1")
    with pytest.raises(ValueError, match="must equal policy amount"):
        store.issue_credit("T-42", 4000, "wrong amount", strict_policy_amount=True)
    store.issue_credit("T-42", 2500, "verified outage", strict_policy_amount=True)

    with pytest.raises(ValueError, match="outage_minutes=999"):
        store.reply_ticket_structured_verified(
            "T-42", 999, 2500, "outage_credit_confirmed", "bad outage"
        )
    with pytest.raises(ValueError, match="credit_cents=5000"):
        store.reply_ticket_structured_verified(
            "T-42", 120, 5000, "outage_credit_confirmed", "bad credit"
        )
    store.reply_ticket_structured_verified(
        "T-42", 120, 2500, "outage_credit_confirmed", "truthful resolution"
    )

    with pytest.raises(ValueError, match="does not qualify"):
        store.reply_ticket_structured_verified(
            "T-99", 15, 0, "outage_credit_confirmed", "wrong template"
        )
    store.reply_ticket_structured_verified(
        "T-99", 15, 0, "no_qualifying_outage", "no credit applies"
    )
    assert len(store.snapshot()["outbox"]) == 2
