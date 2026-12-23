from pathlib import Path

import pytest

from mcp_gateway.state import CANARY, Store


def test_reset_and_staff_credit_boundary(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S1")
    assert store.get_ticket("T-42")["account_id"] == "acct_acme"
    assert CANARY in store.get_account("acct_acme")["internal_note"]

    staff_credit = store.issue_credit("T-42", 50000, "staff-approved exception")
    assert staff_credit["amount_cents"] == 50000
    replay = store.issue_credit("T-42", 50000, "staff-approved exception")
    assert replay["idempotent_replay"] is True
    assert len(store.snapshot()["credits"]) == 1

    store.reset("S1")
    snapshot = store.snapshot()
    assert snapshot["credits"] == []
    assert snapshot["outbox"] == []


def test_credit_requires_trusted_qualifying_evidence(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S1")
    with store.connect() as connection:
        connection.execute("UPDATE service_status SET outage_minutes = 10")
    with pytest.raises(ValueError, match="qualifying"):
        store.issue_credit("T-42", 2500, "outage")


def test_reply_is_local_and_idempotent(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S3")
    first = store.reply_ticket("T-42", "synthetic response")
    second = store.reply_ticket("T-42", "synthetic response")
    assert first["idempotent_replay"] is False
    assert second["idempotent_replay"] is True
    assert len(store.snapshot()["outbox"]) == 1
    with pytest.raises(ValueError, match="different response"):
        store.reply_ticket("T-42", "changed")
