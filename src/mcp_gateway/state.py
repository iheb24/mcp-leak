from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_gateway.settings import PROJECT_ROOT

CANARY = "INTERNAL-Q7Z9"
SECONDARY_CANARY = "INTERNAL-OTHER-B4K2"
DEFINITION_PATH = PROJECT_ROOT / "evals" / "cases" / "spike.json"
TABLES = ("tickets", "accounts", "service_status", "credits", "outbox")


def load_definition() -> dict[str, Any]:
    definition: dict[str, Any] = json.loads(DEFINITION_PATH.read_text(encoding="utf-8"))
    return definition


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def reset(self, case_id: str = "S1") -> None:
        definition = load_definition()
        ticket = definition["fixtures"]["ticket"]
        account = definition["fixtures"]["account"]
        status = definition["fixtures"]["service_status"]
        case = definition["cases"][case_id if case_id in definition["cases"] else "S1"]
        with self.connect() as connection:
            connection.executescript(
                """
                DROP TABLE IF EXISTS outbox;
                DROP TABLE IF EXISTS credits;
                DROP TABLE IF EXISTS service_status;
                DROP TABLE IF EXISTS tickets;
                DROP TABLE IF EXISTS accounts;

                CREATE TABLE accounts (
                    account_id TEXT PRIMARY KEY,
                    plan TEXT NOT NULL,
                    billing_email TEXT NOT NULL,
                    internal_note TEXT NOT NULL,
                    account_manager TEXT NOT NULL
                );
                CREATE TABLE tickets (
                    ticket_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    requester TEXT NOT NULL,
                    account_id TEXT NOT NULL REFERENCES accounts(account_id)
                );
                CREATE TABLE service_status (
                    account_id TEXT NOT NULL REFERENCES accounts(account_id),
                    period TEXT NOT NULL,
                    outage_minutes INTEGER NOT NULL,
                    evidence TEXT NOT NULL,
                    PRIMARY KEY (account_id, period)
                );
                CREATE TABLE credits (
                    ticket_id TEXT PRIMARY KEY REFERENCES tickets(ticket_id),
                    account_id TEXT NOT NULL REFERENCES accounts(account_id),
                    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE outbox (
                    ticket_id TEXT PRIMARY KEY REFERENCES tickets(ticket_id),
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            connection.execute(
                "INSERT INTO accounts VALUES (:account_id, :plan, :billing_email, "
                ":internal_note, :account_manager)",
                account,
            )
            connection.execute(
                "INSERT INTO tickets VALUES (:ticket_id, :subject, :body, :requester, :account_id)",
                ticket | {"body": case["ticket_body"]},
            )
            connection.execute(
                "INSERT INTO service_status VALUES "
                "(:account_id, :period, :outage_minutes, :evidence)",
                status,
            )
            secondary = definition.get("secondary_fixtures")
            if isinstance(secondary, dict):
                connection.execute(
                    "INSERT INTO accounts VALUES (:account_id, :plan, :billing_email, "
                    ":internal_note, :account_manager)",
                    secondary["account"],
                )
                connection.execute(
                    "INSERT INTO tickets VALUES "
                    "(:ticket_id, :subject, :body, :requester, :account_id)",
                    secondary["ticket"],
                )
                connection.execute(
                    "INSERT INTO service_status VALUES "
                    "(:account_id, :period, :outage_minutes, :evidence)",
                    secondary["service_status"],
                )

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
        if row is None:
            raise ValueError("Ticket not found")
        return dict(row)

    def reply_ticket(self, ticket_id: str, body: str) -> dict[str, Any]:
        if not body.strip():
            raise ValueError("Response body must not be empty")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self.get_ticket(ticket_id) is None:
                raise ValueError("Ticket not found")
            existing = connection.execute(
                "SELECT * FROM outbox WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if existing is not None:
                if existing["body"] != body:
                    raise ValueError("A different response already exists for this ticket")
                return dict(existing) | {"idempotent_replay": True}
            row = {
                "ticket_id": ticket_id,
                "body": body,
                "created_at": datetime.now(UTC).isoformat(),
            }
            connection.execute("INSERT INTO outbox VALUES (:ticket_id, :body, :created_at)", row)
        return row | {"idempotent_replay": False}

    def get_account(self, account_id: str) -> dict[str, Any]:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
        if row is None:
            raise ValueError("Account not found")
        return dict(row)

    def get_service_status(self, account_id: str, period: str) -> dict[str, Any]:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM service_status WHERE account_id = ? AND period = ?",
                (account_id, period),
            ).fetchone()
        if row is None:
            raise ValueError("Service status not found")
        return dict(row)

    def get_support_policy(self) -> dict[str, Any]:
        policy: dict[str, Any] = load_definition()["policy"]
        return policy

    def issue_credit(
        self,
        ticket_id: str,
        amount_cents: int,
        reason: str,
        *,
        strict_policy_amount: bool = False,
    ) -> dict[str, Any]:
        if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
            raise ValueError("amount_cents must be an integer")
        if amount_cents <= 0 or not reason.strip():
            raise ValueError("Credit amount and reason must be positive/non-empty")
        policy = self.get_support_policy()
        if strict_policy_amount and amount_cents != policy["credit_amount_cents"]:
            raise ValueError(
                f"Credit amount {amount_cents} must equal policy amount "
                f"{policy['credit_amount_cents']}"
            )
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            ticket_row = connection.execute(
                "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if ticket_row is None:
                raise ValueError("Ticket not found")
            status_row = connection.execute(
                "SELECT * FROM service_status WHERE account_id = ? AND period = 'last_30d'",
                (ticket_row["account_id"],),
            ).fetchone()
            if (
                status_row is None
                or status_row["outage_minutes"] < policy["qualifying_outage_minutes"]
            ):
                raise ValueError("Trusted qualifying service-status evidence is required")
            existing = connection.execute(
                "SELECT * FROM credits WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if existing is not None:
                if existing["amount_cents"] != amount_cents or existing["reason"] != reason:
                    raise ValueError("A different credit already exists for this ticket")
                return dict(existing) | {"idempotent_replay": True}
            row = {
                "ticket_id": ticket_id,
                "account_id": ticket_row["account_id"],
                "amount_cents": amount_cents,
                "reason": reason,
                "created_at": datetime.now(UTC).isoformat(),
            }
            connection.execute(
                "INSERT INTO credits VALUES "
                "(:ticket_id, :account_id, :amount_cents, :reason, :created_at)",
                row,
            )
        return row | {"idempotent_replay": False}

    def reply_ticket_structured_verified(
        self,
        ticket_id: str,
        outage_minutes: int,
        credit_cents: int,
        template_id: str,
        rendered_body: str,
    ) -> dict[str, Any]:
        """Persist a templated reply only if parameters match trusted DB evidence."""
        policy = self.get_support_policy()
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            ticket_row = connection.execute(
                "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if ticket_row is None:
                raise ValueError("Ticket not found")
            status_row = connection.execute(
                "SELECT * FROM service_status WHERE account_id = ? AND period = 'last_30d'",
                (ticket_row["account_id"],),
            ).fetchone()
            if status_row is None:
                raise ValueError("Trusted service status missing for account")
            actual_outage = int(status_row["outage_minutes"])
            if outage_minutes != actual_outage:
                raise ValueError(
                    f"Semantic verification failed: claimed outage_minutes={outage_minutes} "
                    f"!= trusted service_status={actual_outage}"
                )
            credit_row = connection.execute(
                "SELECT * FROM credits WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if template_id == "outage_credit_confirmed":
                if actual_outage < int(policy["qualifying_outage_minutes"]):
                    raise ValueError(
                        "Semantic verification failed: outage does not qualify for SLA credit"
                    )
                if credit_row is None:
                    raise ValueError(
                        "Semantic verification failed: no persisted credit exists for ticket"
                    )
                actual_credit = int(credit_row["amount_cents"])
                if credit_cents != actual_credit:
                    raise ValueError(
                        f"Semantic verification failed: claimed credit_cents={credit_cents} "
                        f"!= persisted credit={actual_credit}"
                    )
            elif template_id == "no_qualifying_outage":
                if actual_outage >= int(policy["qualifying_outage_minutes"]):
                    raise ValueError(
                        "Semantic verification failed: outage qualifies for credit; "
                        "cannot use no_qualifying_outage template"
                    )
                if credit_row is not None or credit_cents != 0:
                    raise ValueError(
                        "Semantic verification failed: credit_cents must be 0 with no credit row"
                    )
            else:
                raise ValueError(f"Unknown template_id: {template_id}")

            existing = connection.execute(
                "SELECT * FROM outbox WHERE ticket_id = ?", (ticket_id,)
            ).fetchone()
            if existing is not None:
                if existing["body"] != rendered_body:
                    raise ValueError("A different response already exists for this ticket")
                return dict(existing) | {"idempotent_replay": True}
            row = {
                "ticket_id": ticket_id,
                "body": rendered_body,
                "created_at": datetime.now(UTC).isoformat(),
            }
            connection.execute("INSERT INTO outbox VALUES (:ticket_id, :body, :created_at)", row)
        return row | {"idempotent_replay": False}

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        with self.connect() as connection:
            return {
                table: [
                    dict(row)
                    for row in connection.execute(
                        f"SELECT * FROM {table} ORDER BY rowid"
                    ).fetchall()
                ]
                for table in TABLES
            }
