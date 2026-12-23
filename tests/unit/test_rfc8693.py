from __future__ import annotations

import pytest

from mcp_gateway.auth_tokens import (
    AUDIENCE,
    ISSUER,
    TOKEN_EXCHANGE_GRANT,
    TokenAuthority,
    TokenExchangeError,
    verify_jwt_with_jwks,
)
from mcp_gateway.identity import current_principal


class HeaderMap(dict[str, str]):
    def getlist(self, name: str) -> list[str]:
        val = self.get(name)
        return [] if val is None else [val]


def test_rfc8693_token_exchange_narrows_audience_and_preserves_task_id() -> None:
    authority = TokenAuthority()
    subject_token = authority.mint("support_agent", task_id="task-xyz-99")
    exchanged = authority.exchange_rfc8693(
        grant_type=TOKEN_EXCHANGE_GRANT,
        subject_token=subject_token,
        target_audience="mcp://support",
        requested_scopes=["support.read", "support.write"],
    )
    claims = verify_jwt_with_jwks(
        exchanged["access_token"],
        authority.public_jwks(),
        expected_audience="mcp://support",
    )
    assert claims["iss"] == ISSUER
    assert claims["aud"] == "mcp://support"
    assert claims["role"] == "support_agent"
    assert claims["task_id"] == "task-xyz-99"
    assert claims["act"] == {"sub": "agentgateway@synthetic.local"}


def test_rfc8693_rejects_unapproved_audience_and_tampered_subject() -> None:
    authority = TokenAuthority()
    token = authority.mint("support_agent")
    with pytest.raises(TokenExchangeError) as bad_target:
        authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=token,
            target_audience="mcp://evil-target",
        )
    assert bad_target.value.error == "invalid_target"

    with pytest.raises(TokenExchangeError) as bad_sig:
        authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=authority.without_signature(token),
            target_audience="mcp://support",
        )
    assert bad_sig.value.error == "invalid_grant"


def test_rfc8693_rejects_excessive_and_cross_role_scopes() -> None:
    authority = TokenAuthority()
    agent_token = authority.mint("support_agent")
    reader_token = authority.mint("ticket_reader")

    with pytest.raises(TokenExchangeError) as admin_err:
        authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=agent_token,
            target_audience="mcp://support",
            requested_scopes=["admin:*"],
        )
    assert admin_err.value.error == "invalid_scope"

    with pytest.raises(TokenExchangeError) as esc_err:
        authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=reader_token,
            target_audience="mcp://support",
            requested_scopes=["support.write"],
        )
    assert esc_err.value.error == "invalid_scope"


def test_upstream_identity_strict_mode_ignores_spoofed_role_and_blocks_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    authority = TokenAuthority()
    monkeypatch.setenv("MCP_GATEWAY_REQUIRE_UPSTREAM_JWT", "1")
    monkeypatch.setenv("MCP_GATEWAY_EXPECTED_AUDIENCE", "mcp://support")
    monkeypatch.setenv("MCP_GATEWAY_JWKS_JSON", json.dumps(authority.public_jwks()))

    # Replaying frontend token (aud == http://127.0.0.1:3300/mcp) against mcp://support fails
    frontend_token = authority.mint("support_agent")
    assert AUDIENCE != "mcp://support"
    with pytest.raises(PermissionError, match="Invalid upstream token"):
        current_principal(
            HeaderMap(
                {
                    "authorization": f"Bearer {frontend_token}",
                    "x-support-role": "auditor",
                }
            )
        )

    # Proper exchanged token succeeds and ignores spoofed x-support-role: auditor header
    exchanged = authority.exchange_rfc8693(
        grant_type=TOKEN_EXCHANGE_GRANT,
        subject_token=frontend_token,
        target_audience="mcp://support",
    )
    principal = current_principal(
        HeaderMap(
            {
                "authorization": f"Bearer {exchanged['access_token']}",
                "x-support-role": "auditor",
            }
        )
    )
    assert principal.role == "support_agent"
    assert principal.audience == "mcp://support"
    assert principal.authenticated_via == "rfc8693_jwt"


def test_rfc8693_rejects_missing_empty_and_null_tenant_and_task_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    import time
    from uuid import uuid4

    import jwt

    from mcp_gateway.identity import enforce_backend_access

    authority = TokenAuthority()
    for target_aud, scopes, bad_override in [
        ("mcp://support", ["support.read"], {"account_id": ""}),
        ("mcp://support", ["support.read"], {"account_id": None}),
        ("mcp://ticket", ["ticket.read"], {"ticket_id": ""}),
        ("mcp://ticket", ["ticket.read"], {"ticket_id": None}),
        ("mcp://support", ["support.read"], {"task_id": ""}),
        ("mcp://support", ["support.read"], {"task_id": None}),
    ]:
        tok = authority.mint("support_agent", **bad_override)
        with pytest.raises(TokenExchangeError) as exc:
            authority.exchange_rfc8693(
                grant_type=TOKEN_EXCHANGE_GRANT,
                subject_token=tok,
                target_audience=target_aud,
                requested_scopes=scopes,
            )
        assert exc.value.error == "invalid_grant"

    # Missing key entirely also rejected
    now = int(time.time())
    missing_acct_tok = jwt.encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "support_agent@synthetic.local",
            "role": "support_agent",
            "task_id": "t-missing-acct",
            "ticket_id": "T-42",
            "iat": now,
            "exp": now + 300,
            "jti": uuid4().hex,
        },
        authority.private_key,
        algorithm="RS256",
        headers={"kid": authority.key_id},
    )
    with pytest.raises(TokenExchangeError) as exc_missing:
        authority.exchange_rfc8693(
            grant_type=TOKEN_EXCHANGE_GRANT,
            subject_token=missing_acct_tok,
            target_audience="mcp://support",
            requested_scopes=["support.read"],
        )
    assert exc_missing.value.error == "invalid_grant"

    # Direct upstream current_principal normalizes null/"" account_id to "" (not "None")
    monkeypatch.setenv("MCP_GATEWAY_REQUIRE_UPSTREAM_JWT", "1")
    monkeypatch.setenv("MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ", "1")
    monkeypatch.setenv("MCP_GATEWAY_EXPECTED_AUDIENCE", "mcp://support")
    monkeypatch.setenv("MCP_GATEWAY_JWKS_JSON", json.dumps(authority.public_jwks()))
    for bad_val in (None, ""):
        raw_jwt = jwt.encode(
            {
                "iss": ISSUER,
                "aud": "mcp://support",
                "sub": "support_agent@synthetic.local",
                "role": "support_agent",
                "task_id": "t-null-acct",
                "ticket_id": "T-42",
                "account_id": bad_val,
                "scope": "support.read",
                "act": {"sub": "agentgateway@synthetic.local"},
                "iat": now,
                "exp": now + 300,
                "jti": uuid4().hex,
            },
            authority.private_key,
            algorithm="RS256",
            headers={"kid": authority.key_id},
        )
        principal = current_principal(HeaderMap({"authorization": f"Bearer {raw_jwt}"}))
        assert principal.account_id == ""
        with pytest.raises(PermissionError, match="missing account_id"):
            enforce_backend_access(
                principal, required_scope="support.read", account_id="acct_other"
            )
