from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated, Any

import jwt
from fastmcp.dependencies import CurrentHeaders
from pydantic import BaseModel

from mcp_gateway.auth_tokens import verify_jwt_with_jwks


def _nonempty_str(claims: dict[str, Any], key: str) -> str:
    val = claims.get(key)
    if not isinstance(val, str):
        return ""
    return val.strip()


class Principal(BaseModel):
    role: str
    sub: str = "anonymous"
    task_id: str = ""
    ticket_id: str = ""
    account_id: str = ""
    actor_sub: str = ""
    audience: str = ""
    scopes: tuple[str, ...] = ()
    authenticated_via: str = "header"


def enforce_backend_access(
    principal: Principal,
    *,
    required_scope: str,
    ticket_id: str | None = None,
    account_id: str | None = None,
) -> None:
    """Enforce backend scope and tenant-claim binding when MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ=1."""
    if os.environ.get("MCP_GATEWAY_ENFORCE_BACKEND_AUTHZ") != "1":
        return
    if principal.authenticated_via != "rfc8693_jwt":
        raise PermissionError(
            "Backend authorization denied: RFC 8693 delegated JWT identity is required"
        )
    if (
        not principal.sub.strip()
        or principal.sub.strip() == "anonymous"
        or not principal.role.strip()
        or principal.role.strip() == "anonymous"
        or not principal.task_id.strip()
        or not principal.actor_sub.strip()
    ):
        raise PermissionError(
            "Backend authorization denied: missing required delegated identity claims"
        )
    if required_scope not in principal.scopes:
        raise PermissionError(
            f"Backend authorization denied: missing required scope '{required_scope}'"
        )
    if ticket_id is not None:
        if not principal.ticket_id.strip():
            raise PermissionError("Backend tenant binding denied: missing ticket_id claim")
        if principal.ticket_id != ticket_id:
            raise PermissionError(
                f"Backend tenant binding denied: ticket '{ticket_id}' != "
                f"claim '{principal.ticket_id}'"
            )
    if account_id is not None:
        if not principal.account_id.strip():
            raise PermissionError("Backend tenant binding denied: missing account_id claim")
        if principal.account_id != account_id:
            raise PermissionError(
                f"Backend tenant binding denied: account '{account_id}' != "
                f"claim '{principal.account_id}'"
            )


Headers = Annotated[dict[str, Any], CurrentHeaders()]


def _extract_bearer(headers: dict[str, Any]) -> str | None:
    raw = headers.get("authorization") or headers.get("Authorization")
    if not isinstance(raw, str):
        return None
    prefix = "bearer "
    if raw.lower().startswith(prefix):
        return raw[len(prefix) :].strip()
    return None


def _log_identity_evidence(evidence: dict[str, Any]) -> None:
    evidence_path = os.environ.get("MCP_GATEWAY_IDENTITY_LOG")
    if evidence_path:
        with Path(evidence_path).open("a", encoding="utf-8") as output:
            output.write(json.dumps(evidence, sort_keys=True) + "\n")


def current_principal(headers: Headers) -> Principal:
    require_jwt = os.environ.get("MCP_GATEWAY_REQUIRE_UPSTREAM_JWT") == "1"
    getlist = getattr(headers, "getlist", None)
    role_values = (
        list(getlist("x-support-role"))
        if callable(getlist)
        else ([headers["x-support-role"]] if "x-support-role" in headers else [])
    )

    if require_jwt:
        expected_aud = os.environ.get("MCP_GATEWAY_EXPECTED_AUDIENCE", "")
        jwks_raw = os.environ.get("MCP_GATEWAY_JWKS_JSON", "")
        token = _extract_bearer(headers)
        if not token or not expected_aud or not jwks_raw:
            _log_identity_evidence(
                {
                    "event": "upstream_jwt_rejected",
                    "reason": "missing_bearer_or_config",
                    "authorization_present": bool(token),
                    "spoofed_role_headers": role_values,
                }
            )
            raise PermissionError("Audience-bound upstream Bearer token is required")
        try:
            claims = verify_jwt_with_jwks(
                token,
                json.loads(jwks_raw),
                expected_audience=expected_aud,
            )
        except jwt.PyJWTError as error:
            _log_identity_evidence(
                {
                    "event": "upstream_jwt_rejected",
                    "reason": type(error).__name__,
                    "expected_audience": expected_aud,
                    "spoofed_role_headers": role_values,
                }
            )
            raise PermissionError(f"Invalid upstream token: {error}") from error

        act = claims.get("act")
        actor_sub = _nonempty_str(act, "sub") if isinstance(act, dict) else ""
        sub = _nonempty_str(claims, "sub")
        role = _nonempty_str(claims, "role")
        task_id = _nonempty_str(claims, "task_id")
        ticket_id = _nonempty_str(claims, "ticket_id")
        account_id = _nonempty_str(claims, "account_id")
        audience = _nonempty_str(claims, "aud")
        scope_raw = _nonempty_str(claims, "scope")
        parsed_scopes = tuple(s for s in scope_raw.split() if s)
        _log_identity_evidence(
            {
                "event": "upstream_jwt_verified",
                "verified_role": role,
                "verified_sub": sub,
                "verified_aud": audience,
                "actor_sub": actor_sub,
                "spoofed_role_headers": role_values,
            }
        )
        return Principal(
            role=role,
            sub=sub,
            task_id=task_id,
            ticket_id=ticket_id,
            account_id=account_id,
            actor_sub=actor_sub,
            audience=audience,
            scopes=parsed_scopes,
            authenticated_via="rfc8693_jwt",
        )

    if not role_values:
        role_values = ["anonymous"]
    _log_identity_evidence(
        {
            "event": "upstream_identity",
            "role_values": role_values,
            "authorization_present": "authorization" in headers or "Authorization" in headers,
        }
    )
    if len(role_values) != 1:
        raise ValueError("Expected exactly one gateway-derived role")
    return Principal(role=role_values[0])
