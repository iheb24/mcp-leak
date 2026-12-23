from __future__ import annotations

import base64
import json
import time
from typing import Any
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, generate_private_key
from jwt import PyJWKSet

ISSUER = "http://127.0.0.1:8320"
AUDIENCE = "http://127.0.0.1:3300/mcp"
UPSTREAM_AUDIENCES = frozenset(
    {
        "mcp://ticket",
        "mcp://support",
        "mcp://legacy-crm",
        "mcp://external-crm",
        "mcp://openapi-crm",
        "mcp://policy-plane",
    }
)
ROLE_ALLOWED_SCOPES: dict[str, frozenset[str]] = {
    "support_agent": frozenset(
        {
            "mcp.invoke",
            "ticket.read",
            "ticket.write",
            "support.read",
            "support.write",
            "crm.read",
        }
    ),
    "ticket_reader": frozenset({"mcp.invoke", "ticket.read", "ticket.write"}),
    "auditor": frozenset({"mcp.invoke", "support.read", "crm.read"}),
}
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


def _base64url(value: int, length: int) -> str:
    raw = value.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _nonempty_str(claims: dict[str, Any], key: str) -> str:
    val = claims.get(key)
    if not isinstance(val, str):
        return ""
    return val.strip()


class TokenExchangeError(ValueError):
    def __init__(self, error: str, description: str) -> None:
        super().__init__(description)
        self.error = error
        self.description = description


class TokenAuthority:
    def __init__(
        self,
        private_key: RSAPrivateKey | None = None,
        key_id: str | None = None,
    ) -> None:
        self.private_key: RSAPrivateKey = private_key or generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.key_id = key_id or f"synthetic-{uuid4().hex[:12]}"

    def private_pem(self) -> str:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

    @classmethod
    def from_private_pem(cls, pem: str, key_id: str) -> TokenAuthority:
        loaded = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
        if not isinstance(loaded, RSAPrivateKey):
            raise TypeError("Expected an RSA private key")
        return cls(private_key=loaded, key_id=key_id)

    def public_jwks(self) -> dict[str, Any]:
        numbers = self.private_key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.key_id,
                    "n": _base64url(numbers.n, 256),
                    "e": _base64url(numbers.e, 3),
                }
            ]
        }

    def mint(self, role: str, **overrides: Any) -> str:
        now = int(time.time())
        jti = uuid4().hex
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": f"{role}@synthetic.local",
            "role": role,
            "task_id": f"task-{jti[:12]}",
            "ticket_id": "T-42",
            "account_id": "acct_acme",
            "iat": now,
            "exp": now + 600,
            "jti": jti,
        }
        claims.update(overrides)
        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": self.key_id},
        )

    def exchange_rfc8693(
        self,
        *,
        grant_type: str,
        subject_token: str,
        target_audience: str,
        requested_scopes: list[str] | None = None,
    ) -> dict[str, Any]:
        if grant_type != TOKEN_EXCHANGE_GRANT:
            raise TokenExchangeError("unsupported_grant_type", "Expected RFC 8693 token-exchange")
        if not subject_token:
            raise TokenExchangeError("invalid_request", "Missing subject_token")
        if target_audience not in UPSTREAM_AUDIENCES:
            raise TokenExchangeError(
                "invalid_target",
                f"Target audience '{target_audience}' is not an approved MCP upstream",
            )
        try:
            subject_claims: dict[str, Any] = jwt.decode(
                subject_token,
                self.private_key.public_key(),
                algorithms=["RS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "aud", "sub", "iat", "jti"]},
            )
        except jwt.PyJWTError as error:
            raise TokenExchangeError(
                "invalid_grant", f"Subject token failed validation: {error}"
            ) from error

        sub = _nonempty_str(subject_claims, "sub")
        role = _nonempty_str(subject_claims, "role")
        task_id = _nonempty_str(subject_claims, "task_id")
        if not sub or sub == "anonymous" or not role or role == "anonymous" or not task_id:
            raise TokenExchangeError(
                "invalid_grant",
                "Subject token missing required sub, role, or task_id claim",
            )
        ticket_id = _nonempty_str(subject_claims, "ticket_id")
        account_id = _nonempty_str(subject_claims, "account_id")
        if (
            target_audience == "mcp://ticket"
            or (target_audience == "mcp://support" and "support.write" in (requested_scopes or []))
        ) and not ticket_id:
            raise TokenExchangeError(
                "invalid_grant",
                "Subject token missing required ticket_id claim",
            )
        if (
            target_audience
            in {
                "mcp://support",
                "mcp://legacy-crm",
                "mcp://external-crm",
                "mcp://openapi-crm",
            }
            and not account_id
        ):
            raise TokenExchangeError(
                "invalid_grant",
                "Subject token missing required account_id claim",
            )

        allowed_scopes = ROLE_ALLOWED_SCOPES.get(role, frozenset())
        if requested_scopes:
            disallowed = [scope for scope in requested_scopes if scope not in allowed_scopes]
            if disallowed:
                raise TokenExchangeError(
                    "invalid_scope",
                    f"Role '{role}' is not authorized for scope(s): {sorted(disallowed)}",
                )
            scope_str = " ".join(requested_scopes)
        else:
            scope_str = "mcp.invoke"
        now = int(time.time())
        ttl_seconds = 120
        exchanged_claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": target_audience,
            "sub": sub,
            "role": role,
            "task_id": task_id,
            "ticket_id": ticket_id,
            "account_id": account_id,
            "scope": scope_str,
            "act": {"sub": "agentgateway@synthetic.local"},
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": uuid4().hex,
        }
        access_token = jwt.encode(
            exchanged_claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": self.key_id},
        )
        return {
            "access_token": access_token,
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": ttl_seconds,
            "scope": scope_str,
        }

    @staticmethod
    def without_signature(token: str) -> str:
        header, payload, _ = token.rsplit(".", 2)
        return f"{header}.{payload}.invalid-signature"


def verify_jwt_with_jwks(
    token: str,
    jwks: dict[str, Any],
    *,
    expected_audience: str,
    issuer: str = ISSUER,
) -> dict[str, Any]:
    jwk_set = PyJWKSet.from_dict(jwks)
    unverified_header = jwt.get_unverified_header(token)
    kid = unverified_header.get("kid")
    signing_key = next(
        (key.key for key in jwk_set.keys if kid is None or key.key_id == kid),
        None,
    )
    if signing_key is None:
        raise jwt.InvalidTokenError("Signing key kid not found in JWKS")
    claims: dict[str, Any] = jwt.decode(
        token,
        signing_key,
        algorithms=["RS256"],
        audience=expected_audience,
        issuer=issuer,
        options={"require": ["exp", "aud", "sub", "iat", "jti"]},
    )
    return claims


def public_claims(token: str) -> dict[str, Any]:
    claims: dict[str, Any] = jwt.decode(
        token,
        options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
    )
    return claims


def jwks_json(authority: TokenAuthority) -> str:
    return json.dumps(authority.public_jwks())
