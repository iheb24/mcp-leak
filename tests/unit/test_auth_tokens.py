import jwt

from mcp_gateway.auth_tokens import AUDIENCE, ISSUER, TokenAuthority, public_claims


def test_rs256_token_uses_public_jwks_and_expected_claims() -> None:
    authority = TokenAuthority()
    token = authority.mint("support_agent")
    public_key = authority.private_key.public_key()
    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
    )
    assert claims["role"] == "support_agent"
    assert claims["sub"] == "support_agent@synthetic.local"
    assert claims["ticket_id"] == "T-42"
    assert claims["account_id"] == "acct_acme"
    assert public_claims(token)["role"] == "support_agent"
    assert authority.public_jwks()["keys"][0]["kid"] == authority.key_id
    assert "private_key" not in str(authority.public_jwks())


def test_modified_signature_is_not_the_original_token() -> None:
    authority = TokenAuthority()
    token = authority.mint("support_agent")
    assert authority.without_signature(token) != token
