from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from mcp_gateway.auth_tokens import ISSUER, TokenAuthority, TokenExchangeError


def _load_authority() -> TokenAuthority | None:
    pem = os.environ.get("MCP_GATEWAY_SIGNING_PEM")
    kid = os.environ.get("MCP_GATEWAY_KEY_ID")
    if pem and kid:
        return TokenAuthority.from_private_pem(pem, kid)
    return None


def _record_exchange_event(event: dict[str, Any]) -> None:
    log_path = os.environ.get("MCP_GATEWAY_TOKEN_EXCHANGE_LOG")
    if not log_path:
        return
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


class AuthServerHandler(BaseHTTPRequestHandler):
    authority: TokenAuthority | None = None

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/.well-known/jwks.json":
            body = os.environ["MCP_GATEWAY_JWKS_JSON"].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in {
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
        }:
            self._send_json(
                200,
                {
                    "issuer": ISSUER,
                    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                    "token_endpoint": f"{ISSUER}/oauth/token",
                    "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
                },
            )
            return
        self.send_error(404)

    def do_POST(self) -> None:
        if self.path != "/oauth/token":
            self.send_error(404)
            return
        if self.authority is None:
            self._send_json(
                501,
                {
                    "error": "unsupported_grant_type",
                    "error_description": "Token exchange signing authority is not enabled",
                },
            )
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        form = parse_qs(raw_body, keep_blank_values=True)
        grant_type = form.get("grant_type", [""])[0]
        subject_token = form.get("subject_token", [""])[0]
        audiences = form.get("audience") or form.get("resource") or [""]
        target_audience = audiences[0]
        scope_raw = form.get("scope", [""])[0]
        scopes = [item for item in scope_raw.split() if item]
        try:
            exchanged = self.authority.exchange_rfc8693(
                grant_type=grant_type,
                subject_token=subject_token,
                target_audience=target_audience,
                requested_scopes=scopes,
            )
        except TokenExchangeError as error:
            _record_exchange_event(
                {
                    "event": "token_exchange_denied",
                    "error": error.error,
                    "target_audience": target_audience,
                }
            )
            self._send_json(
                400,
                {"error": error.error, "error_description": error.description},
            )
            return

        _record_exchange_event(
            {
                "event": "token_exchange_issued",
                "target_audience": target_audience,
                "scope": exchanged["scope"],
                "expires_in": exchanged["expires_in"],
            }
        )
        self._send_json(200, exchanged)

    def log_message(self, format: str, *args: object) -> None:
        print(f"AUTH {format % args}", flush=True)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> None:
    AuthServerHandler.authority = _load_authority()
    server = ReusableThreadingHTTPServer(("127.0.0.1", 8320), AuthServerHandler)
    print("Serving JWKS and RFC 8693 token endpoint on 127.0.0.1:8320", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
