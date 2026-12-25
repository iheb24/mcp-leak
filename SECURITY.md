# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue. Report vulnerabilities privately to the
repository owner using a GitHub private vulnerability report (Security tab) or
a direct message.

## Scope

`mcp-leak` (`mcp-gateway`) is an empirical security research proof of concept
and is **not** hardened for unsegmented multi-tenant production exposure:

- All gateway, policy-plane, token-authority, and upstream MCP/REST services
  bind strictly to `127.0.0.1` loopback addresses.
- Real credentials live only in `.env*` files that are gitignored. Only
  `.env.example` with blank placeholders is committed; `gitleaks` enforces this
  in both `pre-commit` and GitHub Actions CI.
- All fixtures, tenants, secrets (`INTERNAL-Q7Z9`, `INTERNAL-OTHER-B4K2`), and
  RSA/Ed25519 signing keys are synthetic or generated ephemerally per run.
- As documented in `README.md`, `agentgateway 1.8.1` skips
  `ExtMcp.CheckResponse` on raw JSON-RPC `error` frames; sanitize upstream error
  messages at the origin when deploying `M3-ExtMCP`.

If you adapt any pattern from this repository beyond local testing, treat
production key management, distributed atomic state, TLS termination, and
network segmentation as your own responsibility.
