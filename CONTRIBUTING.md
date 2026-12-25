# Contributing

## Dev setup

Requires Python 3.13, [uv](https://docs.astral.sh/uv/), and optionally Go 1.24+
for compiling the standalone external MCP server (`external/go_crm_mcp`).

```bash
uv sync --frozen
bash scripts/install_agentgateway.sh
bash scripts/build_go_crm_mcp.sh
uv run pre-commit install
```

## Rules that get PRs rejected

- `uv run pre-commit run --all-files` must pass (trailing whitespace, EOF, YAML,
  large files, private keys, `ruff`, `ruff-format`, `gitleaks`, and strict
  `mypy`).
- **No secrets, ever.** `.env*` files are gitignored; only `.env.example` with
  empty placeholders is committed. Never commit `.runs/`, `.tools/`, or live
  inference traces containing credentials.
- **Loopback only.** All servers, gateways, and test authorities bind to
  `127.0.0.1`.
- **Synthetic data only.** Use synthetic accounts, tickets, and canary markers.
- **Single-commit evidence discipline.** Regenerate benchmark and showcase runs
  from one clean commit so `metadata.json` remains reproducible.

## Style

Python 3.13+, `ruff format` and `ruff check` at line length 100, and strict
`mypy src`. Offline tests run with `.venv/bin/pytest -q -m "not live and not gateway"`.
