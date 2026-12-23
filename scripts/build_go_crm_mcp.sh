#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="$(command -v go || true)"
if [[ -z "${GO_BIN}" && -x "/usr/local/go/bin/go" ]]; then
  GO_BIN="/usr/local/go/bin/go"
fi
if [[ -z "${GO_BIN}" ]]; then
  echo "Go toolchain not found on PATH or /usr/local/go/bin/go" >&2
  exit 1
fi

mkdir -p "${ROOT_DIR}/.tools"
(
  cd "${ROOT_DIR}/external/go_crm_mcp"
  "${GO_BIN}" build -o "${ROOT_DIR}/.tools/go-crm-mcp" .
)
echo "Built ${ROOT_DIR}/.tools/go-crm-mcp"
