#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
REF="${1:-HEAD}"
OUT_FILE="${OUT_DIR}/mcp-gateway-clean.tar.gz"

mkdir -p "${OUT_DIR}"
git -C "${ROOT_DIR}" archive --format=tar.gz --prefix=mcp-gateway/ "${REF}" -o "${OUT_FILE}"

# Verify archive contains no credential files, local binaries, or OS clutter.
if tar -tzf "${OUT_FILE}" | grep -v -E '(^|/)\.env\.example$' | grep -E '(^|/)\.env($|\.)|\.DS_Store$|\.tools/|\.venv/'; then
  echo "ERROR: release archive contains forbidden file(s)" >&2
  rm -f "${OUT_FILE}"
  exit 1
fi

echo "Created clean release archive: ${OUT_FILE}"
