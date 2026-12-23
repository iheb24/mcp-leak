#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="v1.8.1"
TARGET="$ROOT/.tools/agentgateway"

if [[ -x "$TARGET" ]] && "$TARGET" --version | grep -q '"version"[[:space:]]*:[[:space:]]*"1.8.1"'; then
    "$TARGET" --version
    exit 0
fi

case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) PLATFORM="darwin-arm64" ;;
    Linux-arm64|Linux-aarch64) PLATFORM="linux-arm64" ;;
    Linux-x86_64) PLATFORM="linux-amd64" ;;
    *) echo "Unsupported platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

ASSET="agentgateway-$PLATFORM"
BASE_URL="https://github.com/agentgateway/agentgateway/releases/download/$VERSION"
mkdir -p "$ROOT/.tools"
TMP="$(mktemp -d "$ROOT/.tools/agentgateway.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/outputs"
curl -fLsS "$BASE_URL/$ASSET" -o "$TMP/outputs/$ASSET"
curl -fLsS "$BASE_URL/$ASSET.sha256" -o "$TMP/$ASSET.sha256"
(cd "$TMP" && shasum -a 256 -c "$ASSET.sha256")
chmod 0755 "$TMP/outputs/$ASSET"
mv "$TMP/outputs/$ASSET" "$TARGET"
"$TARGET" --version
