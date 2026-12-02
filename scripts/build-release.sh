#!/usr/bin/env bash
# Build Linux release binary into dist/
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p dist
cargo build --release

TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')"
BIN="${TARGET_DIR}/release/security_tool"
if [[ ! -f "$BIN" ]]; then
  echo "Release binary not found at $BIN" >&2
  exit 1
fi

cp -f "$BIN" dist/security_tool-linux-x86_64
cp -f SecurityPlan.md dist/SecurityPlan.md
chmod +x dist/security_tool-linux-x86_64

echo "Linux binary: dist/security_tool-linux-x86_64"
echo "Run: ./dist/security_tool-linux-x86_64 --plan ./dist/SecurityPlan.md"
