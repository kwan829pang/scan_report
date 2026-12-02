#!/usr/bin/env bash
# Build the Linux binary from Windows via WSL (requires Rust inside WSL).
# Usage from PowerShell: wsl -e bash scripts/build-linux-wsl.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# When invoked from Windows path under /mnt/c/...
if [[ "$ROOT" == /mnt/* ]]; then
  PROJECT="$ROOT"
else
  PROJECT="$ROOT"
fi

cd "$PROJECT"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Rust/cargo not found in this WSL distro." >&2
  echo "Install with: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
  exit 1
fi

./scripts/build-release.sh
