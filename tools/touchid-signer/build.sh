#!/usr/bin/env bash
# Compile the native macOS Touch ID / Secure Enclave signer helper.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$DIR/signet-touchid}"
swiftc -O -framework Security -framework LocalAuthentication "$DIR/signet_touchid.swift" -o "$OUT"
chmod 0755 "$OUT"
echo "Built $OUT"
