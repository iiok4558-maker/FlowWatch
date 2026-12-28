#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../gateway"
(cd web && pnpm install --frozen-lockfile && pnpm build && pnpm test)
go mod verify
go vet ./...
go build ./...
go test -count=1 ./...
go test -race -count=1 ./...
bash -n ../installer/install-flowwatch-v2.sh
bash -n ../installer/uninstall-flowwatch-v2.sh
bash -n ../launcher/build-launcher.sh
bash -n ../scripts/assets.sh
bash -n ../scripts/package.sh
bash -n ../scripts/source-only.sh
bash -n ../scripts/update-oui.sh
if command -v swiftc >/dev/null 2>&1; then
  swiftc -typecheck -target arm64-apple-macos12.0 -framework AppKit -framework Foundation ../launcher/main.swift
fi
git diff --check
