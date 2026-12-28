#!/bin/bash
# Export tracked sources only. No installer, fetched runtime assets or Git metadata.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat gateway/VERSION)
mkdir -p releases
out="releases/FlowWatch-$version-source.tar.gz"
[[ ! -e "$out" ]] || exit 1
git archive --format=tar --prefix=FlowWatch/ HEAD | gzip -n > "$out"
shasum -a 256 "$out"
