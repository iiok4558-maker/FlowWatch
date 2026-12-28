#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runtime-assets/{bin,geo}
cd runtime-assets
fetch() {
  if [[ ! -f "$1" ]]; then
    curl --proto '=https' -fsSL --retry 3 "$2" -o "$1.part"
    printf '%s  %s\n' "$3" "$1.part" | shasum -a 256 -c -
    mv "$1.part" "$1"
  fi
  printf '%s  %s\n' "$3" "$1" | shasum -a 256 -c -
}
base=https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7
fetch geo/geoip.dat "$base/geoip.dat" ee2eef2e340ee28729eb2a81929e20fc4662a98151f893f1a04bf4b275606ffc
fetch geo/geosite.dat "$base/geosite.dat" 1539862baf6ba6116a7021f47cc1966da4df3f8422f38fb7d17791e81b7a2cd6
fetch mihomo.gz https://github.com/MetaCubeX/mihomo/releases/download/v1.19.27/mihomo-darwin-arm64-v1.19.27.gz 3617c9d8a5a55aecfe1ebd0f55ff59f2706c8ad68fd65c6c4e5f7cf2b74263f1
gzip -dc mihomo.gz > bin/mihomo
chmod 755 bin/mihomo
echo '6f01da0543dc3043b7e1a79fae421f0f3003cc05bcd6a1d0a211eb9ddc5656d6  bin/mihomo' | shasum -a 256 -c -
