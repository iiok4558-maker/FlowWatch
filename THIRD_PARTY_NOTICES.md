# Third-Party Notices & Upstream Provenance

FlowWatch is licensed under **`GPL-3.0-only`** ([LICENSE](LICENSE)). Official FlowWatch branding and artwork are governed separately by [TRADEMARKS.md](TRADEMARKS.md), which does not restrict any GPL-3.0 rights. All third-party components retain their respective upstream licenses.

## Upstream Software Derived Under GPL-3.0-only

* **[OpenSurge for Mac](https://github.com/YTwsy/OpenSurge-for-Mac)** (`v0.1.24`, base commit `c9e8ab6b6979f65e3ba2fcb4a09ac91206c15051`) — **`GPL-3.0-only`**. The FlowWatch `gateway/` engine and control service are derived from OpenSurge for Mac.
  * **Prominent notice of modifications (GPL-3.0 §5(a))**: FlowWatch substantially modified and extended the upstream source (initial public release `v1.0.0`) with the native macOS FlowWatch launcher, web-based first-run admin setup with PBKDF2-SHA256 authentication, owner control boundary isolation, PF Option-C dual-stack hooks, offline Wireshark `manuf` vendor lookup, device traffic ledger, router auto-deployment/recovery adapters, and the FlowWatch Web UI.

## Bundled Runtime & Libraries

* **[Mihomo v1.19.27](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.27)** (commit `5184081ac327394d9e15fa5d5f9f4a61e723fd94`) — Separate executable bundled by the macOS ARM64 installer under **`GPL-3.0`** ([Mihomo-GPL-3.0.txt](third_party/licenses/Mihomo-GPL-3.0.txt)). Unmodified upstream `mihomo-darwin-arm64-v1.19.27.gz` (gzip SHA-256 `3617c9d8a5a55aecfe1ebd0f55ff59f2706c8ad68fd65c6c4e5f7cf2b74263f1`, extracted raw binary SHA-256 `6f01da0543dc3043b7e1a79fae421f0f3003cc05bcd6a1d0a211eb9ddc5656d6`; packaging re-signs the executable for macOS distribution). Note: upstream release builds embed `+dirty` in `go version -m` metadata.
  * Corresponding source archive (`mihomo-v1.19.27-source.tar.gz`, SHA-256 `5d90ebe9057b2d996ba4bae237f4a277101d72a923117b4ae0dd97d0c7dc584f`) and vendor archive (`mihomo-v1.19.27-vendor.tar.gz`, SHA-256 `9e570d47209c1e7f2578d8d83004f3e8eeb393bba7b3e8bb096c3ca0a2582403`) accompany releases alongside `CORRESPONDING_SOURCE.md`.
  * Notable vendored dependency licenses verified: `github.com/Yawning/aez` (`CC0-1.0`), `github.com/metacubex/chacha` (`MIT`, Andreas Auernhammer), `google.golang.org/protobuf` replacing `github.com/metacubex/protobuf-go` (`BSD-3-Clause`).
* **Go 1.25.14 runtime** — `BSD-3-Clause` ([Go-BSD.txt](third_party/licenses/Go-BSD.txt)).
* **[yaml.v3 v3.0.1](https://github.com/go-yaml/yaml/tree/v3.0.1)** — `MIT AND Apache-2.0` ([LICENSE](third_party/licenses/LICENSE), [NOTICE](third_party/licenses/NOTICE), [Apache-2.0.txt](third_party/licenses/Apache-2.0.txt)).
* **[React](https://github.com/facebook/react), React DOM 19.2.7 and Scheduler 0.27.0** — `MIT` ([react-LICENSE.txt](third_party/licenses/react-LICENSE.txt), [react-dom-LICENSE.txt](third_party/licenses/react-dom-LICENSE.txt), [scheduler-LICENSE.txt](third_party/licenses/scheduler-LICENSE.txt)).

## Bundled Offline Databases

* **[Wireshark `manuf` OUI database](https://www.wireshark.org/download/automated/data/manuf)** — Bundled offline at `gateway/internal/macosnetwork/oui_db.tsv.gz` (59,219 MA-L/MA-M/MA-S entries, gzipped, deterministic build; source SHA-256 `d69c9caa4ccdb378f4e4197f7a2ed634291c95c5b423f52ffcf55aeaaeb1a646`) under **`GPL-2.0-or-later`** ([Wireshark-manuf-GPL-2.0.txt](third_party/licenses/Wireshark-manuf-GPL-2.0.txt)). Generated from IEEE OUI registry allocation data by Wireshark (`tshark -G manuf`). Used strictly offline; locally administered (randomized) MAC addresses are ignored, and client MAC addresses are never uploaded externally. Refresh via [scripts/update-oui.sh](scripts/update-oui.sh).
* **[MetaCubeX rule data](https://github.com/MetaCubeX/meta-rules-dat)** (commit `4f81db400b04d08fc61fe1c525f1cc432fc00fb7`) — Pinned `geoip.dat` (`ee2eef2e340ee28729eb2a81929e20fc4662a98151f893f1a04bf4b275606ffc`) and `geosite.dat` (`1539862baf6ba6116a7021f47cc1966da4df3f8422f38fb7d17791e81b7a2cd6`) bundled in the macOS installer so first-time setup works offline without a VPN chicken-and-egg deadlock. Upstream builder is `GPL-3.0`; aggregated datasets retain separate terms:
  * [`v2fly/domain-list-community`](https://github.com/v2fly/domain-list-community) — `MIT`.
  * [`Loyalsoldier/geoip`](https://github.com/Loyalsoldier/geoip) — `CC-BY-SA-4.0`. Where derived from MaxMind GeoLite2: *"This product includes GeoLite2 Data created by MaxMind, available from https://www.maxmind.com."*
  * [`gfwlist/gfwlist`](https://github.com/gfwlist/gfwlist) — `LGPL-2.1`.
  * `dnsmasq-china-list` — `WTFPL`.

## Not Bundled

* No `dnsmasq` executable, third-party fonts, or external icon packages are bundled. The UI uses system fonts and inline SVG paths.
* Original FlowWatch branding assets (`docs/assets/*`) are distinct from upstream dependencies (see [TRADEMARKS.md](TRADEMARKS.md)).

[Web dependency inventory](third_party/dependencies.md) · [CycloneDX SBOM](third_party/SBOM.json) · [Pinned asset retrieval](scripts/assets.sh) · [OUI updater](scripts/update-oui.sh)
