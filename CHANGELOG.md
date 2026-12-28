# Changelog

## v1.0.0 — Initial Release

First public open-source release of FlowWatch for macOS (Apple Silicon, `GPL-3.0-only`).

- Native macOS ARM64 smart home network gateway derived from [OpenSurge for Mac](https://github.com/YTwsy/OpenSurge-for-Mac) (`v0.1.24`, `GPL-3.0-only`), with prominent modification notices in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Double-click macOS ARM64 PKG installer with lightweight native `/Applications/FlowWatch.app` launcher (Swift/AppKit, zero Electron, zero background residency), Spotlight discovery, and automatic browser launch on fresh GUI installs (suppressed on upgrades and headless installs).
- Browser-based first-time admin password setup protected by a single-use, user-bound, 30-minute local setup token, loopback-only enforcement, concurrent replay protection, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and salted PBKDF2-SHA256 hashing; local `--reset-admin` recovery included.
- Full Web management console covering overview, deployment, device discovery & policies, traffic analysis, VPN exits, runtime center, and settings (light & dark themes).
- Offline Wireshark `manuf` OUI vendor lookup (59,219 MA-L/MA-M/MA-S entries, `GPL-2.0-or-later`); randomized MAC addresses are never misclassified or uploaded externally.
- Bundled `Mihomo v1.19.27` (`GPL-3.0`) and pinned `meta-rules-dat` GeoIP/GeoSite datasets with fail-closed startup validation.
- Official `GPL-3.0-only` [LICENSE](LICENSE), [TRADEMARKS.md](TRADEMARKS.md), bilingual documentation, and 29 synthetic Retina screenshots.
