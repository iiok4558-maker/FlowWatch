![FlowWatch](docs/assets/banner.svg)

![macOS 12+ · Apple Silicon · v1.0.0 · GPL-3.0-only · ARM64 PKG](docs/assets/badges.svg)

[简体中文](README.md) · **English**

# A smart network gateway for your home, powered by your Mac

Deploy once and share your existing VPN with the entire home network. Phones, laptops, tablets and TVs need no extra client software, route intelligently by default and can be toggled individually at any time.

Bring an **always-on Apple Silicon Mac**, a working VPN or proxy exit and a router that supports configurable DHCP gateway options. No extra hardware, VM or Docker required.

**[Download v1.0.0 ↗](https://github.com/iiok4558-maker/FlowWatch/releases/tag/v1.0.0)** · [Install Guide](docs/installation/installation.md) · [Quick Start](docs/installation/quick-start.md) · [Compatibility](docs/compatibility/routers.md) · [Screenshots](docs/screenshots/README.md)

![FlowWatch overview with IPv4 compatibility demo data](docs/screenshots/01-overview-light.png)

*Actual interface in IPv4 compatibility mode. All devices, addresses and traffic are synthetic demo data.*

## Key Capabilities

| What you want to do | Where to manage it |
| --- | --- |
| Keep a console or TV direct while routing other devices intelligently | [Devices](docs/configuration/devices.md) · Auto-discovery, offline vendor lookup, rename and batch toggle |
| Tell local network issues from proxy slowdowns | [Traffic](docs/configuration/traffic.md) · Live throughput, device rankings and exit breakdown |
| Reuse an existing proxy or VPN already on your Mac | [VPN Exits](docs/configuration/vpn.md) · Auto-detect, switch and verify health |
| Safely hand the network back before shutting down | [Recovery](docs/troubleshooting/network-recovery.md) · Restore router defaults and drain leases |

![Device management in dark mode with demo data](docs/screenshots/03-devices-dark.png)

## How Traffic Flows

Your router keeps handing out DHCP leases. Once devices renew and use your Mac as their gateway, FlowWatch routes LAN and matching domestic traffic direct and forwards selected foreign traffic through your exit.

![Logical paths and IPv6 boundaries](docs/assets/network.svg)

## Install & First Launch

1. [Download and verify the macOS ARM64 PKG](https://github.com/iiok4558-maker/FlowWatch/releases/tag/v1.0.0) (see [install guide](docs/installation/installation.md)), then double-click to install.
2. FlowWatch opens the setup page automatically on first install (and can always be launched from **Applications** or Spotlight).
3. Set your own administrator password directly in the browser — no terminal commands or hidden passcode files.
4. Detect your existing VPN or proxy exit, review deployment and wait for devices to renew their DHCP leases.

No Go, Node.js, Homebrew, Docker or virtual machine is required for end users.

[Quick Start](docs/installation/quick-start.md) · [Upgrades](docs/installation/upgrade.md) · [Uninstall](docs/installation/uninstall.md) · [System Requirements](docs/compatibility/macos.md)

## Compatibility & IPv6

- **VPN Exits** · Verified with a local SOCKS5 relay; HTTP CONNECT, external TUN and custom protocols carry separate limits. [Provider matrix](docs/compatibility/providers.md)
- **Routers** · Detection, configuration and recovery are evaluated separately by model and firmware. [Router matrix](docs/compatibility/routers.md)
- **IPv6** · **IPv4 smart split** and **IPv4 compatibility mode** are supported. Native IPv6 dual-stack routing is **Experimental** and depends on exit support and router RA behavior. [IPv6 guide](docs/configuration/ipv6.md)

## FAQ

**Does FlowWatch provide a VPN?** No. Bring your own lawful exit. No nodes, accounts or subscriptions are included.

**Does routing stop when I close the browser?** No. The gateway runs in the background. Keep the Mac awake and restore networking before shutting it down. [Troubleshooting](docs/troubleshooting/faq.md)

## Privacy, Security & Community

Management listens on `127.0.0.1:8080` by default. First-run admin setup is bound to the local install user via a single-use token so LAN devices cannot hijack initialization. Vendor identification uses the bundled offline Wireshark `manuf` database and never uploads MAC addresses.

[Security](https://github.com/iiok4558-maker/FlowWatch/security/advisories/new) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Issues](https://github.com/iiok4558-maker/FlowWatch/issues) · [Architecture](docs/development/architecture.md) · [Build from Source](docs/development/build.md) · [Contribute](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

Thanks to the maintainers of [OpenSurge for Mac](https://github.com/YTwsy/OpenSurge-for-Mac), Mihomo, Wireshark, Go, React and the routing rule datasets. FlowWatch is licensed under **`GPL-3.0-only`** ([LICENSE](LICENSE)). Official branding is covered separately by [TRADEMARKS.md](TRADEMARKS.md); third-party components retain their respective licenses. [Third-party notices](THIRD_PARTY_NOTICES.md)
