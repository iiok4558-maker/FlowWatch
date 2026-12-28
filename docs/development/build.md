# 独立构建 · Build from source

在 Apple Silicon Mac 安装 Xcode 命令行工具、Go 1.25.14、Node 24 和 pnpm 10.32.1。使用新的检出目录。下列命令不安装服务。测试需要本地回环端口。不要以 root 身份运行。

Use a clean Apple Silicon checkout with Xcode Command Line Tools, Go 1.25.14, Node 24 and pnpm 10.32.1. Run as an ordinary user. Tests use ephemeral loopback sockets.

```sh
./scripts/assets.sh
./scripts/check.sh
./scripts/package.sh
(cd releases && shasum -a 256 -c SHA256SUMS.txt)
```

构建前端后 Go embed 读取 gateway/internal/webui/dist。assets.sh 从上游按固定哈希下载资源。运行 package.sh 会重建 .build 下的临时目录，拒绝覆盖同名包。仅需源码时跳过 assets.sh 和 package.sh，依赖外部二进制的测试会跳过。示例文件是测试输入，禁止直接用于家庭网络。

The frontend must be built before Go embed. The asset script verifies pinned downloads. Packaging replaces local staging files and refuses to overwrite a package. For a source-only build run check.sh alone. Integration tests requiring absent assets will skip. Examples are test fixtures. Never install them as household settings.

For offline packaging populate runtime-assets with mihomo.gz and geo/geoip.dat and geo/geosite.dat from the exact verified sources. Preload the locked package managers. No third-party binary or Geo file is tracked. Review [distribution conditions](../../THIRD_PARTY_NOTICES.md) before sharing any installer.
