# FlowWatch v1.0.0 — Initial Release

FlowWatch 首次 GitHub 公开发行版本（macOS Apple Silicon ARM64，`GPL-3.0-only`）。

## 主要亮点

- **双击安装即用**：包含原生轻量启动器 `/Applications/FlowWatch.app`（Swift/AppKit，零 Electron、零后台常驻），支持 Spotlight 搜索；仅首次图形会话安装后自动打开默认浏览器。
- **网页首次管理员初始化**：全新安装无需读取终端口令文件。通过绑定安装账户的 30 分钟一次性令牌、回环校验与并发防重放保护，在网页中设置 8–128 位管理员密码并以加盐 PBKDF2-SHA256 哈希保存；支持 `--reset-admin` 本机恢复。
- **全能家庭网关管理**：涵盖网络总览、部署管理、设备自动发现与独立分流策略、流量分析、VPN 出口检测、运行中心与系统设置（浅色 / 深色主题）。
- **离线设备厂商识别**：内置 Wireshark `manuf` 离线数据库（59,219 条记录，`GPL-2.0-or-later`），忽略私有随机 MAC，不上传设备信息。
- **核心组件与规则**：内置固定版本 `Mihomo v1.19.27`（`GPL-3.0`）与 `meta-rules-dat` GeoIP/GeoSite，避免无 VPN 环境下首次初始化下载规则死锁；规则缺失时启动 fail-closed。
- **开源许可与品牌**：采用 **`GPL-3.0-only`**（继承并明确标注衍生自 `YTwsy/OpenSurge-for-Mac` v0.1.24），品牌与 Logo 规则见 `TRADEMARKS.md`。

## 已知边界

- 正式支持 **IPv4 智能分流** 与 **IPv4 兼容模式**；原生 IPv6 双栈分流为 **Experimental**，取决于 VPN 出口及主路由 RA 配置。
- FlowWatch 不提供 VPN 节点、账号或订阅，请自行准备合法可用的出口。
- 解除部署与恢复网络时，请等待局域网设备 DHCP 续租后再关闭 Mac。

## 发行附件

- `FlowWatch-1.0.0-macOS-arm64.pkg`（Apple Silicon ARM64 安装包）
- `FlowWatch-1.0.0-source.tar.gz`（不含运行二进制的独立源码归档）
- `mihomo-v1.19.27-source.tar.gz` & `mihomo-v1.19.27-vendor.tar.gz`（Mihomo 对应源码与 Vendor 归档）
- `SHA256SUMS.txt` · `SBOM.json` · `THIRD_PARTY_NOTICES.md` · `CORRESPONDING_SOURCE.md` · `mihomo-GPL-3.0.txt` · `FlowWatch-Release.png`
