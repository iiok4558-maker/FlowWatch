![FlowWatch](docs/assets/banner.svg)

![macOS 12+ · Apple Silicon · v1.0.0 · GPL-3.0-only · ARM64 PKG](docs/assets/badges.svg)

[English](README.en.md) · **简体中文**

# 让一台 Mac 成为全家的智能网络网关

一次部署，全家共享已有 VPN。手机、电脑、平板和电视无需单独安装客户端，自动智能分流，随时按设备切换。

准备一台常开的 **Apple Silicon Mac**、一个已有且兼容的代理或 VPN 出口，以及支持配置 DHCP 网关的主路由。无需额外硬件、无需虚拟机、无需 Docker，浏览器即可完成全部管理。

**[下载安装 ↗](https://github.com/iiok4558-maker/FlowWatch/releases/tag/v1.0.0)**　·　[安装说明](docs/installation/installation.md)　·　[快速开始](docs/installation/quick-start.md)　·　[兼容性](docs/compatibility/routers.md)　·　[全部截图](docs/screenshots/README.md)

![FlowWatch 网络总览，IPv4 兼容模式演示数据](docs/screenshots/01-overview-light.png)

*实际前端界面（IPv4 兼容模式），所有设备、地址与流量均为虚构演示数据。*

## 核心能力

| 你想做什么 | 在哪里操作 |
| --- | --- |
| 让游戏机或电视直连，其他设备自动智能分流 | [设备管理](docs/configuration/devices.md) · 自动发现、离线厂商识别、改名与批量切换 |
| 看视频或访问海外站点变慢时快速定位原因 | [流量分析](docs/configuration/traffic.md) · 实时速率、设备排行与出口分布 |
| 复用电脑上已经运行的代理或 VPN | [VPN 出口](docs/configuration/vpn.md) · 自动检测、切换与健康核验 |
| 临时关机或升级前安全恢复原网络 | [安全恢复](docs/troubleshooting/network-recovery.md) · 核对原值与旧租约排空 |

![设备管理深色主题，演示数据](docs/screenshots/03-devices-dark.png)

## 网络工作原理

主路由继续负责 DHCP 地址分配。设备续租并使用 Mac 作为网关后，FlowWatch 按设备策略与规则分流：局域网和国内匹配目标直连，需要代理的海外流量经由你提供的出口转发。

![逻辑路径与 IPv6 边界](docs/assets/network.svg)

## 首次安装与快速开始

1. [下载并核验 macOS ARM64 PKG](https://github.com/iiok4558-maker/FlowWatch/releases/tag/v1.0.0)（详见[安装说明](docs/installation/installation.md)），双击完成安装。
2. 安装完成后自动打开管理页（随时也可从「应用程序」或 Spotlight 启动 **FlowWatch**）。
3. 在页面中首次设置自己的管理员密码（无需打开终端或寻找口令文件）。
4. 检测已有 VPN 或代理出口，确认网络部署并等待局域网设备续租接入。

普通用户无需安装 Go、Node.js、Homebrew、Docker 或虚拟机。

[快速开始](docs/installation/quick-start.md) · [升级与回退](docs/installation/upgrade.md) · [解除与卸载](docs/installation/uninstall.md) · [系统要求](docs/compatibility/macos.md)

## 兼容性与 IPv6

- **VPN 出口** · 已有本机 SOCKS5 实测案例；HTTP CONNECT、外部 TUN 与自定义协议各有适用边界。[出口清单](docs/compatibility/providers.md)
- **主路由** · 自动适配、修改与恢复分别评估，请核对型号、固件与 DHCP 选项。[路由器清单](docs/compatibility/routers.md)
- **IPv6** · 正式支持 **IPv4 智能分流** 与 **IPv4 兼容模式**；原生 IPv6 双栈分流目前为 **Experimental**，具体取决于 VPN 出口及主路由 RA 配置。[双栈说明](docs/configuration/ipv6.md)

## 常见问题

**FlowWatch 提供 VPN 吗？** 不提供节点、账号或订阅。请自行准备合法可用的网络出口。

**关闭浏览器后分流会停止吗？** 不会。网关在后台服务运行，请保持 Mac 唤醒，并在关机前安全解除部署。[常见问题](docs/troubleshooting/faq.md)

## 隐私、安全与参与

管理界面默认仅监听本机 `127.0.0.1:8080`。首次管理员初始化绑定安装账户并限制为本机一次性授权，禁止局域网抢先注册；设备厂商识别使用内置离线 Wireshark `manuf` 数据库，从不上传 MAC 地址。

[安全报告](https://github.com/iiok4558-maker/FlowWatch/security/advisories/new) · [社区准则](CODE_OF_CONDUCT.md) · [问题反馈](https://github.com/iiok4558-maker/FlowWatch/issues) · [技术架构](docs/development/architecture.md) · [源码构建](docs/development/build.md) · [参与贡献](CONTRIBUTING.md) · [更新记录](CHANGELOG.md)

感谢 [OpenSurge for Mac](https://github.com/YTwsy/OpenSurge-for-Mac)、Mihomo、Wireshark、Go、React 与规则数据维护者。本项目自有源码与衍生部分采用 **`GPL-3.0-only`**（[LICENSE](LICENSE)），官方品牌标识适用 [TRADEMARKS.md](TRADEMARKS.md)，第三方组件适用各自原许可证。[第三方声明](THIRD_PARTY_NOTICES.md)
