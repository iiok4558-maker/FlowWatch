# 快速开始 · Quick start

先确认 Mac 可保持常开、主路由支持配置 DHCP 网关与 DNS，并提前记录路由器原有地址池、网关与 DNS。建议先确认已有 VPN 可用。

1. 按[安装说明](installation.md)核验并双击安装 `FlowWatch-1.0.0-macOS-arm64.pkg`。
2. 安装完成后自动打开控制台（也可从「应用程序」或 Spotlight 启动 **FlowWatch**）。
3. 在浏览器中首次设置管理员密码（无需打开终端或读取口令文件），自动进入首页。
4. 在「VPN 出口」点击刷新检测，确认出口已连接且状态正常。
5. 打开「部署管理」查看预览。匹配的路由器可直接一键部署；其他路由器按[手动向导](../configuration/router.md)配置 DHCP 网关。
6. 等待一台局域网设备续租（或重连 Wi-Fi），在「设备」页面确认已接入并验证访问效果。

---

1. Verify and double-click `FlowWatch-1.0.0-macOS-arm64.pkg` per the [installation guide](installation.md).
2. FlowWatch opens the console automatically after first install (or launch **FlowWatch** anytime from Applications / Spotlight).
3. Set your administrator password directly in the browser — no terminal or hidden files needed.
4. Open **VPN Exits**, refresh detection and confirm a working exit is ready.
5. Open **Deployment**, review the preview and confirm automatic setup (or follow the [manual router guide](../configuration/router.md)).
6. Wait for a device to renew its DHCP lease (or reconnect Wi-Fi), verify its status in **Devices** and test browsing.
