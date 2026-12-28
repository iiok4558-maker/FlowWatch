# 下载、安装与首次设置 · Download and install

> 请仅从 [官方 Releases (`v1.0.0`)](https://github.com/iiok4558-maker/FlowWatch/releases/tag/v1.0.0) 下载同一版本的安装包，并逐位比对 `SHA256SUMS.txt` 与签名状态。

## 系统要求

- Apple Silicon Mac（arm64），macOS 12.0 及以上
- 登录普通管理员图形会话，活动网卡有可用 IPv4 与默认路由，`127.0.0.1:8080` 端口空闲
- 无需安装 Go、Node.js、Homebrew、Docker 或虚拟机

## 1. 校验安装包

在下载目录运行：

```bash
shasum -a 256 FlowWatch-1.0.0-macOS-arm64.pkg
pkgutil --check-signature FlowWatch-1.0.0-macOS-arm64.pkg
spctl --assess --type install -vv FlowWatch-1.0.0-macOS-arm64.pkg
```

逐位比对 `SHA256SUMS.txt`。若下载的是未完成正式 Installer 签名或公证的构建，macOS Gatekeeper 会提示「无法验证开发者」：确认哈希无误后，仅可在 **系统设置 → 隐私与安全性** 中针对该安装包点击「仍要打开」。**切勿关闭 SIP 或全局禁用 Gatekeeper。**

## 2. 安装与自动打开

双击 PKG 按向导安装至当前启动盘。安装过程会：

- 安装后台系统服务（`com.flowwatch.gateway-helper`）与当前用户管理服务（`com.flowwatch.web-control`）；
- 安装原生轻量启动器 **`/Applications/FlowWatch.app`**（支持 Spotlight 搜索启动，无后台常驻进程）；
- **首次安装**且存在图形登录会话时，待管理服务就绪后自动在默认浏览器打开初始化页面。
- **覆盖升级**或**无图形会话的无人值守安装**不会弹出浏览器；之后随时可从「应用程序」打开 **FlowWatch**。

## 3. 首次管理员密码设置

首次安装不再需要打开终端或读取隐藏口令文件：

1. 通过自动打开的页面（或从「应用程序」启动 **FlowWatch**）进入「设置管理员密码」页面；
2. 设置至少 8 位密码并确认，可点击「显示 / 隐藏」检查输入；
3. 点击「保存并进入控制台」，密码以加盐 **PBKDF2-SHA256** 哈希保存于本机 `~/Library/Application Support/FlowWatch/store/admin-passcode-hash`，一次性初始化令牌立即失效。

为防止局域网其他设备抢先注册，直接访问 `http://127.0.0.1:8080/` 未携带本机启动器授权时会显示引导提示，从「应用程序」打开 **FlowWatch** 即可自动完成本机授权。

### 已有用户升级

升级会完整保留原有的 `admin-passcode` 或 `admin-passcode-hash`、设备自定义名称、分流偏好与历史流量，不会重新进入初始化流程。

### 忘记管理员密码（本机恢复）

在安装 FlowWatch 的同一 macOS 账户下运行：

```bash
"/Library/Application Support/FlowWatch/bin/opensurge-control" --reset-admin \
  --store "$HOME/Library/Application Support/FlowWatch/store"
launchctl kickstart -k "gui/$(id -u)/com.flowwatch.web-control"
```

随后从「应用程序」打开 **FlowWatch** 即可重新设置密码。

---

## English Summary

1. Verify `FlowWatch-1.0.0-macOS-arm64.pkg` against `SHA256SUMS.txt` and check its signature with `pkgutil --check-signature` / `spctl --assess --type install -vv`. If using an unnotarized build, approve only that package via **System Settings → Privacy & Security → Open Anyway** (never disable SIP or Gatekeeper globally).
2. Double-click the PKG to install. It installs the background helper, user-scoped control agent and lightweight `/Applications/FlowWatch.app` launcher. On a fresh GUI install, your default browser opens automatically once the service is healthy (upgrades and headless installs never pop open a browser).
3. Set an admin password (8+ characters) directly in the browser. It is stored as a salted PBKDF2-SHA256 hash; the single-use setup token is deleted immediately. LAN devices cannot claim initialization.
4. Upgrades preserve existing passcodes, device aliases, policies and traffic history. To reset a forgotten password locally, run `--reset-admin` with your store path, restart `com.flowwatch.web-control`, and relaunch **FlowWatch** from Applications.
