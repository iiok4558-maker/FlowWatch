# 网络路径 · Architecture

![Logical IPv4 paths](../assets/network.svg)

实线展示逻辑出口。VPN 底层仍使用现有网络。局域网内同网段通信可能直接在交换机完成。IPv6 路由通告可能绕过 Mac。

The diagram separates logical exits. The tunnel still uses the existing uplink. Same-subnet traffic can stay on the switch. Native IPv6 may follow router advertisements outside this path.

```mermaid
flowchart TD
  UI[Browser on Mac] -->|session + CSRF| C[Control Service]
  C --> D[Device policies and deployment coordinator]
  D -->|Unix socket| H[Root Helper]
  H --> PF[macOS PF]
  H --> M[Mihomo]
  M --- DNS[DNS]
  M --- T[TUN]
  M --> E[Direct or provider]
  M --> L[Connection accounting]
  L --> DB[(Local ledger)]
  C -->|status via Helper| H
  C --> Q[Background quality checks]
```

Web 静态文件编入 Control。Helper 只接受允许的操作，负责特权网络变更。账本按可观测会话计量，无法证明所有流量都被接管。

A VPN client supplies an exit. A system proxy affects cooperating apps. FlowWatch coordinates gateway policy and monitoring for clients that route through the Mac. Unlike a dedicated hardware router it keeps the upstream router. It adds a management interface and per-device policy to a side gateway. Unlike a passive monitor, it can change routing.

VPN 客户端提供出口，系统代理主要服务本机应用。FlowWatch 保留主路由，在旁路网关上增加设备策略、部署恢复和监测。它能改变流量路径，使用时需要维护窗口。
