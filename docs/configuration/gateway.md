# 部署前检查 · Before deployment

网关 Mac 建议有线连接，保持唤醒，确认上游接口不是 VPN 隧道。为 Mac 保留稳定且不冲突的地址。不要再启一个 DHCP 服务。

Prefer wired Ethernet. Keep the Mac awake and verify the upstream interface is not a tunnel. Reserve a stable address outside conflicting allocations. Use one DHCP server.

核对部署预览中的主路由、接口、地址池、DNS 与恢复能力。若预览和实际不符就取消。先验证一台终端的网关、域名解析及两类出口，再扩大使用。

Check the router, interface, lease pool, DNS and restore support in the preview. Cancel on a mismatch. Verify the gateway, DNS and both routes on one device before wider use.
