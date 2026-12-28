# 网络恢复 · Network recovery

1. 保持网关通电，暂停重复部署。用同一局域网内的管理设备进入主路由。
2. 优先用「解除部署」。如自动恢复不可用，按备份恢复 DHCP 原网关、地址池和 DNS。检查是否存在两个 DHCP 服务。
3. 等客户端续租，核对默认路由，先测试局域网，再测试域名与外网。
4. 确认旧租约已排空后再停服务。若恢复仍未完成，保留恢复记录并私下报告，禁止强删 PF 规则。

1. Keep the gateway powered and stop retrying deployment. Reach the router from a local management device.
2. Use Restore first. If automation is unavailable, restore the saved gateway, DHCP pool and DNS. Check for competing DHCP servers.
3. Wait for leases to renew. Check the route, local connectivity, DNS and internet access in that order.
4. Stop services only after leases drain. Preserve recovery records and report privately if blocked. Never flush PF blindly.
