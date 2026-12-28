# 安全解除与卸载 · Restore and uninstall

先在「部署管理」解除部署。手动配置的路由器要按备份还原 DHCP 网关、DNS 和地址池。确认客户端续租后可在原路由上访问网络，再停止网关。恢复提示未消失时不要拔掉 Mac。

Restore the deployment first. Undo manual router changes using the saved gateway, DNS and pool. Verify that clients work through the original router after renewal, then stop the gateway. Keep the Mac connected while recovery is pending.

在原管理员账户打开终端，确认路径和恢复状态后执行下方命令。默认保留数据。切勿添加清除数据参数。出现 RECOVERY_REQUIRED 时先[恢复网络](../troubleshooting/network-recovery.md)。

From the original administrator account, verify the path and recovery status before running the command below. Data is retained by default. Do not add purge options. If you see RECOVERY_REQUIRED, follow [network recovery](../troubleshooting/network-recovery.md).

```sh
sudo "/Library/Application Support/FlowWatch/installer/uninstall-flowwatch-v2.sh" --yes
```
