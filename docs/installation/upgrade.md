# 升级与回退 · Upgrade and rollback

安排维护窗口。先保存主路由配置并解除部署，等待旧租约释放。备份用户目录与系统 FlowWatch 目录，使用 SQLite 一致性备份工具保留账本，勿只复制正在写入的主文件。保留旧包和校验值。

Schedule downtime. Save router settings, restore the original network and wait for leases to drain. Back up both FlowWatch application support directories. Use a consistent SQLite backup for the ledger, including pending writes. Keep the old installer and checksum.

## 版本与升级序列

- 对外首个正式版本为 **`v1.0.0`**（安装包标识 `com.flowwatch.gateway`，应用内部构建号 `CFBundleVersion` 从 `1000` 起单调递增），确保后续 `v1.0.1` 等版本可正常覆盖升级。
- 若本机仍运行早期未公开版本（使用旧标识 `com.flowwatch.v2.gateway`）：
  1. 必须先在原版本中**解除网络部署**并确认 PF 规则与恢复快照已清空；
  2. 直接安装 `v1.0.0` 安装包不会覆盖或删除 `~/Library/Application Support/FlowWatch/store/` 中的管理员口令、设备自定义名称、分流策略与历史账本，也不会误触发首次管理员初始化或重新部署 DHCP；
  3. 安装完成后请核对别名、策略、账本与出口状态。回退前同样须先解除部署并核对表结构兼容性。

Public releases start at **`v1.0.0`** (`com.flowwatch.gateway`, monotonic internal `CFBundleVersion` starting at `1000`) so future releases upgrade smoothly. Legacy pre-public installations (`com.flowwatch.v2.gateway`) must restore networking before migrating; installing `v1.0.0` preserves existing credentials, aliases, policies and ledger data without re-entering first-run setup or modifying DHCP. Stop on any recovery error and preserve the journal.
