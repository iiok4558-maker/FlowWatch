# 主路由 · Router compatibility

类别 / Class | 识别 / Detect | 修改 / Apply | 恢复 / Restore | 证据 / Evidence
---|---|---|---|---
自动适配 / Matched adapter | 按固件 / firmware-specific | 预览后 / after preview | 需快照 / snapshot required | TP-LINK TL-XDR6010 系列有适配代码与测试，具体固件未复核 / Partially Verified at family level only
部分自动 / Partial | 可识别 / possible | 部分手动 / assisted | 核对原值 / verify manually | 依型号 / model dependent
通用 / Guided | 可能仅识别地址 / address only | 手动 / manual | 手动 / manual | ASUS、小米、华为、OpenWrt 均为 Unknown
受限 / Locked | 未知 / unknown | 不支持 / unsupported | 由管理员恢复 / operator only | DHCP 选项锁定 / locked options

同品牌不代表同固件。没有适配器时先确认 DHCP 选项可用。No community submissions are claimed. Verify exact firmware and DHCP options before using the [guide](../configuration/router.md).
