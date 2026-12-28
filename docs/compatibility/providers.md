# VPN 出口 · Provider support

等级仅描述已验证的组合。Verified 表示实网验证，Partially Verified 为部分实测，Experimental 为实验性，Community Reported 为社区反馈，Unknown 为未知，Unsupported 为不支持。

Ratings belong to a specific combination. Verified requires real traffic. Partial coverage, experimental code and community reports do not establish general compatibility.

协议 / Type | 等级 / Rating | 边界 / Scope
---|---|---
本机 SOCKS5 / Loopback | Verified | 单一实测本地 SOCKS5 实例（IPv4 与 UDP）。One prior installation only. No native IPv6 proof.
其他 SOCKS5 / Other | Experimental | 需逐项核验。Check authentication, TCP and UDP separately.
HTTP CONNECT | Experimental | 检查 TCP。Do not assume UDP.
系统 VPN / System VPN | Unknown | 仅有系统连接不代表可转发。A connected Mac alone proves no client routing.
外部 TUN / External TUN | Experimental | 能发现不等于能选用。Discovery alone does not qualify an exit.
WireGuard | Experimental | 密钥与路由需实测。Real key and route validation pending.
VLESS | Experimental | 传输配置需匹配。Transport combinations unverified.
Hysteria2 | Experimental | 依赖 UDP。Requires a working UDP path.

候选版本没有新增实网认证。The candidate has no additional field certifications. [配置 / Configure](../configuration/vpn.md)
