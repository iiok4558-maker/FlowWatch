# IPv6 访问模式 · IPv6 modes

设置 → 网络与主路由 → IPv6 访问模式。自动模式根据出口能力选择。无已验证原生 IPv6 时使用 IPv4 兼容模式。检查实际生效与运行态核验结果。

Open Settings → Network and router → IPv6 mode. Auto follows provider capability and uses IPv4 compatibility when native IPv6 is unverified. Check the effective mode and runtime verification.

IPv4 分流和兼容模式正式支持。只有经网关 DNS 的查询才会受兼容模式影响。RA、DHCPv6、独立加密 DNS 和手动路由可能导致绕行并漏计。IPv6-only 站点需要可用的 IPv6 出口。

IPv4 routing and compatibility mode are supported. Only queries reaching gateway DNS are affected. Router advertisements, DHCPv6, encrypted DNS and custom routes may bypass the gateway and accounting. IPv6-only sites require a capable exit.

原生双栈为实验性，尚缺原生出口端到端验证。欢迎提供双栈环境的脱敏反馈，分别记录 IPv4、IPv6、DNS 和绕行。

Native dual stack is experimental. End-to-end validation with a native exit is pending. Please report IPv4, IPv6, DNS and bypass results separately, with all identifiers removed.
