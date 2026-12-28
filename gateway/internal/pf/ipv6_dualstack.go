package pf

import (
	"fmt"
	"net/netip"
	"strings"
)

// NumericICMPv6AllowTypes lists the macOS 27.0 pfctl-verified ICMPv6 types
// covering PMTUD (1-4), echo (128-129), MLDv1/v2 (130-132, 143), and NDP
// (133-136). Symbolic "mld-listener-query" is rejected by macOS 27.0 pfctl.
const NumericICMPv6AllowTypes = "1, 2, 3, 4, 128, 129, 130, 131, 132, 133, 134, 135, 136, 143"

// DualStackIPv6AnchorSpec defines a fail-closed, FlowWatch-scoped PF anchor
// (outside /etc/pf.conf and com.apple/*) for macOS dual-stack operation.
type DualStackIPv6AnchorSpec struct {
	AnchorName     string
	Interface      string
	TUNDevice      string
	LANIPv6Prefix  string
	SelectedIPv6s  []string
	BypassIPv6s    []string
	KillSwitch     bool
	DNSHijackPort  int
}

// RenderDualStackIPv6Anchor builds a syntax-safe PF anchor snippet using
// numeric ICMPv6/MLD types, route-to into the Mihomo TUN interface, Tailscale
// ULA preservation, and optional fail-closed block drop in quick inet6.
func RenderDualStackIPv6Anchor(spec DualStackIPv6AnchorSpec) (string, error) {
	if err := ValidatePathBAnchorName(spec.AnchorName); err != nil {
		return "", err
	}
	if !pathBInterfaceName.MatchString(strings.TrimSpace(spec.Interface)) {
		return "", fmt.Errorf("invalid LAN interface %q", spec.Interface)
	}
	if !pathBInterfaceName.MatchString(strings.TrimSpace(spec.TUNDevice)) {
		return "", fmt.Errorf("invalid TUN device %q", spec.TUNDevice)
	}
	bypass := []string{"::1/128", "fe80::/10", "fd7a:115c:a1e0::/48", "ff00::/8"}
	if strings.TrimSpace(spec.LANIPv6Prefix) != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(spec.LANIPv6Prefix))
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return "", fmt.Errorf("invalid LAN IPv6 prefix %q", spec.LANIPv6Prefix)
		}
		bypass = append(bypass, p.Masked().String())
	}
	for _, raw := range spec.BypassIPv6s {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return "", fmt.Errorf("invalid bypass IPv6 prefix %q", raw)
		}
		bypass = append(bypass, p.Masked().String())
	}
	selected := make([]string, 0, len(spec.SelectedIPv6s))
	for _, raw := range spec.SelectedIPv6s {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return "", fmt.Errorf("invalid selected IPv6 address %q", raw)
		}
		selected = append(selected, a.String())
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# FlowWatch dual-stack IPv6 anchor: %s (macOS 27.0 numeric ICMPv6/MLD)\n", spec.AnchorName))
	if len(selected) > 0 {
		b.WriteString(fmt.Sprintf("table <fw_selected_v6> persist { %s }\n", strings.Join(selected, ", ")))
	} else {
		b.WriteString("table <fw_selected_v6> persist\n")
	}
	b.WriteString(fmt.Sprintf("table <fw_bypass_v6> persist { %s }\n", strings.Join(bypass, ", ")))
	b.WriteString(fmt.Sprintf("pass in quick on %s inet6 proto icmp6 all icmp6-type { %s } keep state\n", spec.Interface, NumericICMPv6AllowTypes))
	dnsPort := spec.DNSHijackPort
	if dnsPort <= 0 {
		dnsPort = 53
	}
	b.WriteString(fmt.Sprintf("pass in quick on %s route-to %s inet6 proto { tcp, udp } from <fw_selected_v6> to ! <fw_bypass_v6> port %d keep state\n", spec.Interface, spec.TUNDevice, dnsPort))
	b.WriteString(fmt.Sprintf("pass in quick on %s route-to %s inet6 proto { tcp, udp, icmp6 } from <fw_selected_v6> to ! <fw_bypass_v6> keep state\n", spec.Interface, spec.TUNDevice))
	if spec.KillSwitch {
		b.WriteString(fmt.Sprintf("block drop in quick on %s inet6 from <fw_selected_v6> to ! <fw_bypass_v6>\n", spec.Interface))
	}
	return b.String(), nil
}
