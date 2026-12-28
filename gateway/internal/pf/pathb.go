package pf

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

// PathBAnchorName is the dedicated FlowWatch PF anchor namespace required by
// P2-C Path B (deliberately outside com.apple/*).
const PathBAnchorName = "com.flowwatch.owner"

// PathBSpec scopes routing to selected clients. FullTraffic opts IPv4 into
// non-bypass routing. Legacy ClientIPv6 remains restricted to explicit destinations.
type PathBSpec struct {
	BaseLAN                 string
	RequireVPNBlock         bool
	Interface               string
	TUNDevice               string
	LanCIDR                 string
	LanIPv6Prefix           string
	ClientIPv4              string
	SelectedIPv4s           []string
	SelectedIPv6s           []string
	FullTraffic             bool
	DNSInterceptIPv4s       []string
	ClientIPv6              string
	AllowedDestV4           []string
	AllowedDestV6           []string
	TailscaleOuterEndpoints []string
	M6ControlIPv4s          []string
	DNSEnabled              bool
}

const pathBTemplate = `{{ if or .FullTraffic .SelectedListV4 }}table <fw_selected_v4> persist{{ if .SelectedListV4 }} { {{ .SelectedListV4 }} }{{ end }}
table <fw_bypass_v4> persist { {{ .BypassListV4 }} }
{{ end }}{{ if .DNSListV4 }}table <fw_dns_intercept_v4> persist { {{ .DNSListV4 }} }
{{ end }}{{ if .HasRound1V4 }}table <fw_round1_dst_v4> persist { {{ .Round1ListV4 }} }
{{ end }}{{ if or .FullV6 .SelectedListV6 }}table <fw_selected_v6> persist{{ if .SelectedListV6 }} { {{ .SelectedListV6 }} }{{ end }}
table <fw_bypass_v6> persist { {{ .BypassListV6 }} }
{{ end }}{{ if .HasRound1V6 }}table <fw_round1_dst_v6> persist { {{ .Round1ListV6 }} }
{{ end }}
{{ if or .FullTraffic .HasRound1V4 }}# Scoped IPv4 Path B translation rules (must precede filter rules).
{{ if .BaseLAN }}no nat on {{ .Interface }} inet from self to any
nat on {{ .Interface }} inet from {{ .BaseLAN }}{{ else }}nat on {{ .Interface }} inet from <fw_selected_v4>{{ end }} to ! <fw_bypass_v4> -> ({{ .Interface }})
{{ if .RequireVPNBlock }}block drop in quick on {{ .Interface }} inet from <fw_selected_v4> to ! <fw_bypass_v4>
{{ else }}{{ if .DNSListV4 }}pass in quick on {{ .Interface }} route-to {{ .TUNDevice }} inet proto { tcp, udp } from <fw_selected_v4> to <fw_dns_intercept_v4> port 53 keep state
{{ end }}{{ if .DNSEnabled }}pass in quick on {{ .Interface }} route-to {{ .TUNDevice }} inet proto { tcp, udp } from <fw_selected_v4> to ! <fw_bypass_v4> port 53 keep state
{{ end }}pass in quick on {{ .Interface }} route-to {{ .TUNDevice }} inet proto { tcp, udp, icmp } from <fw_selected_v4> to {{ if .FullTraffic }}! <fw_bypass_v4>{{ else }}<fw_round1_dst_v4>{{ end }} keep state
{{ if .BaseLAN }}block drop in quick on {{ .Interface }} inet from <fw_selected_v4> to ! <fw_bypass_v4>
{{ end }}{{ end }}{{ end }}{{ if or .FullV6 .HasRound1V6 }}# Scoped IPv6 Path B via TUN dns-hijack (macOS 27.0 numeric ICMPv6/MLD).
pass in quick on {{ .Interface }} inet6 proto icmp6 all icmp6-type { 1, 2, 3, 4, 128, 129, 130, 131, 132, 133, 134, 135, 136, 143 } keep state
{{ if .DNSEnabled }}pass in quick on {{ .Interface }} route-to {{ .TUNDevice }} inet6 proto { tcp, udp } from <fw_selected_v6> to ! <fw_bypass_v6> port 53 keep state
{{ end }}pass in quick on {{ .Interface }} route-to {{ .TUNDevice }} inet6 proto { tcp, udp, icmp6 } from <fw_selected_v6> to {{ if .FullV6 }}! <fw_bypass_v6>{{ else }}<fw_round1_dst_v6>{{ end }} keep state
{{ if .FullV6 }}block drop in quick on {{ .Interface }} inet6 from <fw_selected_v6> to ! <fw_bypass_v6>
{{ end }}{{ end }}`

// ValidatePathBAnchorName rejects Apple namespace anchors or wildcard names.
func ValidatePathBAnchorName(anchor string) error {
	clean := strings.TrimSpace(anchor)
	if clean != PathBAnchorName {
		return fmt.Errorf("Path B anchor must be %q (got %q)", PathBAnchorName, anchor)
	}
	return nil
}

// ValidatePathBTableName restricts incremental PF table mutations to bounded
// Path B table identifiers.
func ValidatePathBTableName(table string) error {
	switch strings.TrimSpace(table) {
	case "fw_selected_v4", "fw_selected_v6", "fw_round1_dst_v4", "fw_round1_dst_v6":
		return nil
	default:
		return fmt.Errorf("Path B table %q is outside the fixed allowlist", table)
	}
}

// ValidatePathBTableEntries ensures every PF table entry is a valid unicast
// host IP or CIDR prefix without wildcard/shell smuggling.
func ValidatePathBTableEntries(entries []string) ([]string, error) {
	if len(entries) > 4096 {
		return nil, fmt.Errorf("PF table entry count exceeds safe capacity")
	}
	normalized := make([]string, 0, len(entries))
	for _, raw := range entries {
		netCIDR, canonical, err := parseBoundedIPOrCIDR(raw, nil)
		if err != nil {
			return nil, err
		}
		_ = netCIDR
		normalized = append(normalized, canonical)
	}
	return normalized, nil
}

func parseBoundedIPOrCIDR(raw string, wantIPv4 *bool) (*net.IPNet, string, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return nil, "", fmt.Errorf("empty PF IP/CIDR entry")
	}
	var ip net.IP
	var ipNet *net.IPNet
	var isCIDR bool
	if strings.Contains(entry, "/") {
		var err error
		ip, ipNet, err = net.ParseCIDR(entry)
		if err != nil || ip == nil || ipNet == nil {
			return nil, "", fmt.Errorf("invalid PF table CIDR %q", raw)
		}
		isCIDR = true
		if ones, _ := ipNet.Mask.Size(); ones == 0 {
			return nil, "", fmt.Errorf("default route CIDR %q is forbidden", raw)
		}
	} else {
		ip = net.ParseIP(entry)
		if ip == nil {
			return nil, "", fmt.Errorf("invalid PF table IP %q", raw)
		}
		if ip4 := ip.To4(); ip4 != nil {
			ipNet = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
		} else {
			ip16 := ip.To16()
			ipNet = &net.IPNet{IP: ip16, Mask: net.CIDRMask(128, 128)}
		}
	}

	isV4 := ip.To4() != nil
	if wantIPv4 != nil {
		if *wantIPv4 && !isV4 {
			return nil, "", fmt.Errorf("expected IPv4 entry, got %q", raw)
		}
		if !*wantIPv4 && isV4 {
			return nil, "", fmt.Errorf("expected IPv6 entry, got %q", raw)
		}
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.Equal(net.IPv4bcast) {
		return nil, "", fmt.Errorf("forbidden special/unspecified/multicast target %q", raw)
	}
	if !isV4 && isIPv4MappedPrefix(ipNet) {
		return nil, "", fmt.Errorf("IPv4-mapped IPv6 target %q is forbidden", raw)
	}
	if isCIDR {
		return ipNet, ipNet.String(), nil
	}
	if isV4 {
		return ipNet, ip.To4().String(), nil
	}
	return ipNet, ip.To16().String(), nil
}

func isIPv4MappedPrefix(ipNet *net.IPNet) bool {
	if ipNet == nil {
		return false
	}
	v4Mapped := &net.IPNet{IP: net.ParseIP("::ffff:0:0"), Mask: net.CIDRMask(96, 128)}
	return cidrOverlaps(ipNet, v4Mapped)
}

func cidrOverlaps(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	if (a.IP.To4() != nil) != (b.IP.To4() != nil) {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func parseOuterEndpointCIDR(raw string) (*net.IPNet, string, bool, error) {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return nil, "", false, fmt.Errorf("empty Tailscale outer endpoint")
	}
	host := ep
	if ip := net.ParseIP(ep); ip == nil {
		h, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			return nil, "", false, fmt.Errorf("invalid Tailscale outer endpoint %q: %w", raw, err)
		}
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return nil, "", false, fmt.Errorf("invalid Tailscale outer endpoint port in %q", raw)
		}
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return nil, "", false, fmt.Errorf("invalid Tailscale outer endpoint IP in %q", raw)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, ip4.String() + "/32", true, nil
	}
	ip16 := ip.To16()
	return &net.IPNet{IP: ip16, Mask: net.CIDRMask(128, 128)}, ip16.String() + "/128", false, nil
}

var pathBInterfaceName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

type validatedPathBBypasses struct {
	selectedV4      []string
	selectedV6      []string
	fullV6          bool
	dnsV4           []string
	bypassStringsV4 []string
	bypassNetsV4    []*net.IPNet
	bypassStringsV6 []string
	bypassNetsV6    []*net.IPNet
	round1V4        []string
	round1V6        []string
}

func validateAndBuildPathBData(spec PathBSpec) (validatedPathBBypasses, error) {
	var res validatedPathBBypasses
	if spec.BaseLAN != "" {
		prefix, err := netip.ParsePrefix(spec.BaseLAN)
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 16 || prefix.Bits() > 30 || prefix != prefix.Masked() || spec.LanCIDR != spec.BaseLAN || !spec.FullTraffic {
			return res, fmt.Errorf("invalid base LAN")
		}
		for _, raw := range spec.SelectedIPv4s {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !prefix.Contains(ip) {
				return res, fmt.Errorf("selected client outside base LAN")
			}
		}
	}
	if spec.RequireVPNBlock && (spec.BaseLAN == "" || spec.TUNDevice != "" || spec.ClientIPv6 != "" || spec.DNSEnabled) {
		return res, fmt.Errorf("invalid base-only configuration")
	}
	if !pathBInterfaceName.MatchString(spec.Interface) || (!spec.RequireVPNBlock && !pathBInterfaceName.MatchString(spec.TUNDevice)) {
		return res, fmt.Errorf("valid interface and tun_device names are required")
	}
	if len(spec.SelectedIPv4s) > 4096 || len(spec.DNSInterceptIPv4s) > 4096 {
		return res, fmt.Errorf("Path B IPv4 table exceeds safe capacity")
	}
	clients := spec.SelectedIPv4s
	if strings.TrimSpace(spec.ClientIPv4) != "" {
		clients = append([]string{spec.ClientIPv4}, clients...)
	}
	seen := make(map[netip.Addr]bool)
	for _, raw := range clients {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return res, fmt.Errorf("valid unicast IPv4 client address is required (got %q)", raw)
		}
		if !seen[ip] {
			seen[ip] = true
			res.selectedV4 = append(res.selectedV4, ip.String())
		}
	}
	if len(seen) > 4096 {
		return res, fmt.Errorf("too many selected IPv4 clients")
	}
	hasClientV4 := spec.FullTraffic || len(res.selectedV4) > 0
	res.fullV6 = spec.FullTraffic && !spec.RequireVPNBlock && (spec.SelectedIPv6s != nil || spec.BaseLAN != "" && spec.LanIPv6Prefix != "")
	if len(spec.SelectedIPv6s) > 4096 || spec.RequireVPNBlock && len(spec.SelectedIPv6s) > 0 || res.fullV6 && spec.ClientIPv6 != "" {
		return res, fmt.Errorf("invalid IPv6 selection")
	}
	clients6 := spec.SelectedIPv6s
	if spec.ClientIPv6 != "" {
		clients6 = append([]string{spec.ClientIPv6}, clients6...)
	}
	for _, raw := range clients6 {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return res, fmt.Errorf("invalid IPv6 client %q", raw)
		}
		if !seen[ip] {
			seen[ip] = true
			res.selectedV6 = append(res.selectedV6, ip.String())
		}
	}
	hasClientV6 := len(res.selectedV6) > 0
	if !hasClientV4 && !hasClientV6 {
		return res, fmt.Errorf("at least one of client_ipv4 or client_ipv6 is required")
	}
	if len(spec.AllowedDestV4) > 0 && !hasClientV4 {
		return res, fmt.Errorf("allowed_dest_v4 requires client_ipv4")
	}
	if len(spec.AllowedDestV6) > 0 && !hasClientV6 {
		return res, fmt.Errorf("allowed_dest_v6 requires client_ipv6")
	}

	if hasClientV4 && strings.TrimSpace(spec.LanCIDR) == "" {
		return res, fmt.Errorf("valid LAN CIDR is required")
	}
	if strings.TrimSpace(spec.LanIPv6Prefix) != "" {
		ip6, network, err := net.ParseCIDR(strings.TrimSpace(spec.LanIPv6Prefix))
		if err != nil || ip6 == nil || ip6.To4() != nil || !network.IP.IsGlobalUnicast() {
			return res, fmt.Errorf("invalid LAN IPv6 prefix %q", spec.LanIPv6Prefix)
		}
	}

	addBypassNet := func(cidrStr string, isV4 bool) {
		_, netCIDR, err := net.ParseCIDR(cidrStr)
		if err != nil {
			return
		}
		if isV4 {
			res.bypassStringsV4 = append(res.bypassStringsV4, cidrStr)
			res.bypassNetsV4 = append(res.bypassNetsV4, netCIDR)
		} else {
			res.bypassStringsV6 = append(res.bypassStringsV6, cidrStr)
			res.bypassNetsV6 = append(res.bypassNetsV6, netCIDR)
		}
	}

	// Mandatory IPv4 bypass ranges (table + special-range overlap checks).
	if strings.TrimSpace(spec.LanCIDR) != "" {
		lanIP, lanNet, err := net.ParseCIDR(strings.TrimSpace(spec.LanCIDR))
		if err != nil || lanIP.To4() == nil {
			return res, fmt.Errorf("valid IPv4 LAN CIDR is required (got %q)", spec.LanCIDR)
		}
		res.bypassStringsV4 = append(res.bypassStringsV4, lanNet.String())
		res.bypassNetsV4 = append(res.bypassNetsV4, lanNet)
	}
	for _, baseV4 := range []string{
		"127.0.0.0/8",
		"100.64.0.0/10",
		"100.100.100.100/32",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
	} {
		addBypassNet(baseV4, true)
	}
	// Extra reserved ranges checked for target overlap even beyond PF table literal.
	extraOverlapV4 := append([]*net.IPNet{}, res.bypassNetsV4...)
	for _, reserved := range []string{"0.0.0.0/8", "240.0.0.0/4"} {
		if _, n, err := net.ParseCIDR(reserved); err == nil {
			extraOverlapV4 = append(extraOverlapV4, n)
		}
	}

	wantV4 := true
	for _, raw := range spec.DNSInterceptIPv4s {
		network, canonical, err := parseBoundedIPOrCIDR(raw, &wantV4)
		if err != nil {
			return res, fmt.Errorf("dns_intercept_ipv4s invalid: %w", err)
		}
		if _, bits := network.Mask.Size(); bits != 32 {
			return res, fmt.Errorf("dns_intercept_ipv4s requires native IPv4 prefixes")
		}
		if spec.FullTraffic && spec.DNSEnabled {
			res.dnsV4 = append(res.dnsV4, canonical)
		}
	}
	for _, rawCtrl := range spec.M6ControlIPv4s {
		netCIDR, _, err := parseBoundedIPOrCIDR(rawCtrl, &wantV4)
		if err != nil {
			return res, fmt.Errorf("m6_control_ipv4s invalid: %w", err)
		}
		res.bypassStringsV4 = append(res.bypassStringsV4, netCIDR.String())
		res.bypassNetsV4 = append(res.bypassNetsV4, netCIDR)
		extraOverlapV4 = append(extraOverlapV4, netCIDR)
	}

	// Mandatory IPv6 bypass ranges.
	for _, baseV6 := range []string{
		"::1/128",
		"fe80::/10",
		"fd7a:115c:a1e0::/48",
		"ff00::/8",
	} {
		addBypassNet(baseV6, false)
	}
	if strings.TrimSpace(spec.LanIPv6Prefix) != "" {
		_, lan6Net, _ := net.ParseCIDR(strings.TrimSpace(spec.LanIPv6Prefix))
		res.bypassStringsV6 = append(res.bypassStringsV6, lan6Net.String())
		res.bypassNetsV6 = append(res.bypassNetsV6, lan6Net)
	}
	extraOverlapV6 := append([]*net.IPNet{}, res.bypassNetsV6...)
	for _, reserved := range []string{"::/128", "::ffff:0:0/96"} {
		if _, n, err := net.ParseCIDR(reserved); err == nil {
			extraOverlapV6 = append(extraOverlapV6, n)
		}
	}

	for _, ep := range spec.TailscaleOuterEndpoints {
		epNet, epStr, isV4, err := parseOuterEndpointCIDR(ep)
		if err != nil {
			return res, err
		}
		if isV4 {
			res.bypassStringsV4 = append(res.bypassStringsV4, epStr)
			res.bypassNetsV4 = append(res.bypassNetsV4, epNet)
			extraOverlapV4 = append(extraOverlapV4, epNet)
		} else {
			res.bypassStringsV6 = append(res.bypassStringsV6, epStr)
			res.bypassNetsV6 = append(res.bypassNetsV6, epNet)
			extraOverlapV6 = append(extraOverlapV6, epNet)
		}
	}

	if len(spec.AllowedDestV4) > 4096 || len(spec.AllowedDestV6) > 4096 {
		return res, fmt.Errorf("allowed destination list exceeds safe capacity")
	}
	for _, rawDest := range spec.AllowedDestV4 {
		destNet, canonical, err := parseBoundedIPOrCIDR(rawDest, &wantV4)
		if err != nil {
			return res, fmt.Errorf("allowed_dest_v4 invalid: %w", err)
		}
		for _, bypassNet := range extraOverlapV4 {
			if cidrOverlaps(destNet, bypassNet) {
				return res, fmt.Errorf("allowed_dest_v4 %q overlaps protected bypass range %s", rawDest, bypassNet)
			}
		}
		res.round1V4 = append(res.round1V4, canonical)
	}

	wantV6 := false
	for _, rawDest := range spec.AllowedDestV6 {
		destNet, canonical, err := parseBoundedIPOrCIDR(rawDest, &wantV6)
		if err != nil {
			return res, fmt.Errorf("allowed_dest_v6 invalid: %w", err)
		}
		for _, bypassNet := range extraOverlapV6 {
			if cidrOverlaps(destNet, bypassNet) {
				return res, fmt.Errorf("allowed_dest_v6 %q overlaps protected bypass range %s", rawDest, bypassNet)
			}
		}
		res.round1V6 = append(res.round1V6, canonical)
	}

	return res, nil
}

// ValidatePathBSpec enforces source-scoped Path B invariants.
func ValidatePathBSpec(spec PathBSpec) error {
	_, err := validateAndBuildPathBData(spec)
	return err
}

// RenderPathBAnchor renders a fail-closed, source-scoped Path B PF anchor where
// IPv4 and IPv6 route-to rules are emitted independently.
func RenderPathBAnchor(spec PathBSpec) (string, error) {
	built, err := validateAndBuildPathBData(spec)
	if err != nil {
		return "", err
	}

	data := struct {
		PathBSpec
		SelectedListV4 string
		FullV6         bool
		SelectedListV6 string
		DNSListV4      string
		BypassListV4   string
		BypassListV6   string
		HasRound1V4    bool
		Round1ListV4   string
		HasRound1V6    bool
		Round1ListV6   string
	}{
		PathBSpec: spec,
		FullV6:    built.fullV6, SelectedListV6: strings.Join(built.selectedV6, ", "),
		SelectedListV4: strings.Join(built.selectedV4, ", "),
		DNSListV4:      strings.Join(built.dnsV4, ", "),
		BypassListV4:   strings.Join(built.bypassStringsV4, ", "),
		BypassListV6:   strings.Join(built.bypassStringsV6, ", "),
		HasRound1V4:    !spec.FullTraffic && len(built.round1V4) > 0,
		Round1ListV4:   strings.Join(built.round1V4, ", "),
		HasRound1V6:    len(built.round1V6) > 0,
		Round1ListV6:   strings.Join(built.round1V6, ", "),
	}
	tmpl, err := template.New("pf-pathb").Parse(pathBTemplate)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}
