package mihomo

import (
	"fmt"
	"net/netip"
	"strings"

	"open-mihomo-gateway/internal/config"
)

// DualStackContract models the Mihomo Meta v1.19.27 dual-stack integration
// contract verified in R1/R2 POCs without activating production IPv6 takeover.
type DualStackContract struct {
	TUNAddress         string
	FakeIPRange6       string
	FakeIPTTL          int
	ProviderIPv6Ready  bool
	FailClosed         bool
	DirectRuleTargets  []string
	ProxyClientIPv6s   []string
	DirectClientIPv6s  []string
	ProtectedBypassV6  []string
}

// DefaultDualStackContract returns the verified non-overlapping RFC 5180 Fake-IP
// contract with fail-closed protection enabled and IPv6 provider marked unready.
func DefaultDualStackContract(cfg config.IPv6Config) DualStackContract {
	cfg.ApplyDefaults()
	return DualStackContract{
		TUNAddress:        cfg.TUNAddress,
		FakeIPRange6:      cfg.FakeIPRange,
		FakeIPTTL:         1,
		ProviderIPv6Ready: cfg.ProviderCapability == config.IPv6ProviderVerified,
		FailClosed:        cfg.IsFailClosed(),
		ProtectedBypassV6: []string{
			"::1/128",
			"fe80::/10",
			"fd7a:115c:a1e0::/48", // Tailscale ULA
			"ff00::/8",
		},
	}
}

// ValidateDualStackContract enforces Mihomo Meta v1.19.27 invariants:
//   - TUN IPv6 and Fake-IP IPv6 pools must be valid and non-overlapping.
//   - Fake-IP TTL must be positive.
//   - All client IPv6 entries must be valid global/ULA unicast prefixes or IPs.
func ValidateDualStackContract(c DualStackContract) error {
	tunP, err := netip.ParsePrefix(strings.TrimSpace(c.TUNAddress))
	if err != nil || !tunP.Addr().Is6() || tunP.Addr().Is4In6() {
		return fmt.Errorf("invalid dual-stack TUN IPv6 prefix %q", c.TUNAddress)
	}
	fakeP, err := netip.ParsePrefix(strings.TrimSpace(c.FakeIPRange6))
	if err != nil || !fakeP.Addr().Is6() || fakeP.Addr().Is4In6() {
		return fmt.Errorf("invalid dual-stack fake-ip-range6 prefix %q", c.FakeIPRange6)
	}
	if tunP.Overlaps(fakeP) {
		return fmt.Errorf("fake-ip-range6 %s overlaps tun.inet6-address %s", fakeP, tunP)
	}
	if c.FakeIPTTL < 1 || c.FakeIPTTL > 3600 {
		return fmt.Errorf("fake-ip-ttl must be between 1 and 3600 (got %d)", c.FakeIPTTL)
	}
	for _, list := range [][]string{c.ProxyClientIPv6s, c.DirectClientIPv6s} {
		for _, raw := range list {
			if _, err := parseIPv6HostOrPrefix(raw); err != nil {
				return fmt.Errorf("invalid client IPv6 %q: %w", raw, err)
			}
		}
	}
	return nil
}

// ValidateDualStackRules rejects unsupported Mihomo rule names such as
// SRC-IP-CIDR6 (verified unsupported in Mihomo Meta v1.19.27) and ensures
// IPv6 source rules use SRC-IP-CIDR.
func ValidateDualStackRules(rules []string) error {
	for i, rule := range rules {
		r := strings.TrimSpace(rule)
		if r == "" {
			continue
		}
		ruleType, payload, ok := strings.Cut(r, ",")
		if !ok {
			return fmt.Errorf("rules[%d] %q missing comma separator", i, r)
		}
		if strings.EqualFold(strings.TrimSpace(ruleType), "SRC-IP-CIDR6") {
			return fmt.Errorf("rules[%d] uses unsupported rule type SRC-IP-CIDR6; use SRC-IP-CIDR for IPv6 prefixes in Mihomo v1.19.27", i)
		}
		if strings.EqualFold(strings.TrimSpace(ruleType), "SRC-IP-CIDR") {
			cidrPart, _, _ := strings.Cut(payload, ",")
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidrPart)); err != nil {
				return fmt.Errorf("rules[%d] SRC-IP-CIDR invalid prefix %q", i, cidrPart)
			}
		}
	}
	return nil
}

// BuildDualStackRules produces the ordered IPv6 contract rules using SRC-IP-CIDR.
// When ProviderIPv6Ready is false and FailClosed is true, proxy-selected clients
// emit explicit REJECT rather than silently downgrading to DIRECT.
func BuildDualStackRules(c DualStackContract, proxyGroup string) ([]string, error) {
	if err := ValidateDualStackContract(c); err != nil {
		return nil, err
	}
	if strings.TrimSpace(proxyGroup) == "" {
		proxyGroup = "open-surge-egress"
	}
	var rules []string
	for _, bypass := range c.ProtectedBypassV6 {
		rules = append(rules, fmt.Sprintf("IP-CIDR6,%s,DIRECT,no-resolve", bypass))
	}
	for _, raw := range c.DirectClientIPv6s {
		prefix, err := parseIPv6HostOrPrefix(raw)
		if err != nil {
			return nil, err
		}
		rules = append(rules, fmt.Sprintf("SRC-IP-CIDR,%s,DIRECT", prefix))
	}
	for _, raw := range c.ProxyClientIPv6s {
		prefix, err := parseIPv6HostOrPrefix(raw)
		if err != nil {
			return nil, err
		}
		target := proxyGroup
		if !c.ProviderIPv6Ready {
			if !c.FailClosed {
				return nil, fmt.Errorf("refusing silent IPv6 DIRECT downgrade for %s when provider is not IPv6-ready", prefix)
			}
			target = "REJECT"
		}
		rules = append(rules, fmt.Sprintf("SRC-IP-CIDR,%s,%s", prefix, target))
	}
	rules = append(rules, "GEOSITE,CN,DIRECT", "GEOIP,CN,DIRECT,no-resolve")
	if c.ProviderIPv6Ready {
		rules = append(rules, "MATCH,"+proxyGroup)
	} else {
		rules = append(rules, "MATCH,REJECT")
	}
	if err := ValidateDualStackRules(rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// CheckFakeIPv6Overlaps ensures a candidate fake-ip-range6 prefix does not
// collide with LAN prefixes, TUN IPv6, VPN ranges, Tailscale ULA, or static routes.
func CheckFakeIPv6Overlaps(fakeIPRange6 string, protectedPrefixes []string) error {
	fakeP, err := netip.ParsePrefix(strings.TrimSpace(fakeIPRange6))
	if err != nil || !fakeP.Addr().Is6() || fakeP.Addr().Is4In6() {
		return fmt.Errorf("invalid fake-ip-range6 %q", fakeIPRange6)
	}
	defaults := []string{"fe80::/10", "ff00::/8", "fd7a:115c:a1e0::/48", "fdfe:dcba:9876::1/126"}
	all := append(defaults, protectedPrefixes...)
	for _, raw := range all {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() {
			continue
		}
		if fakeP.Overlaps(p) {
			return fmt.Errorf("fake-ip-range6 %s overlaps protected IPv6 prefix %s", fakeP, p)
		}
	}
	return nil
}

// RenderDualStackDNSFields emits the verified non-ULA DNS Fake-IP snippet for
// dual-stack activation.
func RenderDualStackDNSFields(c DualStackContract) (string, error) {
	if err := ValidateDualStackContract(c); err != nil {
		return "", err
	}
	return fmt.Sprintf("ipv6: true\nenhanced-mode: fake-ip\nfake-ip-range6: %s\nfake-ip-ttl: %d\n", c.FakeIPRange6, c.FakeIPTTL), nil
}

// ClassifyIPVersion returns 4 for IPv4, 6 for native IPv6, or 0 if invalid.
func ClassifyIPVersion(raw string) int {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return 0
	}
	if zoneIdx := strings.IndexByte(clean, '%'); zoneIdx > 0 {
		clean = clean[:zoneIdx]
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.IsValid() {
		return 0
	}
	if addr.Is4() || addr.Is4In6() {
		return 4
	}
	return 6
}

// ConnectionEgressInfo summarizes real Mihomo connection metadata for ledger V3.
type ConnectionEgressInfo struct {
	ConnectionID  string
	SourceIP      string
	DestinationIP string
	IPVersion     int
	Protocol      string
	TerminalChain string
	Upload        int64
	Download      int64
}

// InspectConnectionEgress extracts address family, protocol, and terminal chain
// from a Mihomo /connections record without guessing egress from config.
func InspectConnectionEgress(conn Connection) ConnectionEgressInfo {
	src := stringMeta(conn.Metadata, "sourceIP")
	dst := stringMeta(conn.Metadata, "destinationIP")
	proto := strings.ToLower(stringMeta(conn.Metadata, "network"))
	ipVer := ClassifyIPVersion(src)
	if ipVer == 0 {
		ipVer = ClassifyIPVersion(dst)
	}
	terminal := ""
	for i := len(conn.Chains) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(conn.Chains[i]); t != "" {
			terminal = t
			break
		}
	}
	return ConnectionEgressInfo{
		ConnectionID:  strings.TrimSpace(conn.ID),
		SourceIP:      src,
		DestinationIP: dst,
		IPVersion:     ipVer,
		Protocol:      proto,
		TerminalChain: terminal,
		Upload:        conn.Upload,
		Download:      conn.Download,
	}
}

func stringMeta(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return fmt.Sprint(v)
	}
	return strings.TrimSpace(s)
}

func parseIPv6HostOrPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return "", fmt.Errorf("expected native IPv6 prefix")
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return "", fmt.Errorf("expected native IPv6 address")
	}
	return netip.PrefixFrom(addr, 128).String(), nil
}
