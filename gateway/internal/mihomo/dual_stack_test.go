package mihomo

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func TestDualStackContractRejectsOverlapAndSRCIPCIDR6(t *testing.T) {
	var cfg config.IPv6Config
	cfg.ApplyDefaults()
	c := DefaultDualStackContract(cfg)
	if err := ValidateDualStackContract(c); err != nil {
		t.Fatalf("default dual-stack contract must pass: %v", err)
	}
	c.FakeIPRange6 = "fdfe:dcba:9876::/64"
	if err := ValidateDualStackContract(c); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected overlap rejection, got %v", err)
	}
	if err := ValidateDualStackRules([]string{"SRC-IP-CIDR6,fd00:db8::1/128,DIRECT"}); err == nil || !strings.Contains(err.Error(), "SRC-IP-CIDR6") {
		t.Fatalf("expected SRC-IP-CIDR6 rejection, got %v", err)
	}
	if err := ValidateDualStackRules([]string{"SRC-IP-CIDR,fd00:db8::1/128,DIRECT"}); err != nil {
		t.Fatalf("SRC-IP-CIDR with IPv6 prefix must be accepted: %v", err)
	}
}

func TestDualStackFailClosedWhenProviderUnready(t *testing.T) {
	var cfg config.IPv6Config
	cfg.ApplyDefaults()
	c := DefaultDualStackContract(cfg)
	c.ProviderIPv6Ready = false
	c.FailClosed = true
	c.ProxyClientIPv6s = []string{"2001:db8:1::10"}
	c.DirectClientIPv6s = []string{"2001:db8:1::20"}

	rules, err := BuildDualStackRules(c, "open-surge-egress")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "SRC-IP-CIDR,2001:db8:1::10/128,REJECT") {
		t.Fatalf("proxy client must fail closed to REJECT when provider lacks IPv6:\n%s", joined)
	}
	if !strings.Contains(joined, "SRC-IP-CIDR,2001:db8:1::20/128,DIRECT") {
		t.Fatalf("explicit direct client must stay DIRECT:\n%s", joined)
	}
	if strings.Contains(joined, "SRC-IP-CIDR6") {
		t.Fatal("rules must never emit unsupported SRC-IP-CIDR6")
	}

	c.FailClosed = false
	if _, err := BuildDualStackRules(c, "open-surge-egress"); err == nil {
		t.Fatal("must refuse silent DIRECT downgrade when provider unready and fail_closed=false")
	}
}

func TestDualStackVerifiedProviderAndFakeIPSnippet(t *testing.T) {
	var cfg config.IPv6Config
	cfg.ApplyDefaults()
	cfg.ProviderCapability = config.IPv6ProviderVerified
	c := DefaultDualStackContract(cfg)
	c.ProxyClientIPv6s = []string{"2001:db8:1::10"}

	rules, err := BuildDualStackRules(c, "dualstack-node")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(strings.Join(rules, "\n"), "SRC-IP-CIDR,2001:db8:1::10/128,dualstack-node") {
		t.Fatalf("verified provider must route proxy client via proxy group: %v", rules)
	}
	dnsYAML, err := RenderDualStackDNSFields(c)
	if err != nil || !strings.Contains(dnsYAML, "fake-ip-range6: 2001:2::/48") || !strings.Contains(dnsYAML, "fake-ip-ttl: 1") {
		t.Fatalf("unexpected fake-ip snippet: %q err=%v", dnsYAML, err)
	}
}

func TestClassifyIPVersionAndInspectConnectionEgress(t *testing.T) {
	cases := map[string]int{
		"192.0.2.10":          4,
		"::ffff:192.0.2.10":   4,
		"2001:db8::1":         6,
		"fe80::1%en0":         6,
		"":                    0,
		"not-an-ip-address":   0,
	}
	for ip, want := range cases {
		if got := ClassifyIPVersion(ip); got != want {
			t.Fatalf("ClassifyIPVersion(%q) = %d, want %d", ip, got, want)
		}
	}
	info := InspectConnectionEgress(Connection{
		ID: "c-1",
		Metadata: map[string]any{
			"sourceIP":      "2001:db8::10",
			"destinationIP": "2001:db8:99::1",
			"network":       "UDP",
		},
		Chains:   []string{"dualstack-node", "open-surge-egress"},
		Upload:   120,
		Download: 450,
	})
	if info.IPVersion != 6 || info.Protocol != "udp" || info.TerminalChain != "open-surge-egress" {
		t.Fatalf("unexpected egress inspection: %+v", info)
	}
}
