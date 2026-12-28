package mihomo

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func veeeRenderConfig() config.Config {
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLAN
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.50.1"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = config.UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = config.UpstreamProxyModeAll
	cfg.UpstreamProxy.Name = "veee-egress"
	cfg.UpstreamProxy.Type = "socks5"
	cfg.UpstreamProxy.RuntimeEndpoint = &config.RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 12345}
	return cfg
}

func TestOS1AVeeeManagedRulesAreVeeeOnlyAndFailClosed(t *testing.T) {
	output, err := RenderConfig(veeeRenderConfig())
	if err != nil {
		t.Fatalf("RenderConfig() error = %v", err)
	}
	for _, want := range []string{
		"type: socks5",
		"udp: true",
		"name: open-surge-egress",
		"MATCH,open-surge-egress",
		"IP-CIDR,127.0.0.0/8,DIRECT",
		"IP-CIDR,192.168.0.0/16,DIRECT",
		"IN-TYPE,TUN",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("rendered Veee config missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "MATCH,DIRECT") {
		t.Fatalf("Veee mode contains a public DIRECT fallback:\n%s", output)
	}
	if strings.Contains(output, "username:") || strings.Contains(output, "password:") {
		t.Fatalf("Veee mode rendered credentials:\n%s", output)
	}
	if strings.Index(output, "IP-CIDR,192.168.0.0/16,DIRECT") > strings.Index(output, "MATCH,open-surge-egress") {
		t.Fatalf("private DIRECT rule appears after terminal Veee match")
	}
}

func TestOS1AVeeeRenderRequiresRuntimeEndpoint(t *testing.T) {
	cfg := veeeRenderConfig()
	cfg.UpstreamProxy.RuntimeEndpoint = nil
	if _, err := RenderConfig(cfg); err == nil {
		t.Fatalf("RenderConfig() accepted missing Veee runtime endpoint")
	}
}

func TestOS1ALocalRoutingGroupsFixMacHostToDirect(t *testing.T) {
	policy := buildLocalRoutingPolicy(veeeRenderConfig(), nil)
	if len(policy.Groups) != 2 {
		t.Fatalf("groups = %#v, want TCP and UDP only", policy.Groups)
	}
	for _, group := range policy.Groups {
		if group.Name != LocalRoutingTCPGroup && group.Name != LocalRoutingUDPGroup {
			t.Fatalf("unexpected local group %q", group.Name)
		}
		if len(group.Policies) != 1 || group.Policies[0] != "DIRECT" {
			t.Fatalf("group %q policies = %#v", group.Name, group.Policies)
		}
	}
	for _, rule := range policy.Rules {
		if !strings.HasSuffix(rule, ",DIRECT") {
			continue
		}
		if !strings.Contains(rule, "SRC-IP-CIDR,127.0.0.0/8") && !strings.Contains(rule, "SRC-IP-CIDR,192.168.50.1/32") && !strings.Contains(rule, "SRC-IP-CIDR,198.18.0.1/32") {
			t.Fatalf("unexpected non-host DIRECT rule: %s", rule)
		}
	}
}

func TestOS1AStaticDomainKeepsLegacyDirectFallback(t *testing.T) {
	cfg := config.Default()
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Server = "127.0.0.1"
	cfg.UpstreamProxy.Port = 7890
	output, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig() error = %v", err)
	}
	if !strings.Contains(output, "MATCH,DIRECT") || !strings.Contains(output, "DOMAIN,example.com,open-surge-egress") {
		t.Fatalf("static/domain behavior changed:\n%s", output)
	}
}
