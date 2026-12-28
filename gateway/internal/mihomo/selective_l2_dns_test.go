package mihomo

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"open-mihomo-gateway/internal/config"
)

func TestSelectiveL2DNSLifecycleSemantics(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.1.20"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN

	// dns.enabled = true (default): Mihomo owns DNS on 0.0.0.0:1053 + TUN dns-hijack: any:53.
	enabledYAML, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig(dns=true) error = %v", err)
	}
	var parsedEnabled map[string]any
	if err := yaml.Unmarshal([]byte(enabledYAML), &parsedEnabled); err != nil {
		t.Fatalf("invalid rendered mihomo YAML (dns=true): %v\n%s", err, enabledYAML)
	}
	if !strings.Contains(enabledYAML, "dns:\n  enable: true") || !strings.Contains(enabledYAML, "listen: 0.0.0.0:1053") || !strings.Contains(enabledYAML, "dns-hijack:\n    - any:53") {
		t.Fatalf("dns=true mihomo config missing embedded DNS listener/hijack:\n%s", enabledYAML)
	}

	// dns.enabled = false: Mihomo DNS disabled and TUN omits dns-hijack while keeping L3 TUN active.
	disabled := false
	cfg.DNS.Enabled = &disabled
	disabledYAML, err := RenderConfig(cfg)
	if err != nil {
		t.Fatalf("RenderConfig(dns=false) error = %v", err)
	}
	var parsedDisabled map[string]any
	if err := yaml.Unmarshal([]byte(disabledYAML), &parsedDisabled); err != nil {
		t.Fatalf("invalid rendered mihomo YAML (dns=false): %v\n%s", err, disabledYAML)
	}
	if !strings.Contains(disabledYAML, "dns:\n  enable: false") {
		t.Fatalf("dns=false mihomo config should disable mihomo DNS:\n%s", disabledYAML)
	}
	if strings.Contains(disabledYAML, "dns-hijack") || strings.Contains(disabledYAML, "listen: 0.0.0.0:1053") {
		t.Fatalf("dns=false mihomo config must omit dns listener and dns-hijack:\n%s", disabledYAML)
	}
	if !strings.Contains(disabledYAML, "tun:\n  enable: true") {
		t.Fatalf("dns=false must preserve L3 TUN forwarding:\n%s", disabledYAML)
	}
}
