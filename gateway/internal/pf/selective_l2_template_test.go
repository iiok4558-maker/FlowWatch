package pf

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func TestRenderAnchorSelectiveL2UsesSelectedTableAndExcludesLAN(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.1.20"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN

	rendered, err := RenderAnchor(cfg)
	if err != nil {
		t.Fatalf("RenderAnchor() error = %v", err)
	}

	for _, want := range []string{
		"table <fw_selected_v4> persist",
		"nat on en0 from <fw_selected_v4> to ! 192.168.1.0/24 -> (en0)",
		"rdr on en0 proto { tcp, udp } from <fw_selected_v4> to any port 53 -> 127.0.0.1 port 1053",
		"pass in quick on en0 from <fw_selected_v4> to any keep state",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("selective L2 anchor missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "from 192.168.1.0/24 to") {
		t.Fatalf("selective L2 anchor must not match whole LAN subnet:\n%s", rendered)
	}

	// Disabling DNS takeover omits selective port 53 rdr while retaining NAT & pass.
	disabled := false
	cfg.DNS.Enabled = &disabled
	renderedNoDNS, err := RenderAnchor(cfg)
	if err != nil {
		t.Fatalf("RenderAnchor() with dns disabled error = %v", err)
	}
	if strings.Contains(renderedNoDNS, "port 53") || strings.Contains(renderedNoDNS, "rdr on") {
		t.Fatalf("selective L2 anchor with dns.enabled=false must omit port 53 rdr:\n%s", renderedNoDNS)
	}
}
