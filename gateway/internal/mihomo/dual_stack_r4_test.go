package mihomo

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func TestRenderConfigDualStackDefaultDisabledAndOverlapCheck(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.LANIP = "10.0.0.2"
	cfg.Gateway.Mode = config.GatewayModeSameLAN
	cfg.UpstreamProxy.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN

	// Default disabled: MUST NOT emit fake-ip-range6 (preserves V3.0.0 IPv4 output).
	outOff, err := RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(outOff, "fake-ip-range6") {
		t.Fatalf("fake-ip-range6 must stay disabled by default:\n%s", outOff)
	}

	// Enabled dual_stack with valid non-overlapping pool: emits fake-ip-range6 & fake-ip-ttl.
	cfg.IPv6.Enabled = true
	cfg.IPv6.Mode = config.IPv6ModeDualStack
	cfg.IPv6.FakeIPRange = "2001:2::/48"
	outOn, err := RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outOn, "fake-ip-range6: 2001:2::/48") || !strings.Contains(outOn, "fake-ip-ttl: 1") {
		t.Fatalf("missing dual-stack fake-ip-range6/ttl:\n%s", outOn)
	}

	// Overlapping with Tailscale ULA MUST fail.
	cfg.IPv6.FakeIPRange = "fd7a:115c:a1e0::/48"
	if _, err := RenderConfig(cfg); err == nil {
		t.Fatal("expected overlap rejection against Tailscale ULA")
	}
	// Overlapping with TUN IPv6 MUST fail.
	cfg.IPv6.FakeIPRange = "fdfe:dcba:9876::/64"
	if _, err := RenderConfig(cfg); err == nil {
		t.Fatal("expected overlap rejection against TUN IPv6")
	}
}
