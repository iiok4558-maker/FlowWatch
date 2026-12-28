package config

import "testing"

func TestOS6B1CNVeeeModeValidatesAndKeepsRuntimeEndpointEphemeral(t *testing.T) {
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "172.27.41.131"
	cfg.DHCP.Enabled = true
	cfg.DHCP.RangeStart = "172.27.41.150"
	cfg.DHCP.RangeEnd = "172.27.41.199"
	cfg.DHCP.LeaseTime = "10h"
	cfg.Transparent.Mode = TransparentModeTUN
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = UpstreamProxyModeCNSplit
	cfg.UpstreamProxy.Name = "veee-egress"
	cfg.UpstreamProxy.Type = "socks5"
	cfg.UpstreamProxy.Server = ""
	cfg.UpstreamProxy.MatchDomain = ""
	cfg.UpstreamProxy.RuntimeEndpoint = &RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 15235}
	if err := Validate(cfg); err != nil {
		t.Fatalf("cn_split config rejected: %v", err)
	}
	rendered := Render(cfg)
	if rendered == "" {
		t.Fatal("rendered config is empty")
	}
	if containsRuntimeEndpoint(rendered, "15235") {
		t.Fatalf("runtime Veee endpoint leaked into desired config: %s", rendered)
	}
}

func TestOS6B1ExistingVeeeModesRegression(t *testing.T) {
	for _, mode := range []string{UpstreamProxyModeAll, UpstreamProxyModeCNSplit} {
		cfg := Default()
		cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
		cfg.Gateway.Interface = "en0"
		cfg.Gateway.UpstreamInterface = "en0"
		cfg.Gateway.LANIP = "172.27.41.131"
		cfg.DHCP.RangeStart = "172.27.41.150"
		cfg.DHCP.RangeEnd = "172.27.41.199"
		cfg.DHCP.LeaseTime = "10h"
		cfg.Transparent.Mode = TransparentModeTUN
		cfg.UpstreamProxy.Enabled = true
		cfg.UpstreamProxy.Source = UpstreamProxySourceVeee
		cfg.UpstreamProxy.Mode = mode
		cfg.UpstreamProxy.Name = "veee-egress"
		cfg.UpstreamProxy.Type = "socks5"
		cfg.UpstreamProxy.Server = ""
		cfg.UpstreamProxy.Port = 0
		cfg.UpstreamProxy.Username = ""
		cfg.UpstreamProxy.Password = ""
		cfg.UpstreamProxy.MatchDomain = ""
		if err := Validate(cfg); err != nil {
			t.Fatalf("mode %q rejected: %v", mode, err)
		}
	}
}

func TestOS6B1UnknownVeeeModeRejected(t *testing.T) {
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
	cfg.Gateway.LANIP = "172.27.41.131"
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.DHCP.RangeStart = "172.27.41.150"
	cfg.DHCP.RangeEnd = "172.27.41.199"
	cfg.DHCP.LeaseTime = "10h"
	cfg.Transparent.Mode = TransparentModeTUN
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = "cn_split_unknown"
	cfg.UpstreamProxy.Name = "veee-egress"
	cfg.UpstreamProxy.Type = "socks5"
	if err := Validate(cfg); err == nil {
		t.Fatal("unknown Veee mode was accepted")
	}
}

func containsRuntimeEndpoint(rendered, port string) bool {
	return len(rendered) > 0 && len(port) > 0 && indexOf(rendered, port) >= 0
}

func indexOf(value, needle string) int {
	for i := 0; i+len(needle) <= len(value); i++ {
		if value[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
