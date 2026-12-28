package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseSelectiveL2Config() Config {
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.1.20"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = TransparentModeTUN
	cfg.L2Takeover.Enabled = true
	return cfg
}

func TestSelectiveL2DoesNotAliasSameLAN(t *testing.T) {
	cfg := baseSelectiveL2Config()
	if cfg.Gateway.SameLAN() {
		t.Fatalf("same_lan_selective_l2 must never reuse SameLAN()")
	}
	if !cfg.Gateway.SelectiveL2() {
		t.Fatalf("SelectiveL2() should be true for %s", GatewayModeSameLANSelectiveL2)
	}
	if !cfg.Gateway.UsesSingleLANInterface() {
		t.Fatalf("UsesSingleLANInterface() should be true for %s", GatewayModeSameLANSelectiveL2)
	}
}

func TestSelectiveL2LifecycleDecouplingValidCombinations(t *testing.T) {
	cases := []struct {
		name       string
		dnsEnabled *bool
		l2Enabled  bool
	}{
		{name: "dns_on_l2_on_dhcp_off", l2Enabled: true},
		{name: "dns_off_l2_on_dhcp_off", dnsEnabled: boolPtr(false), l2Enabled: true},
		{name: "dns_on_l2_off_dhcp_off", dnsEnabled: boolPtr(true), l2Enabled: false},
		{name: "dns_off_l2_off_dhcp_off", dnsEnabled: boolPtr(false), l2Enabled: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseSelectiveL2Config()
			cfg.DNS.Enabled = tc.dnsEnabled
			cfg.L2Takeover.Enabled = tc.l2Enabled
			if !cfg.DNS.IsEnabled() {
				cfg.DNS.Listen = ""
				cfg.DNS.Upstream = ""
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate() unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestSelectiveL2RejectsIllegalCombinations(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(*Config)
		wantMatch string
	}{
		{
			name: "reject_dhcp_enabled_in_selective_l2",
			mutate: func(cfg *Config) {
				cfg.DHCP.Enabled = true
			},
			wantMatch: "requires dhcp.enabled: false",
		},
		{
			name: "reject_mismatched_interfaces",
			mutate: func(cfg *Config) {
				cfg.Gateway.UpstreamInterface = "en5"
			},
			wantMatch: "interface and gateway.upstream_interface to match",
		},
		{
			name: "reject_transparent_off",
			mutate: func(cfg *Config) {
				cfg.Transparent.Mode = TransparentModeOff
			},
			wantMatch: `transparent.mode: "tun"`,
		},
		{
			name: "reject_l2_takeover_in_same_lan",
			mutate: func(cfg *Config) {
				cfg.Gateway.Mode = GatewayModeSameLAN
				cfg.L2Takeover.Enabled = true
			},
			wantMatch: "only valid with gateway.mode",
		},
		{
			name: "reject_l2_takeover_in_same_wifi_dhcp",
			mutate: func(cfg *Config) {
				cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
				cfg.DHCP.Enabled = true
				cfg.DHCP.RangeStart = "192.168.1.100"
				cfg.DHCP.RangeEnd = "192.168.1.150"
				cfg.L2Takeover.Enabled = true
			},
			wantMatch: "only valid with gateway.mode",
		},
		{
			name: "reject_l2_takeover_in_isolated_lan",
			mutate: func(cfg *Config) {
				cfg.Gateway.Mode = GatewayModeIsolatedLAN
				cfg.L2Takeover.Enabled = true
			},
			wantMatch: "only valid with gateway.mode",
		},
		{
			name: "reject_dns_disabled_in_same_lan",
			mutate: func(cfg *Config) {
				cfg.Gateway.Mode = GatewayModeSameLAN
				cfg.L2Takeover.Enabled = false
				cfg.DNS.Enabled = boolPtr(false)
			},
			wantMatch: `dns.enabled: false is only supported in gateway.mode: "same_lan_selective_l2"`,
		},
		{
			name: "reject_bad_arp_announce_interval",
			mutate: func(cfg *Config) {
				cfg.L2Takeover.ARPAnnounceInterval = "-5s"
			},
			wantMatch: "arp_announce_interval must be a positive duration",
		},
		{
			name: "reject_zero_max_selected_hosts",
			mutate: func(cfg *Config) {
				cfg.L2Takeover.MaxSelectedHosts = 0
			},
			wantMatch: "max_selected_hosts must be between 1 and 4096",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseSelectiveL2Config()
			tc.mutate(&cfg)
			err := Validate(cfg)
			if err == nil {
				t.Fatalf("Validate() expected error matching %q, got nil", tc.wantMatch)
			}
			if !strings.Contains(err.Error(), tc.wantMatch) {
				t.Fatalf("Validate() error = %q, want substring %q", err.Error(), tc.wantMatch)
			}
		})
	}
}

func TestSelectiveL2RenderAndLoadRoundTripAndLegacyCompatibility(t *testing.T) {
	dir := t.TempDir()
	cfg := baseSelectiveL2Config()
	cfg.DNS.Enabled = boolPtr(false)
	cfg.L2Takeover.MaxSelectedHosts = 32
	renderedPath := filepath.Join(dir, "selective-l2.yaml")
	if err := os.WriteFile(renderedPath, []byte(Render(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(renderedPath)
	if err != nil {
		t.Fatalf("Load(Render()) error = %v", err)
	}
	if loaded.Gateway.Mode != GatewayModeSameLANSelectiveL2 || loaded.DNS.IsEnabled() || !loaded.L2Takeover.Enabled || loaded.L2Takeover.MaxSelectedHosts != 32 {
		t.Fatalf("round-trip mismatch: %#v", loaded)
	}

	// Legacy YAML omitting dns.enabled and l2_takeover section must remain 100% compatible.
	legacyYAML := `gateway:
  mode: same_lan
  interface: en0
  lan_ip: 192.168.1.20
  upstream_interface: en0

dhcp:
  enabled: false

dns:
  listen: 192.168.1.20
  port: 53
  upstream: 127.0.0.1#1053

transparent:
  mode: tun
`
	legacyPath := filepath.Join(dir, "legacy-same-lan.yaml")
	if err := os.WriteFile(legacyPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyLoaded, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load(legacyYAML) error = %v", err)
	}
	if legacyLoaded.Gateway.Mode != GatewayModeSameLAN || !legacyLoaded.DNS.IsEnabled() || legacyLoaded.L2Takeover.Enabled {
		t.Fatalf("legacy compatibility mismatch: %#v", legacyLoaded)
	}
}

func boolPtr(v bool) *bool { return &v }
