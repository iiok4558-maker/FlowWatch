package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPv6ConfigDefaultsDisabled(t *testing.T) {
	cfg := Default()
	if cfg.IPv6.Enabled {
		t.Fatal("ipv6.enabled must default to false")
	}
	if cfg.IPv6.Mode != IPv6ModeDisabled {
		t.Fatalf("expected disabled mode, got %q", cfg.IPv6.Mode)
	}
	if cfg.IPv6.RAManagement != IPv6RAManagedByRouter {
		t.Fatalf("expected router_managed RA default, got %q", cfg.IPv6.RAManagement)
	}
	if !cfg.IPv6.IsKillSwitchEnabled() || !cfg.IPv6.IsFailClosed() {
		t.Fatal("kill_switch and fail_closed must default to true")
	}
	if cfg.IPv6.TUNAddress != DefaultIPv6TUNAddress || cfg.IPv6.FakeIPRange != DefaultIPv6FakeIPRange {
		t.Fatalf("unexpected default IPv6 prefixes: tun=%s fake=%s", cfg.IPv6.TUNAddress, cfg.IPv6.FakeIPRange)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("default config failed validation: %v", err)
	}
}

func TestIPv6ConfigMissingSectionMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.yaml")
	content := `gateway:
  mode: isolated_lan
  interface: en0
  upstream_interface: en0
  lan_ip: 192.0.2.1
dhcp:
  enabled: true
  binary: dnsmasq
  range_start: 192.0.2.10
  range_end: 192.0.2.50
  lease_time: 12h
dns:
  enabled: true
  listen: 192.0.2.1
  port: 53
  upstream: 127.0.0.1#1053
mihomo:
  binary: ./bin/mihomo
  config: ./runtime/mihomo.yaml
  profile_mode: managed
  mixed_port: 7890
  redir_port: 0
  api_addr: 127.0.0.1:9090
pf:
  anchor_name: com.flowwatch.owner
  redirect_tcp_to: 0
transparent:
  mode: tun
  tun_device: utun123
  tun_stack: gvisor
upstream_proxy:
  enabled: false
  source: static
  mode: domain
  name: demo
  type: http
  server: 127.0.0.1
  port: 0
runtime:
  dir: ./runtime
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("legacy config without ipv6 block must load cleanly: %v", err)
	}
	if cfg.IPv6.Enabled || cfg.IPv6.Mode != IPv6ModeDisabled || cfg.IPv6.FakeIPRange != DefaultIPv6FakeIPRange {
		t.Fatalf("legacy migration produced unexpected IPv6 config: %+v", cfg.IPv6)
	}
}

func TestIPv6ConfigValidationRejectsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*IPv6Config)
		want   string
	}{
		{"bad_mode", func(c *IPv6Config) { c.Mode = "yolo" }, "ipv6.mode"},
		{"bad_ra", func(c *IPv6Config) { c.RAManagement = "spoof_ndp" }, "ipv6.ra_management"},
		{"bad_provider", func(c *IPv6Config) { c.ProviderCapability = "maybe" }, "ipv6.provider_capability"},
		{"ipv4_tun_addr", func(c *IPv6Config) { c.TUNAddress = "198.18.0.1/30" }, "ipv6.tun_address"},
		{"ipv4_fake_ip", func(c *IPv6Config) { c.FakeIPRange = "198.18.0.1/16" }, "ipv6.fake_ip_range"},
		{"overlap_tun_and_fake_ip", func(c *IPv6Config) {
			c.TUNAddress = "fdfe:dcba:9876::1/126"
			c.FakeIPRange = "fdfe:dcba:9876::/64"
		}, "must not overlap"},
		{"enabled_but_disabled_mode", func(c *IPv6Config) {
			c.Enabled = true
			c.Mode = IPv6ModeDisabled
		}, "ipv6.enabled: true"},
		{"dual_stack_without_enabled", func(c *IPv6Config) {
			c.Enabled = false
			c.Mode = IPv6ModeDualStack
		}, "requires ipv6.enabled: true"},
		{"disable_fail_closed_unverified", func(c *IPv6Config) {
			f := false
			c.Enabled = true
			c.Mode = IPv6ModeDualStack
			c.ProviderCapability = IPv6ProviderUnsupported
			c.FailClosed = &f
		}, "fail_closed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg.IPv6)
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestIPv6SafeFallback(t *testing.T) {
	f := false
	broken := IPv6Config{
		Enabled:            true,
		Mode:               IPv6ModeDualStack,
		RAManagement:       IPv6RAManagedByFlowWatch,
		TUNAddress:         "invalid",
		FakeIPRange:        "invalid",
		KillSwitch:         &f,
		AccountingEnabled:  true,
		ProviderCapability: IPv6ProviderUnsupported,
		FailClosed:         &f,
	}
	fb := broken.SafeFallback()
	if fb.Enabled || fb.Mode != IPv6ModeDisabled || !fb.IsKillSwitchEnabled() || !fb.IsFailClosed() {
		t.Fatalf("unexpected safe fallback: %+v", fb)
	}
	if err := validateIPv6Config(fb); err != nil {
		t.Fatalf("safe fallback must validate: %v", err)
	}
}
