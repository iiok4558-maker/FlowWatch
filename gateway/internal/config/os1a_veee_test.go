package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validVeeeConfig() Config {
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameLAN
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = TransparentModeTUN
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = UpstreamProxyModeAll
	cfg.UpstreamProxy.Name = "veee-egress"
	cfg.UpstreamProxy.Type = "socks5"
	cfg.UpstreamProxy.Server = ""
	cfg.UpstreamProxy.Port = 0
	cfg.UpstreamProxy.Username = ""
	cfg.UpstreamProxy.Password = ""
	cfg.UpstreamProxy.MatchDomain = ""
	return cfg
}

func TestOS1AVeeeConfigValidationAndRuntimeEndpointBoundary(t *testing.T) {
	cfg := validVeeeConfig()
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid Veee config rejected: %v", err)
	}
	cfg.UpstreamProxy.RuntimeEndpoint = &RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 12345}
	if rendered := Render(cfg); strings.Contains(rendered, "12345") {
		t.Fatalf("runtime endpoint leaked into persisted render: %s", rendered)
	}
	for name, edit := range map[string]func(*Config){
		"static server": func(c *Config) { c.UpstreamProxy.Server = "127.0.0.1" },
		"static port":   func(c *Config) { c.UpstreamProxy.Port = 12345 },
		"credentials":   func(c *Config) { c.UpstreamProxy.Username = "user" },
		"domain":        func(c *Config) { c.UpstreamProxy.MatchDomain = "example.com" },
		"imported":      func(c *Config) { c.Mihomo.ProfileMode = MihomoProfileModeImported },
		"local proxy":   func(c *Config) { c.LocalSystemProxy.Enabled = true },
		"device policy": func(c *Config) { c.DevicePolicy.File = filepath.Join(t.TempDir(), "policy.json") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := validVeeeConfig()
			edit(&bad)
			if err := ValidateRuntime(bad); err == nil {
				t.Fatalf("ValidateRuntime() accepted invalid Veee config")
			}
		})
	}
}

func TestOS1AConfigRenderLoadKeepsRuntimeEndpointInMemoryOnly(t *testing.T) {
	cfg := validVeeeConfig()
	cfg.UpstreamProxy.RuntimeEndpoint = &RuntimeProxyEndpoint{Server: "localhost", Port: 54321}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(Render(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntime(path)
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.UpstreamProxy.Source != UpstreamProxySourceVeee || loaded.UpstreamProxy.Mode != UpstreamProxyModeAll {
		t.Fatalf("loaded source/mode = %q/%q", loaded.UpstreamProxy.Source, loaded.UpstreamProxy.Mode)
	}
	if loaded.UpstreamProxy.RuntimeEndpoint != nil {
		t.Fatalf("runtime endpoint was persisted")
	}
}

func TestOS1AOldConfigDefaultsRemainStaticDomain(t *testing.T) {
	cfg := Default()
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Port = 7890
	if cfg.UpstreamProxy.Source != UpstreamProxySourceStatic || cfg.UpstreamProxy.Mode != UpstreamProxyModeDomain {
		t.Fatalf("defaults = %q/%q", cfg.UpstreamProxy.Source, cfg.UpstreamProxy.Mode)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("static/domain default rejected: %v", err)
	}
}

func TestOS1AOldFileWithoutSourceOrModeLoadsAsStaticDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.yaml")
	legacy := "upstream_proxy:\n  enabled: true\n  name: legacy-egress\n  type: socks5\n  server: 127.0.0.1\n  port: 7890\n  match_domain: example.com\n"
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntime(path)
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.UpstreamProxy.Source != UpstreamProxySourceStatic || loaded.UpstreamProxy.Mode != UpstreamProxyModeDomain {
		t.Fatalf("legacy source/mode = %q/%q", loaded.UpstreamProxy.Source, loaded.UpstreamProxy.Mode)
	}
}
