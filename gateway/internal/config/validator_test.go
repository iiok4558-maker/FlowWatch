package config

import (
	"strings"
	"testing"

	"open-mihomo-gateway/internal/device"
)

func TestValidateRejectsMihomoRedirPort(t *testing.T) {
	cfg := Default()
	cfg.Mihomo.RedirPort = 7892

	err := Validate(cfg)
	if err == nil {
		t.Fatalf("Validate() succeeded with unsupported mihomo.redir_port")
	}
	if !strings.Contains(err.Error(), `use transparent.mode: "tun"`) {
		t.Fatalf("Validate() error = %q", err)
	}
}

func TestValidateRejectsPFRedirectTCPTo(t *testing.T) {
	cfg := Default()
	cfg.PF.RedirectTCPTo = 7892

	err := Validate(cfg)
	if err == nil {
		t.Fatalf("Validate() succeeded with unsupported pf.redirect_tcp_to")
	}
	if !strings.Contains(err.Error(), `use transparent.mode: "tun"`) {
		t.Fatalf("Validate() error = %q", err)
	}
}

func TestValidateAcceptsTUNTransparentMode(t *testing.T) {
	cfg := Default()
	cfg.Transparent.Mode = TransparentModeTUN

	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateLocalSystemProxyRequiresTUN(t *testing.T) {
	cfg := Default()
	cfg.LocalSystemProxy.Enabled = true

	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), `requires transparent.mode: "tun"`) {
		t.Fatalf("Validate() error = %v", err)
	}

	cfg.Transparent.Mode = TransparentModeTUN
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() with TUN error = %v", err)
	}
}

func TestValidateAcceptsSameLANGatewayMode(t *testing.T) {
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameLAN
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = TransparentModeTUN

	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestPrepareDevicePolicyPausesIPOnlyDevicesOutsideSameLAN(t *testing.T) {
	policy := device.PolicySet{
		Profiles: []device.Profile{{ID: "home", DefaultPolicies: []string{"DIRECT"}}},
		Devices:  []device.ManagedDevice{{ID: "speaker", IPv4: "192.168.50.101", Profile: "home"}},
	}
	bundle, err := device.CompilePolicyBundle(policy)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
	cfg.DevicePolicy.File = "already-loaded.json"
	cfg.DevicePolicy.Bundle = &bundle
	if err := PrepareDevicePolicy(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DevicePolicy.Bundle.IPOnlyDevicesActive || len(cfg.DevicePolicy.Bundle.Compiled.Devices) != 0 || len(cfg.DevicePolicy.Bundle.Policy.Devices) != 1 {
		t.Fatalf("DHCP bundle = %#v", cfg.DevicePolicy.Bundle)
	}

	cfg.Gateway.Mode = GatewayModeSameLAN
	if err := PrepareDevicePolicy(&cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.DevicePolicy.Bundle.IPOnlyDevicesActive || len(cfg.DevicePolicy.Bundle.Compiled.Devices) != 1 {
		t.Fatalf("same-LAN bundle = %#v", cfg.DevicePolicy.Bundle)
	}
}

func TestValidateDNSUpstream(t *testing.T) {
	for _, value := range []string{"", MihomoDNSUpstream, "1.1.1.1", "8.8.8.8#5353"} {
		cfg := Default()
		cfg.DNS.Upstream = value
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate() rejected dns.upstream %q: %v", value, err)
		}
	}
	for _, value := range []string{"dns.example", "1.1.1.1#0", "1.1.1.1#70000", "1.1.1.1#53#54", "1.1.1.1\nserver=8.8.8.8"} {
		cfg := Default()
		cfg.DNS.Upstream = value
		if err := Validate(cfg); err == nil {
			t.Fatalf("Validate() accepted dns.upstream %q", value)
		}
	}
}

func TestValidateRejectsInvalidSameLANConfig(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "dhcp enabled",
			edit: func(cfg *Config) {
				cfg.DHCP.Enabled = true
			},
			want: "dhcp.enabled: false",
		},
		{
			name: "transparent off",
			edit: func(cfg *Config) {
				cfg.Transparent.Mode = TransparentModeOff
			},
			want: `transparent.mode: "tun"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Gateway.Mode = GatewayModeSameLAN
			cfg.Gateway.Interface = "en0"
			cfg.Gateway.UpstreamInterface = "en0"
			cfg.DHCP.Enabled = false
			cfg.Transparent.Mode = TransparentModeTUN
			tt.edit(&cfg)

			err := Validate(cfg)
			if err == nil {
				t.Fatalf("Validate() succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %q, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateSameWiFiDHCPGatewayMode(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "accepts a protected range outside the gateway address",
			edit: func(cfg *Config) {},
		},
		{
			name: "requires DHCP",
			edit: func(cfg *Config) { cfg.DHCP.Enabled = false },
			want: "dhcp.enabled: true",
		},
		{
			name: "requires TUN",
			edit: func(cfg *Config) { cfg.Transparent.Mode = TransparentModeOff },
			want: `transparent.mode: "tun"`,
		},
		{
			name: "rejects a range outside the LAN subnet",
			edit: func(cfg *Config) { cfg.DHCP.RangeStart = "192.168.2.120" },
			want: "DHCP range to remain",
		},
		{
			name: "rejects a range end outside the LAN subnet",
			edit: func(cfg *Config) { cfg.DHCP.RangeEnd = "192.168.2.199" },
			want: "DHCP range to remain",
		},
		{
			name: "rejects a reversed range",
			edit: func(cfg *Config) {
				cfg.DHCP.RangeStart = "192.168.1.199"
				cfg.DHCP.RangeEnd = "192.168.1.120"
			},
			want: "dhcp.range_start must not be after",
		},
		{
			name: "rejects the broadcast address in the range",
			edit: func(cfg *Config) { cfg.DHCP.RangeEnd = "192.168.1.255" },
			want: "network or broadcast",
		},
		{
			name: "rejects gateway address in the range",
			edit: func(cfg *Config) {
				cfg.DHCP.RangeStart = "192.168.1.20"
				cfg.DHCP.RangeEnd = "192.168.1.199"
			},
			want: "gateway.lan_ip must not be inside",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Gateway.Mode = GatewayModeSameWiFiDHCP
			cfg.Gateway.Interface = "en0"
			cfg.Gateway.UpstreamInterface = "en0"
			cfg.Gateway.LANIP = "192.168.1.20"
			cfg.DHCP.Enabled = true
			cfg.DHCP.RangeStart = "192.168.1.120"
			cfg.DHCP.RangeEnd = "192.168.1.199"
			cfg.Transparent.Mode = TransparentModeTUN
			tt.edit(&cfg)

			err := Validate(cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateAcceptsUpstreamProxy(t *testing.T) {
	cfg := Default()
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Name = "real-device-egress"
	cfg.UpstreamProxy.Type = "http"
	cfg.UpstreamProxy.Server = "127.0.0.1"
	cfg.UpstreamProxy.Port = 18080
	cfg.UpstreamProxy.MatchDomain = "example.com"

	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateAcceptsImportedMihomoProfile(t *testing.T) {
	cfg := Default()
	cfg.Mihomo.ProfileMode = MihomoProfileModeImported
	cfg.Mihomo.Profile = "./profiles/home.yaml"

	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateRejectsInvalidMihomoProfileConfig(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "unknown mode",
			edit: func(cfg *Config) {
				cfg.Mihomo.ProfileMode = "raw"
			},
			want: "mihomo.profile_mode must be managed or imported",
		},
		{
			name: "managed profile path",
			edit: func(cfg *Config) {
				cfg.Mihomo.Profile = "./profiles/home.yaml"
			},
			want: "mihomo.profile requires",
		},
		{
			name: "imported missing profile path",
			edit: func(cfg *Config) {
				cfg.Mihomo.ProfileMode = MihomoProfileModeImported
			},
			want: "mihomo.profile is required",
		},
		{
			name: "imported with upstream proxy smoke",
			edit: func(cfg *Config) {
				cfg.Mihomo.ProfileMode = MihomoProfileModeImported
				cfg.Mihomo.Profile = "./profiles/home.yaml"
				cfg.UpstreamProxy.Enabled = true
			},
			want: "upstream_proxy.enabled cannot be true",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			tt.edit(&cfg)

			err := Validate(cfg)
			if err == nil {
				t.Fatalf("Validate() succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %q, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateRejectsInvalidUpstreamProxy(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "missing server",
			edit: func(cfg *Config) {
				cfg.UpstreamProxy.Server = ""
			},
			want: "upstream_proxy.server is required",
		},
		{
			name: "unsupported type",
			edit: func(cfg *Config) {
				cfg.UpstreamProxy.Type = "direct"
			},
			want: "upstream_proxy.type must be http or socks5",
		},
		{
			name: "invalid domain rule",
			edit: func(cfg *Config) {
				cfg.UpstreamProxy.MatchDomain = "https://example.com/"
			},
			want: "upstream_proxy.match_domain must be a domain",
		},
		{
			name: "invalid port",
			edit: func(cfg *Config) {
				cfg.UpstreamProxy.Port = 0
			},
			want: "upstream_proxy.port must be between 1 and 65535",
		},
		{
			name: "reserved local routing name",
			edit: func(cfg *Config) {
				cfg.UpstreamProxy.Name = "open-surge/mac-global"
			},
			want: "upstream_proxy.name must differ from reserved OpenSurge proxy groups",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.UpstreamProxy.Enabled = true
			cfg.UpstreamProxy.Name = "real-device-egress"
			cfg.UpstreamProxy.Type = "http"
			cfg.UpstreamProxy.Server = "127.0.0.1"
			cfg.UpstreamProxy.Port = 18080
			cfg.UpstreamProxy.MatchDomain = "example.com"
			tt.edit(&cfg)

			err := Validate(cfg)
			if err == nil {
				t.Fatalf("Validate() succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %q, want %q", err, tt.want)
			}
		})
	}
}

func TestProviderEndpointAndModeValidation(t *testing.T) {
	cfg := validVeeeConfig()
	cfg.UpstreamProxy.Source = UpstreamProxySourceProvider
	cfg.Transparent.TUNAutoRoute = false
	cfg.Transparent.TUNDevice = ""
	cfg.Transparent.TUNStack = "gvisor"
	for _, mode := range []string{UpstreamProxyModeAll, UpstreamProxyModeCNSplit} {
		for _, kind := range []string{"http", "socks5"} {
			c := cfg
			c.UpstreamProxy.Mode = mode
			c.UpstreamProxy.Type = kind
			if err := Validate(c); err != nil {
				t.Fatal(err)
			}
			if c.UpstreamProxy.ValidateProviderReady() == nil {
				t.Fatal("missing endpoint accepted for rendering")
			}
			c.UpstreamProxy.Server = "proxy.example"
			c.UpstreamProxy.Port = 1080
			if err := Validate(c); err != nil {
				t.Fatal(err)
			}
			c.UpstreamProxy.RuntimeEndpoint = &RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 11080}
			if err := c.UpstreamProxy.ValidateProviderReady(); err != nil {
				t.Fatal(err)
			}
			if c.UpstreamProxy.EffectiveServer() != "127.0.0.1" || c.UpstreamProxy.EffectivePort() != 11080 || strings.Contains(Render(c), "11080") {
				t.Fatal("runtime precedence or persistence")
			}
		}
	}
	for name, edit := range map[string]func(*Config){
		"auto route":        func(c *Config) { c.Transparent.TUNAutoRoute = true },
		"wrong device":      func(c *Config) { c.Transparent.TUNDevice = "en0" },
		"invalid utun":      func(c *Config) { c.Transparent.TUNDevice = "utun1\nauto-route: true" },
		"type":              func(c *Config) { c.UpstreamProxy.Type = "direct" },
		"mode":              func(c *Config) { c.UpstreamProxy.Mode = "domain" },
		"partial runtime":   func(c *Config) { c.UpstreamProxy.RuntimeEndpoint = &RuntimeProxyEndpoint{Port: 1080} },
		"bad port":          func(c *Config) { c.UpstreamProxy.Server = "proxy.example"; c.UpstreamProxy.Port = 65536 },
		"reserved name":     func(c *Config) { c.UpstreamProxy.Name = "device/a/foreign" },
		"wildcard endpoint": func(c *Config) { c.UpstreamProxy.TailscaleOuterEndpoints = []string{"172.27.41.1/24"} },
		"invalid endpoint":  func(c *Config) { c.UpstreamProxy.TailscaleOuterEndpoints = []string{"10.0.0.1:0"} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			edit(&bad)
			if Validate(bad) == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestManagedDevicePolicyPathB(t *testing.T) {
	cfg := validVeeeConfig()
	cfg.Transparent.TUNAutoRoute = false
	cfg.DevicePolicy.File = "devices.json"
	bundle, err := device.CompilePolicyBundle(device.PolicySet{
		Devices:  []device.ManagedDevice{{ID: "phone", IPv4: "192.168.50.10", Profile: "home"}},
		Profiles: []device.Profile{{ID: "home", DefaultPolicies: []string{"open-surge-egress", "DIRECT"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.DevicePolicy.Bundle = &bundle
	for _, src := range []string{UpstreamProxySourceVeee, UpstreamProxySourceProvider} {
		for _, mode := range []string{UpstreamProxyModeAll, UpstreamProxyModeCNSplit} {
			cfg.UpstreamProxy.Source = src
			cfg.UpstreamProxy.Mode = mode
			if err := Validate(cfg); err != nil {
				t.Fatal(err)
			}
			if err := ValidateRuntime(cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
}
