package mihomo

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/device"
)

func TestManagedForeignSelectors(t *testing.T) {
	bundle, err := device.CompilePolicyBundle(device.PolicySet{
		Profiles: []device.Profile{
			{ID: "split", DefaultPolicies: []string{"open-surge-egress", "DIRECT"}},
			{ID: "direct", DefaultPolicies: []string{"DIRECT"}},
		},
		Devices: []device.ManagedDevice{
			{ID: "phone", IPv4: "192.168.50.10", Profile: "split", EgressMode: device.EgressModeDedicated},
			{ID: "tablet", IPv4: "192.168.50.11", Profile: "direct"},
			{ID: "tv", IPv4: "192.168.50.12", Profile: "split", EgressMode: device.EgressModeInheritGlobal},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := cnSplitRenderConfig()
	cfg.Gateway.Mode = config.GatewayModeSameLAN
	cfg.Gateway.LANIP = "192.168.50.1"
	cfg.DHCP.Enabled = false
	cfg.DevicePolicy.Bundle = &bundle
	for _, src := range []string{config.UpstreamProxySourceVeee, config.UpstreamProxySourceProvider} {
		cfg.UpstreamProxy.Source = src
		got, err := RenderConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var data struct {
			Groups []struct {
				Name    string
				Type    string
				Proxies []string
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(got), &data); err != nil {
			t.Fatal(err)
		}
		options := map[string]string{}
		for _, g := range data.Groups {
			if _, found := options[g.Name]; found || g.Type != "select" {
				t.Fatalf("invalid group %v", g)
			}
			options[g.Name] = strings.Join(g.Proxies, ",")
		}
		if options["device/phone/foreign"] != "open-surge-egress,DIRECT" ||
			options["device/tablet/foreign"] != "DIRECT,open-surge-egress" ||
			options["device/tv/foreign"] != "open-surge-egress,DIRECT" ||
			strings.Contains(got, "/default") {
			t.Fatal(got)
		}
		if src == config.UpstreamProxySourceProvider {
			assertOrdered(t, got,
				"SRC-IP-CIDR,192.168.50.11/32,device/tablet/foreign",
				"SRC-IP-CIDR,192.168.50.11/32,REJECT",
				"SRC-IP-CIDR,192.168.50.12/32,REJECT",
				"NETWORK,UDP,REJECT",
				"MATCH,open-surge-egress",
			)
		}
		assertOrdered(t, got,
			"GEOSITE,CN,DIRECT",
			"GEOIP,CN,DIRECT,no-resolve",
			"SRC-IP-CIDR,192.168.50.10/32,device/phone/foreign",
			"SRC-IP-CIDR,192.168.50.11/32,device/tablet/foreign",
			"SRC-IP-CIDR,192.168.50.12/32,device/tv/foreign",
			"MATCH,open-surge-egress",
		)
	}
	if bundle.Compiled.SelectorGroups[0].Name != "device/phone/default" {
		t.Fatal("compiled snapshot mutated")
	}
}

func TestForeignSelectorsRejectIncompatibleDefaultsAndNameCollisions(t *testing.T) {
	for _, group := range []device.SelectorGroup{
		{Name: "device/phone/foreign", Policies: []string{"DIRECT"}},
		{Name: "device/phone/default", Policies: []string{"REJECT"}},
	} {
		cfg := cnSplitRenderConfig()
		cfg.DevicePolicy.Bundle = &device.PolicyBundle{Compiled: device.CompiledPolicy{SelectorGroups: []device.SelectorGroup{group}}}
		if _, err := RenderConfig(cfg); err == nil {
			t.Fatalf("accepted conflicting group %v", group)
		}
	}
}

func TestProviderTransportFallback(t *testing.T) {
	for _, tc := range []struct {
		kind          string
		udp, allowUDP bool
	}{
		{"http", true, false},
		{"socks5", false, false},
		{"socks5", true, true},
	} {
		cfg := cnSplitRenderConfig()
		cfg.UpstreamProxy.Source = config.UpstreamProxySourceProvider
		cfg.UpstreamProxy.Type = tc.kind
		cfg.UpstreamProxy.RuntimeEndpoint.UDP = tc.udp
		got, err := RenderConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "udp: true") != tc.allowUDP ||
			strings.Contains(got, "NETWORK,UDP,REJECT") == tc.allowUDP ||
			strings.Contains(got, "MATCH,DIRECT") {
			t.Fatalf("%+v: %s", tc, got)
		}
		if !tc.allowUDP {
			assertOrdered(t, got, "GEOIP,CN,DIRECT,no-resolve", "NETWORK,UDP,REJECT", "MATCH,open-surge-egress")
		}
	}
}

func TestProviderAllDNSUsesEgressWithoutGeoData(t *testing.T) {
	cfg := cnSplitRenderConfig()
	cfg.UpstreamProxy.Source = config.UpstreamProxySourceProvider
	cfg.UpstreamProxy.Mode = config.UpstreamProxyModeAll
	got, err := RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		DNS struct {
			Servers []string       `yaml:"nameserver"`
			Policy  map[string]any `yaml:"nameserver-policy"`
			Mode    string         `yaml:"enhanced-mode"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal([]byte(got), &data); err != nil {
		t.Fatal(err)
	}
	if strings.Join(data.DNS.Servers, ",") != "https://1.1.1.1/dns-query#open-surge-egress" ||
		len(data.DNS.Policy) != 0 || data.DNS.Mode != "fake-ip" {
		t.Fatal(data.DNS)
	}
}
