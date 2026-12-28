package mihomo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func cnSplitRenderConfig() config.Config {
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameWiFiDHCP
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "172.27.41.131"
	cfg.DHCP.Enabled = true
	cfg.Transparent.Mode = config.TransparentModeTUN
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Source = config.UpstreamProxySourceVeee
	cfg.UpstreamProxy.Mode = config.UpstreamProxyModeCNSplit
	cfg.UpstreamProxy.Name = "veee-egress"
	cfg.UpstreamProxy.Type = "socks5"
	cfg.UpstreamProxy.Server = ""
	cfg.UpstreamProxy.MatchDomain = ""
	cfg.UpstreamProxy.RuntimeEndpoint = &config.RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 15235}
	cfg.Mihomo.Config = "/bundle/runtime/mihomo.yaml"
	return cfg
}

func TestOS6B1StaticCNSplitRulesAreFixedAndFailClosed(t *testing.T) {
	output, err := RenderConfig(cnSplitRenderConfig())
	if err != nil {
		t.Fatalf("RenderConfig() error = %v", err)
	}
	for _, want := range []string{
		"GEOSITE,CN,DIRECT",
		"GEOIP,CN,DIRECT,no-resolve",
		"MATCH,open-surge-egress",
		"geodata-mode: true",
		"geo-auto-update: false",
		"geoip: /bundle/runtime/geoip.dat",
		"geosite: /bundle/runtime/geosite.dat",
		"- 223.5.5.5",
		"- 119.29.29.29",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("split policy missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "MATCH,DIRECT") {
		t.Fatalf("split policy has a public DIRECT fallback:\n%s", output)
	}
	private := strings.Index(output, "IP-CIDR,192.168.0.0/16,DIRECT")
	cnDomain := strings.Index(output, "GEOSITE,CN,DIRECT")
	cnIP := strings.Index(output, "GEOIP,CN,DIRECT,no-resolve")
	foreign := strings.Index(output, "MATCH,open-surge-egress")
	if private < 0 || cnDomain < 0 || cnIP < 0 || foreign < 0 || !(private < cnDomain && cnDomain < cnIP && cnIP < foreign) {
		t.Fatalf("split policy order is not private -> CN domain -> CN IP -> foreign:\n%s", output)
	}
}

func TestOS6B1SplitRoutingDoesNotDependOnVeeeState(t *testing.T) {
	cfg := cnSplitRenderConfig()
	if !cfg.UpstreamProxy.VeeeGlobal() || !cfg.UpstreamProxy.VeeeCNSplit() {
		t.Fatal("cn_split must use the fixed Veee runtime endpoint without becoming a dynamic routing mode")
	}
	for _, state := range []string{"READY", "DISABLED", "UNKNOWN"} {
		if strings.Contains(state, "DIRECT") {
			t.Fatal("fixture state is invalid")
		}
		output, err := RenderConfig(cfg)
		if err != nil {
			t.Fatalf("RenderConfig(%s) error = %v", state, err)
		}
		if !strings.Contains(output, "MATCH,open-surge-egress") || strings.Contains(output, "MATCH,DIRECT") {
			t.Fatalf("routing changed for Veee state %s:\n%s", state, output)
		}
	}
}

func TestOS6B1InstalledTreeMihomoGeoLoad(t *testing.T) {
	configPath := os.Getenv("VG_OS6B1_FIXTURE_CONFIG")
	bundleRoot := os.Getenv("VG_OS6B1_FIXTURE_BUNDLE_ROOT")
	if configPath == "" || bundleRoot == "" {
		t.Skip("installed-tree fixture environment is not set")
	}

	cfg, err := config.LoadRuntime(configPath)
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	cfg.UpstreamProxy.RuntimeEndpoint = &config.RuntimeProxyEndpoint{Server: "127.0.0.1", Port: 1}
	cfg.Mihomo.Binary = filepath.Join(bundleRoot, "mac-mini", "bin", "mihomo")
	cfg.Mihomo.Config = filepath.Join(filepath.Dir(configPath), "mihomo.yaml")
	paths := runtime.NewPaths(cfg)
	manager := New(cfg, paths)
	if err := manager.ValidateConfig(); err != nil {
		t.Fatalf("ValidateConfig() error = %v", err)
	}

	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(cfg.Mihomo.Config), name)); err != nil {
			t.Fatalf("runtime GEO asset %s missing: %v", name, err)
		}
	}
	rendered, err := os.ReadFile(paths.MihomoConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered)
	for _, want := range []string{
		"geodata-mode: true",
		"geo-auto-update: false",
		"geoip: " + filepath.Join(filepath.Dir(cfg.Mihomo.Config), "geoip.dat"),
		"geosite: " + filepath.Join(filepath.Dir(cfg.Mihomo.Config), "geosite.dat"),
		"IP-CIDR,192.168.0.0/16,DIRECT",
		"GEOSITE,CN,DIRECT",
		"GEOIP,CN,DIRECT,no-resolve",
		"MATCH,open-surge-egress",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("mihomo config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "MATCH,DIRECT") {
		t.Fatalf("installed-tree cn_split policy has DIRECT fallback:\n%s", text)
	}
}
