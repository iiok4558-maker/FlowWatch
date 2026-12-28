package dhcp

import (
	"path/filepath"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func TestSelectiveL2DisablesDNSMasqCompletely(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.1.20"
	cfg.DHCP.Enabled = false
	cfg.DHCP.Binary = filepath.Join(t.TempDir(), "missing-dnsmasq")
	cfg.Runtime.Dir = t.TempDir()

	mgr := New(cfg, runtime.NewPaths(cfg))
	if mgr.shouldRun() {
		t.Fatalf("dnsmasq should never run in same_lan_selective_l2")
	}
	if err := mgr.Check(); err != nil {
		t.Fatalf("Check() in same_lan_selective_l2 unexpected error = %v", err)
	}
	if err := mgr.WriteConfig(); err != nil {
		t.Fatalf("WriteConfig() in same_lan_selective_l2 unexpected error = %v", err)
	}
	pid, err := mgr.Start()
	if err != nil {
		t.Fatalf("Start() in same_lan_selective_l2 unexpected error = %v", err)
	}
	if pid != 0 {
		t.Fatalf("Start() in same_lan_selective_l2 returned pid %d, want 0", pid)
	}
}
