package mihomo

import (
	"os"
	"path/filepath"
	"testing"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func TestMissingGeoAssetsFailClosed(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(binDir, "mihomo")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rtDir := filepath.Join(tmp, "runtime")
	cfg := config.Default()
	cfg.Mihomo.Binary = fakeBin
	cfg.Mihomo.Config = filepath.Join(rtDir, "mihomo.yaml")
	cfg.UpstreamProxy.Enabled = true
	cfg.UpstreamProxy.Mode = "cn_split"
	cfg.UpstreamProxy.Server = "127.0.0.1"
	cfg.UpstreamProxy.Port = 1080
	mgr := New(cfg, runtime.Paths{Dir: rtDir, MihomoConfig: cfg.Mihomo.Config})
	if err := mgr.WriteConfig(); err == nil {
		t.Fatal("expected WriteConfig to fail closed when geoip.dat/geosite.dat are missing")
	}
	if _, err := os.Stat(cfg.Mihomo.Config); !os.IsNotExist(err) {
		t.Fatal("mihomo.yaml must not be written when GeoData is missing")
	}
}
