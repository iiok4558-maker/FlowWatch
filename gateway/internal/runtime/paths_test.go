package runtime

import (
	"path/filepath"
	"testing"

	"open-mihomo-gateway/internal/config"
)

func TestNewPathsUsesUnifiedSameLANRuntimeDirectory(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "bundle root with spaces", "runtime", "same-lan-veee")
	cfg := config.Default()
	cfg.Runtime.Dir = runtimeDir
	cfg.Mihomo.Config = filepath.Join(runtimeDir, "mihomo.yaml")

	paths := NewPaths(cfg)
	if paths.Dir != runtimeDir {
		t.Fatalf("runtime dir = %q, want %q", paths.Dir, runtimeDir)
	}
	if paths.StateFile != filepath.Join(runtimeDir, "state.json") {
		t.Fatalf("state file = %q", paths.StateFile)
	}
	if paths.MihomoConfig != filepath.Join(runtimeDir, "mihomo.yaml") {
		t.Fatalf("mihomo config = %q", paths.MihomoConfig)
	}
	if paths.StateFile == filepath.Join(filepath.Dir(runtimeDir), "state.json") {
		t.Fatal("state file escaped the unified runtime directory")
	}
}
