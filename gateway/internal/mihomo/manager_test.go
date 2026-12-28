package mihomo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func TestConfigDirUsesGeneratedConfigDirForManagedMode(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Runtime.Dir = dir
	cfg.Mihomo.Config = filepath.Join(dir, "mihomo.yaml")

	manager := New(cfg, runtime.NewPaths(cfg))
	if got := manager.configDir(); got != dir {
		t.Fatalf("configDir() = %q, want %q", got, dir)
	}
}

func TestConfigDirUsesProfileDirForImportedMode(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profile-home")
	cfg := config.Default()
	cfg.Runtime.Dir = filepath.Join(dir, "runtime")
	cfg.Mihomo.Config = filepath.Join(cfg.Runtime.Dir, "mihomo.yaml")
	cfg.Mihomo.ProfileMode = config.MihomoProfileModeImported
	cfg.Mihomo.Profile = filepath.Join(profileDir, "profile.yaml")

	manager := New(cfg, runtime.NewPaths(cfg))
	if got := manager.configDir(); got != profileDir {
		t.Fatalf("configDir() = %q, want %q", got, profileDir)
	}
}

func TestValidateConfigWithTimeoutReportsSlowEngine(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "mihomo")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf 'initializing geodata\\n'\nsleep 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := validateConfigWithTimeout(10*time.Millisecond, binary, dir, filepath.Join(dir, "mihomo.yaml"))
	if err == nil || !strings.Contains(err.Error(), "timed out after 10ms") {
		t.Fatalf("validateConfigWithTimeout() error = %v", err)
	}
}

func TestWaitForTUNWaitsForEnabledRuntimeState(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		enabled := requests.Add(1) >= 2
		_ = json.NewEncoder(w).Encode(map[string]any{"tun": map[string]any{"enable": enabled, "device": "utun123"}})
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.Mihomo.APIAddr = server.URL
	cfg.Runtime.Dir = t.TempDir()
	manager := New(cfg, runtime.NewPaths(cfg))
	if err := os.MkdirAll(filepath.Dir(manager.paths.MihomoLog), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.paths.MihomoLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.waitForTUN(os.Getpid(), time.Second); err != nil {
		t.Fatal(err)
	}
	if requests.Load() < 2 {
		t.Fatalf("requests = %d", requests.Load())
	}
}

func TestWaitForAPIReadyWithinColdBootGrace(t *testing.T) {
	readyAt := time.Now().Add(2200 * time.Millisecond)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if time.Now().Before(readyAt) {
			http.Error(w, "mihomo is still initializing", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"version":"cold-boot-ready","meta":true}`))
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.Mihomo.APIAddr = server.URL
	manager := New(cfg, runtime.NewPaths(cfg))
	started := time.Now()
	if err := manager.waitForAPI(os.Getpid(), apiReadinessTimeout); err != nil {
		t.Fatalf("waitForAPI() error = %v", err)
	}
	if elapsed := time.Since(started); elapsed < 2*time.Second {
		t.Fatalf("waitForAPI() returned before delayed readiness: %s", elapsed)
	}
}

func TestWaitForAPITimeoutStillFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "mihomo is still initializing", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.Mihomo.APIAddr = server.URL
	manager := New(cfg, runtime.NewPaths(cfg))
	err := manager.waitForAPI(os.Getpid(), 300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "mihomo API not ready after 300ms") {
		t.Fatalf("waitForAPI() error = %v", err)
	}
}

func TestWaitForAPIProcessExitFailsEarly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "mihomo is still initializing", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	child := exec.Command("/bin/sh", "-c", "sleep 0.1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waitDone := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(waitDone)
	}()

	cfg := config.Default()
	cfg.Mihomo.APIAddr = server.URL
	manager := New(cfg, runtime.NewPaths(cfg))
	started := time.Now()
	err := manager.waitForAPI(child.Process.Pid, 5*time.Second)
	<-waitDone
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("waitForAPI() error = %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("waitForAPI() waited too long after process exit: %s", elapsed)
	}
}

func TestColdBootReadinessCompletesSingleStart(t *testing.T) {
	readyAt := time.Now().Add(2200 * time.Millisecond)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if time.Now().Before(readyAt) {
			http.Error(w, "mihomo is still initializing", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"version":"cold-boot-ready","meta":true}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	binary := filepath.Join(dir, "mihomo-stub")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "mihomo.yaml")
	if err := os.WriteFile(configPath, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Runtime.Dir = dir
	cfg.Mihomo.Binary = binary
	cfg.Mihomo.Config = configPath
	cfg.Mihomo.APIAddr = server.URL
	manager := New(cfg, runtime.NewPaths(cfg))

	started := time.Now()
	pid, err := manager.Start()
	if err != nil {
		t.Fatalf("Manager.Start() error = %v", err)
	}
	defer manager.stopStartedProcess(pid)
	if elapsed := time.Since(started); elapsed < 2*time.Second {
		t.Fatalf("Manager.Start() returned before delayed API readiness: %s", elapsed)
	}
}

func TestWaitForTUNReturnsLoggedStartupFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tun":{"enable":false,"device":"utun123"}}`))
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.Mihomo.APIAddr = server.URL
	cfg.Runtime.Dir = t.TempDir()
	manager := New(cfg, runtime.NewPaths(cfg))
	if err := os.MkdirAll(filepath.Dir(manager.paths.MihomoLog), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.paths.MihomoLog, []byte("[error] Start TUN listening error: configure tun interface: add route: 1.0.0.0/8: file exists\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := manager.waitForTUN(os.Getpid(), time.Second)
	if err == nil || !strings.Contains(err.Error(), "1.0.0.0/8: file exists") {
		t.Fatalf("waitForTUN() error = %v", err)
	}
}

func TestStopStartedProcessAllowsGracefulTUNCleanup(t *testing.T) {
	var gotPID int
	var gotTimeout time.Duration
	manager := Manager{
		stopPID: func(pid int, timeout time.Duration) error {
			gotPID = pid
			gotTimeout = timeout
			return nil
		},
	}

	manager.stopStartedProcess(1234)

	if gotPID != 1234 || gotTimeout != 3*time.Second {
		t.Fatalf("stopStartedProcess() called with pid=%d timeout=%s", gotPID, gotTimeout)
	}
}

func TestEnrichTUNRouteErrorIgnoresUnrelatedErrors(t *testing.T) {
	const detail = "configure tun interface: permission denied"
	if got := enrichTUNRouteError(detail); got != detail {
		t.Fatalf("enrichTUNRouteError() = %q", got)
	}
}
