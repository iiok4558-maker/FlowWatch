package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/dhcp"
	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/sysctl"
)

type fakeSysctlKVRunner struct {
	mu        sync.Mutex
	values    map[string]string
	writes    []string
	failOnKey string
	readErr   error
}

func (f *fakeSysctlKVRunner) Check() error { return nil }

func (f *fakeSysctlKVRunner) Read(key string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return "", f.readErr
	}
	v, ok := f.values[key]
	if !ok {
		return "", fmt.Errorf("missing sysctl key %s", key)
	}
	return v, nil
}

func (f *fakeSysctlKVRunner) Write(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, key+"="+value)
	if f.failOnKey != "" && f.failOnKey == key {
		return errors.New("injected sysctl set error")
	}
	f.values[key] = value
	return nil
}

type fakeL2Controller struct {
	mu             sync.Mutex
	checkErr       error
	prepareErr     error
	releaseErr     error
	prepareCalls   int
	releaseCalls   int
	lastSpec       l2takeover.PrepareSpec
	enteredPrepare chan struct{}
	gateStart      chan struct{}
}

func (f *fakeL2Controller) Check() error { return f.checkErr }

func (f *fakeL2Controller) Prepare(spec l2takeover.PrepareSpec) error {
	if f.enteredPrepare != nil {
		select {
		case f.enteredPrepare <- struct{}{}:
		default:
		}
	}
	if f.gateStart != nil {
		<-f.gateStart
	}
	f.mu.Lock()
	f.prepareCalls++
	f.lastSpec = spec
	err := f.prepareErr
	f.mu.Unlock()
	return err
}

func (f *fakeL2Controller) SyncSelected([]l2takeover.TargetHost) error { return nil }

func (f *fakeL2Controller) ReleaseAll() error {
	f.mu.Lock()
	f.releaseCalls++
	err := f.releaseErr
	f.mu.Unlock()
	return err
}

// fakeP1PF accurately models distinct Acquire/Load/Unload/Release stages and
// foreign PF reference tokens without conflating error hooks.
type fakeP1PF struct {
	mu              sync.Mutex
	enabled         bool
	loaded          bool
	tokens          []string
	nextToken       string
	acquireErr      error
	loadAnchorErr   error
	unloadAnchorErr error
	releaseErr      error
	acquireCalled   bool
	loadCalled      bool
	unloadCalled    bool
	releaseCalled   bool
	releasedTokens  []string
}

func (f *fakeP1PF) Check() error          { return nil }
func (f *fakeP1PF) WriteAnchor() error    { return nil }
func (f *fakeP1PF) AnchorDigest() (string, error) { return "p1-anchor-digest", nil }
func (f *fakeP1PF) Enabled() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabled, nil
}
func (f *fakeP1PF) References() (pf.ReferenceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return pf.ReferenceSnapshot{PFEnabled: f.enabled, Tokens: append([]string(nil), f.tokens...)}, nil
}
func (f *fakeP1PF) AcquireReference(_ pf.ReferenceSnapshot) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acquireCalled = true
	if f.acquireErr != nil {
		return "", f.acquireErr
	}
	tok := f.nextToken
	if tok == "" {
		tok = "123"
	}
	f.tokens = append(f.tokens, tok)
	f.enabled = true
	return tok, nil
}
func (f *fakeP1PF) ReleaseReference(token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releaseCalled = true
	if f.releaseErr != nil {
		return f.releaseErr
	}
	f.releasedTokens = append(f.releasedTokens, token)
	filtered := make([]string, 0, len(f.tokens))
	for _, candidate := range f.tokens {
		if candidate != token {
			filtered = append(filtered, candidate)
		}
	}
	f.tokens = filtered
	return nil
}
func (f *fakeP1PF) ReferencePresent(token string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, candidate := range f.tokens {
		if candidate == token {
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeP1PF) LoadAnchor() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadCalled = true
	if f.loadAnchorErr != nil {
		return f.loadAnchorErr
	}
	f.loaded = true
	return nil
}
func (f *fakeP1PF) UnloadAnchor(string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unloadCalled = true
	if f.unloadAnchorErr != nil {
		return f.unloadAnchorErr
	}
	f.loaded = false
	return nil
}
func (f *fakeP1PF) Loaded(string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loaded, nil
}

type fakeSelectiveNoopDHCP struct{}

func (fakeSelectiveNoopDHCP) Check() error        { return nil }
func (fakeSelectiveNoopDHCP) WriteConfig() error  { return nil }
func (fakeSelectiveNoopDHCP) Start() (int, error) { return 0, nil }
func (fakeSelectiveNoopDHCP) Stop(int) error      { return nil }
func (fakeSelectiveNoopDHCP) Running(int) bool    { return false }

func newP1SelectiveL2Harness(
	t *testing.T,
	pfManager pfService,
	sysctlRunner *fakeSysctlKVRunner,
	l2Ctrl *fakeL2Controller,
) (Manager, runtime.Paths, *fakeDHCP, *fakeMihomo) {
	t.Helper()
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = "en0"
	cfg.Gateway.UpstreamInterface = "en0"
	cfg.Gateway.LANIP = "192.168.1.20"
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN
	cfg.L2Takeover.Enabled = true
	cfg.Runtime.Dir = t.TempDir()
	cfg.Mihomo.Config = filepath.Join(cfg.Runtime.Dir, "mihomo.yaml")
	paths := runtime.NewPaths(cfg)

	dhcpManager := &fakeDHCP{startPID: 101}
	mihomoManager := &fakeMihomo{startPID: 202}
	sysctlMgr := sysctl.NewWithRunner(sysctlRunner)
	hwAddr := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}

	manager := Manager{
		cfg:   cfg,
		paths: paths,
		deps: gatewayDeps{
			geteuid:       func() int { return 0 },
			loadState:     runtime.LoadState,
			saveState:     runtime.SaveState,
			removeState:   runtime.RemoveState,
			ensure:        runtime.Ensure,
			newDHCP:       func(config.Config, runtime.Paths) dhcpService { return fakeSelectiveNoopDHCP{} },
			newMihomo:     func(config.Config, runtime.Paths) mihomoService { return mihomoManager },
			newPF:         func(config.Config, runtime.Paths) pfService { return pfManager },
			newSysctl:     func() sysctlService { return sysctlMgr },
			newL2Takeover: func() l2takeover.Controller { return l2Ctrl },
			acquireLock:   acquireGatewayRuntimeLock,
			interfaces: func() ([]net.Interface, error) {
				return []net.Interface{{Name: "en0", HardwareAddr: hwAddr}}, nil
			},
			interfaceByName: func(name string) (*net.Interface, error) {
				return &net.Interface{Name: name, HardwareAddr: hwAddr}, nil
			},
			interfaceAddrs: func(*net.Interface) ([]net.Addr, error) {
				return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.1.20"), Mask: net.CIDRMask(24, 32)}}, nil
			},
			bootSessionID: func() (string, error) { return "boot-p1-a", nil },
			now:           func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		},
	}
	return manager, paths, dhcpManager, mihomoManager
}

func newDualStackSysctlRunner(fwd4, redir4, fwd6, redir6 string) *fakeSysctlKVRunner {
	return &fakeSysctlKVRunner{
		values: map[string]string{
			sysctl.KeyIPv4Forwarding: fwd4,
			sysctl.KeyIPv4Redirect:   redir4,
			sysctl.KeyIPv6Forwarding: fwd6,
			sysctl.KeyIPv6Redirect:   redir6,
		},
	}
}

func TestP1SelectiveL2CleanStartStopAndSelectiveSysctlOwnership(t *testing.T) {
	pfManager := &fakeP1PF{enabled: false, tokens: []string{"999"}, nextToken: "123"}
	// Pre-existing host IPv4 forwarding is ALREADY "1", while IPv4 redirect="1",
	// IPv6 forwarding="0", and IPv6 redirect="0" (already disabled).
	sysctlRunner := newDualStackSysctlRunner("1", "1", "0", "0")
	l2Ctrl := &fakeL2Controller{}
	mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)

	var firstSavedState *runtime.State
	origSave := mgr.deps.saveState
	mgr.deps.saveState = func(path string, st runtime.State) error {
		if firstSavedState == nil {
			copySt := st
			firstSavedState = &copySt
			if pfManager.acquireCalled || pfManager.loadCalled || len(sysctlRunner.writes) != 0 || l2Ctrl.prepareCalls != 0 {
				t.Fatalf("pre-start snapshot was not persisted BEFORE system side effects")
			}
		}
		return origSave(path, st)
	}

	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if firstSavedState == nil || firstSavedState.SysctlBefore == nil || firstSavedState.SysctlBefore.IPv6Forwarding == nil || firstSavedState.SysctlBefore.IPv6Redirect == nil {
		t.Fatalf("initial persisted snapshot missing IPv4/IPv6 baseline: %#v", firstSavedState)
	}
	if l2Ctrl.prepareCalls != 1 {
		t.Fatalf("L2 Prepare calls = %d, want 1", l2Ctrl.prepareCalls)
	}
	if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "0" || sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "1" {
		t.Fatalf("expected IPv4 redirect=0 & IPv6 forwarding=1, got %#v", sysctlRunner.values)
	}
	state, exists, err := runtime.LoadState(paths.StateFile)
	if err != nil || !exists {
		t.Fatalf("LoadState() exists=%v err=%v", exists, err)
	}
	if state.GatewayMode != config.GatewayModeSameLANSelectiveL2 || state.RecoveryStage != runtime.RecoveryStageActive || !state.L2TakeoverActive || state.PIDDNSMasq != 0 {
		t.Fatalf("unexpected active state: %#v", state)
	}
	if state.SysctlBefore == nil || state.SysctlBefore.IPv4Forwarding.Modified || !state.SysctlBefore.IPv4Redirect.Modified ||
		state.SysctlBefore.IPv6Forwarding == nil || !state.SysctlBefore.IPv6Forwarding.Modified ||
		state.SysctlBefore.IPv6Redirect == nil || state.SysctlBefore.IPv6Redirect.Modified {
		t.Fatalf("unexpected sysctl snapshot ownership: %#v", state.SysctlBefore)
	}

	sysctlRunner.writes = nil
	if err := mgr.Stop(context.Background()); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if l2Ctrl.releaseCalls != 1 {
		t.Fatalf("L2 ReleaseAll calls = %d, want 1", l2Ctrl.releaseCalls)
	}
	if len(sysctlRunner.writes) != 2 {
		t.Fatalf("Stop() restored %d sysctl keys (%v), want exactly 2 (IPv4 redirect + IPv6 forwarding)", len(sysctlRunner.writes), sysctlRunner.writes)
	}
	for _, w := range sysctlRunner.writes {
		if strings.HasPrefix(w, sysctl.KeyIPv4Forwarding+"=") || strings.HasPrefix(w, sysctl.KeyIPv6Redirect+"=") {
			t.Fatalf("Stop() restored un-owned sysctl key: %s", w)
		}
	}
	if sysctlRunner.values[sysctl.KeyIPv4Forwarding] != "1" || sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" ||
		sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "0" || sysctlRunner.values[sysctl.KeyIPv6Redirect] != "0" {
		t.Fatalf("final sysctl values = %#v", sysctlRunner.values)
	}
	if len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" || len(pfManager.releasedTokens) != 1 || pfManager.releasedTokens[0] != "123" {
		t.Fatalf("foreign PF token 999 altered or wrong token released: tokens=%v released=%v", pfManager.tokens, pfManager.releasedTokens)
	}
}

func TestP1FaultInjectionMatrix(t *testing.T) {
	t.Run("FI-01_snapshot_creation_failure_leaves_zero_side_effects", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: false}
		sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		mgr.deps.saveState = func(string, runtime.State) error {
			return errors.New("disk full writing pre-start snapshot")
		}

		err := mgr.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("expected snapshot creation error, got %v", err)
		}
		if pfManager.acquireCalled || pfManager.loadCalled || len(sysctlRunner.writes) != 0 || l2Ctrl.prepareCalls != 0 {
			t.Fatalf("side effects occurred despite snapshot failure: pfAcquire=%v pfLoad=%v writes=%v l2=%d",
				pfManager.acquireCalled, pfManager.loadCalled, sysctlRunner.writes, l2Ctrl.prepareCalls)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json must not exist after snapshot creation failure")
		}
	})

	t.Run("FI-02_interrupted_snapshot_write_preserves_clean_filesystem", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		initial := runtime.State{
			BootSessionID:    "boot-1",
			GatewayMode:      config.GatewayModeSameLANSelectiveL2,
			PFOwnershipState: runtime.PFOwnershipOwned,
			PFReferenceToken: "55",
			PFAnchorName:     "com.apple/open_mihomo_gateway",
			StartedAt:        time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(statePath, initial); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".state-interrupted.tmp"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, exists, err := runtime.LoadState(statePath)
		if err != nil || !exists || loaded.PFReferenceToken != "55" {
			t.Fatalf("existing atomic snapshot corrupted: exists=%v err=%v state=%#v", exists, err, loaded)
		}
	})

	t.Run("FI-03_crash_after_PF_token_acquisition_releases_only_owned_token", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: true, tokens: []string{"123", "999"}}
		sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		if err := runtime.Ensure(paths); err != nil {
			t.Fatal(err)
		}
		crashed := runtime.State{
			BootSessionID:      "boot-p1-a",
			GatewayMode:        config.GatewayModeSameLANSelectiveL2,
			PFAnchorName:       mgr.cfg.PF.AnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"999"},
			RecoveryStage:      runtime.RecoveryStageAcquiring,
			StartedAt:          time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(paths.StateFile, crashed); err != nil {
			t.Fatal(err)
		}
		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() after acquiring crash failed: %v", err)
		}
		if len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" || len(pfManager.releasedTokens) != 1 || pfManager.releasedTokens[0] != "123" {
			t.Fatalf("expected only token 123 released and 999 preserved: tokens=%v released=%v", pfManager.tokens, pfManager.releasedTokens)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json should be removed after recovery")
		}
	})

	t.Run("FI-04_pf_anchor_load_failure_rolls_back_token_and_retains_clean_sysctl", func(t *testing.T) {
		pfManager := &fakeP1PF{
			enabled:       false,
			tokens:        []string{"999"},
			nextToken:     "321",
			loadAnchorErr: errors.New("pfctl anchor load syntax failure"),
		}
		sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)

		err := mgr.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "pfctl anchor load") {
			t.Fatalf("expected anchor load error, got %v", err)
		}
		if !pfManager.acquireCalled || !pfManager.loadCalled || !pfManager.unloadCalled {
			t.Fatalf("expected acquire+load+unload path, got acquire=%v load=%v unload=%v", pfManager.acquireCalled, pfManager.loadCalled, pfManager.unloadCalled)
		}
		if len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" || len(pfManager.releasedTokens) != 1 || pfManager.releasedTokens[0] != "321" {
			t.Fatalf("anchor failure rollback altered foreign tokens or leaked acquired token: tokens=%v released=%v", pfManager.tokens, pfManager.releasedTokens)
		}
		if len(sysctlRunner.writes) != 0 {
			t.Fatalf("sysctl should not have been touched before anchor failure: %v", sysctlRunner.writes)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json should be cleaned after complete rollback")
		}
	})

	t.Run("FI-05_sysctl_set_failure_rolls_back_partial_sysctl_and_pf", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: false, tokens: []string{"999"}, nextToken: "444"}
		sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
		sysctlRunner.failOnKey = sysctl.KeyIPv6Redirect
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)

		err := mgr.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), sysctl.KeyIPv6Redirect) {
			t.Fatalf("expected IPv6 redirect sysctl error, got %v", err)
		}
		if sysctlRunner.values[sysctl.KeyIPv4Forwarding] != "0" || sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" ||
			sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "0" || sysctlRunner.values[sysctl.KeyIPv6Redirect] != "1" {
			t.Fatalf("sysctl was not restored on partial IPv6 write failure: %#v", sysctlRunner.values)
		}
		if pfManager.loaded || len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" || len(pfManager.releasedTokens) != 1 || pfManager.releasedTokens[0] != "444" {
			t.Fatalf("PF was not rolled back cleanly after sysctl failure: loaded=%v tokens=%v released=%v", pfManager.loaded, pfManager.tokens, pfManager.releasedTokens)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json should be removed after sysctl rollback")
		}
	})

	t.Run("FI-06_helper_force_kill_recovery_restores_all_owned_resources", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: true, loaded: true, tokens: []string{"777", "999"}}
		sysctlRunner := &fakeSysctlKVRunner{
			values: map[string]string{sysctl.KeyIPv4Forwarding: "1", sysctl.KeyIPv4Redirect: "0"},
		}
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, dhcpMgr, mihomoMgr := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		if err := runtime.Ensure(paths); err != nil {
			t.Fatal(err)
		}
		state := runtime.State{
			PIDMihomo:        4242,
			GatewayMode:      config.GatewayModeSameLANSelectiveL2,
			BootSessionID:    "boot-p1-a",
			PFAnchorName:     mgr.cfg.PF.AnchorName,
			PFAnchorLoaded:   true,
			PFOwnershipState: runtime.PFOwnershipOwned,
			PFReferenceToken: "777",
			L2TakeoverActive: true,
			RecoveryStage:    runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "0", Applied: "1", Modified: true},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Applied: "0", Modified: true},
			},
			StartedAt: time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(paths.StateFile, state); err != nil {
			t.Fatal(err)
		}
		if err := mgr.Start(context.Background()); err == nil {
			t.Fatalf("Start() unexpectedly succeeded over unrecovered killed state")
		}
		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("Recover() failed: %v", err)
		}
		if dhcpMgr.startCalled {
			t.Fatalf("dhcp Start should never run in selective L2")
		}
		if !mihomoMgr.stopCalled || mihomoMgr.stoppedPID != 4242 {
			t.Fatalf("mihomo PID 4242 was not stopped: called=%v pid=%d", mihomoMgr.stopCalled, mihomoMgr.stoppedPID)
		}
		if l2Ctrl.releaseCalls != 1 {
			t.Fatalf("L2 ReleaseAll calls = %d, want 1", l2Ctrl.releaseCalls)
		}
		if sysctlRunner.values[sysctl.KeyIPv4Forwarding] != "0" || sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" {
			t.Fatalf("sysctl not restored after kill recovery: %#v", sysctlRunner.values)
		}
		if pfManager.loaded || len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" {
			t.Fatalf("PF state not cleanly recovered: loaded=%v tokens=%v", pfManager.loaded, pfManager.tokens)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json still present after recovery")
		}
	})

	t.Run("FI-07_host_reboot_determines_safe_stale_cleanup_without_touching_foreign_PF", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: true, loaded: false, tokens: []string{"999"}}
		sysctlRunner := &fakeSysctlKVRunner{values: map[string]string{sysctl.KeyIPv4Forwarding: "0", sysctl.KeyIPv4Redirect: "1"}}
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, mihomoMgr := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		mgr.deps.bootSessionID = func() (string, error) { return "boot-p1-new", nil }
		if err := runtime.Ensure(paths); err != nil {
			t.Fatal(err)
		}
		stale := runtime.State{
			PIDMihomo:        5151,
			GatewayMode:      config.GatewayModeSameLANSelectiveL2,
			BootSessionID:    "boot-p1-old",
			PFAnchorName:     mgr.cfg.PF.AnchorName,
			PFAnchorLoaded:   true,
			PFOwnershipState: runtime.PFOwnershipOwned,
			PFReferenceToken: "777",
			L2TakeoverActive: true,
			RecoveryStage:    runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "0", Applied: "1", Modified: true},
			},
			StartedAt: time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(paths.StateFile, stale); err != nil {
			t.Fatal(err)
		}
		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("post-reboot Recover() error = %v", err)
		}
		if pfManager.releaseCalled || pfManager.unloadCalled || len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" {
			t.Fatalf("post-reboot cleanup touched PF/foreign token: release=%v unload=%v tokens=%v", pfManager.releaseCalled, pfManager.unloadCalled, pfManager.tokens)
		}
		if mihomoMgr.stopCalled || l2Ctrl.releaseCalls != 0 || len(sysctlRunner.writes) != 0 {
			t.Fatalf("post-reboot cleanup touched current-boot PID/L2/sysctl: stop=%v l2=%d writes=%v", mihomoMgr.stopCalled, l2Ctrl.releaseCalls, sysctlRunner.writes)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("stale state.json should be cleared")
		}
	})

	t.Run("FI-08_second_crash_during_recovery_resumes_idempotently", func(t *testing.T) {
		pfManager := &fakeP1PF{
			enabled:         true,
			loaded:          true,
			tokens:          []string{"777", "999"},
			unloadAnchorErr: errors.New("simulated crash during PF anchor unload"),
		}
		sysctlRunner := &fakeSysctlKVRunner{
			values: map[string]string{sysctl.KeyIPv4Forwarding: "0", sysctl.KeyIPv4Redirect: "0"},
		}
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		if err := runtime.Ensure(paths); err != nil {
			t.Fatal(err)
		}
		state := runtime.State{
			PIDMihomo:        6161,
			GatewayMode:      config.GatewayModeSameLANSelectiveL2,
			BootSessionID:    "boot-p1-a",
			PFAnchorName:     mgr.cfg.PF.AnchorName,
			PFAnchorLoaded:   true,
			PFOwnershipState: runtime.PFOwnershipOwned,
			PFReferenceToken: "777",
			L2TakeoverActive: true,
			RecoveryStage:    runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "0", Applied: "0", Modified: false},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Applied: "0", Modified: true},
			},
			StartedAt: time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(paths.StateFile, state); err != nil {
			t.Fatal(err)
		}

		if err := mgr.Recover(context.Background()); err == nil {
			t.Fatalf("expected simulated recovery crash error")
		}
		midState, exists, err := runtime.LoadState(paths.StateFile)
		if err != nil || !exists {
			t.Fatalf("checkpointed state missing after failed recovery: exists=%v err=%v", exists, err)
		}
		if midState.L2TakeoverActive || midState.SysctlBefore.ModifiedCount() != 0 {
			t.Fatalf("recovery did not checkpoint cleared L2/sysctl: %#v", midState)
		}

		pfManager.mu.Lock()
		pfManager.unloadAnchorErr = nil
		pfManager.mu.Unlock()
		sysctlRunner.mu.Lock()
		sysctlRunner.writes = nil
		sysctlRunner.mu.Unlock()

		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("second Recover() attempt failed: %v", err)
		}
		if l2Ctrl.releaseCalls != 1 {
			t.Fatalf("L2 ReleaseAll should NOT run twice across resumed recovery: calls=%d", l2Ctrl.releaseCalls)
		}
		if len(sysctlRunner.writes) != 0 {
			t.Fatalf("sysctl should NOT be re-written on resumed recovery: writes=%v", sysctlRunner.writes)
		}
		if pfManager.loaded || len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" {
			t.Fatalf("PF cleanup incomplete on second recovery pass: loaded=%v tokens=%v", pfManager.loaded, pfManager.tokens)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json must be cleared after second recovery pass completes")
		}
	})

	t.Run("FI-09_duplicate_and_concurrent_start_stop_idempotency_and_exclusion", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: false, nextToken: "555"}
		sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
		entered := make(chan struct{}, 1)
		gate := make(chan struct{})
		l2Ctrl := &fakeL2Controller{enteredPrepare: entered, gateStart: gate}
		mgr, _, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)

		if err := mgr.Stop(context.Background()); err != nil {
			t.Fatalf("Stop() on clean state failed: %v", err)
		}
		if err := mgr.Stop(context.Background()); err != nil {
			t.Fatalf("repeated Stop() on clean state failed: %v", err)
		}

		start1Err := make(chan error, 1)
		go func() {
			start1Err <- mgr.Start(context.Background())
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(gate)
			t.Fatal("first Start did not reach L2 Prepare while holding runtime lock")
		}

		concurrentErr := mgr.Start(context.Background())
		close(gate)
		firstErr := <-start1Err
		if firstErr != nil {
			t.Fatalf("first Start() unexpected error: %v", firstErr)
		}
		if concurrentErr == nil {
			t.Fatalf("concurrent Start() should have been excluded cleanly")
		}
		if l2Ctrl.prepareCalls != 1 {
			t.Fatalf("L2 Prepare called %d times across concurrent Start race, want 1", l2Ctrl.prepareCalls)
		}
		if err := mgr.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("duplicate sequential Start() error = %v", err)
		}
		if err := mgr.Stop(context.Background()); err != nil {
			t.Fatalf("first Stop() error = %v", err)
		}
		if err := mgr.Stop(context.Background()); err != nil {
			t.Fatalf("second Stop() error = %v", err)
		}
	})

	t.Run("FI-10_ipv6_restore_failure_checkpoints_progress_and_retries_only_remaining_key", func(t *testing.T) {
		pfManager := &fakeP1PF{enabled: true, loaded: true, tokens: []string{"777", "999"}}
		sysctlRunner := newDualStackSysctlRunner("1", "0", "1", "0")
		sysctlRunner.failOnKey = sysctl.KeyIPv6Forwarding
		l2Ctrl := &fakeL2Controller{}
		mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfManager, sysctlRunner, l2Ctrl)
		if err := runtime.Ensure(paths); err != nil {
			t.Fatal(err)
		}
		state := runtime.State{
			PIDMihomo:        6262,
			GatewayMode:      config.GatewayModeSameLANSelectiveL2,
			BootSessionID:    "boot-p1-a",
			PFAnchorName:     mgr.cfg.PF.AnchorName,
			PFAnchorLoaded:   true,
			PFOwnershipState: runtime.PFOwnershipOwned,
			PFReferenceToken: "777",
			L2TakeoverActive: true,
			RecoveryStage:    runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "0", Applied: "1", Modified: true},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Applied: "0", Modified: true},
				IPv6Forwarding: &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv6Forwarding, Before: "0", Applied: "1", Modified: true},
				IPv6Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv6Redirect, Before: "1", Applied: "0", Modified: true},
			},
			StartedAt: time.Unix(1_700_000_000, 0).UTC(),
		}
		if err := runtime.SaveState(paths.StateFile, state); err != nil {
			t.Fatal(err)
		}

		// Pass 1 fails ONLY on KeyIPv6Forwarding, but restores & checkpoints the other 3 keys!
		if err := mgr.Recover(context.Background()); err == nil || !strings.Contains(err.Error(), sysctl.KeyIPv6Forwarding) {
			t.Fatalf("expected IPv6 forwarding restore failure, got %v", err)
		}
		midState, exists, err := runtime.LoadState(paths.StateFile)
		if err != nil || !exists {
			t.Fatalf("state missing after partial IPv6 recovery failure: exists=%v err=%v", exists, err)
		}
		if midState.SysctlBefore.ModifiedCount() != 1 || !midState.SysctlBefore.IPv6Forwarding.Modified {
			t.Fatalf("expected ONLY IPv6Forwarding remaining modified, got %#v", midState.SysctlBefore)
		}

		// Pass 2 clears injected failure and retries Recover(): ONLY KeyIPv6Forwarding=0 is written.
		sysctlRunner.mu.Lock()
		sysctlRunner.failOnKey = ""
		sysctlRunner.writes = nil
		sysctlRunner.mu.Unlock()
		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("repeated Recover() error = %v", err)
		}
		if len(sysctlRunner.writes) != 1 || sysctlRunner.writes[0] != sysctl.KeyIPv6Forwarding+"=0" {
			t.Fatalf("repeated Recover() writes = %v, want only %s=0", sysctlRunner.writes, sysctl.KeyIPv6Forwarding)
		}
		if _, exists, _ := runtime.LoadState(paths.StateFile); exists {
			t.Fatalf("state.json must be cleared after repeated recovery succeeds")
		}
	})
}

type dnsRecordingMihomo struct {
	fakeMihomo
	cfg          config.Config
	paths        runtime.Paths
	renderedYAML string
}

func (m *dnsRecordingMihomo) WriteConfig() error {
	rendered, err := mihomo.RenderConfig(m.cfg)
	if err != nil {
		return err
	}
	m.renderedYAML = rendered
	return nil
}

type dnsRecordingPF struct {
	fakeP1PF
	cfg            config.Config
	renderedAnchor string
}

func (p *dnsRecordingPF) WriteAnchor() error {
	rendered, err := pf.RenderAnchor(p.cfg)
	if err != nil {
		return err
	}
	p.renderedAnchor = rendered
	return nil
}

func TestP1SelectiveL2DNSLifecycleConsistency(t *testing.T) {
	for _, dnsOn := range []bool{true, false} {
		name := "dns_enabled_true"
		if !dnsOn {
			name = "dns_enabled_false"
		}
		t.Run(name, func(t *testing.T) {
			sysctlRunner := newDualStackSysctlRunner("0", "1", "0", "1")
			l2Ctrl := &fakeL2Controller{}
			pfRec := &dnsRecordingPF{fakeP1PF: fakeP1PF{enabled: false, nextToken: "111"}}
			var mihomoRec *dnsRecordingMihomo

			mgr, paths, _, _ := newP1SelectiveL2Harness(t, pfRec, sysctlRunner, l2Ctrl)
			flag := dnsOn
			mgr.cfg.DNS.Enabled = &flag
			pfRec.cfg = mgr.cfg
			// Wire real dhcp.New cleanly to prove dnsmasq never attempts startup or writes dnsmasq.conf.
			mgr.deps.newDHCP = func(c config.Config, p runtime.Paths) dhcpService {
				return dhcp.New(c, p)
			}
			mgr.deps.newMihomo = func(c config.Config, p runtime.Paths) mihomoService {
				mihomoRec = &dnsRecordingMihomo{
					fakeMihomo: fakeMihomo{startPID: 303, running: true},
					cfg:        c,
					paths:      p,
				}
				return mihomoRec
			}

			if err := mgr.Start(context.Background()); err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			defer func() { _ = mgr.Stop(context.Background()) }()

			if _, err := os.Stat(paths.DNSMasqConf); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dnsmasq.conf must never be written in same_lan_selective_l2, stat err=%v", err)
			}
			state, exists, err := runtime.LoadState(paths.StateFile)
			if err != nil || !exists || state.PIDDNSMasq != 0 {
				t.Fatalf("expected PIDDNSMasq=0 with persisted state, got exists=%v err=%v pid=%d", exists, err, state.PIDDNSMasq)
			}
			if state.DNSEnabled == nil || *state.DNSEnabled != dnsOn {
				t.Fatalf("state.DNSEnabled = %v, want %v", state.DNSEnabled, dnsOn)
			}
			if dnsOn {
				if !strings.Contains(mihomoRec.renderedYAML, "dns:\n  enable: true") ||
					!strings.Contains(mihomoRec.renderedYAML, "any:53") ||
					!strings.Contains(pfRec.renderedAnchor, "port 53 -> 127.0.0.1 port 1053") {
					t.Fatalf("dns=true runtime mismatch:\nmihomo:\n%s\npf:\n%s", mihomoRec.renderedYAML, pfRec.renderedAnchor)
				}
			} else {
				if !strings.Contains(mihomoRec.renderedYAML, "dns:\n  enable: false") ||
					strings.Contains(mihomoRec.renderedYAML, "dns-hijack") ||
					strings.Contains(pfRec.renderedAnchor, "port 53") {
					t.Fatalf("dns=false runtime mismatch:\nmihomo:\n%s\npf:\n%s", mihomoRec.renderedYAML, pfRec.renderedAnchor)
				}
			}
		})
	}
}
