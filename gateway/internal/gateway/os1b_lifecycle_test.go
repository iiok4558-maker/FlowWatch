package gateway

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/runtime"
)

func newOS1BTestManager(t *testing.T, pfManager *fakePF) (Manager, runtime.Paths, *fakeDHCP, *fakeMihomo, *fakeSysctl) {
	t.Helper()
	cfg := config.Default()
	cfg.Gateway.Interface = "lan0"
	cfg.Gateway.UpstreamInterface = "wan0"
	cfg.Gateway.LANIP = "192.168.50.1"
	cfg.Runtime.Dir = t.TempDir()
	cfg.Mihomo.Config = filepath.Join(cfg.Runtime.Dir, "mihomo.yaml")
	paths := runtime.NewPaths(cfg)
	dhcpManager := &fakeDHCP{startPID: 11}
	mihomoManager := &fakeMihomo{startPID: 12}
	sysctlManager := &fakeSysctl{current: "0"}
	manager := Manager{cfg: cfg, paths: paths, deps: gatewayDeps{
		geteuid:     func() int { return 0 },
		loadState:   runtime.LoadState,
		saveState:   runtime.SaveState,
		removeState: runtime.RemoveState,
		ensure:      runtime.Ensure,
		newDHCP:     func(config.Config, runtime.Paths) dhcpService { return dhcpManager },
		newMihomo:   func(config.Config, runtime.Paths) mihomoService { return mihomoManager },
		newPF:       func(config.Config, runtime.Paths) pfService { return pfManager },
		newSysctl:   func() sysctlService { return sysctlManager },
		interfaces: func() ([]net.Interface, error) {
			return []net.Interface{{Name: "lan0"}, {Name: "wan0"}}, nil
		},
		interfaceByName: func(name string) (*net.Interface, error) {
			return &net.Interface{Name: name}, nil
		},
		interfaceAddrs: func(iface *net.Interface) ([]net.Addr, error) {
			if iface.Name == "lan0" {
				return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.50.1"), Mask: net.CIDRMask(24, 32)}}, nil
			}
			return nil, nil
		},
		bootSessionID: func() (string, error) { return "boot-a", nil },
		now:           func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}}
	return manager, paths, dhcpManager, mihomoManager, sysctlManager
}

func TestOS1BStartDisabledPFOwnsAndPersistsToken(t *testing.T) {
	pfManager := &fakePF{enabled: false}
	manager, paths, _, _, sysctlManager := newOS1BTestManager(t, pfManager)
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, exists, err := runtime.LoadState(paths.StateFile)
	if err != nil || !exists {
		t.Fatalf("state exists=%v err=%v", exists, err)
	}
	if !pfManager.acquireCalled || state.PFOwnershipState != runtime.PFOwnershipOwned || state.PFReferenceToken != "123" {
		t.Fatalf("PF ownership state=%#v acquire=%v", state, pfManager.acquireCalled)
	}
	if !state.PFAnchorLoaded || !sysctlManager.enableCalled {
		t.Fatalf("PF anchor/forwarding state not ready: %#v", state)
	}
}

func TestOS1BStartEnabledPFDoesNotAcquireOrRelease(t *testing.T) {
	pfManager := &fakePF{enabled: true, tokens: []string{"999"}}
	manager, paths, _, _, _ := newOS1BTestManager(t, pfManager)
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, exists, err := runtime.LoadState(paths.StateFile)
	if err != nil || !exists || pfManager.acquireCalled {
		t.Fatalf("state=%#v exists=%v acquire=%v err=%v", state, exists, pfManager.acquireCalled, err)
	}
	if state.PFOwnershipState != runtime.PFOwnershipNone || pfManager.tokens[0] != "999" {
		t.Fatalf("enabled PF ownership changed: %#v tokens=%#v", state, pfManager.tokens)
	}
}

func TestOS1BStopReleasesOnlyOwnedToken(t *testing.T) {
	pfManager := &fakePF{enabled: true, loaded: true, tokens: []string{"123", "999"}}
	manager, paths, dhcpManager, mihomoManager, _ := newOS1BTestManager(t, pfManager)
	state := runtime.State{
		BootSessionID:      "boot-a",
		PIDDNSMasq:         11,
		PIDMihomo:          12,
		PFAnchorLoaded:     true,
		PFAnchorName:       manager.cfg.PF.AnchorName,
		PFOwnershipState:   runtime.PFOwnershipOwned,
		PFReferenceToken:   "123",
		PFReferencesBefore: []string{"999"},
		IPForwardingBefore: "0",
		StartedAt:          time.Now(),
	}
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	if err := runtime.SaveState(paths.StateFile, state); err != nil {
		t.Fatal(err)
	}
	if err := manager.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !pfManager.releaseCalled || len(pfManager.tokens) != 1 || pfManager.tokens[0] != "999" {
		t.Fatalf("token cleanup release=%v tokens=%#v", pfManager.releaseCalled, pfManager.tokens)
	}
	if !pfManager.unloadCalled || !dhcpManager.stopCalled || !mihomoManager.stopCalled {
		t.Fatalf("cleanup order incomplete unload=%v dhcp=%v mihomo=%v", pfManager.unloadCalled, dhcpManager.stopCalled, mihomoManager.stopCalled)
	}
}

func TestOS1BReconcileAcquiringDiffOneAndZero(t *testing.T) {
	manager, paths, _, _, _ := newOS1BTestManager(t, &fakePF{})
	pfManager := &fakePF{enabled: true, tokens: []string{"before", "123"}}
	state := runtime.State{PFOwnershipState: runtime.PFOwnershipAcquiring, PFReferencesBefore: []string{"before"}}
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	if err := manager.reconcileAcquiring(&state, pfManager, manager.gatewayDeps()); err != nil {
		t.Fatal(err)
	}
	if state.PFOwnershipState != runtime.PFOwnershipOwned || state.PFReferenceToken != "123" {
		t.Fatalf("acquiring reconciliation = %#v", state)
	}
	state = runtime.State{PFOwnershipState: runtime.PFOwnershipAcquiring, PFReferencesBefore: []string{}}
	pfManager = &fakePF{enabled: false}
	if err := manager.reconcileAcquiring(&state, pfManager, manager.gatewayDeps()); err != nil {
		t.Fatal(err)
	}
	if state.PFOwnershipState != runtime.PFOwnershipNone {
		t.Fatalf("zero-diff reconciliation = %#v", state)
	}
}

func TestOS1BReconcileAcquiringMultipleDiffBlocks(t *testing.T) {
	manager, paths, _, _, _ := newOS1BTestManager(t, &fakePF{})
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	state := runtime.State{PFOwnershipState: runtime.PFOwnershipAcquiring, PFReferencesBefore: []string{"before"}}
	pfManager := &fakePF{enabled: true, tokens: []string{"before", "123", "456"}}
	if err := manager.reconcileAcquiring(&state, pfManager, manager.gatewayDeps()); err == nil {
		t.Fatal("multiple acquisition difference unexpectedly succeeded")
	}
}

func TestOS1BStaleBootCleanDoesNotTouchCurrentPFOrPID(t *testing.T) {
	manager, paths, _, _, _ := newOS1BTestManager(t, &fakePF{})
	pfManager := &fakePF{enabled: false}
	manager.deps.newPF = func(config.Config, runtime.Paths) pfService { return pfManager }
	state := runtime.State{BootSessionID: "boot-old", PIDDNSMasq: 999, PIDMihomo: 998, PFAnchorName: manager.cfg.PF.AnchorName, StartedAt: time.Now()}
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	if err := runtime.SaveState(paths.StateFile, state); err != nil {
		t.Fatal(err)
	}
	if err := manager.reconcileExistingState(context.Background(), "boot-new", state, manager.gatewayDeps()); err != nil {
		t.Fatal(err)
	}
	if pfManager.releaseCalled || pfManager.unloadCalled {
		t.Fatal("stale reconciliation performed PF writes")
	}
	if _, exists, err := runtime.LoadState(paths.StateFile); err != nil || exists {
		t.Fatalf("stale state remains: exists=%v err=%v", exists, err)
	}
}

func TestOS1BStaleBootBlocksOnTokenAnchorOrProxy(t *testing.T) {
	cases := []struct {
		name  string
		state runtime.State
		pf    *fakePF
	}{
		{name: "token", state: runtime.State{BootSessionID: "old", PFOwnershipState: runtime.PFOwnershipOwned, PFReferenceToken: "123", PFAnchorName: config.Default().PF.AnchorName}, pf: &fakePF{enabled: true, tokens: []string{"123"}}},
		{name: "anchor", state: runtime.State{BootSessionID: "old", PFAnchorName: config.Default().PF.AnchorName}, pf: &fakePF{enabled: false, loaded: true}},
		{name: "proxy", state: runtime.State{BootSessionID: "old", PFAnchorName: config.Default().PF.AnchorName, LocalSystemProxy: &runtime.SystemProxySnapshot{}}, pf: &fakePF{enabled: false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager, paths, _, _, _ := newOS1BTestManager(t, tc.pf)
			if err := runtime.Ensure(paths); err != nil {
				t.Fatal(err)
			}
			if err := runtime.SaveState(paths.StateFile, tc.state); err != nil {
				t.Fatal(err)
			}
			if err := manager.reconcileExistingState(context.Background(), "new", tc.state, manager.gatewayDeps()); err == nil {
				t.Fatal("unsafe stale state unexpectedly cleared")
			}
		})
	}
}

func TestOS1BLegacyStateRequiresDisabledPFAndEmptyAnchor(t *testing.T) {
	manager, paths, _, _, _ := newOS1BTestManager(t, &fakePF{})
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	cleanPF := &fakePF{enabled: false}
	clean := runtime.State{PFAnchorName: manager.cfg.PF.AnchorName}
	if err := runtime.SaveState(paths.StateFile, clean); err != nil {
		t.Fatal(err)
	}
	if err := manager.reconcileLegacyState(clean, cleanPF, manager.gatewayDeps()); err != nil {
		t.Fatal(err)
	}
	blocked := runtime.State{PFAnchorName: manager.cfg.PF.AnchorName}
	if err := runtime.SaveState(paths.StateFile, blocked); err != nil {
		t.Fatal(err)
	}
	if err := manager.reconcileLegacyState(blocked, &fakePF{enabled: true}, manager.gatewayDeps()); err == nil {
		t.Fatal("legacy enabled PF unexpectedly cleared")
	}
}

func TestOS1BReleaseFailureRetainsOwnedState(t *testing.T) {
	pfManager := &fakePF{enabled: true, loaded: false, tokens: []string{"123"}, unloadErr: errors.New("release failed")}
	manager, paths, _, _, _ := newOS1BTestManager(t, pfManager)
	state := runtime.State{BootSessionID: "boot-a", PFOwnershipState: runtime.PFOwnershipOwned, PFReferenceToken: "123", PFAnchorName: manager.cfg.PF.AnchorName, StartedAt: time.Now()}
	if err := runtime.Ensure(paths); err != nil {
		t.Fatal(err)
	}
	if err := runtime.SaveState(paths.StateFile, state); err != nil {
		t.Fatal(err)
	}
	if err := manager.cleanupPF(&state, pfManager, manager.gatewayDeps()); err == nil {
		t.Fatal("release failure unexpectedly succeeded")
	}
	if state.PFOwnershipState != runtime.PFOwnershipReleasing {
		t.Fatalf("ownership state after failure=%q", state.PFOwnershipState)
	}
}
