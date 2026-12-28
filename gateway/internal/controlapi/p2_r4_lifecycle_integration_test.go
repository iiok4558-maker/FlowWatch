package controlapi

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/sysctl"
)

// TestR4PFTokenThirdPartyExclusiveAcquiringProtection verifies Section 4.4:
// if FlowWatch is in PFOwnershipAcquiring without verifiable pfctl -E proof
// and a third-party service concurrently acquires the sole new token, recovery
// MUST retain records, issue ZERO pfctl -X, return RECOVERY_REQUIRED, and block socket.
func TestR4PFTokenThirdPartyExclusiveAcquiringProtection(t *testing.T) {
	t.Run("third_party_sole_token_without_proof_is_never_released", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		// Baseline pfd + third-party InternetSharing token created concurrently while FlowWatch had NO proof.
		pfRunner.tokens = []string{"111222333444555666", "777888999"}
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-s References" {
				return &pf.CommandResult{
					Stdout: "TOKENS:\n" +
						"PID      Process Name                 TOKEN                    TIMESTAMP\n" +
						"5657     pfd                          111222333444555666     1 days 00:00:00\n" +
						"8888     InternetSharing              777888999                0 days 00:00:03\n",
				}
			}
			return nil
		}

		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID:      "boot-r4-3p",
			PFAnchorName:       pf.PathBAnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			PFTokenProof:       nil, // Crash happened BEFORE FlowWatch got pfctl -E output proof!
			RecoveryStage:      runtime.RecoveryStageAcquiring,
			StartedAt:          time.Now().UTC(),
		}, 0); err != nil {
			t.Fatal(err)
		}

		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-r4-3p", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED, got %v", err)
		}
		if len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("MUST NOT execute pfctl -X on unverified third-party token, got %v", pfRunner.releasedTokens)
		}
		st, meta, lErr := runtime.LoadAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile)
		if lErr != nil || !meta.Exists || st.RecoveryStage != runtime.RecoveryStageRecoveryRequired {
			t.Fatalf("expected recovery records retained in recovery_required, st=%#v meta=%#v err=%v", st, meta, lErr)
		}
	})

	t.Run("proof_token_mismatched_foreign_process_blocks_release", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-s References" {
				return &pf.CommandResult{
					Stdout: "TOKENS:\n" +
						"PID      Process Name                 TOKEN                    TIMESTAMP\n" +
						"5657     pfd                          111222333444555666     1 days 00:00:00\n" +
						"8888     InternetSharing              999000111222             0 days 00:00:03\n",
				}
			}
			return nil
		}
		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID:      "boot-r4-3p2",
			PFAnchorName:       pf.PathBAnchorName,
			PFOwnershipState:   runtime.PFOwnershipAcquiring,
			PFReferencesBefore: []string{"111222333444555666"},
			PFTokenProof: &runtime.PFTokenProof{
				Token:       "999000111222",
				ProcessName: "pfctl",
				PID:         "9001",
				Source:      "pfctl_E_output",
			},
			RecoveryStage: runtime.RecoveryStageAcquiring,
			StartedAt:     time.Now().UTC(),
		}, 0); err != nil {
			t.Fatal(err)
		}
		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-r4-3p2", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") || len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("expected RECOVERY_REQUIRED with zero -X on process/PID mismatch, err=%v rel=%v", err, pfRunner.releasedTokens)
		}
	})
}

// TestR4SysctlRepeatCallIdempotencyConflictAndIncompleteRecoveryBlock verifies Section 4.5.
func TestR4SysctlRepeatCallIdempotencyConflictAndIncompleteRecoveryBlock(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	pfRunner := newScriptedPFRunner()
	sysctlRunner := &scriptedSysctlRunner{
		values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "1",
			sysctl.KeyIPv6Forwarding: "0",
			sysctl.KeyIPv6Redirect:   "1",
		},
	}
	owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
		PFRunner: pfRunner, SysctlRunner: sysctlRunner,
		PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
		BootSessionID: func() (string, error) { return "boot-r4-sys", nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	drTrue := true
	drFalse := false

	// 1. First enable (disable_redirect=true).
	r1 := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &drTrue,
	})
	if !r1.OK {
		t.Fatalf("first SysctlSnapshotEnable failed: %#v", r1)
	}
	writesAfterFirst := len(sysctlRunner.writes)

	// 2. Idempotent repeat (disable_redirect=true): MUST reuse active transaction,
	// issue ZERO additional writes, and preserve original Before="1"/"0".
	r2 := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &drTrue,
	})
	if !r2.OK || !strings.Contains(r2.PrimitiveResult.Detail, "reused_active") {
		t.Fatalf("expected idempotent reuse on repeat SysctlSnapshotEnable, got %#v", r2)
	}
	if len(sysctlRunner.writes) != writesAfterFirst {
		t.Fatalf("repeat idempotent call performed unexpected sysctl writes: %v", sysctlRunner.writes)
	}
	snap, exists, sErr := runtime.LoadSysctlSnapshot(fix.paths.SysctlSnapshotFile)
	if sErr != nil || !exists || snap.IPv4Redirect.Before != "1" || !snap.IPv4Redirect.Modified || snap.IPv6Forwarding.Before != "0" {
		t.Fatalf("original Before/Modified overwritten on repeat call: snap=%#v exists=%t err=%v", snap, exists, sErr)
	}

	// 3. Conflicting repeat (disable_redirect=false while disable_redirect=true active): MUST fail!
	r3 := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &drFalse,
	})
	if r3.OK || !strings.Contains(r3.Message, "SYSCTL_CONFLICT") {
		t.Fatalf("expected SYSCTL_CONFLICT on mismatched disable_redirect, got %#v", r3)
	}
	// Original snapshot MUST remain intact after conflict rejection.
	snapAfterConflict, _, _ := runtime.LoadSysctlSnapshot(fix.paths.SysctlSnapshotFile)
	if snapAfterConflict.IPv4Redirect.Before != "1" || !snapAfterConflict.IPv4Redirect.Modified {
		t.Fatalf("conflicting call mutated original Before snapshot: %#v", snapAfterConflict)
	}

	// 4. Clean restore returns values to exact Before ("1", "0", "1").
	rRest := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlRestore,
	})
	if !rRest.OK {
		t.Fatalf("SysctlRestore failed: %#v", rRest)
	}
	if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" || sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "0" {
		t.Fatalf("sysctl not restored to exact original Before: %#v", sysctlRunner.values)
	}

	// 5. Incomplete previous recovery stage (RecoveryStageRecovering) blocks new sysctl enable.
	if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
		BootSessionID: "boot-r4-sys",
		RecoveryStage: runtime.RecoveryStageRecovering,
		StartedAt:     time.Now().UTC(),
	}, 0); err != nil {
		t.Fatal(err)
	}
	rIncomp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &drTrue,
	})
	if rIncomp.OK || !strings.Contains(rIncomp.Message, "RECOVERY_REQUIRED") {
		t.Fatalf("expected incomplete prior recovery to block new sysctl enable, got %#v", rIncomp)
	}
}

// TestR4FullProductionLifecycleAndRecoveryLockEndToEnd verifies Section 5 over
// the real production helper binary flow (StartP2OwnerHelper + Unix Socket IPC):
// Option C one-time root mount, 3 daily device enable/disable switches with ZERO
// extra root reloads, clean stop, abnormal crash recovery, and RECOVERY_REQUIRED lock.
func TestR4FullProductionLifecycleAndRecoveryLockEndToEnd(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	pfRunner := newScriptedPFRunner()
	sysctlRunner := &scriptedSysctlRunner{
		values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "1",
			sysctl.KeyIPv6Forwarding: "1",
			sysctl.KeyIPv6Redirect:   "1",
		},
	}
	mockHandle := &mockBPFTX{}
	l2Ctrl := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
		Backend:       &mockBPFBackend{handle: mockHandle},
		LeaseDuration: 15 * time.Second,
		EnableIPv4ARP: true,
	})

	sock := shortUnixSocketPath(t, "r4e2e")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- StartP2OwnerHelper(ctx, P2HelperLaunchOptions{
			SocketPath:  sock,
			ConfigPath:  fix.configPath,
			RequireRoot: false,
			OwnerOpts: P2OwnerOptions{
				L2Controller:    l2Ctrl,
				PFRunner:        pfRunner,
				SysctlRunner:    sysctlRunner,
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-r4-e2e", nil },
			},
		})
	}()
	for range 60 {
		if _, err := os.Lstat(sock); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	client := OwnerHelperClient{SocketPath: sock}

	mustExec := func(req HelperPrimitiveRequest) OwnerBoundaryResponse {
		t.Helper()
		resp := client.ExecutePrimitive(context.Background(), req)
		if !resp.OK {
			t.Fatalf("primitive %s failed: %#v", req.Primitive, resp)
		}
		return resp
	}

	// 1. Capture PF baseline & acquire PF token & enable sysctl.
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2PreflightCapture})
	acq := mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipAcquire})
	token := acq.PrimitiveResult.Token
	drTrue := true
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlSnapshotEnable, DisableRedirect: &drTrue})

	// 2. Option C One-Time Root Mount (B2-Once): mounts com.flowwatch.owner once cleanly.
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2RootLoad})

	countRootReloads := func() int {
		pfRunner.mu.Lock()
		defer pfRunner.mu.Unlock()
		n := 0
		for _, c := range pfRunner.commands {
			if strings.HasPrefix(c, "pfctl -f ") {
				n++
			}
		}
		return n
	}
	if got := countRootReloads(); got != 1 {
		t.Fatalf("expected exactly 1 root pfctl -f mount, got %d", got)
	}

	// 3. Run 3 full daily enable/disable cycles over real Unix socket -> ZERO extra root reloads!
	dnsOn := true
	for cycle := range 3 {
		_ = cycle
		// Prepare BPF handle & enable single device MacBook via child anchor + table sync + L2 sync.
		mustExec(HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveL2TakeoverPrepare,
			Interface:       "en0",
			GatewayIP:       "172.27.41.108",
			GatewayMAC:      "02:42:10:20:30:14",
			RouterIP:        "172.27.41.1",
			RouterMAC:       "02:42:10:20:30:01",
		})
		mustExec(HelperPrimitiveRequest{
			ContractVersion:         OwnerBoundaryContractVersion,
			Primitive:               HelperPrimitivePathBAnchorLoad,
			AnchorName:              pf.PathBAnchorName,
			Interface:               "en0",
			TUNDevice:               "utun123",
			LanCIDR:                 "172.27.41.0/24",
			ClientIPv4:              "172.27.41.117",
			AllowedDestV4:           []string{"1.1.1.1/32"},
			TailscaleOuterEndpoints: []string{"172.27.41.117:41641"},
			M6ControlIPv4s:          []string{"172.27.41.108/32"},
			DNSEnabled:              &dnsOn,
		})
		mustExec(HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFTableSyncSelected,
			AnchorName:      pf.PathBAnchorName,
			TableName:       "fw_selected_v4",
			SelectedIPv4:    []string{"172.27.41.117"},
		})
		mustExec(HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveL2TakeoverSync,
			Interface:       "en0",
			GatewayIP:       "172.27.41.108",
			GatewayMAC:      "02:42:10:20:30:14",
			ClientIPv4:      "172.27.41.117",
			ClientMAC:       "02:42:10:20:30:13",
		})
		// Disable single device -> flush table + release L2 + flush child anchor; NEVER reload root!
		mustExec(HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFTableSyncSelected,
			AnchorName:      pf.PathBAnchorName,
			TableName:       "fw_selected_v4",
			SelectedIPv4:    nil,
		})
		mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverReleaseAll})
		mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFAnchorUnload, AnchorName: pf.PathBAnchorName})
	}
	if got := countRootReloads(); got != 1 {
		t.Fatalf("daily enable/disable toggles MUST NEVER reload root ruleset (got %d pfctl -f calls, want 1)", got)
	}

	// 4. Clean stop / full teardown verifies every resource & artifact removed cleanly.
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2RootRollback})
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipRelease, PFToken: token})
	mustExec(HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlRestore})

	if err := VerifyPostRecoveryCleanState(fix.paths, pfRunner, fix.cfg); err != nil {
		t.Fatalf("expected clean state after full stop, got %v", err)
	}
	if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" || sysctlRunner.values[sysctl.KeyIPv6Redirect] != "1" {
		t.Fatalf("expected sysctl redirects restored, got %#v", sysctlRunner.values)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// 5. Verify RECOVERY_REQUIRED blocks widening operations on ProductionOwner.
	fixLock := prepareProductionLayoutFixture(t)
	if _, err := runtime.SaveAuthoritativeState(fixLock.paths.StateFile, fixLock.paths.RecoveryFile, runtime.State{
		BootSessionID:    "boot-lock",
		PFOwnershipState: runtime.PFOwnershipOwned,
		PFReferenceToken: "999000111222",
		PFAnchorName:     pf.PathBAnchorName,
		PFAnchorLoaded:   true,
		RecoveryStage:    runtime.RecoveryStageRecoveryRequired,
		StartedAt:        time.Now().UTC(),
	}, 0); err != nil {
		t.Fatal(err)
	}
	lockedOwner, err := NewLiveProductionOwnerWithOpts(fixLock.prodRoot, fixLock.cfg, fixLock.paths, P2OwnerOptions{
		PFRunner: pfRunner, SysctlRunner: sysctlRunner,
		PFConfPath: fixLock.pfConf, AppleAnchorPath: fixLock.appleAnchor,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, blockedReq := range []HelperPrimitiveRequest{
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlSnapshotEnable},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipAcquire},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2RootLoad},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFTableSyncSelected, AnchorName: pf.PathBAnchorName, TableName: "fw_selected_v4", SelectedIPv4: []string{"172.27.41.117"}},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverPrepare, Interface: "en0", GatewayIP: "172.27.41.108", GatewayMAC: "02:42:10:20:30:14", RouterIP: "172.27.41.1", RouterMAC: "02:42:10:20:30:01"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipRelease, PFToken: "999000111222"},
	} {
		resp := lockedOwner.ExecutePrimitive(context.Background(), blockedReq)
		if resp.OK {
			t.Fatalf("RECOVERY_REQUIRED MUST block primitive %s, got OK: %#v", blockedReq.Primitive, resp)
		}
	}
}

func TestP2C0AutoRecoverWatchdogCleansActiveTakeoverOnTimeout(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	pfRunner := newScriptedPFRunner()
	sysctlRunner := &scriptedSysctlRunner{
		values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "1",
			sysctl.KeyIPv6Forwarding: "1",
			sysctl.KeyIPv6Redirect:   "1",
		},
	}
	mockHandle := &mockBPFTX{}
	l2Ctrl := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
		Backend:       &mockBPFBackend{handle: mockHandle},
		LeaseDuration: 30 * time.Second,
		EnableIPv4ARP: true,
	})

	sock := shortUnixSocketPath(t, "p2c0wd")
	errCh := make(chan error, 1)
	go func() {
		errCh <- StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
			SocketPath:       sock,
			ConfigPath:       fix.configPath,
			ProductionRoot:   fix.prodRoot,
			RequireRoot:      false,
			AutoRecoverAfter: 450 * time.Millisecond,
			OwnerOpts: P2OwnerOptions{
				L2Controller:    l2Ctrl,
				PFRunner:        pfRunner,
				SysctlRunner:    sysctlRunner,
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-p2c0-wd", nil },
			},
		})
	}()
	for range 60 {
		if _, err := os.Lstat(sock); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	client := OwnerHelperClient{SocketPath: sock}
	drTrue := true
	dnsOn := true
	for _, req := range []HelperPrimitiveRequest{
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2PreflightCapture},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFOwnershipAcquire},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveSysctlSnapshotEnable, DisableRedirect: &drTrue},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveB2RootLoad},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverPrepare, Interface: "en0", GatewayIP: "172.27.41.108", GatewayMAC: "02:42:10:20:30:14", RouterIP: "172.27.41.1", RouterMAC: "02:42:10:20:30:01"},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePathBAnchorLoad, AnchorName: pf.PathBAnchorName, Interface: "en0", TUNDevice: "utun123", LanCIDR: "172.27.41.0/24", ClientIPv4: "172.27.41.117", AllowedDestV4: []string{"1.1.1.1/32"}, M6ControlIPv4s: []string{"172.27.41.108/32"}, DNSEnabled: &dnsOn},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFTableSyncSelected, AnchorName: pf.PathBAnchorName, TableName: "fw_selected_v4", SelectedIPv4: []string{"172.27.41.117"}},
		{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitiveL2TakeoverSync, Interface: "en0", GatewayIP: "172.27.41.108", GatewayMAC: "02:42:10:20:30:14", ClientIPv4: "172.27.41.117", ClientMAC: "02:42:10:20:30:13"},
	} {
		resp := client.ExecutePrimitive(context.Background(), req)
		if !resp.OK {
			t.Fatalf("primitive %s failed: %#v", req.Primitive, resp)
		}
	}

	// Simulate abnormal runner hang/kill: issue zero teardown RPCs and wait for AutoRecoverAfter.
	if err := <-errCh; err != nil {
		t.Fatalf("StartP2OwnerHelper watchdog exit error = %v", err)
	}
	if err := VerifyPostRecoveryCleanState(fix.paths, pfRunner, fix.cfg); err != nil {
		t.Fatalf("expected clean state after AutoRecoverAfter timeout, got %v", err)
	}
	if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" || sysctlRunner.values[sysctl.KeyIPv6Redirect] != "1" {
		t.Fatalf("expected sysctls restored after AutoRecoverAfter, got %#v", sysctlRunner.values)
	}
	if l2Ctrl.LastStats().ARPRestoreSent == 0 {
		t.Fatalf("expected restorative ARP frames transmitted on AutoRecoverAfter")
	}
}

func TestP2C0RecoverOnlyRestoresOutOfProcessL2PeersAndRefusesPartialRollback(t *testing.T) {
	fix := prepareProductionLayoutFixture(t)
	pfRunner := newScriptedPFRunner()
	pfRunner.tokens = append(pfRunner.tokens, "888777666555")
	pfRunner.anchorLoaded = true
	pfRunner.rootFlowWatchHook = true

	sysctlRunner := &scriptedSysctlRunner{
		values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "0",
			sysctl.KeyIPv6Forwarding: "1",
			sysctl.KeyIPv6Redirect:   "0",
		},
	}

	drTrue := true
	snap := runtime.SysctlSnapshot{
		Owner:           sysctl.SysctlRestoreOwnerFlowWatch,
		DisableRedirect: &drTrue,
		IPv4Forwarding:  runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1", Target: "1", Applied: "1", Modified: false},
		IPv4Redirect:    &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Target: "0", Applied: "0", Modified: true, RestoreOwner: sysctl.SysctlRestoreOwnerFlowWatch},
		IPv6Forwarding:  &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv6Forwarding, Before: "1", Target: "1", Applied: "1", Modified: false},
		IPv6Redirect:    &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv6Redirect, Before: "1", Target: "0", Applied: "0", Modified: true, RestoreOwner: sysctl.SysctlRestoreOwnerFlowWatch},
	}
	if err := runtime.SaveSysctlSnapshot(fix.paths.SysctlSnapshotFile, snap); err != nil {
		t.Fatal(err)
	}
	activeState := runtime.State{
		BootSessionID:         "boot-p2c0-recover",
		SysctlBefore:          &snap,
		SysctlSnapshotWritten: true,
		PFReferencesBefore:    []string{"111222333444555666"},
		PFOwnershipState:   runtime.PFOwnershipOwned,
		PFReferenceToken:   "888777666555",
		PFAnchorName:       pf.PathBAnchorName,
		PFAnchorLoaded:     true,
		B2RootHooksLoaded:  true,
		L2TakeoverActive:   true,
		L2RecoveryPeers: []runtime.L2RecoveryPeer{{
			Interface:  "en0",
			GatewayIP:  "172.27.41.108",
			GatewayMAC: "02:42:10:20:30:14",
			RouterIP:   "172.27.41.1",
			RouterMAC:  "02:42:10:20:30:01",
			ClientIPv4: "172.27.41.117",
			ClientMAC:  "02:42:10:20:30:13",
		}},
		RecoveryStage: runtime.RecoveryStageActive,
		StartedAt:     time.Now().UTC(),
	}
	if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, activeState, 1); err != nil {
		t.Fatal(err)
	}

	// Case A: injected L2 restore transmission error MUST fail RecoverOnly and NEVER release PF token.
	errFail := StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
		ConfigPath:     fix.configPath,
		ProductionRoot: fix.prodRoot,
		RecoverOnly:    true,
		OwnerOpts: P2OwnerOptions{
			L2Controller:    l2takeover.NewLiveController(l2takeover.LiveControllerOptions{Backend: &mockBPFBackend{handle: &mockBPFTX{}}, EnableIPv4ARP: true}),
			L2SendRestore:   func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error { return errors.New("injected bpf restore failure") },
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-p2c0-recover", nil },
		},
	})
	if errFail == nil || !strings.Contains(errFail.Error(), "injected bpf restore failure") {
		t.Fatalf("expected RecoverOnly to propagate L2 restore error, got %v", errFail)
	}
	if len(pfRunner.releasedTokens) != 0 {
		t.Fatalf("PF token MUST NOT be released when L2 restore failed, got %v", pfRunner.releasedTokens)
	}

	// Case B: healthy out-of-process RecoverOnly transmits restore frames, unloads PF, releases token, restores sysctl.
	var restored []l2takeover.TargetHost
	var restoredRouterMAC string
	errOK := StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
		ConfigPath:     fix.configPath,
		ProductionRoot: fix.prodRoot,
		RecoverOnly:    true,
		OwnerOpts: P2OwnerOptions{
			L2Controller: l2takeover.NewLiveController(l2takeover.LiveControllerOptions{Backend: &mockBPFBackend{handle: &mockBPFTX{}}, EnableIPv4ARP: true}),
			L2SendRestore: func(spec l2takeover.PrepareSpec, hosts []l2takeover.TargetHost) error {
				restoredRouterMAC = spec.RouterMAC
				restored = append(restored, hosts...)
				return nil
			},
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-p2c0-recover", nil },
		},
	})
	if errOK != nil {
		t.Fatalf("expected clean RecoverOnly pass, got %v", errOK)
	}
	if len(restored) != 1 || restored[0].IPv4.String() != "172.27.41.117" || restoredRouterMAC != "02:42:10:20:30:01" {
		t.Fatalf("unexpected out-of-process restore target: routerMAC=%q hosts=%#v", restoredRouterMAC, restored)
	}
	if err := VerifyPostRecoveryCleanState(fix.paths, pfRunner, fix.cfg); err != nil {
		t.Fatalf("expected clean post-recovery state, got %v", err)
	}
	if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" || sysctlRunner.values[sysctl.KeyIPv6Redirect] != "1" {
		t.Fatalf("expected sysctls restored to 1, got %#v", sysctlRunner.values)
	}
	if len(pfRunner.releasedTokens) != 1 || pfRunner.releasedTokens[0] != "888777666555" {
		t.Fatalf("expected ONLY FlowWatch PF token released, got %v", pfRunner.releasedTokens)
	}
}
