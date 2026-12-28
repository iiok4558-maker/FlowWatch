package controlapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/sysctl"
)

// scriptedSysctlRunner allows deterministic read/write fault injection and
// observation of persisted files before the first sysctl write executes.
type scriptedSysctlRunner struct {
	mu           sync.Mutex
	values       map[string]string
	writes       []string
	failReadKey  string
	failReadOn   int
	readCalls    int
	failWriteKey string
	onFirstWrite func()
}

func (r *scriptedSysctlRunner) Check() error { return nil }

func (r *scriptedSysctlRunner) Read(key string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readCalls++
	if r.failReadKey != "" && r.failReadKey == key && (r.failReadOn == 0 || r.readCalls >= r.failReadOn) {
		return "", fmt.Errorf("injected sysctl read failure on %s", key)
	}
	v, ok := r.values[key]
	if !ok {
		return "", fmt.Errorf("missing sysctl key %s", key)
	}
	return v, nil
}

func (r *scriptedSysctlRunner) Write(key, value string) error {
	r.mu.Lock()
	cb := r.onFirstWrite
	first := len(r.writes) == 0
	r.writes = append(r.writes, key+"="+value)
	fail := r.failWriteKey != "" && r.failWriteKey == key
	if !fail {
		r.values[key] = value
	}
	r.mu.Unlock()
	if first && cb != nil {
		cb()
	}
	if fail {
		return fmt.Errorf("injected sysctl write failure on %s", key)
	}
	return nil
}

// scriptedPFRunner extends fakePFRunner with targeted query/command failure injection.
type scriptedPFRunner struct {
	*fakePFRunner
	failQuery       func(joined string, args []string, count int) *pf.CommandResult
	stayChildLoaded bool
	keepRootHook    bool
	dropAppleOnLoad bool
	dropThirdParty  bool
	callCounts      map[string]int
}

func newScriptedPFRunner() *scriptedPFRunner {
	return &scriptedPFRunner{
		fakePFRunner: newDefaultFakePFRunner(),
		callCounts:   map[string]int{},
	}
}

func (r *scriptedPFRunner) Run(name string, args ...string) pf.CommandResult {
	joined := strings.Join(args, " ")
	r.mu.Lock()
	r.callCounts[joined]++
	cnt := r.callCounts[joined]
	hook := r.failQuery
	r.mu.Unlock()

	if hook != nil {
		if res := hook(joined, args, cnt); res != nil {
			r.mu.Lock()
			r.commands = append(r.commands, name+" "+joined)
			r.mu.Unlock()
			return *res
		}
	}

	res := r.fakePFRunner.Run(name, args...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stayChildLoaded && len(args) == 4 && args[0] == "-a" && args[1] == pf.PathBAnchorName && args[2] == "-F" {
		r.anchorLoaded = true
	}
	if len(args) == 2 && args[0] == "-f" && res.ExitCode == 0 {
		if r.keepRootHook {
			r.rootFlowWatchHook = true
		}
		if r.dropAppleOnLoad {
			r.filterRulesBase = []string{`anchor "com.vendor.later-service" all`}
			r.natRulesBase = nil
		}
		if r.dropThirdParty {
			r.rootExtraService = false
		}
	}
	return res
}

func runStartExpectCleanSocket(t *testing.T, fix preparedProductionLayout, opts P2OwnerOptions) {
	t.Helper()
	sock := shortUnixSocketPath(t, "r3ok")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- StartP2OwnerHelper(ctx, P2HelperLaunchOptions{
			SocketPath:  sock,
			ConfigPath:  fix.configPath,
			RequireRoot: false,
			OwnerOpts:   opts,
		})
	}()
	opened := false
	for range 60 {
		if _, err := os.Lstat(sock); err == nil {
			opened = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !opened {
		cancel()
		t.Fatalf("expected helper Unix socket to open after clean recovery, start err=%v", <-errCh)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("StartP2OwnerHelper returned error: %v", err)
	}
}

func runStartExpectBlockedSocket(t *testing.T, fix preparedProductionLayout, opts P2OwnerOptions) error {
	t.Helper()
	sock := shortUnixSocketPath(t, "r3blk")
	err := StartP2OwnerHelper(context.Background(), P2HelperLaunchOptions{
		SocketPath:  sock,
		ConfigPath:  fix.configPath,
		RequireRoot: false,
		OwnerOpts:   opts,
	})
	if err == nil {
		t.Fatalf("expected StartP2OwnerHelper to fail and block socket")
	}
	if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
		t.Fatalf("Unix helper socket MUST NOT open when recovery fails")
	}
	return err
}

func TestR3SysctlIntentDurabilityAndCrashWindows(t *testing.T) {
	baseValues := func() map[string]string {
		return map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "1",
			sysctl.KeyIPv6Forwarding: "0",
			sysctl.KeyIPv6Redirect:   "1",
		}
	}

	t.Run("intent_persisted_before_first_write_and_crash_before_first_write", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		var observedBeforeFirstWrite bool
		sysctlRunner := &scriptedSysctlRunner{
			values: baseValues(),
			onFirstWrite: func() {
				snap, ok, err := runtime.LoadSysctlSnapshot(fix.paths.SysctlSnapshotFile)
				if err == nil && ok && snap != nil && snap.Owner == "flowwatch" &&
					snap.IPv4Redirect != nil && snap.IPv4Redirect.Modified && snap.IPv4Redirect.IntentPending &&
					snap.IPv4Redirect.Before == "1" && snap.IPv4Redirect.Target == "0" &&
					snap.IPv4Redirect.RestoreOwner == "flowwatch" {
					observedBeforeFirstWrite = true
				}
			},
		}

		// Sub-test 1a: verify pre-write intent durability hook on normal run first.
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:             pfRunner,
			SysctlRunner:         sysctlRunner,
			PFConfPath:           fix.pfConf,
			AppleAnchorPath:      fix.appleAnchor,
			BootSessionID:        func() (string, error) { return "boot-r3-1", nil },
			SysctlCheckpointHook: nil,
		})
		if err != nil {
			t.Fatal(err)
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		})
		if !resp.OK {
			t.Fatalf("SysctlSnapshotEnable failed: %#v", resp)
		}
		if !observedBeforeFirstWrite {
			t.Fatalf("sysctl-snapshot.json did not persist Modified/IntentPending/Before/Target/RestoreOwner BEFORE first sysctl write")
		}
		// Clean up.
		if rResp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlRestore,
		}); !rResp.OK {
			t.Fatalf("SysctlRestore failed: %#v", rResp)
		}
		if err := owner.StartupRecover(context.Background()); err != nil {
			t.Fatal(err)
		}

		// Sub-test 1b: Crash BEFORE first write executes.
		sysctlRunner2 := &scriptedSysctlRunner{values: baseValues()}
		ownerCrash, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner2,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-1", nil },
			SysctlCheckpointHook: func(stage string, _ runtime.SysctlSnapshot) error {
				if stage == "before_first_write" {
					return errors.New("simulated crash before first sysctl write")
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		crashResp := ownerCrash.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		})
		if crashResp.OK || len(sysctlRunner2.writes) != 0 {
			t.Fatalf("expected simulated pre-write crash with 0 writes, resp=%#v writes=%v", crashResp, sysctlRunner2.writes)
		}
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner2,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-1", nil },
		})
		if len(sysctlRunner2.writes) != 0 {
			t.Fatalf("expected 0 writes when live kernel already matches Before, got %v", sysctlRunner2.writes)
		}
	})

	t.Run("crash_after_first_write_and_between_ipv4_and_ipv6", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: baseValues()}

		// Crash right after first modified key write (IPv4Redirect) -> IPv4 changed, IPv6 untouched.
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-v4v6", nil },
			SysctlCheckpointHook: func(stage string, _ runtime.SysctlSnapshot) error {
				if stage == "after_key" {
					return errors.New("simulated crash after IPv4 write before IPv6 write")
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		})
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "0" || sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "0" {
			t.Fatalf("unexpected intermediate kernel sysctl state: %#v", sysctlRunner.values)
		}
		sysctlRunner.writes = nil
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-v4v6", nil },
		})
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" || sysctlRunner.values[sysctl.KeyIPv6Forwarding] != "0" {
			t.Fatalf("unexpected restored sysctl state: %#v", sysctlRunner.values)
		}
		if len(sysctlRunner.writes) != 1 || sysctlRunner.writes[0] != sysctl.KeyIPv4Redirect+"=1" {
			t.Fatalf("expected ONLY modified IPv4Redirect restored, got %v", sysctlRunner.writes)
		}
	})

	for _, crashStage := range []string{"after_all_writes_before_snapshot_final", "after_snapshot_final_before_state"} {
		t.Run("crash_"+crashStage, func(t *testing.T) {
			fix := prepareProductionLayoutFixture(t)
			pfRunner := newScriptedPFRunner()
			sysctlRunner := &scriptedSysctlRunner{values: baseValues()}
			owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
				PFRunner:        pfRunner,
				SysctlRunner:    sysctlRunner,
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-r3-post", nil },
				SysctlCheckpointHook: func(stage string, _ runtime.SysctlSnapshot) error {
					if stage == crashStage {
						return errors.New("simulated post-write crash: " + stage)
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
				ContractVersion: OwnerBoundaryContractVersion,
				Primitive:       HelperPrimitiveSysctlSnapshotEnable,
			})
			runStartExpectCleanSocket(t, fix, P2OwnerOptions{
				PFRunner:        pfRunner,
				SysctlRunner:    sysctlRunner,
				PFConfPath:      fix.pfConf,
				AppleAnchorPath: fix.appleAnchor,
				BootSessionID:   func() (string, error) { return "boot-r3-post", nil },
			})
			for k, want := range baseValues() {
				if sysctlRunner.values[k] != want {
					t.Fatalf("key %s not restored cleanly: got=%q want=%q", k, sysctlRunner.values[k], want)
				}
			}
		})
	}

	t.Run("crash_during_recovery_reruns_idempotently", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: baseValues()}
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-rec", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}

		// Recovery attempt 1: restores sysctl cleanly then crashes BEFORE persisting Modified=false.
		recCrashErr := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-rec", nil },
			SysctlCheckpointHook: func(stage string, _ runtime.SysctlSnapshot) error {
				if stage == "during_restore_before_persist" {
					return errors.New("simulated crash mid-recovery")
				}
				return nil
			},
		})
		if !strings.Contains(recCrashErr.Error(), "simulated crash mid-recovery") {
			t.Fatalf("unexpected error: %v", recCrashErr)
		}

		// Recovery attempt 2: kernel already at Before -> marks Modified=false, removes snapshot/journal, opens socket.
		sysctlRunner.writes = nil
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-rec", nil },
		})
		if len(sysctlRunner.writes) != 0 {
			t.Fatalf("second recovery run should issue 0 writes when kernel already restored, got %v", sysctlRunner.writes)
		}
	})

	t.Run("external_drift_refuses_overwrite_sets_RECOVERY_REQUIRED_and_blocks_socket", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: baseValues()}
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-drift", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}

		// External service changes net.inet.ip.redirect from Applied ("0") to "2" (neither Before nor Applied).
		sysctlRunner.values[sysctl.KeyIPv4Redirect] = "2"
		sysctlRunner.writes = nil
		err = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-drift", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED on external sysctl drift, got %v", err)
		}
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "2" {
			t.Fatalf("recovery overwrote externally modified sysctl value to %q!", sysctlRunner.values[sysctl.KeyIPv4Redirect])
		}
		if _, err := os.Stat(fix.paths.SysctlSnapshotFile); err != nil {
			t.Fatalf("sysctl-snapshot.json must remain on disk when drift blocks recovery: %v", err)
		}
		st, _, loadErr := runtime.LoadAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile)
		if loadErr != nil || st.RecoveryStage != runtime.RecoveryStageRecoveryRequired {
			t.Fatalf("expected RecoveryStage=recovery_required preserved, st=%#v err=%v", st, loadErr)
		}
	})

	t.Run("sysctl_read_failure_preserves_recovery_state_and_blocks_socket", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: baseValues()}
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-readfail", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}
		sysctlRunner.failReadKey = sysctl.KeyIPv4Redirect
		_ = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-r3-readfail", nil },
		})
		for _, p := range []string{fix.paths.StateFile, fix.paths.RecoveryFile, fix.paths.SysctlSnapshotFile} {
			if _, statErr := os.Stat(p); statErr != nil {
				t.Fatalf("recovery artifact %s must NOT be deleted when sysctl read fails: %v", p, statErr)
			}
		}
	})
}

func TestR3JournalInconsistencyOrphanSnapshotsAndCleanupErrors(t *testing.T) {
	t.Run("state_missing_recovery_journal_only_recovers", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "0",
		}}
		st := runtime.State{
			JournalSeq:    2,
			BootSessionID: "boot-only-rec",
			RecoveryStage: runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				Owner:          "flowwatch",
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1", Target: "1", Applied: "1", Modified: false},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Target: "0", Applied: "0", Modified: true, RestoreOwner: "flowwatch"},
			},
			StartedAt: time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.RecoveryFile, st); err != nil {
			t.Fatal(err)
		}
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-only-rec", nil },
		})
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" {
			t.Fatalf("expected IPv4Redirect restored via recovery-only journal")
		}
	})

	t.Run("recovery_journal_missing_state_file_only_recovers", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "0",
		}}
		st := runtime.State{
			JournalSeq:    3,
			BootSessionID: "boot-only-state",
			RecoveryStage: runtime.RecoveryStageActive,
			SysctlBefore: &runtime.SysctlSnapshot{
				Owner:          "flowwatch",
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1", Target: "1", Applied: "1", Modified: false},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Target: "0", Applied: "0", Modified: true, RestoreOwner: "flowwatch"},
			},
			StartedAt: time.Now().UTC(),
		}
		if err := runtime.SaveState(fix.paths.StateFile, st); err != nil {
			t.Fatal(err)
		}
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-only-state", nil },
		})
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" {
			t.Fatalf("expected IPv4Redirect restored via state-only file")
		}
	})

	t.Run("orphan_sysctl_snapshot_owned_restores_and_cleans", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		sysctlRunner := &scriptedSysctlRunner{values: map[string]string{
			sysctl.KeyIPv4Forwarding: "1",
			sysctl.KeyIPv4Redirect:   "0",
		}}
		orphan := runtime.SysctlSnapshot{
			Owner:          "flowwatch",
			IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1", Target: "1", Applied: "1", Modified: false},
			IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Target: "0", Applied: "0", Modified: true, RestoreOwner: "flowwatch"},
		}
		if err := runtime.SaveSysctlSnapshot(fix.paths.SysctlSnapshotFile, orphan); err != nil {
			t.Fatal(err)
		}
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    sysctlRunner,
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-orphan-ok", nil },
		})
		if sysctlRunner.values[sysctl.KeyIPv4Redirect] != "1" {
			t.Fatalf("expected orphan owned snapshot restored IPv4Redirect to 1")
		}
		if _, err := os.Stat(fix.paths.SysctlSnapshotFile); !os.IsNotExist(err) {
			t.Fatalf("expected orphan snapshot removed after recovery, stat err=%v", err)
		}
	})

	t.Run("orphan_sysctl_snapshot_indeterminate_ownership_blocks_startup", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		unowned := runtime.SysctlSnapshot{
			IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1", Modified: true},
		}
		if err := runtime.SaveSysctlSnapshot(fix.paths.SysctlSnapshotFile, unowned); err != nil {
			t.Fatal(err)
		}
		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED on unowned orphan snapshot, got %v", err)
		}
	})

	t.Run("corrupted_and_unreadable_sysctl_snapshot_block_startup", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		if err := os.WriteFile(fix.paths.SysctlSnapshotFile, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED on corrupt snapshot, got %v", err)
		}

		if os.Geteuid() != 0 {
			fix2 := prepareProductionLayoutFixture(t)
			if err := os.WriteFile(fix2.paths.SysctlSnapshotFile, []byte("{}"), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(fix2.paths.SysctlSnapshotFile, 0o600) })
			err2 := runStartExpectBlockedSocket(t, fix2, P2OwnerOptions{
				PFRunner:        pfRunner,
				SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
				PFConfPath:      fix2.pfConf,
				AppleAnchorPath: fix2.appleAnchor,
			})
			if !strings.Contains(err2.Error(), "RECOVERY_REQUIRED") {
				t.Fatalf("expected RECOVERY_REQUIRED on unreadable snapshot, got %v", err2)
			}
		}
	})

	t.Run("contradictory_state_and_snapshot_and_missing_expected_snapshot_block_startup", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		st := runtime.State{
			JournalSeq:            1,
			BootSessionID:         "boot-contradict",
			SysctlSnapshotWritten: true,
			SysctlBefore: &runtime.SysctlSnapshot{
				Owner:          "flowwatch",
				IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1"},
				IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "1", Target: "0", Modified: true},
			},
			StartedAt: time.Now().UTC(),
		}
		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, st, 0); err != nil {
			t.Fatal(err)
		}
		// 1. Missing expected sysctl-snapshot.json when SysctlSnapshotWritten=true -> block!
		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-contradict", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED when expected snapshot missing, got %v", err)
		}

		// 2. Contradictory Before="0" in snapshot vs Before="1" in state -> block!
		if err := runtime.SaveSysctlSnapshot(fix.paths.SysctlSnapshotFile, runtime.SysctlSnapshot{
			Owner:          "flowwatch",
			IPv4Forwarding: runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Forwarding, Before: "1"},
			IPv4Redirect:   &runtime.SysctlKeySnapshot{Key: sysctl.KeyIPv4Redirect, Before: "0", Target: "0", Modified: true},
		}); err != nil {
			t.Fatal(err)
		}
		err2 := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-contradict", nil },
		})
		if !strings.Contains(err2.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED on state vs snapshot contradiction, got %v", err2)
		}
	})

	t.Run("cleanup_file_delete_failure_returns_error_and_blocks_socket", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root uid 0 bypasses read-only directory unlink check")
		}
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID: "boot-old",
			RecoveryStage: runtime.RecoveryStageActive,
			StartedAt:     time.Now().UTC(),
		}, 0); err != nil {
			t.Fatal(err)
		}
		// Lock runtimeDir read-only immediately after PF cross-boot queries succeed so
		// runtime.RemoveState(statePath) hits EACCES instead of being swallowed.
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-sn" {
				_ = os.Chmod(fix.runtimeDir, 0o555)
				return &pf.CommandResult{Stdout: "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n"}
			}
			return nil
		}
		t.Cleanup(func() { _ = os.Chmod(fix.runtimeDir, 0o755) })

		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner:        pfRunner,
			SysctlRunner:    &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath:      fix.pfConf,
			AppleAnchorPath: fix.appleAnchor,
			BootSessionID:   func() (string, error) { return "boot-new", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED when recovery file deletion fails, got %v", err)
		}
	})

	t.Run("startup_clean_gate_rejects_stale_recovery_artifact", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		if err := os.WriteFile(fix.paths.SysctlSnapshotFile, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPostRecoveryCleanState(fix.paths, pfRunner, fix.cfg); err == nil {
			t.Fatal("expected VerifyPostRecoveryCleanState to block stale snapshot")
		}
	})
}

func TestR3PFFailClosedRecoveryQueries(t *testing.T) {
	setupCrashFile := func(t *testing.T, fix preparedProductionLayout, bootID string, b2Hooks bool) {
		t.Helper()
		_, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID:     bootID,
			PFAnchorName:      pf.PathBAnchorName,
			PFAnchorLoaded:    false,
			B2RootHooksLoaded: b2Hooks,
			PFOwnershipState:  runtime.PFOwnershipOwned,
			PFReferenceToken:  "999000111222",
			RecoveryStage:     runtime.RecoveryStageActive,
			StartedAt:         time.Now().UTC(),
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
	}

	assertFilesRetained := func(t *testing.T, fix preparedProductionLayout) {
		t.Helper()
		if _, err := os.Stat(fix.paths.StateFile); err != nil {
			t.Fatalf("state.json must be retained on PF query failure: %v", err)
		}
		if _, err := os.Stat(fix.paths.RecoveryFile); err != nil {
			t.Fatalf("runtime-recovery.json must be retained on PF query failure: %v", err)
		}
	}

	t.Run("cross_boot_references_failure_stops_and_preserves_files", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		setupCrashFile(t, fix, "boot-old", false)
		pfRunner := newScriptedPFRunner()
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-s References" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "pfctl References failed"}
			}
			return nil
		}
		_ = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-new", nil },
		})
		assertFilesRetained(t, fix)
	})

	t.Run("cross_boot_loaded_and_root_hook_query_failures_stop", func(t *testing.T) {
		for _, failCmd := range []string{"-a " + pf.PathBAnchorName + " -s rules", "-sr"} {
			fix := prepareProductionLayoutFixture(t)
			setupCrashFile(t, fix, "boot-old", false)
			pfRunner := newScriptedPFRunner()
			pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
				if joined == failCmd {
					return &pf.CommandResult{ExitCode: 1, Stderr: "injected failure: " + failCmd}
				}
				return nil
			}
			_ = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
				PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
				PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
				BootSessionID: func() (string, error) { return "boot-new", nil },
			})
			assertFilesRetained(t, fix)
		}
	})

	t.Run("same_boot_RootHasFlowWatchAnchor_failure_stops_even_when_B2RootHooksLoaded_false", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		setupCrashFile(t, fix, "boot-same", false)
		pfRunner := newScriptedPFRunner()
		pfRunner.tokens = []string{"111222333444555666", "999000111222"}
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-sr" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "pfctl -sr failed"}
			}
			return nil
		}
		err := runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-same", nil },
		})
		if !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED, got %v", err)
		}
		assertFilesRetained(t, fix)
	})

	t.Run("same_boot_Loaded_query_failure_stops_and_preserves_files", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		setupCrashFile(t, fix, "boot-same-l", false)
		pfRunner := newScriptedPFRunner()
		pfRunner.tokens = []string{"111222333444555666", "999000111222"}
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-a "+pf.PathBAnchorName+" -s rules" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "anchor query failed"}
			}
			return nil
		}
		_ = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-same-l", nil },
		})
		assertFilesRetained(t, fix)
	})

	t.Run("same_boot_final_verification_pf_query_error_stops_without_deleting_files", func(t *testing.T) {
		for _, target := range []struct {
			cmd     string
			failNth int
		}{
			{cmd: "-a " + pf.PathBAnchorName + " -s rules", failNth: 2},
			{cmd: "-sr", failNth: 2},
			{cmd: "-s References", failNth: 3},
		} {
			t.Run(target.cmd, func(t *testing.T) {
				fix := prepareProductionLayoutFixture(t)
				setupCrashFile(t, fix, "boot-final", false)
				pfRunner := newScriptedPFRunner()
				pfRunner.tokens = []string{"111222333444555666", "999000111222"}
				pfRunner.failQuery = func(joined string, _ []string, cnt int) *pf.CommandResult {
					if joined == target.cmd && cnt >= target.failNth {
						return &pf.CommandResult{ExitCode: 1, Stderr: "final check PF query failed"}
					}
					return nil
				}
				_ = runStartExpectBlockedSocket(t, fix, P2OwnerOptions{
					PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
					PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
					BootSessionID: func() (string, error) { return "boot-final", nil },
				})
				assertFilesRetained(t, fix)
			})
		}
	})
}

func TestR3B2RollbackFailClosedAndErrorPropagation(t *testing.T) {
	prepareActiveB2 := func(t *testing.T) (preparedProductionLayout, *ProductionOwner, *scriptedPFRunner) {
		t.Helper()
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		pfRunner.tokens = []string{"111222333444555666", "999000111222"}
		pfRunner.rootFlowWatchHook = true
		pfRunner.anchorLoaded = true
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-b2rb", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2PreflightCapture,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}
		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID:     "boot-b2rb",
			PFAnchorName:      pf.PathBAnchorName,
			PFAnchorLoaded:    true,
			B2RootHooksLoaded: true,
			PFOwnershipState:  runtime.PFOwnershipOwned,
			PFReferenceToken:  "999000111222",
			RecoveryStage:     runtime.RecoveryStageActive,
			StartedAt:         time.Now().UTC(),
		}, 0); err != nil {
			t.Fatal(err)
		}
		return fix, owner, pfRunner
	}

	assertRollbackFailPreservesState := func(t *testing.T, fix preparedProductionLayout, pfRunner *scriptedPFRunner, resp OwnerBoundaryResponse) {
		t.Helper()
		if resp.OK || !strings.Contains(resp.Message, "RECOVERY_REQUIRED") {
			t.Fatalf("expected RECOVERY_REQUIRED rollback failure, got %#v", resp)
		}
		if strings.Contains(resp.Message, "rolled back cleanly") {
			t.Fatalf("forbidden false-success string in rollback error: %q", resp.Message)
		}
		st, meta, err := runtime.LoadAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile)
		if err != nil || !meta.Exists || st.RecoveryStage != runtime.RecoveryStageRecoveryRequired {
			t.Fatalf("expected recovery_required preserved on disk, st=%#v meta=%#v err=%v", st, meta, err)
		}
		if len(pfRunner.releasedTokens) != 0 {
			t.Fatalf("PF token MUST NOT be released on rollback failure, got %v", pfRunner.releasedTokens)
		}
	}

	t.Run("1_loaded_query_failure_before_rollback_stops_and_never_loads_root", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-a "+pf.PathBAnchorName+" -s rules" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "Loaded query failed"}
			}
			return nil
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
		for _, cmd := range pfRunner.commands {
			if strings.HasPrefix(cmd, "pfctl -f ") {
				t.Fatalf("root pfctl -f MUST NOT execute when Loaded query fails: %v", pfRunner.commands)
			}
		}
	})

	t.Run("2_unload_anchor_failure_stops", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.failQuery = func(joined string, _ []string, _ int) *pf.CommandResult {
			if joined == "-a "+pf.PathBAnchorName+" -F all" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "UnloadAnchor failed"}
			}
			return nil
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
	})

	t.Run("3_anchor_still_loaded_after_unload_stops", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.stayChildLoaded = true
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
	})

	t.Run("4_rollback_root_syntax_failure_stops_without_pfctl_f", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.failQuery = func(_ string, args []string, _ int) *pf.CommandResult {
			if len(args) == 2 && args[0] == "-nf" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "syntax error"}
			}
			return nil
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
		for _, cmd := range pfRunner.commands {
			if strings.HasPrefix(cmd, "pfctl -f ") {
				t.Fatalf("pfctl -f MUST NOT run after syntax failure")
			}
		}
	})

	t.Run("5_rollback_apply_root_ruleset_failure_stops", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.failQuery = func(_ string, args []string, _ int) *pf.CommandResult {
			if len(args) == 2 && args[0] == "-f" {
				return &pf.CommandResult{ExitCode: 1, Stderr: "pfctl -f failed"}
			}
			return nil
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
	})

	t.Run("6_RootHasFlowWatchAnchor_failure_after_rollback_stops", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.failQuery = func(joined string, _ []string, cnt int) *pf.CommandResult {
			if joined == "-sr" && cnt >= 3 { // call 1 preflight, call 2 liveAtRollback, call 3 post-rollback check
				return &pf.CommandResult{ExitCode: 1, Stderr: "post-rollback -sr failed"}
			}
			return nil
		}
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
	})

	t.Run("7_rollback_preserves_third_party_later_rules_and_rejects_if_dropped", func(t *testing.T) {
		fix, owner, pfRunner := prepareActiveB2(t)
		pfRunner.rootExtraService = true
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		if !resp.OK {
			t.Fatalf("expected clean rollback preserving third-party rule, got %#v", resp)
		}
		rbContent, err := os.ReadFile(fix.paths.PFB2RootRollback)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rbContent), `anchor "com.vendor.later-service"`) || strings.Contains(string(rbContent), pf.PathBAnchorName) {
			t.Fatalf("unexpected rollback ruleset content:\n%s", string(rbContent))
		}

		// If post-rollback live check shows third-party rule was dropped, VerifyB2RollbackResult MUST catch it.
		fix2, owner2, pfRunner2 := prepareActiveB2(t)
		pfRunner2.rootExtraService = true
		pfRunner2.dropThirdParty = true
		resp2 := owner2.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2RootRollback,
		})
		assertRollbackFailPreservesState(t, fix2, pfRunner2, resp2)
	})

	t.Run("8_child_load_failure_plus_auto_rollback_failure_returns_RECOVERY_REQUIRED", func(t *testing.T) {
		fix := prepareProductionLayoutFixture(t)
		pfRunner := newScriptedPFRunner()
		owner, err := NewLiveProductionOwnerWithOpts(fix.prodRoot, fix.cfg, fix.paths, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-double-fail", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitiveB2PreflightCapture,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}
		if resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion: OwnerBoundaryContractVersion,
			Primitive:       HelperPrimitivePFOwnershipAcquire,
		}); !resp.OK {
			t.Fatal(resp.Message)
		}

		pfRunner.failOnAnchorLoad = true
		pfRunner.failQuery = func(_ string, args []string, _ int) *pf.CommandResult {
			// Succeed on B2 root candidate apply; fail ONLY on automatic rollback root apply.
			if len(args) == 2 && args[0] == "-f" && args[1] == fix.paths.PFB2RootRollback {
				return &pf.CommandResult{ExitCode: 1, Stderr: "auto rollback -f failed"}
			}
			return nil
		}
		dnsOn := true
		resp := owner.ExecutePrimitive(context.Background(), HelperPrimitiveRequest{
			ContractVersion:         OwnerBoundaryContractVersion,
			Primitive:               HelperPrimitiveB2RootLoad,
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
		assertRollbackFailPreservesState(t, fix, pfRunner, resp)
	})

	t.Run("9_crash_during_rollback_resumes_and_cleans_idempotently", func(t *testing.T) {
		fix, _, pfRunner := prepareActiveB2(t)
		// Child anchor was already unloaded during crash attempt 1, root hook & token still present,
		// Stage="recovering" with B2RootHooksLoaded=true -> restart resumes rollback & token release cleanly.
		pfRunner.anchorLoaded = false
		pfRunner.rootFlowWatchHook = true
		if _, err := runtime.SaveAuthoritativeState(fix.paths.StateFile, fix.paths.RecoveryFile, runtime.State{
			BootSessionID:     "boot-b2rb",
			PFAnchorName:      pf.PathBAnchorName,
			PFAnchorLoaded:    false,
			B2RootHooksLoaded: true,
			PFOwnershipState:  runtime.PFOwnershipOwned,
			PFReferenceToken:  "999000111222",
			RecoveryStage:     runtime.RecoveryStageRecovering,
			StartedAt:         time.Now().UTC(),
		}, 1); err != nil {
			t.Fatal(err)
		}
		runStartExpectCleanSocket(t, fix, P2OwnerOptions{
			PFRunner: pfRunner, SysctlRunner: &scriptedSysctlRunner{values: map[string]string{}},
			PFConfPath: fix.pfConf, AppleAnchorPath: fix.appleAnchor,
			BootSessionID: func() (string, error) { return "boot-b2rb", nil },
		})
		if pfRunner.rootFlowWatchHook || pfRunner.anchorLoaded || len(pfRunner.tokens) != 1 || pfRunner.tokens[0] != "111222333444555666" {
			t.Fatalf("unexpected post-resume state: hook=%t loaded=%t tokens=%v", pfRunner.rootFlowWatchHook, pfRunner.anchorLoaded, pfRunner.tokens)
		}
	})
}
