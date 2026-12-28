package sysctl

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"open-mihomo-gateway/internal/runtime"
)

type fakeSysctlRunner struct {
	values    map[string]string
	writes    []string
	failOnKey string
	readErr   error
}

func (f *fakeSysctlRunner) Check() error { return nil }

func (f *fakeSysctlRunner) Read(key string) (string, error) {
	if f.readErr != nil {
		return "", f.readErr
	}
	v, ok := f.values[key]
	if !ok {
		return "", fmt.Errorf("missing key %s", key)
	}
	return v, nil
}

func (f *fakeSysctlRunner) Write(key, value string) error {
	f.writes = append(f.writes, key+"="+value)
	if f.failOnKey != "" && f.failOnKey == key {
		return errors.New("injected sysctl write failure")
	}
	f.values[key] = value
	return nil
}

func TestSysctlSnapshotRestoresOnlyModifiedKeys(t *testing.T) {
	runner := &fakeSysctlRunner{
		values: map[string]string{
			KeyIPv4Forwarding: "1", // Already enabled before gateway start -> must not be modified or restored to 0.
			KeyIPv4Redirect:   "1", // Enabled -> Selective L2 disables to 0 and restores back to 1.
			KeyIPv6Forwarding: "0",
			KeyIPv6Redirect:   "0", // Already 0 -> must not be modified.
		},
	}
	mgr := NewWithRunner(runner)

	before, err := mgr.SnapshotState(true, true)
	if err != nil {
		t.Fatalf("SnapshotState() error = %v", err)
	}
	applied, err := mgr.ApplySelectiveSnapshot(before, true)
	if err != nil {
		t.Fatalf("ApplySelectiveSnapshot() error = %v", err)
	}
	if applied.IPv4Forwarding.Modified {
		t.Fatalf("IPv4Forwarding should NOT be marked modified when already 1")
	}
	if applied.IPv4Redirect == nil || !applied.IPv4Redirect.Modified || runner.values[KeyIPv4Redirect] != "0" {
		t.Fatalf("IPv4Redirect should be modified to 0: applied=%#v values=%#v", applied.IPv4Redirect, runner.values)
	}
	if applied.IPv6Forwarding == nil || !applied.IPv6Forwarding.Modified || runner.values[KeyIPv6Forwarding] != "1" {
		t.Fatalf("IPv6Forwarding should be modified to 1: applied=%#v", applied.IPv6Forwarding)
	}
	if applied.IPv6Redirect == nil || applied.IPv6Redirect.Modified {
		t.Fatalf("IPv6Redirect should NOT be marked modified when already 0")
	}

	runner.writes = nil
	if err := mgr.RestoreSnapshot(&applied); err != nil {
		t.Fatalf("RestoreSnapshot() error = %v", err)
	}
	if len(runner.writes) != 2 {
		t.Fatalf("expected exactly 2 restored writes, got %v", runner.writes)
	}
	for _, w := range runner.writes {
		if strings.HasPrefix(w, KeyIPv4Forwarding+"=") || strings.HasPrefix(w, KeyIPv6Redirect+"=") {
			t.Fatalf("RestoreSnapshot() touched un-owned sysctl key: %s", w)
		}
	}
	if runner.values[KeyIPv4Forwarding] != "1" || runner.values[KeyIPv4Redirect] != "1" || runner.values[KeyIPv6Forwarding] != "0" || runner.values[KeyIPv6Redirect] != "0" {
		t.Fatalf("unexpected final sysctl state: %#v", runner.values)
	}

	// Second restore call must be strictly idempotent (zero writes).
	runner.writes = nil
	if err := mgr.RestoreSnapshot(&applied); err != nil {
		t.Fatalf("idempotent RestoreSnapshot() error = %v", err)
	}
	if len(runner.writes) != 0 {
		t.Fatalf("idempotent RestoreSnapshot() performed unexpected writes: %v", runner.writes)
	}
}

func TestSysctlApplySelectiveRollsBackOnPartialFailure(t *testing.T) {
	runner := &fakeSysctlRunner{
		values: map[string]string{
			KeyIPv4Forwarding: "0",
			KeyIPv4Redirect:   "1",
		},
		failOnKey: KeyIPv4Redirect,
	}
	mgr := NewWithRunner(runner)
	before, err := mgr.SnapshotState(true, false)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := mgr.ApplySelectiveSnapshot(before, true)
	if err == nil {
		t.Fatalf("expected failure on redirect write")
	}
	if runner.values[KeyIPv4Forwarding] != "0" {
		t.Fatalf("forwarding should be rolled back to 0 after partial failure, got %q", runner.values[KeyIPv4Forwarding])
	}
	if applied.ModifiedCount() != 0 {
		t.Fatalf("modified count after inline rollback = %d, want 0", applied.ModifiedCount())
	}
}

func TestSysctlIPv6PartialWriteFailureAndIncrementalRestoreRetry(t *testing.T) {
	// Partial write failure when KeyIPv6Redirect fails after KeyIPv4Forwarding,
	// KeyIPv4Redirect, and KeyIPv6Forwarding were modified.
	runner := &fakeSysctlRunner{
		values: map[string]string{
			KeyIPv4Forwarding: "0",
			KeyIPv4Redirect:   "1",
			KeyIPv6Forwarding: "0",
			KeyIPv6Redirect:   "1",
		},
		failOnKey: KeyIPv6Redirect,
	}
	mgr := NewWithRunner(runner)
	before, err := mgr.SnapshotState(true, true)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := mgr.ApplySelectiveSnapshot(before, true)
	if err == nil || !strings.Contains(err.Error(), KeyIPv6Redirect) {
		t.Fatalf("expected IPv6 redirect error, got %v", err)
	}
	if runner.values[KeyIPv4Forwarding] != "0" || runner.values[KeyIPv4Redirect] != "1" || runner.values[KeyIPv6Forwarding] != "0" {
		t.Fatalf("earlier modified keys were not cleanly rolled back: %#v", runner.values)
	}
	if applied.ModifiedCount() != 0 {
		t.Fatalf("modified count = %d, want 0", applied.ModifiedCount())
	}

	// Restore failure on KeyIPv6Forwarding leaves KeyIPv6Redirect restored (Modified=false),
	// then second RestoreSnapshot retry ONLY writes KeyIPv6Forwarding.
	runner.failOnKey = ""
	applied, err = mgr.ApplySelectiveSnapshot(before, true)
	if err != nil {
		t.Fatalf("clean ApplySelectiveSnapshot() error = %v", err)
	}
	runner.writes = nil
	runner.failOnKey = KeyIPv6Forwarding
	if err := mgr.RestoreSnapshot(&applied); err == nil {
		t.Fatalf("expected error restoring %s", KeyIPv6Forwarding)
	}
	if applied.IPv6Redirect.Modified || !applied.IPv6Forwarding.Modified || applied.IPv4Redirect.Modified || applied.IPv4Forwarding.Modified {
		t.Fatalf("unexpected modified flags after partial IPv6 restore: fwd4=%v redir4=%v fwd6=%v redir6=%v",
			applied.IPv4Forwarding.Modified, applied.IPv4Redirect.Modified, applied.IPv6Forwarding.Modified, applied.IPv6Redirect.Modified)
	}

	// Retry RestoreSnapshot after clearing fault: must ONLY touch KeyIPv6Forwarding.
	runner.failOnKey = ""
	runner.writes = nil
	if err := mgr.RestoreSnapshot(&applied); err != nil {
		t.Fatalf("retry RestoreSnapshot() error = %v", err)
	}
	if len(runner.writes) != 1 || runner.writes[0] != KeyIPv6Forwarding+"=0" {
		t.Fatalf("retry RestoreSnapshot() writes = %v, want only %s=0", runner.writes, KeyIPv6Forwarding)
	}
	if applied.ModifiedCount() != 0 {
		t.Fatalf("remaining modified count = %d, want 0", applied.ModifiedCount())
	}
}

func TestSysctlPreparePlannedAndCheckedRestoreDrift(t *testing.T) {
	runner := &fakeSysctlRunner{
		values: map[string]string{
			KeyIPv4Forwarding: "1",
			KeyIPv4Redirect:   "1",
			KeyIPv6Forwarding: "0",
			KeyIPv6Redirect:   "1",
		},
	}
	mgr := NewWithRunner(runner)
	before, err := mgr.SnapshotState(true, true)
	if err != nil {
		t.Fatal(err)
	}
	plan := mgr.PrepareSelectivePlan(before, true)
	if plan.Owner != SysctlRestoreOwnerFlowWatch || !plan.IPv4Redirect.IntentPending || !plan.IPv4Redirect.Modified ||
		plan.IPv4Redirect.RestoreOwner != SysctlRestoreOwnerFlowWatch || plan.IPv4Forwarding.Modified {
		t.Fatalf("unexpected pre-write plan: %#v", plan)
	}

	stepCount := 0
	applied, err := mgr.ApplySelectivePlanned(plan, func(step runtime.SysctlSnapshot) error {
		stepCount++
		if step.IPv4Redirect.IntentPending {
			t.Fatalf("IPv4Redirect IntentPending should clear after its write")
		}
		return nil
	})
	if err != nil || stepCount != 3 {
		t.Fatalf("ApplySelectivePlanned() err=%v stepCount=%d", err, stepCount)
	}

	// External drift on IPv4Redirect -> RestoreSnapshotChecked MUST fail closed without overwriting "2".
	runner.values[KeyIPv4Redirect] = "2"
	runner.writes = nil
	if err := mgr.RestoreSnapshotChecked(&applied); err == nil || !errors.Is(err, ErrExternalDrift) {
		t.Fatalf("expected ErrExternalDrift, got %v", err)
	}
	if runner.values[KeyIPv4Redirect] != "2" {
		t.Fatalf("external drift key overwritten: got %q", runner.values[KeyIPv4Redirect])
	}
	// While non-drifted IPv6Redirect & IPv6Forwarding restored cleanly, IPv4Redirect remains Modified=true.
	if !applied.IPv4Redirect.Modified {
		t.Fatalf("drifted key must remain Modified=true")
	}

	// Read failure -> MUST fail closed and not clear Modified.
	runner.values[KeyIPv4Redirect] = "0"
	runner.readErr = errors.New("sysctl -n failed")
	if err := mgr.RestoreSnapshotChecked(&applied); err == nil {
		t.Fatal("expected read failure from RestoreSnapshotChecked")
	}
	if !applied.IPv4Redirect.Modified {
		t.Fatalf("key with read failure must remain Modified=true")
	}
}
