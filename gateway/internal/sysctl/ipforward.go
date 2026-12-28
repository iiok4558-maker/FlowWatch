package sysctl

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"open-mihomo-gateway/internal/process"
	"open-mihomo-gateway/internal/runtime"
)

const (
	KeyIPv4Forwarding = "net.inet.ip.forwarding"
	KeyIPv4Redirect   = "net.inet.ip.redirect"
	KeyIPv6Forwarding = "net.inet6.ip6.forwarding"
	KeyIPv6Redirect   = "net.inet6.ip6.redirect"
)

// Runner abstracts host sysctl calls so tests never mutate host kernel knobs.
type Runner interface {
	Read(key string) (string, error)
	Write(key string, value string) error
	Check() error
}

type systemRunner struct{}

func (systemRunner) Check() error {
	if _, err := exec.LookPath("sysctl"); err != nil {
		return fmt.Errorf("sysctl not found in PATH")
	}
	return nil
}

func (systemRunner) Read(key string) (string, error) {
	out, err := process.Output("sysctl", "-n", key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (systemRunner) Write(key string, value string) error {
	return process.Run("sysctl", "-w", key+"="+value)
}

type Manager struct {
	runner Runner
}

func New() Manager {
	return Manager{runner: systemRunner{}}
}

func NewWithRunner(runner Runner) Manager {
	if runner == nil {
		runner = systemRunner{}
	}
	return Manager{runner: runner}
}

func (m Manager) effectiveRunner() Runner {
	if m.runner == nil {
		return systemRunner{}
	}
	return m.runner
}

func (m Manager) Check() error {
	return m.effectiveRunner().Check()
}

func (m Manager) Current() (string, error) {
	return m.effectiveRunner().Read(KeyIPv4Forwarding)
}

func (m Manager) Read(key string) (string, error) {
	return m.effectiveRunner().Read(key)
}

func (m Manager) Enable() error {
	return m.effectiveRunner().Write(KeyIPv4Forwarding, "1")
}

func (m Manager) Restore(previous string) error {
	previous = strings.TrimSpace(previous)
	if previous == "" {
		return nil
	}
	return m.effectiveRunner().Write(KeyIPv4Forwarding, previous)
}

// SnapshotState captures pre-start sysctl state for IPv4 forwarding, IPv4 ICMP
// redirects, and (when captureIPv6 is true) their IPv6 counterparts.
func (m Manager) SnapshotState(captureRedirect bool, captureIPv6 bool) (runtime.SysctlSnapshot, error) {
	r := m.effectiveRunner()
	fwd4, err := r.Read(KeyIPv4Forwarding)
	if err != nil {
		return runtime.SysctlSnapshot{}, fmt.Errorf("snapshot %s: %w", KeyIPv4Forwarding, err)
	}
	snapshot := runtime.SysctlSnapshot{
		IPv4Forwarding: runtime.SysctlKeySnapshot{
			Key:    KeyIPv4Forwarding,
			Before: strings.TrimSpace(fwd4),
		},
	}
	if captureRedirect {
		redir4, err := r.Read(KeyIPv4Redirect)
		if err != nil {
			return runtime.SysctlSnapshot{}, fmt.Errorf("snapshot %s: %w", KeyIPv4Redirect, err)
		}
		snapshot.IPv4Redirect = &runtime.SysctlKeySnapshot{
			Key:    KeyIPv4Redirect,
			Before: strings.TrimSpace(redir4),
		}
	}
	if captureIPv6 {
		fwd6, err := r.Read(KeyIPv6Forwarding)
		if err != nil {
			return runtime.SysctlSnapshot{}, fmt.Errorf("snapshot %s: %w", KeyIPv6Forwarding, err)
		}
		snapshot.IPv6Forwarding = &runtime.SysctlKeySnapshot{
			Key:    KeyIPv6Forwarding,
			Before: strings.TrimSpace(fwd6),
		}
		if captureRedirect {
			redir6, err := r.Read(KeyIPv6Redirect)
			if err != nil {
				return runtime.SysctlSnapshot{}, fmt.Errorf("snapshot %s: %w", KeyIPv6Redirect, err)
			}
			snapshot.IPv6Redirect = &runtime.SysctlKeySnapshot{
				Key:    KeyIPv6Redirect,
				Before: strings.TrimSpace(redir6),
			}
		}
	}
	return snapshot, nil
}

// ApplySelectiveSnapshot minimally enables forwarding (and disables ICMP
// redirects when requested), recording only keys modified by this instance.
// If any subsequent write fails, previously modified keys are reverted cleanly.
func (m Manager) ApplySelectiveSnapshot(snapshot runtime.SysctlSnapshot, disableRedirect bool) (runtime.SysctlSnapshot, error) {
	r := m.effectiveRunner()
	updated := snapshot
	if snapshot.IPv4Redirect != nil {
		copyRedir4 := *snapshot.IPv4Redirect
		updated.IPv4Redirect = &copyRedir4
	}
	if snapshot.IPv6Forwarding != nil {
		copyFwd6 := *snapshot.IPv6Forwarding
		updated.IPv6Forwarding = &copyFwd6
	}
	if snapshot.IPv6Redirect != nil {
		copyRedir6 := *snapshot.IPv6Redirect
		updated.IPv6Redirect = &copyRedir6
	}

	if err := applyKeyIfNeeded(r, &updated.IPv4Forwarding, "1"); err != nil {
		return updated, err
	}
	if disableRedirect && updated.IPv4Redirect != nil {
		if err := applyKeyIfNeeded(r, updated.IPv4Redirect, "0"); err != nil {
			rollbackErr := m.RestoreSnapshot(&updated)
			if rollbackErr != nil {
				return updated, fmt.Errorf("%w (rollback error: %v)", err, rollbackErr)
			}
			return updated, err
		}
	}
	if updated.IPv6Forwarding != nil {
		if err := applyKeyIfNeeded(r, updated.IPv6Forwarding, "1"); err != nil {
			rollbackErr := m.RestoreSnapshot(&updated)
			if rollbackErr != nil {
				return updated, fmt.Errorf("%w (rollback error: %v)", err, rollbackErr)
			}
			return updated, err
		}
	}
	if disableRedirect && updated.IPv6Redirect != nil {
		if err := applyKeyIfNeeded(r, updated.IPv6Redirect, "0"); err != nil {
			rollbackErr := m.RestoreSnapshot(&updated)
			if rollbackErr != nil {
				return updated, fmt.Errorf("%w (rollback error: %v)", err, rollbackErr)
			}
			return updated, err
		}
	}
	return updated, nil
}

func applyKeyIfNeeded(r Runner, key *runtime.SysctlKeySnapshot, target string) error {
	if strings.TrimSpace(key.Before) == target {
		key.Applied = target
		key.Modified = false
		return nil
	}
	if err := r.Write(key.Key, target); err != nil {
		return fmt.Errorf("set %s=%s: %w", key.Key, target, err)
	}
	key.Applied = target
	key.Modified = true
	return nil
}

// RestoreSnapshot restores ONLY sysctl keys with Modified == true and marks them
// un-modified on success so retries remain strictly idempotent.
func (m Manager) RestoreSnapshot(snapshot *runtime.SysctlSnapshot) error {
	if snapshot == nil {
		return nil
	}
	r := m.effectiveRunner()
	var restoreErr error
	restoreOne := func(entry *runtime.SysctlKeySnapshot) {
		if entry == nil || !entry.Modified || strings.TrimSpace(entry.Before) == "" {
			return
		}
		if err := r.Write(entry.Key, entry.Before); err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s=%s: %w", entry.Key, entry.Before, err))
			return
		}
		entry.Modified = false
	}
	// Reverse order of application.
	restoreOne(snapshot.IPv6Redirect)
	restoreOne(snapshot.IPv6Forwarding)
	restoreOne(snapshot.IPv4Redirect)
	restoreOne(&snapshot.IPv4Forwarding)
	return restoreErr
}

// ErrExternalDrift indicates a host sysctl value was modified externally to a
// value neither equal to Before nor Applied; recovery must not overwrite it.
var ErrExternalDrift = errors.New("sysctl value drifted externally")

const SysctlRestoreOwnerFlowWatch = "flowwatch"

func cloneSysctlSnapshot(snapshot runtime.SysctlSnapshot) runtime.SysctlSnapshot {
	cloned := snapshot
	if snapshot.IPv4Redirect != nil {
		copyRedir4 := *snapshot.IPv4Redirect
		cloned.IPv4Redirect = &copyRedir4
	}
	if snapshot.IPv6Forwarding != nil {
		copyFwd6 := *snapshot.IPv6Forwarding
		cloned.IPv6Forwarding = &copyFwd6
	}
	if snapshot.IPv6Redirect != nil {
		copyRedir6 := *snapshot.IPv6Redirect
		cloned.IPv6Redirect = &copyRedir6
	}
	return cloned
}

func planKeyTarget(entry *runtime.SysctlKeySnapshot, target string) {
	if entry == nil {
		return
	}
	entry.Target = target
	entry.Applied = target
	if strings.TrimSpace(entry.Before) == target {
		entry.Modified = false
		entry.IntentPending = false
		entry.RestoreOwner = ""
		return
	}
	entry.Modified = true
	entry.IntentPending = true
	entry.RestoreOwner = SysctlRestoreOwnerFlowWatch
}

// PrepareSelectivePlan records intended target values, before values, and
// restoration ownership BEFORE any sysctl mutation executes.
func (m Manager) PrepareSelectivePlan(snapshot runtime.SysctlSnapshot, disableRedirect bool) runtime.SysctlSnapshot {
	plan := cloneSysctlSnapshot(snapshot)
	plan.Owner = SysctlRestoreOwnerFlowWatch
	dr := disableRedirect
	plan.DisableRedirect = &dr
	planKeyTarget(&plan.IPv4Forwarding, "1")
	if plan.IPv4Redirect != nil {
		if disableRedirect {
			planKeyTarget(plan.IPv4Redirect, "0")
		} else {
			plan.IPv4Redirect.Modified = false
			plan.IPv4Redirect.IntentPending = false
			plan.IPv4Redirect.RestoreOwner = ""
		}
	}
	if plan.IPv6Forwarding != nil {
		planKeyTarget(plan.IPv6Forwarding, "1")
	}
	if plan.IPv6Redirect != nil {
		if disableRedirect {
			planKeyTarget(plan.IPv6Redirect, "0")
		} else {
			plan.IPv6Redirect.Modified = false
			plan.IPv6Redirect.IntentPending = false
			plan.IPv6Redirect.RestoreOwner = ""
		}
	}
	return plan
}

// ApplySelectivePlanned executes a previously persisted sysctl intent plan
// step-by-step. Each completed key clears IntentPending via onStep. On write
// failure it performs checked rollback of already-written keys; on onStep
// failure (simulated persistence crash) it returns updated state untouched.
func (m Manager) ApplySelectivePlanned(plan runtime.SysctlSnapshot, onStep func(runtime.SysctlSnapshot) error) (runtime.SysctlSnapshot, error) {
	r := m.effectiveRunner()
	updated := cloneSysctlSnapshot(plan)
	updated.Owner = SysctlRestoreOwnerFlowWatch

	applyPlannedKey := func(entry *runtime.SysctlKeySnapshot) error {
		if entry == nil || (!entry.Modified && !entry.IntentPending) {
			return nil
		}
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			target = strings.TrimSpace(entry.Applied)
		}
		if target == "" {
			return fmt.Errorf("missing target for planned sysctl key %s", entry.Key)
		}
		if err := r.Write(entry.Key, target); err != nil {
			rbErr := m.RestoreSnapshotChecked(&updated)
			if rbErr != nil {
				return fmt.Errorf("set %s=%s: %w (rollback error: %v)", entry.Key, target, err, rbErr)
			}
			return fmt.Errorf("set %s=%s: %w", entry.Key, target, err)
		}
		entry.Applied = target
		entry.Modified = true
		entry.IntentPending = false
		if entry.RestoreOwner == "" {
			entry.RestoreOwner = SysctlRestoreOwnerFlowWatch
		}
		if onStep != nil {
			if err := onStep(cloneSysctlSnapshot(updated)); err != nil {
				return err
			}
		}
		return nil
	}

	if err := applyPlannedKey(&updated.IPv4Forwarding); err != nil {
		return updated, err
	}
	if err := applyPlannedKey(updated.IPv4Redirect); err != nil {
		return updated, err
	}
	if err := applyPlannedKey(updated.IPv6Forwarding); err != nil {
		return updated, err
	}
	if err := applyPlannedKey(updated.IPv6Redirect); err != nil {
		return updated, err
	}
	return updated, nil
}

// RestoreSnapshotChecked reads each owned sysctl key's real current value before
// restoring: current==Applied restores Before and verifies; current==Before
// marks restored without writing; any other value fails closed as external
// drift without overwriting.
func (m Manager) RestoreSnapshotChecked(snapshot *runtime.SysctlSnapshot) error {
	if snapshot == nil {
		return nil
	}
	r := m.effectiveRunner()
	var restoreErr error
	restoreOne := func(entry *runtime.SysctlKeySnapshot) {
		if entry == nil || (!entry.Modified && !entry.IntentPending) {
			return
		}
		before := strings.TrimSpace(entry.Before)
		if before == "" {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("RECOVERY_REQUIRED: missing before value for sysctl %s", entry.Key))
			return
		}
		applied := strings.TrimSpace(entry.Applied)
		if applied == "" {
			applied = strings.TrimSpace(entry.Target)
		}
		curRaw, err := r.Read(entry.Key)
		if err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("read %s during sysctl restore: %w", entry.Key, err))
			return
		}
		cur := strings.TrimSpace(curRaw)
		if cur == before {
			entry.Modified = false
			entry.IntentPending = false
			return
		}
		if applied == "" || cur != applied {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("RECOVERY_REQUIRED: %w on %s (current=%q before=%q applied=%q)", ErrExternalDrift, entry.Key, cur, before, applied))
			return
		}
		if err := r.Write(entry.Key, before); err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s=%s: %w", entry.Key, before, err))
			return
		}
		afterRaw, verifyErr := r.Read(entry.Key)
		if verifyErr != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("verify restored %s: %w", entry.Key, verifyErr))
			return
		}
		if strings.TrimSpace(afterRaw) != before {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("RECOVERY_REQUIRED: %s did not restore cleanly (got=%q want=%q)", entry.Key, strings.TrimSpace(afterRaw), before))
			return
		}
		entry.Modified = false
		entry.IntentPending = false
	}
	// Reverse order of application.
	restoreOne(snapshot.IPv6Redirect)
	restoreOne(snapshot.IPv6Forwarding)
	restoreOne(snapshot.IPv4Redirect)
	restoreOne(&snapshot.IPv4Forwarding)
	return restoreErr
}

func FormatForwarding(value string) string {
	switch strings.TrimSpace(value) {
	case "1":
		return "enabled"
	case "0":
		return "disabled"
	default:
		return "unknown"
	}
}
