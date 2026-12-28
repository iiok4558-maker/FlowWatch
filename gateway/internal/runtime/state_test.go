package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type faultStateFile struct {
	*os.File
	syncErr error
}

func (f faultStateFile) Sync() error {
	if f.syncErr != nil {
		return f.syncErr
	}
	return f.File.Sync()
}

type faultStateDirectory struct {
	*os.File
	syncErr error
}

func (d faultStateDirectory) Sync() error {
	if d.syncErr != nil {
		return d.syncErr
	}
	return d.File.Sync()
}

func TestSaveAndLoadState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	want := State{
		PIDDNSMasq:         101,
		PIDMihomo:          202,
		IPForwardingBefore: "0",
		PFEnabledBefore:    true,
		PFAnchorLoaded:     true,
		StartedAt:          time.Unix(1_700_000_000, 0).UTC(),
	}

	if err := SaveState(path, want); err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}
	got, exists, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if !exists {
		t.Fatalf("LoadState() exists = false")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("state stat error = %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("state mode = %v; want 0640", info.Mode().Perm())
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadState() = %+v, want %+v", got, want)
	}
}

func TestSaveStateReplacesExistingState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	first := State{PIDDNSMasq: 101, IPForwardingBefore: "0"}
	second := State{PIDMihomo: 202, IPForwardingBefore: "1", PFAnchorLoaded: true}

	if err := SaveState(path, first); err != nil {
		t.Fatalf("SaveState(first) error = %v", err)
	}
	if err := SaveState(path, second); err != nil {
		t.Fatalf("SaveState(second) error = %v", err)
	}
	got, exists, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if !exists {
		t.Fatalf("LoadState() exists = false")
	}
	if !reflect.DeepEqual(got, second) {
		t.Fatalf("LoadState() = %+v, want %+v", got, second)
	}
}

func TestSaveStateFailureLeavesExistingState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	existing := State{PIDDNSMasq: 101, IPForwardingBefore: "0"}

	if err := SaveState(path, existing); err != nil {
		t.Fatalf("SaveState(existing) error = %v", err)
	}
	err := SaveState(filepath.Join(dir, "missing", "state.json"), State{PIDMihomo: 202})
	if err == nil {
		t.Fatalf("SaveState() succeeded with missing parent directory")
	}
	got, exists, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState(existing) error = %v", err)
	}
	if !exists {
		t.Fatalf("LoadState(existing) exists = false")
	}
	if !reflect.DeepEqual(got, existing) {
		t.Fatalf("LoadState(existing) = %+v, want %+v", got, existing)
	}
}

func TestSaveStateSyncFailureLeavesExistingState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	existing := State{PIDDNSMasq: 101, IPForwardingBefore: "0"}
	if err := SaveState(path, existing); err != nil {
		t.Fatal(err)
	}
	originalCreate := stateCreateTemp
	defer func() { stateCreateTemp = originalCreate }()
	stateCreateTemp = func(dir, pattern string) (stateFile, error) {
		file, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		return faultStateFile{File: file, syncErr: errors.New("sync failed")}, nil
	}
	if err := SaveState(path, State{PIDMihomo: 202}); err == nil {
		t.Fatal("SaveState() succeeded despite temp file sync failure")
	}
	got, exists, err := LoadState(path)
	if err != nil || !exists || !reflect.DeepEqual(got, existing) {
		t.Fatalf("existing state changed: %#v exists=%v err=%v", got, exists, err)
	}
}

func TestSaveStateRenameFailureLeavesExistingState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	existing := State{PIDDNSMasq: 101, IPForwardingBefore: "0"}
	if err := SaveState(path, existing); err != nil {
		t.Fatal(err)
	}
	originalRename := stateRename
	defer func() { stateRename = originalRename }()
	stateRename = func(string, string) error { return errors.New("rename failed") }
	if err := SaveState(path, State{PIDMihomo: 202}); err == nil {
		t.Fatal("SaveState() succeeded despite rename failure")
	}
	got, exists, err := LoadState(path)
	if err != nil || !exists || !reflect.DeepEqual(got, existing) {
		t.Fatalf("existing state changed: %#v exists=%v err=%v", got, exists, err)
	}
}

func TestSaveStateDirectorySyncFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	originalOpen := stateOpenDir
	defer func() { stateOpenDir = originalOpen }()
	stateOpenDir = func(path string) (stateDirectory, error) {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return faultStateDirectory{File: file, syncErr: errors.New("directory sync failed")}, nil
	}
	if err := SaveState(path, State{PIDMihomo: 202}); err == nil {
		t.Fatal("SaveState() succeeded despite directory sync failure")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("renamed state missing after directory sync failure: %v", err)
	}
}

func TestStateTokenIsNormalizedOnSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	input := State{PFOwnershipState: PFOwnershipOwned, PFReferenceToken: "0xfeed01"}
	if err := SaveState(path, input); err != nil {
		t.Fatal(err)
	}
	got, exists, err := LoadState(path)
	if err != nil || !exists || got.PFReferenceToken != "16706817" {
		t.Fatalf("normalized state=%#v exists=%v err=%v", got, exists, err)
	}
}

func TestAuthoritativeJournalSelectsHighestSeqAndFailsClosedOnConflict(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	recoveryPath := filepath.Join(dir, "runtime-recovery.json")

	// 1. State newer than stale recovery journal -> MUST pick state.json (never stale recoveryPath).
	if err := SaveState(recoveryPath, State{
		JournalSeq:         4,
		PFOwnershipState:   PFOwnershipAcquiring,
		PFReferencesBefore: []string{"111222333444555666"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(statePath, State{
		JournalSeq:       5,
		PFOwnershipState: PFOwnershipOwned,
		PFReferenceToken: "999000111222",
	}); err != nil {
		t.Fatal(err)
	}
	got, meta, err := LoadAuthoritativeState(statePath, recoveryPath)
	if err != nil || !meta.Exists || meta.Source != "state" || got.JournalSeq != 5 || got.PFOwnershipState != PFOwnershipOwned {
		t.Fatalf("expected newer state.json (seq=5), got st=%#v meta=%#v err=%v", got, meta, err)
	}

	// 2. Inject failure on second write (statePath) inside SaveAuthoritativeState ->
	// runtime-recovery.json ALREADY durably persisted seq=6 so latest action record is never lost.
	origRename := stateRename
	stateRename = func(oldpath, newpath string) error {
		if newpath == statePath {
			return errors.New("injected state.json rename crash")
		}
		return origRename(oldpath, newpath)
	}
	_, saveErr := SaveAuthoritativeState(statePath, recoveryPath, State{
		PFOwnershipState: PFOwnershipReleasing,
		PFReferenceToken: "999000111222",
		RecoveryStage:    RecoveryStageRecovering,
	}, got.JournalSeq)
	stateRename = origRename
	if saveErr == nil {
		t.Fatal("expected SaveAuthoritativeState error when state.json rename failed")
	}
	got2, meta2, err := LoadAuthoritativeState(statePath, recoveryPath)
	if err != nil || !meta2.Exists || meta2.Source != "recovery" || got2.JournalSeq != 6 || got2.PFOwnershipState != PFOwnershipReleasing {
		t.Fatalf("expected newer recovery journal (seq=6) to survive state.json failure, got st=%#v meta=%#v err=%v", got2, meta2, err)
	}

	// 3. Equal JournalSeq with conflicting content -> MUST fail closed (RECOVERY_REQUIRED).
	if err := SaveState(statePath, State{
		JournalSeq:       6,
		PFOwnershipState: PFOwnershipOwned,
		PFReferenceToken: "999000111222",
		RecoveryStage:    RecoveryStageActive,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAuthoritativeState(statePath, recoveryPath); err == nil {
		t.Fatal("expected conflict failure on equal JournalSeq with distinct payloads")
	}
}

func TestSaveSysctlSnapshotSyncsFileAndDir(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "sysctl-snapshot.json")
	snap := SysctlSnapshot{
		Owner: "flowwatch",
		IPv4Forwarding: SysctlKeySnapshot{
			Key:           "net.inet.ip.forwarding",
			Before:        "0",
			Target:        "1",
			Applied:       "1",
			Modified:      true,
			IntentPending: true,
			RestoreOwner:  "flowwatch",
		},
	}

	// Inject directory sync failure -> must surface error instead of masking durability failure.
	origOpen := stateOpenDir
	stateOpenDir = func(path string) (stateDirectory, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return faultStateDirectory{File: f, syncErr: errors.New("dir sync fault")}, nil
	}
	err := SaveSysctlSnapshot(snapPath, snap)
	stateOpenDir = origOpen
	if err == nil {
		t.Fatal("expected SaveSysctlSnapshot directory sync error")
	}

	if err := SaveSysctlSnapshot(snapPath, snap); err != nil {
		t.Fatalf("SaveSysctlSnapshot() failed: %v", err)
	}
	loaded, exists, lErr := LoadSysctlSnapshot(snapPath)
	if lErr != nil || !exists || loaded == nil || loaded.Owner != "flowwatch" || !loaded.IPv4Forwarding.IntentPending {
		t.Fatalf("LoadSysctlSnapshot mismatch: loaded=%#v exists=%v err=%v", loaded, exists, lErr)
	}
}
