package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	PFOwnershipNone      = "none"
	PFOwnershipAcquiring = "acquiring"
	PFOwnershipOwned     = "owned"
	PFOwnershipReleasing = "releasing"
)

const (
	RecoveryStageClean            = "clean"
	RecoveryStageAcquiring        = "acquiring"
	RecoveryStageActive           = "active"
	RecoveryStageRecovering       = "recovering"
	RecoveryStageRecoveryRequired = "recovery_required"
)

// SysctlKeySnapshot records one sysctl knob's pre-start value, planned target,
// restoration ownership, and whether this gateway instance owns restoration.
type SysctlKeySnapshot struct {
	Key           string `json:"key"`
	Before        string `json:"before"`
	Target        string `json:"target,omitempty"`
	Applied       string `json:"applied,omitempty"`
	Modified      bool   `json:"modified"`
	IntentPending bool   `json:"intent_pending,omitempty"`
	RestoreOwner  string `json:"restore_owner,omitempty"`
}

// SysctlSnapshot stores pre-start forwarding and redirect state across IPv4
// and optional IPv6 knobs so cleanup never clobbers pre-existing host state.
type SysctlSnapshot struct {
	Owner           string             `json:"owner,omitempty"`
	DisableRedirect *bool              `json:"disable_redirect,omitempty"`
	IPv4Forwarding  SysctlKeySnapshot  `json:"ipv4_forwarding"`
	IPv4Redirect    *SysctlKeySnapshot `json:"ipv4_redirect,omitempty"`
	IPv6Forwarding  *SysctlKeySnapshot `json:"ipv6_forwarding,omitempty"`
	IPv6Redirect    *SysctlKeySnapshot `json:"ipv6_redirect,omitempty"`
}

// PFTokenProof records verifiable ownership evidence captured directly from
// `pfctl -E` output and live `pfctl -s References` row metadata prior to
// promoting PFOwnershipState to owned.
type PFTokenProof struct {
	Token       string `json:"token"`
	ProcessName string `json:"process_name,omitempty"`
	PID         string `json:"pid,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
	Source      string `json:"source"`
}

// L2RecoveryPeer stores host/router/client L2 addresses so an independent
// out-of-process helper recovery can transmit restorative ARP frames even if
// the prior helper process exited unexpectedly.
type L2RecoveryPeer struct {
	Interface  string `json:"interface"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	GatewayMAC string `json:"gateway_mac"`
	RouterIP   string `json:"router_ip"`
	RouterMAC  string `json:"router_mac"`
	ClientIPv4 string `json:"client_ipv4"`
	ClientMAC  string `json:"client_mac"`
}

func (s *SysctlSnapshot) ModifiedCount() int {
	if s == nil {
		return 0
	}
	count := 0
	if s.IPv4Forwarding.Modified || s.IPv4Forwarding.IntentPending {
		count++
	}
	if s.IPv4Redirect != nil && (s.IPv4Redirect.Modified || s.IPv4Redirect.IntentPending) {
		count++
	}
	if s.IPv6Forwarding != nil && (s.IPv6Forwarding.Modified || s.IPv6Forwarding.IntentPending) {
		count++
	}
	if s.IPv6Redirect != nil && (s.IPv6Redirect.Modified || s.IPv6Redirect.IntentPending) {
		count++
	}
	return count
}

type State struct {
	JournalSeq            uint64               `json:"journal_seq,omitempty"`
	PIDDNSMasq            int                  `json:"pid_dnsmasq,omitempty"`
	PIDMihomo             int                  `json:"pid_mihomo,omitempty"`
	GatewayMode           string               `json:"gateway_mode,omitempty"`
	DNSEnabled            *bool                `json:"dns_enabled,omitempty"`
	IPForwardingBefore    string               `json:"ip_forwarding_before,omitempty"`
	SysctlBefore          *SysctlSnapshot      `json:"sysctl_before,omitempty"`
	SysctlSnapshotWritten bool                 `json:"sysctl_snapshot_written,omitempty"`
	PFEnabledBefore       bool                 `json:"pf_enabled_before"`
	PFAnchorLoaded     bool                 `json:"pf_anchor_loaded"`
	B2RootHooksLoaded  bool                 `json:"b2_root_hooks_loaded,omitempty"`
	BootSessionID      string               `json:"boot_session_id,omitempty"`
	PFAnchorName       string               `json:"pf_anchor_name,omitempty"`
	PFAnchorDigest     string               `json:"pf_anchor_digest,omitempty"`
	PFOwnershipState      string               `json:"pf_ownership_state,omitempty"`
	PFReferenceToken      string               `json:"pf_reference_token,omitempty"`
	PFTokenProof          *PFTokenProof        `json:"pf_token_proof,omitempty"`
	PFReferencesBefore    []string             `json:"pf_references_before"`
	L2TakeoverActive      bool                 `json:"l2_takeover_active,omitempty"`
	L2RecoveryPeers       []L2RecoveryPeer     `json:"l2_recovery_peers,omitempty"`
	RecoveryStage         string               `json:"recovery_stage,omitempty"`
	DevicePolicyDigest string               `json:"device_policy_digest,omitempty"`
	ProfileDigest      string               `json:"profile_digest,omitempty"`
	LocalSystemProxy   *SystemProxySnapshot `json:"local_system_proxy,omitempty"`
	StartedAt          time.Time            `json:"started_at"`
}

// SystemProxySnapshot is the macOS network-service proxy state captured before
// OpenSurge enables its local HTTP/HTTPS compatibility layer.
type SystemProxySnapshot struct {
	NetworkService       string             `json:"network_service"`
	Interface            string             `json:"interface"`
	HTTP                 SystemProxySetting `json:"http"`
	HTTPS                SystemProxySetting `json:"https"`
	AutoConfigEnabled    bool               `json:"auto_config_enabled,omitempty"`
	AutoDiscoveryEnabled bool               `json:"auto_discovery_enabled,omitempty"`
}

type SystemProxySetting struct {
	Enabled       bool   `json:"enabled"`
	Server        string `json:"server,omitempty"`
	Port          int    `json:"port,omitempty"`
	Authenticated bool   `json:"authenticated,omitempty"`
}

type stateFile interface {
	Name() string
	Write([]byte) (int, error)
	Sync() error
	Close() error
	Chmod(os.FileMode) error
}

type stateDirectory interface {
	Sync() error
	Close() error
}

var (
	stateCreateTemp = func(dir, pattern string) (stateFile, error) {
		return os.CreateTemp(dir, pattern)
	}
	stateRename  = os.Rename
	stateOpenDir = func(path string) (stateDirectory, error) {
		return os.Open(path)
	}
)

func LoadState(path string) (State, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, false, err
	}
	if state.PFReferenceToken != "" {
		normalized, err := normalizeToken(state.PFReferenceToken)
		if err != nil {
			return State{}, false, err
		}
		state.PFReferenceToken = normalized
	}
	if err := ValidateState(state); err != nil {
		return State{}, false, err
	}
	return state, true, nil
}

func ValidateState(state State) error {
	if state.PFOwnershipState == "" {
		// Empty is the legacy v0.1.24 representation of ownership=none.
		if state.PFReferenceToken != "" {
			return fmt.Errorf("legacy empty pf ownership cannot contain a token")
		}
		return nil
	}
	switch state.PFOwnershipState {
	case PFOwnershipNone:
		if state.PFReferenceToken != "" {
			return fmt.Errorf("pf ownership none cannot contain a token")
		}
	case PFOwnershipAcquiring:
		if state.PFReferencesBefore == nil {
			return fmt.Errorf("pf acquiring state requires a before reference snapshot")
		}
		if state.PFReferenceToken != "" {
			return fmt.Errorf("pf acquiring state cannot contain a persisted token")
		}
	case PFOwnershipOwned, PFOwnershipReleasing:
		if !validToken(state.PFReferenceToken) {
			return fmt.Errorf("pf %s state requires a valid token", state.PFOwnershipState)
		}
	default:
		return fmt.Errorf("unknown pf ownership state %q", state.PFOwnershipState)
	}
	if state.PFAnchorLoaded && strings.TrimSpace(state.PFAnchorName) == "" {
		return fmt.Errorf("loaded pf anchor requires an anchor name")
	}
	if state.RecoveryStage != "" {
		switch state.RecoveryStage {
		case RecoveryStageClean, RecoveryStageAcquiring, RecoveryStageActive, RecoveryStageRecovering, RecoveryStageRecoveryRequired:
		default:
			return fmt.Errorf("unknown recovery stage %q", state.RecoveryStage)
		}
	}
	return nil
}

func SaveState(path string, state State) error {
	if state.PFReferenceToken != "" {
		normalized, err := normalizeToken(state.PFReferenceToken)
		if err != nil {
			return err
		}
		state.PFReferenceToken = normalized
	}
	if err := ValidateState(state); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomicFileSynced(path, data, 0o640, ".state-*.tmp")
}

// AuthoritativeStateMeta describes how state.json and runtime-recovery.json were
// reconciled without choosing a stale duplicate.
type AuthoritativeStateMeta struct {
	Exists      bool
	Consistent  bool
	Source      string
	PrimarySeq  uint64
	RecoverySeq uint64
}

// LoadAuthoritativeState reconciles state.json and runtime-recovery.json by
// monotonic JournalSeq, failing closed if either file is corrupt/unreadable or
// both hold distinct content at identical JournalSeq.
func LoadAuthoritativeState(statePath, recoveryPath string) (State, AuthoritativeStateMeta, error) {
	stPrimary, hasPrimary, errPrimary := LoadState(statePath)
	if errPrimary != nil {
		return State{}, AuthoritativeStateMeta{}, fmt.Errorf("RECOVERY_REQUIRED: load state %s: %w", statePath, errPrimary)
	}
	stRecovery, hasRecovery, errRecovery := LoadState(recoveryPath)
	if errRecovery != nil {
		return State{}, AuthoritativeStateMeta{}, fmt.Errorf("RECOVERY_REQUIRED: load recovery journal %s: %w", recoveryPath, errRecovery)
	}
	if !hasPrimary && !hasRecovery {
		return State{}, AuthoritativeStateMeta{}, nil
	}
	if hasPrimary && !hasRecovery {
		return stPrimary, AuthoritativeStateMeta{
			Exists:     true,
			Consistent: false,
			Source:     "state",
			PrimarySeq: stPrimary.JournalSeq,
		}, nil
	}
	if !hasPrimary && hasRecovery {
		return stRecovery, AuthoritativeStateMeta{
			Exists:      true,
			Consistent:  false,
			Source:      "recovery",
			RecoverySeq: stRecovery.JournalSeq,
		}, nil
	}
	if stPrimary.JournalSeq > stRecovery.JournalSeq {
		return stPrimary, AuthoritativeStateMeta{
			Exists:      true,
			Consistent:  false,
			Source:      "state",
			PrimarySeq:  stPrimary.JournalSeq,
			RecoverySeq: stRecovery.JournalSeq,
		}, nil
	}
	if stRecovery.JournalSeq > stPrimary.JournalSeq {
		return stRecovery, AuthoritativeStateMeta{
			Exists:      true,
			Consistent:  false,
			Source:      "recovery",
			PrimarySeq:  stPrimary.JournalSeq,
			RecoverySeq: stRecovery.JournalSeq,
		}, nil
	}
	bPrimary, err := json.Marshal(stPrimary)
	if err != nil {
		return State{}, AuthoritativeStateMeta{}, fmt.Errorf("RECOVERY_REQUIRED: compare primary state: %w", err)
	}
	bRecovery, err := json.Marshal(stRecovery)
	if err != nil {
		return State{}, AuthoritativeStateMeta{}, fmt.Errorf("RECOVERY_REQUIRED: compare recovery state: %w", err)
	}
	if !bytes.Equal(bPrimary, bRecovery) {
		return State{}, AuthoritativeStateMeta{}, fmt.Errorf("RECOVERY_REQUIRED: inconsistent state.json and runtime-recovery.json with equal journal_seq=%d", stPrimary.JournalSeq)
	}
	return stPrimary, AuthoritativeStateMeta{
		Exists:      true,
		Consistent:  true,
		Source:      "both",
		PrimarySeq:  stPrimary.JournalSeq,
		RecoverySeq: stRecovery.JournalSeq,
	}, nil
}

// SaveAuthoritativeState assigns a strictly monotonic JournalSeq and persists the
// write-ahead recovery journal before state.json using atomic synced writes.
func SaveAuthoritativeState(statePath, recoveryPath string, state State, minSeq uint64) (State, error) {
	maxSeq := state.JournalSeq
	if minSeq > maxSeq {
		maxSeq = minSeq
	}
	if existing, ok, err := LoadState(statePath); err == nil && ok && existing.JournalSeq > maxSeq {
		maxSeq = existing.JournalSeq
	}
	if existing, ok, err := LoadState(recoveryPath); err == nil && ok && existing.JournalSeq > maxSeq {
		maxSeq = existing.JournalSeq
	}
	state.JournalSeq = maxSeq + 1
	if err := os.MkdirAll(filepath.Dir(recoveryPath), 0o755); err != nil {
		return state, err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return state, err
	}
	if err := SaveState(recoveryPath, state); err != nil {
		return state, err
	}
	if err := SaveState(statePath, state); err != nil {
		return state, err
	}
	return state, nil
}

// SaveSysctlSnapshot atomically persists sysctl-snapshot.json with file and
// parent-directory fsync durability.
func SaveSysctlSnapshot(path string, snap SysctlSnapshot) error {
	if strings.TrimSpace(snap.IPv4Forwarding.Key) == "" {
		return fmt.Errorf("sysctl snapshot missing ipv4_forwarding key")
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeAtomicFileSynced(path, data, 0o600, ".sysctl-snapshot-*.tmp")
}

// LoadSysctlSnapshot reads sysctl-snapshot.json and distinguishes not-exist
// cleanly from corrupted or unreadable snapshot files.
func LoadSysctlSnapshot(path string) (*SysctlSnapshot, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	var snap SysctlSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, true, fmt.Errorf("parse sysctl snapshot %s: %w", path, err)
	}
	if strings.TrimSpace(snap.IPv4Forwarding.Key) == "" {
		return nil, true, fmt.Errorf("invalid sysctl snapshot %s: missing ipv4_forwarding key", path)
	}
	return &snap, true, nil
}

func writeAtomicFileSynced(path string, data []byte, mode os.FileMode, tempPattern string) error {
	dir := filepath.Dir(path)
	tmp, err := stateCreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := stateRename(tmpPath, path); err != nil {
		return err
	}
	directory, err := stateOpenDir(dir)
	if err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return err
	}
	if err := directory.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validToken(value string) bool {
	_, err := normalizeToken(value)
	return err == nil
}

func normalizeToken(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("PF token is empty")
	}
	base := 10
	digits := value
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		base = 16
		digits = value[2:]
		if len(digits) == 0 || len(digits) > 16 {
			return "", fmt.Errorf("PF token exceeds uint64 range")
		}
		for _, r := range digits {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return "", fmt.Errorf("PF token is not hexadecimal")
			}
		}
	} else {
		for _, r := range digits {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("PF token is not decimal")
			}
		}
	}
	parsed, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return "", fmt.Errorf("PF token is outside uint64 range")
	}
	return strconv.FormatUint(parsed, 10), nil
}

func RemoveState(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
