package controlapi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/vpnprovider"
)

// ProviderRuntimeStatus is the single authoritative runtime state of the active
// custom VPN provider wired into Mihomo.
type ProviderRuntimeStatus struct {
	ActiveProviderID  string                     `json:"active_provider_id,omitempty"`
	ActiveName        string                     `json:"active_name,omitempty"`
	ActiveKind        vpnprovider.ProviderKind   `json:"active_kind,omitempty"`
	ActiveRevision    uint64                     `json:"active_revision,omitempty"`
	EffectiveState    vpnprovider.SelectionState `json:"effective_state"`
	ReadbackOutbound  string                     `json:"readback_outbound,omitempty"`
	LastSwitchedAt    time.Time                  `json:"last_switched_at,omitzero"`
	LastError         string                     `json:"last_error,omitempty"`
	RolledBack        bool                       `json:"rolled_back,omitempty"`
	FailClosedApplied bool                       `json:"fail_closed_applied,omitempty"`
}

// ProviderHotSwitcher executes transactional, rollback-safe hot-switches of
// custom VPN providers into a running Mihomo instance without restarting the Gateway.
type ProviderHotSwitcher struct {
	mu             sync.Mutex
	mihomoBin      string
	workDir        string
	configFilePath string
	apiAddr        string
	apiSecret      string
	opts           mihomo.CustomOutboundOptions

	// Optional overrides for isolated testing; production defaults use real mihomo HTTP API & binary.
	ValidateFn func(ctx context.Context, yamlContent string) error
	ReloadFn   func(ctx context.Context, configPath string) error
	ReadbackFn func(ctx context.Context, groupName string) (string, error)
	ProbeFn    func(ctx context.Context, p vpnprovider.ProviderConfig) error

	lastValidYAML string
	status        ProviderRuntimeStatus
}

func NewProviderHotSwitcher(mihomoBin, workDir, configFilePath, apiAddr, apiSecret string, opts mihomo.CustomOutboundOptions) *ProviderHotSwitcher {
	opts.APIAddr = apiAddr
	opts.APISecret = apiSecret
	return &ProviderHotSwitcher{
		mihomoBin:      mihomoBin,
		workDir:        workDir,
		configFilePath: configFilePath,
		apiAddr:        apiAddr,
		apiSecret:      apiSecret,
		opts:           opts,
		status:         ProviderRuntimeStatus{EffectiveState: vpnprovider.SelectionUnverified},
	}
}

func (h *ProviderHotSwitcher) Status() ProviderRuntimeStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.status
}

func (h *ProviderHotSwitcher) validate(ctx context.Context, yamlContent string) error {
	if h.ValidateFn != nil {
		return h.ValidateFn(ctx, yamlContent)
	}
	if h.mihomoBin == "" || h.workDir == "" {
		return fmt.Errorf("mihomo binary/workdir not configured")
	}
	return mihomo.ValidateConfigWithBinary(ctx, h.mihomoBin, h.workDir, yamlContent)
}

func (h *ProviderHotSwitcher) reload(ctx context.Context, path string) error {
	if h.ReloadFn != nil {
		return h.ReloadFn(ctx, path)
	}
	return mihomo.HotReloadConfigAt(ctx, h.apiAddr, h.apiSecret, path)
}

func (h *ProviderHotSwitcher) readback(ctx context.Context, group string) (string, error) {
	if h.ReadbackFn != nil {
		return h.ReadbackFn(ctx, group)
	}
	return mihomo.ReadActiveProxyFromGroup(ctx, h.apiAddr, h.apiSecret, group)
}

func (h *ProviderHotSwitcher) writeAtomicConfig(yamlContent string) error {
	if err := os.MkdirAll(filepath.Dir(h.configFilePath), 0o700); err != nil {
		return err
	}
	tmp := h.configFilePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(yamlContent), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, h.configFilePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Switch executes: render -> validate (mihomo -t) -> write 0600 -> hot reload ->
// readback -> egress probe -> mark EFFECTIVE; on ANY failure rolls back to the
// last valid config so existing DIRECT and working VPN are never disrupted.
func (h *ProviderHotSwitcher) Switch(ctx context.Context, p vpnprovider.ProviderConfig, secret string) (ProviderRuntimeStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if p.Kind == vpnprovider.ProviderKindTUN {
		return h.status, fmt.Errorf("external macOS VPN TUN requires host route verification, not Mihomo outbound hot-switch")
	}
	yamlContent, err := mihomo.BuildConfigWithCustomOutbound(h.opts, p, secret)
	if err != nil {
		h.status.LastError = err.Error()
		return h.status, err
	}
	if err := h.validate(ctx, yamlContent); err != nil {
		h.status.LastError = err.Error()
		return h.status, err
	}

	prevYAML := h.lastValidYAML
	prevStatus := h.status

	if err := h.writeAtomicConfig(yamlContent); err != nil {
		h.status.LastError = err.Error()
		return h.status, err
	}
	if err := h.reload(ctx, h.configFilePath); err != nil {
		return h.rollbackLocked(ctx, prevYAML, prevStatus, fmt.Errorf("hot-reload failed: %w", err))
	}
	activeNow, err := h.readback(ctx, "open-surge-egress")
	if err != nil {
		return h.rollbackLocked(ctx, prevYAML, prevStatus, fmt.Errorf("readback failed: %w", err))
	}
	if activeNow != p.Name {
		return h.rollbackLocked(ctx, prevYAML, prevStatus, fmt.Errorf("readback mismatch: got %q, want %q", activeNow, p.Name))
	}
	if h.ProbeFn != nil {
		if err := h.ProbeFn(ctx, p); err != nil {
			return h.rollbackLocked(ctx, prevYAML, prevStatus, fmt.Errorf("egress probe failed: %w", err))
		}
	}

	state := vpnprovider.SelectionSelected
	if h.ProbeFn != nil {
		state = vpnprovider.SelectionEffective
	}
	h.lastValidYAML = yamlContent
	h.status = ProviderRuntimeStatus{
		ActiveProviderID: p.ID,
		ActiveName:       p.Name,
		ActiveKind:       p.Kind,
		ActiveRevision:   p.ConfigRevision,
		EffectiveState:   state,
		ReadbackOutbound: activeNow,
		LastSwitchedAt:   time.Now().UTC(),
	}
	return h.status, nil
}

// ClearActiveFailClosed removes the active provider cleanly by switching
// open-surge-egress to REJECT (never silently downgrading VPN traffic to DIRECT).
func (h *ProviderHotSwitcher) ClearActiveFailClosed(ctx context.Context) (ProviderRuntimeStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fcOpts := h.opts
	fcOpts.RejectOnly = true
	yamlContent, err := mihomo.BuildConfigWithCustomOutbound(fcOpts, vpnprovider.ProviderConfig{}, "")
	if err != nil {
		return h.status, err
	}
	if err := h.validate(ctx, yamlContent); err != nil {
		return h.status, err
	}
	if err := h.writeAtomicConfig(yamlContent); err != nil {
		return h.status, err
	}
	if err := h.reload(ctx, h.configFilePath); err != nil {
		return h.status, err
	}
	h.lastValidYAML = yamlContent
	h.status = ProviderRuntimeStatus{
		EffectiveState:    vpnprovider.SelectionUnavailable,
		ReadbackOutbound:  "REJECT",
		FailClosedApplied: true,
		LastSwitchedAt:    time.Now().UTC(),
	}
	return h.status, nil
}

func (h *ProviderHotSwitcher) rollbackLocked(_ context.Context, prevYAML string, prevStatus ProviderRuntimeStatus, cause error) (ProviderRuntimeStatus, error) {
	if prevYAML != "" {
		recCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		var rbErrs []string
		if wErr := h.writeAtomicConfig(prevYAML); wErr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("write failed: %v", wErr))
		} else if rErr := h.reload(recCtx, h.configFilePath); rErr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("reload failed: %v", rErr))
		} else if prevStatus.ReadbackOutbound != "" {
			if rbNow, gErr := h.readback(recCtx, "open-surge-egress"); gErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("readback failed: %v", gErr))
			} else if rbNow != prevStatus.ReadbackOutbound {
				rbErrs = append(rbErrs, fmt.Sprintf("readback mismatch: got %q, want %q", rbNow, prevStatus.ReadbackOutbound))
			}
		}
		if len(rbErrs) > 0 {
			prevStatus.EffectiveState = vpnprovider.SelectionUnavailable
			prevStatus.RolledBack = false
			prevStatus.LastError = fmt.Sprintf("RECOVERY_REQUIRED: switch failed (%v); rollback failed (%s)", cause, fmt.Sprint(rbErrs))
			h.status = prevStatus
			return h.status, fmt.Errorf("%s", prevStatus.LastError)
		}
		prevStatus.RolledBack = true
		prevStatus.LastError = cause.Error()
		h.status = prevStatus
		return h.status, cause
	}
	h.status.EffectiveState = vpnprovider.SelectionUnavailable
	h.status.RolledBack = false
	h.status.LastError = cause.Error()
	return h.status, cause
}
