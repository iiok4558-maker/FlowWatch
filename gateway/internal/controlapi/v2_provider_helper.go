package controlapi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/process"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/vpnprovider"
)

// V2SwitchCustomProviderRequest asks the privileged Helper to atomically switch
// the running Mihomo instance's upstream provider using the FULL authoritative
// production config (preserving TUN, DNS, fake-ip, cn_split, Tailscale guards,
// and per-device selectors).
type V2SwitchCustomProviderRequest struct {
	Provider   vpnprovider.ProviderConfig `json:"provider"`
	Secret     string                     `json:"secret,omitempty"`
	FailClosed bool                       `json:"fail_closed,omitempty"`
}

// V2SwitchCustomProviderResponse reports exact Helper switch, readback, probe,
// and verified rollback outcome.
type V2SwitchCustomProviderResponse struct {
	RuntimeStatus    ProviderRuntimeStatus `json:"runtime_status"`
	ProbeOK          bool                  `json:"probe_ok"`
	ProbeError       string                `json:"probe_error,omitempty"`
	RecoveryRequired bool                  `json:"recovery_required,omitempty"`
}

// V2LedgerV3QueryRequest requests read-only dual-stack statistics directly
// from the authoritative Helper-owned device-traffic.sqlite database.
type V2LedgerV3QueryRequest struct {
	Family string `json:"family"` // all | ipv4 | ipv6
	Window string `json:"window"` // live | 24h
}

// V2LedgerV3StatusResponse is the single authoritative accounting status
// returned by opensurge-helper to opensurge-control (no root DB access needed
// from the unprivileged web process, no arbitrary SQL or paths over IPC).
type V2LedgerV3StatusResponse struct {
	Family              string           `json:"family"`
	Window              string           `json:"window"`
	SchemaVersion       string           `json:"schema_version"`
	SchemaReady         bool             `json:"schema_ready"`
	AccountingEnabled   bool             `json:"accounting_enabled"`
	MeasurementState    string           `json:"measurement_state"`
	LastAttemptAt       time.Time        `json:"last_attempt_at,omitzero"`
	LastSuccessAt       time.Time        `json:"last_success_at,omitzero"`
	LastSampleAt        time.Time        `json:"last_sample_at,omitzero"`
	LastError           string           `json:"last_error,omitempty"`
	Totals              map[string]int64 `json:"totals"`
	IPv4                map[string]int64 `json:"ipv4"`
	IPv6                map[string]int64 `json:"ipv6"`
	LegacyUnknownFamily int64            `json:"legacy_unknown_family"`
	Devices             []map[string]any `json:"devices"`
	CoverageNote        string           `json:"coverage_note"`
}

func defaultProviderProbeURL() string {
	if env := strings.TrimSpace(os.Getenv("FLOWWATCH_PROVIDER_PROBE_URL")); env != "" {
		if u, err := url.Parse(env); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return env
		}
	}
	return "http://cp.cloudflare.com/generate_204"
}

func probeProviderViaMixedPort(ctx context.Context, mixedPort int, probeURL string) error {
	if mixedPort <= 0 || mixedPort > 65535 {
		return fmt.Errorf("invalid mihomo mixed-port %d", mixedPort)
	}
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
	if err != nil {
		return err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   8 * time.Second,
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("probe HTTP status %d", resp.StatusCode)
	}
	return nil
}

// SwitchCustomProvider performs a transactional, full-config hot-switch inside
// the privileged Helper owner: snapshot -> render full mihomo config -> validate
// with mihomo binary -> atomic 0600 write -> PUT /configs?force=true -> readback
// open-surge-egress -> real server-side probe -> verified rollback on any failure.
func (r *V2HelperRuntime) SwitchCustomProvider(ctx context.Context, req V2SwitchCustomProviderRequest) (V2SwitchCustomProviderResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.providerRecoveryRequired {
		st := r.providerRuntimeStatus
		st.EffectiveState = vpnprovider.SelectionUnavailable
		st.LastError = "RECOVERY_REQUIRED: previous provider rollback failed; refusing conflicting switch"
		return V2SwitchCustomProviderResponse{RuntimeStatus: st, RecoveryRequired: true}, fmt.Errorf("%s", st.LastError)
	}
	if !r.state.Running || (!r.state.baseOnly() && !process.IsAlive(r.state.MihomoPID)) {
		st := r.providerRuntimeStatus
		st.EffectiveState = vpnprovider.SelectionUnavailable
		st.LastError = "gateway runtime is not running"
		return V2SwitchCustomProviderResponse{RuntimeStatus: st}, fmt.Errorf("%s", st.LastError)
	}
	if !req.FailClosed && req.Provider.Kind == vpnprovider.ProviderKindTUN {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("external macOS VPN TUN requires host route verification, not Mihomo outbound hot-switch")
	}

	baseCfg, paths, err := r.runtimeMihomoConfigLocked()
	if err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, err
	}
	// Capture recoverable snapshot from the LIVE authoritative config file (handles first switch too!).
	prevBytes, prevReadErr := os.ReadFile(paths.MihomoConfig)
	if prevReadErr != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("cannot read current authoritative mihomo config for recovery snapshot: %w", prevReadErr)
	}
	prevGroupNow, prevGroupErr := mihomo.ReadActiveProxyFromGroup(ctx, baseCfg.Mihomo.APIAddr, baseCfg.Mihomo.Secret, "open-surge-egress")
	if prevGroupErr != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("cannot read current open-surge-egress state before switch: %w", prevGroupErr)
	}
	prevState := r.state
	prevRuntimeStatus := r.providerRuntimeStatus

	snapPath := filepath.Join(paths.Dir, "provider-recovery-snapshot.yaml")
	if err := writeAtomic(snapPath, prevBytes, 0o600); err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("failed to persist recovery snapshot: %w", err)
	}

	// Build FULL authoritative production config (preserving TUN, DNS, fake-ip,
	// cn_split, Tailscale guards, per-device selectors, MANUAL_DIRECT, protected devices).
	candidateCfg := baseCfg
	bundle, err := compileV2DevicePolicyBundle(r.devices)
	if err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("compile enrolled devices: %w", err)
	}
	candidateCfg.DevicePolicy.File = ""
	candidateCfg.DevicePolicy.Bundle = bundle

	wantOutbound := "REJECT"
	if req.FailClosed {
		candidateCfg.UpstreamProxy = config.UpstreamProxyConfig{
			Enabled:                 true,
			Source:                  config.UpstreamProxySourceProvider,
			Mode:                    firstNonEmpty(r.state.PolicyMode, config.UpstreamProxyModeCNSplit),
			Name:                    "REJECT",
			Type:                    "reject",
			TailscaleOuterEndpoints: r.state.TailscaleOuterEndpoints,
			RuntimeEndpoint:         &config.RuntimeProxyEndpoint{FailClosed: true},
		}
	} else {
		p := req.Provider
		p.Secret = req.Secret
		outboundYAML, err := vpnprovider.RenderMihomoOutboundYAML(p)
		if err != nil {
			return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, err
		}
		udp := p.Kind == vpnprovider.ProviderKindSOCKS5
		if p.Native != nil {
			udp = p.Native.UDP
		}
		wantOutbound = p.Name
		candidateCfg.UpstreamProxy = config.UpstreamProxyConfig{
			Enabled:                 true,
			Source:                  config.UpstreamProxySourceProvider,
			Mode:                    firstNonEmpty(r.state.PolicyMode, config.UpstreamProxyModeCNSplit),
			Name:                    p.Name,
			Type:                    string(p.Kind),
			TailscaleOuterEndpoints: r.state.TailscaleOuterEndpoints,
			RuntimeEndpoint: &config.RuntimeProxyEndpoint{
				Server:       p.Server,
				Port:         p.Port,
				UDP:          udp,
				OutboundYAML: outboundYAML,
			},
		}
	}

	rendered, err := mihomo.RenderConfig(candidateCfg)
	if err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, fmt.Errorf("render authoritative mihomo config: %w", err)
	}
	if err := mihomo.ValidateConfigWithBinary(ctx, candidateCfg.Mihomo.Binary, filepath.Dir(paths.MihomoConfig), rendered); err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, err
	}

	// Apply atomically -> hot-reload -> readback -> real server-side probe.
	if err := writeAtomic(paths.MihomoConfig, []byte(rendered), 0o600); err != nil {
		return V2SwitchCustomProviderResponse{RuntimeStatus: r.providerRuntimeStatus}, err
	}
	if err := mihomo.HotReloadConfig(ctx, candidateCfg); err != nil {
		return r.rollbackHelperSwitchLocked(paths, baseCfg, prevBytes, prevGroupNow, prevState, prevRuntimeStatus, fmt.Errorf("hot-reload failed: %w", err))
	}
	activeNow, err := mihomo.ReadActiveProxyFromGroup(ctx, candidateCfg.Mihomo.APIAddr, candidateCfg.Mihomo.Secret, "open-surge-egress")
	if err != nil {
		return r.rollbackHelperSwitchLocked(paths, baseCfg, prevBytes, prevGroupNow, prevState, prevRuntimeStatus, fmt.Errorf("readback failed: %w", err))
	}
	if activeNow != wantOutbound {
		return r.rollbackHelperSwitchLocked(paths, baseCfg, prevBytes, prevGroupNow, prevState, prevRuntimeStatus, fmt.Errorf("readback mismatch: got %q, want %q", activeNow, wantOutbound))
	}

	// Re-sync per-device selectors against the reloaded Mihomo without restarting Gateway.
	if !r.state.baseOnly() && len(r.devices) > 0 {
		_ = r.syncMihomoDeviceSelectorsLocked(ctx, candidateCfg)
	}

	probeOK := false
	probeErrMsg := ""
	if !req.FailClosed {
		probeFn := r.providerProbeFn
		if probeFn == nil {
			probeURL := defaultProviderProbeURL()
			probeFn = func(pCtx context.Context, _ vpnprovider.ProviderConfig) error {
				return probeProviderViaMixedPort(pCtx, candidateCfg.Mihomo.MixedPort, probeURL)
			}
		}
		if err := probeFn(ctx, req.Provider); err != nil {
			probeErrMsg = err.Error()
			return r.rollbackHelperSwitchLocked(paths, baseCfg, prevBytes, prevGroupNow, prevState, prevRuntimeStatus, fmt.Errorf("server-side egress probe failed: %w", err))
		}
		probeOK = true
	}

	now := time.Now().UTC()
	var nextStatus ProviderRuntimeStatus
	if req.FailClosed {
		nextStatus = ProviderRuntimeStatus{
			EffectiveState:    vpnprovider.SelectionUnavailable,
			ReadbackOutbound:  "REJECT",
			FailClosedApplied: true,
			LastSwitchedAt:    now,
		}
		r.state.ActiveProviderID = ""
		r.state.ActiveProviderName = "REJECT"
		r.state.ActiveProviderKind = "reject"
		r.state.ProviderHost = ""
		r.state.ProviderPort = 0
		r.state.ProviderUDP = false
		r.state.ProviderOutboundYAML = ""
		r.state.ProviderFailClosed = true
	} else {
		udp := req.Provider.Kind == vpnprovider.ProviderKindSOCKS5
		if req.Provider.Native != nil {
			udp = req.Provider.Native.UDP
		}
		nextStatus = ProviderRuntimeStatus{
			ActiveProviderID: req.Provider.ID,
			ActiveName:       req.Provider.Name,
			ActiveKind:       req.Provider.Kind,
			ActiveRevision:   req.Provider.ConfigRevision,
			EffectiveState:   vpnprovider.SelectionEffective,
			ReadbackOutbound: activeNow,
			LastSwitchedAt:   now,
		}
		r.state.ActiveProviderID = req.Provider.ID
		r.state.ActiveProviderName = req.Provider.Name
		r.state.ActiveProviderKind = string(req.Provider.Kind)
		r.state.ProviderSource = "custom"
		r.state.ProviderHost = req.Provider.Server
		r.state.ProviderPort = req.Provider.Port
		r.state.ProviderUDP = udp
		r.state.ProviderOutboundYAML = candidateCfg.UpstreamProxy.RuntimeEndpoint.OutboundYAML
		r.state.ProviderFailClosed = false
	}
	r.providerRuntimeStatus = nextStatus
	r.providerRecoveryRequired = false
	_ = os.Remove(snapPath)
	return V2SwitchCustomProviderResponse{
		RuntimeStatus: nextStatus,
		ProbeOK:       probeOK,
		ProbeError:    probeErrMsg,
	}, nil
}

// rollbackHelperSwitchLocked executes rollback using an independent recovery
// context and sets RolledBack=true ONLY after write, reload, readback, and
// base-gateway liveness checks ALL succeed. Otherwise marks RECOVERY_REQUIRED.
func (r *V2HelperRuntime) rollbackHelperSwitchLocked(
	paths runtime.Paths,
	baseCfg config.Config,
	prevBytes []byte,
	prevGroupNow string,
	prevState V2RuntimeState,
	prevRuntimeStatus ProviderRuntimeStatus,
	cause error,
) (V2SwitchCustomProviderResponse, error) {
	recCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	var errs []string
	if err := writeAtomic(paths.MihomoConfig, prevBytes, 0o600); err != nil {
		errs = append(errs, fmt.Sprintf("write rollback config: %v", err))
	} else if err := mihomo.HotReloadConfig(recCtx, baseCfg); err != nil {
		errs = append(errs, fmt.Sprintf("reload rollback config: %v", err))
	} else {
		nowGroup, rbErr := mihomo.ReadActiveProxyFromGroup(recCtx, baseCfg.Mihomo.APIAddr, baseCfg.Mihomo.Secret, "open-surge-egress")
		if rbErr != nil {
			errs = append(errs, fmt.Sprintf("readback after rollback: %v", rbErr))
		} else if prevGroupNow != "" && nowGroup != prevGroupNow {
			errs = append(errs, fmt.Sprintf("readback after rollback mismatch: got %q, want %q", nowGroup, prevGroupNow))
		}
	}
	if !prevState.baseOnly() && !process.IsAlive(prevState.MihomoPID) {
		errs = append(errs, "mihomo process is not alive after rollback")
	}

	if len(errs) > 0 {
		r.providerRecoveryRequired = true
		failStatus := prevRuntimeStatus
		failStatus.EffectiveState = vpnprovider.SelectionUnavailable
		failStatus.RolledBack = false
		failStatus.LastError = fmt.Sprintf("RECOVERY_REQUIRED: switch failed (%v); rollback failed (%s)", cause, strings.Join(errs, "; "))
		r.providerRuntimeStatus = failStatus
		return V2SwitchCustomProviderResponse{
			RuntimeStatus:    failStatus,
			RecoveryRequired: true,
		}, fmt.Errorf("%s", failStatus.LastError)
	}

	r.state = prevState
	okStatus := prevRuntimeStatus
	if okStatus.ReadbackOutbound == "" {
		okStatus.ReadbackOutbound = prevGroupNow
	}
	okStatus.RolledBack = true
	okStatus.LastError = cause.Error()
	r.providerRuntimeStatus = okStatus
	return V2SwitchCustomProviderResponse{
		RuntimeStatus: okStatus,
	}, cause
}

// LedgerV3Status returns the single authoritative dual-stack ledger state from
// inside the privileged Helper runtime without exposing root DB files to Web Control.
func (r *V2HelperRuntime) LedgerV3Status(ctx context.Context, req V2LedgerV3QueryRequest) V2LedgerV3StatusResponse {
	r.mu.Lock()
	cfg, _, cfgErr := r.loadEffectiveConfig()
	dbPath := ""
	if r.ledger != nil {
		dbPath = r.ledger.dbPath
	}
	lastAttempt := r.ledgerV3LastAttemptAt
	lastSuccess := r.ledgerV3LastSuccessAt
	lastState := r.ledgerV3LastState
	lastErr := r.ledgerV3LastErr
	r.mu.Unlock()

	family := strings.ToLower(strings.TrimSpace(req.Family))
	if family != "ipv4" && family != "ipv6" {
		family = "all"
	}
	window := strings.ToLower(strings.TrimSpace(req.Window))
	if window != "live" && window != "24h" {
		window = "24h"
	}
	accountingEnabled := true
	if cfgErr == nil {
		accountingEnabled = cfg.TrafficAccounting.IsEnabled()
	}

	v4 := map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0}
	v6 := map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0}
	devicesOut := []map[string]any{}
	legacyUnknownFamily := int64(0)

	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	if window == "live" {
		cutoff = time.Now().UTC().Add(-5 * time.Minute)
	}

	schemaReady := false
	state := lastState
	if dbPath == "" {
		state = MeasurementStateSchemaNotReady
	} else {
		ready, sErr := HasLedgerV3EventsTable(ctx, dbPath)
		if sErr != nil {
			state = MeasurementStateUnavailable
			lastErr = sErr.Error()
		} else if !ready {
			state = MeasurementStateSchemaNotReady
		} else {
			schemaReady = true
			rows, qErr := queryLedgerV3Filtered(ctx, dbPath, family, cutoff)
			if qErr != nil {
				state = MeasurementStateUnavailable
				lastErr = qErr.Error()
			} else {
				devAgg := map[string]map[string]int64{}
				for _, row := range rows {
					key := strings.ToLower(strings.TrimSpace(row.RouteType))
					if key != "direct" && key != "vpn" && key != "unknown" {
						key = "unknown"
					}
					tot := row.UploadBytes + row.DownloadBytes
					switch row.IPVersion {
					case 4:
						v4[key] += tot
						v4["upload"] += row.UploadBytes
						v4["download"] += row.DownloadBytes
						v4["total"] += tot
					case 6:
						v6[key] += tot
						v6["upload"] += row.UploadBytes
						v6["download"] += row.DownloadBytes
						v6["total"] += tot
					default:
						legacyUnknownFamily += tot
					}
					if family == "all" || (family == "ipv4" && row.IPVersion == 4) || (family == "ipv6" && row.IPVersion == 6) {
						d := devAgg[row.DeviceID]
						if d == nil {
							d = map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0}
							devAgg[row.DeviceID] = d
						}
						d[key] += tot
						d["upload"] += row.UploadBytes
						d["download"] += row.DownloadBytes
						d["total"] += tot
					}
				}
				for devID, d := range devAgg {
					devicesOut = append(devicesOut, map[string]any{
						"device_id": devID,
						"direct":    d["direct"],
						"vpn":       d["vpn"],
						"unknown":   d["unknown"],
						"upload":    d["upload"],
						"download":  d["download"],
						"total":     d["total"],
					})
				}
				if lastSuccess.IsZero() {
					state = MeasurementStateUnavailable
				} else if time.Since(lastSuccess) > 2*time.Minute {
					state = MeasurementStateUnknown
				} else if state == "" {
					state = MeasurementStateUnknown
				}
			}
		}
	}

	selected := map[string]int64{
		"direct":   v4["direct"] + v6["direct"],
		"vpn":      v4["vpn"] + v6["vpn"],
		"unknown":  v4["unknown"] + v6["unknown"] + legacyUnknownFamily,
		"upload":   v4["upload"] + v6["upload"],
		"download": v4["download"] + v6["download"],
		"total":    v4["total"] + v6["total"] + legacyUnknownFamily,
	}
	if family == "ipv4" {
		selected = v4
	} else if family == "ipv6" {
		selected = v6
	}
	if state == "" {
		state = MeasurementStateUnavailable
	}
	return V2LedgerV3StatusResponse{
		Family:              family,
		Window:              window,
		SchemaVersion:       "v3",
		SchemaReady:         schemaReady,
		AccountingEnabled:   accountingEnabled,
		MeasurementState:    state,
		LastAttemptAt:       lastAttempt,
		LastSuccessAt:       lastSuccess,
		LastSampleAt:        lastSuccess,
		LastError:           lastErr,
		Totals:              selected,
		IPv4:                v4,
		IPv6:                v6,
		LegacyUnknownFamily: legacyUnknownFamily,
		Devices:             devicesOut,
		CoverageNote:        "仅统计经过 FlowWatch 的连接；未接管或缺少采样的 IPv6 流量不计为 DIRECT 或零。",
	}
}
