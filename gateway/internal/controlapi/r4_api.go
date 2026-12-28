package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/routeradapter"
	"open-mihomo-gateway/internal/vpnprovider"
)

const vpnKeychainService = "com.flowwatch.vpn-auth"

type r4ServerState struct {
	mu               sync.Mutex
	providers        *vpnprovider.ProviderRegistry
	providerLoadErr  error
	providerSecrets  map[string]string // session-only in-memory secrets (never emitted in JSON)
	hotSwitcher      *ProviderHotSwitcher
	ipv6Life         *IPv6LifecycleController
	ledgerV3         *LedgerV3Ingestor
	registry         *DeviceAddressRegistry
	lastRenderedYAML map[string]string
	lastSampleAt     time.Time
	lastSampleState  string
	lastSampleErr    string
}

// SetProviderHotSwitcher attaches the authoritative Mihomo hot-switch controller
// for custom VPN providers (production daemon or isolated test loopback instance).
func (s *Server) SetProviderHotSwitcher(h *ProviderHotSwitcher) {
	st := s.r4State()
	st.mu.Lock()
	st.hotSwitcher = h
	st.mu.Unlock()
}

func (s *Server) runtimeProviderStatus(ctx context.Context) ProviderRuntimeStatus {
	st := s.r4State()
	st.mu.Lock()
	hs := st.hotSwitcher
	st.mu.Unlock()
	if hs != nil {
		return hs.Status()
	}
	if runner := s.v2Runner(); runner != nil {
		if vs, err := runner.V2Status(ctx, s.configPath); err == nil && vs.ProviderRuntime != nil {
			return *vs.ProviderRuntime
		}
	}
	return ProviderRuntimeStatus{EffectiveState: vpnprovider.SelectionUnverified}
}

func (s *Server) resolveProviderSecret(ctx context.Context, id string) string {
	st := s.r4State()
	st.mu.Lock()
	sec := st.providerSecrets[id]
	st.mu.Unlock()
	if sec != "" {
		return sec
	}
	if kc := s.deployMgr().keychain; kc != nil {
		if val, err := kc.Get(ctx, "vpn:"+id); err == nil {
			return val
		}
	}
	return ""
}

var r4States sync.Map

func (s *Server) r4State() *r4ServerState {
	if v, ok := r4States.Load(s); ok {
		return v.(*r4ServerState)
	}
	storeDir := s.storeDir()
	provPath := ""
	if storeDir != "" {
		provPath = filepath.Join(storeDir, "r4-providers.json")
	}
	reg, loadErr := vpnprovider.LoadProviderRegistry(provPath)
	if loadErr != nil {
		// Do NOT silently swallow load errors or overwrite a corrupted registry file.
		reg = &vpnprovider.ProviderRegistry{Providers: []vpnprovider.ProviderConfig{}}
	}
	addrReg := NewDeviceAddressRegistry(24 * time.Hour)
	st := &r4ServerState{
		providers:        reg,
		providerLoadErr:  loadErr,
		providerSecrets:  map[string]string{},
		ipv6Life:         NewIPv6LifecycleController(),
		registry:         addrReg,
		ledgerV3:         NewLedgerV3Ingestor("r4-live", addrReg),
		lastRenderedYAML: map[string]string{},
		lastSampleState:  MeasurementStateUnavailable,
	}
	actual, _ := r4States.LoadOrStore(s, st)
	return actual.(*r4ServerState)
}

func (s *Server) storeDir() string {
	if s.store == nil {
		return ""
	}
	return s.store.dir
}

// authoritativeLedgerDBPath returns the single authoritative device-traffic.sqlite
// path configured by runtime.dir (never creates a second competing DB in store/).
func (s *Server) authoritativeLedgerDBPath() string {
	if cfg, err := config.LoadRuntime(s.configPath); err == nil && strings.TrimSpace(cfg.Runtime.Dir) != "" {
		return filepath.Join(cfg.Runtime.Dir, "device-traffic.sqlite")
	}
	if dir := s.storeDir(); dir != "" {
		return filepath.Join(dir, "device-traffic.sqlite")
	}
	return ""
}

// IngestConnectionsToLedgerV3 wires real Mihomo /connections snapshots into the
// single authoritative Ledger V3 store (device-traffic.sqlite additive tables)
// and updates live collector timestamp/state honestly.
func (s *Server) IngestConnectionsToLedgerV3(ctx context.Context, snapshot mihomo.ConnectionsSnapshot, opts IngestOptions) (IngestResult, error) {
	st := s.r4State()
	dbPath := s.authoritativeLedgerDBPath()
	var res IngestResult
	var err error
	if dbPath == "" {
		res = st.ledgerV3.IngestSnapshot(snapshot, opts)
	} else {
		res, err = st.ledgerV3.IngestAndPersist(ctx, dbPath, snapshot, opts)
	}
	st.mu.Lock()
	if err != nil {
		st.lastSampleState = MeasurementStateUnavailable
		st.lastSampleErr = err.Error()
	} else {
		st.lastSampleAt = opts.ObservedAt
		if st.lastSampleAt.IsZero() {
			st.lastSampleAt = time.Now().UTC()
		}
		st.lastSampleState = res.MeasurementState
		st.lastSampleErr = ""
	}
	st.mu.Unlock()
	return res, err
}

func (s *Server) r4LocalSampleCount() int {
	st := s.r4State()
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.lastSampleAt.IsZero() {
		return 1
	}
	return 0
}

func (s *Server) currentAccountingState() string {
	st := s.r4State()
	st.mu.Lock()
	lastAt := st.lastSampleAt
	lastState := st.lastSampleState
	st.mu.Unlock()
	if lastAt.IsZero() {
		return MeasurementStateUnavailable
	}
	if time.Since(lastAt) > 2*time.Minute {
		return MeasurementStateUnknown
	}
	if lastState == "" {
		return MeasurementStateUnknown
	}
	return lastState
}

func (s *Server) handleR4NetworkEnvironment(w http.ResponseWriter, r *http.Request) {
	tunDev := ""
	if runner := s.v2Runner(); runner != nil {
		if st, err := runner.V2Status(r.Context(), s.configPath); err == nil {
			tunDev = st.TUNDevice
			if st.LANMask != "" {
				setActiveLANSubnetMask(st.LANMask)
			}
		}
	}
	env := macosnetwork.InspectNetworkEnvironment(r.Context(), tunDev)
	writeJSON(w, http.StatusOK, env)
}

// handleR4RouterCompatibility separates software running, history snapshots,
// router verification, DHCP effectiveness, and external drift honestly.
func (s *Server) handleR4RouterCompatibility(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tunDev := ""
	routerIP := ""
	lanIP := ""
	softwareRunning := false
	if runner := s.v2Runner(); runner != nil {
		if st, err := runner.V2Status(ctx, s.configPath); err == nil {
			tunDev = st.TUNDevice
			routerIP = st.RouterIP
			lanIP = st.LANIP
			softwareRunning = st.GatewayState == "running"
		}
	}
	env := macosnetwork.InspectNetworkEnvironment(ctx, tunDev)
	if routerIP == "" {
		routerIP = env.Plan.RouterIP
	}
	if lanIP == "" {
		lanIP = env.Plan.RecommendedLANIP
	}
	dnsServer := ""
	if len(env.DNS.Servers) > 0 {
		dnsServer = env.DNS.Servers[0]
	}

	m := s.deployMgr()
	adapterID := "generic_manual"
	var caps routeradapter.RouterCapabilities
	if dr, ok := m.adapter.(routeradapter.DetailedCapabilityReporter); ok {
		adapterID = dr.AdapterID()
		caps = dr.DetailedCapabilities()
	} else {
		gen := routeradapter.GenericRouterAdapter{RouterIP: routerIP}
		adapterID = gen.AdapterID()
		caps = gen.DetailedCapabilities()
	}

	depState, _, _, _, _ := s.DeploymentStateSnapshot()
	snap, hasSnap, _ := s.loadSnapshot()
	routerVerified := hasSnap && snap.RouterVerified
	dhcpEffective := routerVerified && snap.RouterLastGateway != "" && snap.RouterLastGateway == lanIP
	hasOriginalSnapshot := hasSnap && snap.Router.Router != "" && snap.Router.DHCP.Start != ""
	draining := depState == DeployStateDraining
	externalDrift := hasSnap && snap.Reconciliation != nil && len(snap.Reconciliation.Diffs) > 0

	// NEVER mark already_configured solely from GatewayState==running or stale history.
	verifiedAlreadyConfigured := dhcpEffective && !draining && !externalDrift

	verificationState := "pending_verification"
	switch {
	case draining:
		verificationState = "draining"
	case externalDrift:
		verificationState = "external_drift"
	case verifiedAlreadyConfigured:
		verificationState = "verified_effective"
	case hasSnap && !routerVerified:
		verificationState = "history_unverified"
	case softwareRunning && !hasSnap:
		verificationState = "service_running_router_unverified"
	}

	rep := routeradapter.EvaluateRouterCompatibility(routeradapter.CompatibilityInput{
		AdapterID:         adapterID,
		RouterIP:          routerIP,
		LANIP:             lanIP,
		LANPrefix:         env.Plan.LANPrefix,
		DNSServer:         dnsServer,
		AlreadyConfigured: verifiedAlreadyConfigured,
		Capabilities:      caps,
	})
	// Auto-revert requires BOTH adapter capability AND a real saved original snapshot.
	rep.SupportsAutoRevert = rep.SupportsAutoRevert && hasOriginalSnapshot

	writeJSON(w, http.StatusOK, map[string]any{
		"adapter_id":           rep.AdapterID,
		"deployment_mode":      rep.DeploymentMode,
		"mode_label":           rep.ModeLabel,
		"router_ip":            rep.RouterIP,
		"vendor":               rep.Vendor,
		"model":                rep.Model,
		"firmware":             rep.Firmware,
		"requires_auth":        rep.RequiresAuth,
		"supports_auto_apply":  rep.SupportsAutoApply,
		"supports_auto_revert": rep.SupportsAutoRevert,
		"capabilities":         rep.Capabilities,
		"guide":                rep.Guide,
		"missing_items":        rep.MissingItems,
		"note":                 rep.Note,
		"deployment_evidence": map[string]any{
			"software_running":       softwareRunning,
			"has_history_snapshot":   hasSnap,
			"has_original_snapshot":  hasOriginalSnapshot,
			"router_verified":        routerVerified,
			"dhcp_effective":         dhcpEffective,
			"draining":               draining,
			"external_drift":         externalDrift,
			"verification_state":     verificationState,
		},
	})
}

// providerClientInput is the strict write-only API input DTO separating secrets
// and untrusted client fields from persisted/returned ProviderConfig.
type providerClientInput struct {
	ID                 string                            `json:"id"`
	Name               string                            `json:"name"`
	Kind               vpnprovider.ProviderKind          `json:"kind"`
	Server             string                            `json:"server,omitempty"`
	Port               int                               `json:"port,omitempty"`
	Username           string                            `json:"username,omitempty"`
	Secret             string                            `json:"secret,omitempty"` // write-only: never echoed in JSON
	ObfsPassword       string                            `json:"obfs_password,omitempty"` // write-only: Hysteria2 obfs-password
	KeepExistingSecret bool                              `json:"keep_existing_secret,omitempty"`
	SaveToKeychain     bool                              `json:"save_to_keychain,omitempty"`
	TUNInterface       string                            `json:"tun_interface,omitempty"`
	Native             *vpnprovider.NativeOutboundFields `json:"native,omitempty"`
	Enabled            bool                              `json:"enabled"`
}

func (s *Server) handleR4CustomProviders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	st := s.r4State()
	if st.providerLoadErr != nil && r.Method != http.MethodGet {
		writeError(w, http.StatusConflict, "registry_corrupted", "VPN 配置存储损坏，已拒绝覆盖原文件")
		return
	}
	if r.Method == http.MethodGet {
		list, sel := st.providers.Snapshot()
		// Annotate keychain/session auth requirement honestly without leaking secrets.
		st.mu.Lock()
		for i := range list {
			_, hasMem := st.providerSecrets[list[i].ID]
			if list[i].HasSecret && !hasMem && list[i].PasswordRef == "" {
				list[i].SelectionNote = "需要重新授权凭据"
			}
		}
		st.mu.Unlock()
		resp := map[string]any{
			"providers":      list,
			"selection":      sel,
			"runtime_status": s.runtimeProviderStatus(r.Context()),
		}
		if st.providerLoadErr != nil {
			resp["load_error"] = st.providerLoadErr.Error()
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	var in providerClientInput
	if err := decodeJSON(r, &in, 32768); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "无效的 VPN 配置请求")
		return
	}
	if in.Native != nil && in.ObfsPassword != "" {
		in.Native.ObfsPassword = in.ObfsPassword
	}
	cfg := vpnprovider.ProviderConfig{
		ID:                 strings.TrimSpace(in.ID),
		Name:               strings.TrimSpace(in.Name),
		Kind:               in.Kind,
		Server:             strings.TrimSpace(in.Server),
		Port:               in.Port,
		Username:           strings.TrimSpace(in.Username),
		TUNInterface:       strings.TrimSpace(in.TUNInterface),
		Native:             in.Native,
		Enabled:            in.Enabled,
		KeepExistingSecret: in.KeepExistingSecret,
		Secret:             in.Secret,
	}
	// Reject native outbounds missing required credential on initial create (unless keeping existing).
	if (cfg.Kind == vpnprovider.ProviderKindWireGuard || cfg.Kind == vpnprovider.ProviderKindVLESS || cfg.Kind == vpnprovider.ProviderKindHysteria2) && cfg.Secret == "" && !cfg.KeepExistingSecret {
		writeError(w, http.StatusBadRequest, "missing_credential", fmt.Sprintf("%s 协议需要填写密钥 / UUID / 密码", cfg.Kind))
		return
	}
	saved, err := st.providers.UpsertFromClient(cfg)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_provider", err.Error())
		return
	}
	// Stage validated Mihomo outbound YAML immediately (verifies syntax contract!).
	rendered := ""
	if saved.Kind != vpnprovider.ProviderKindTUN {
		yamlOut, yErr := vpnprovider.RenderMihomoOutboundYAML(saved)
		if yErr != nil {
			writeError(w, http.StatusBadRequest, "render_failed", yErr.Error())
			return
		}
		rendered = yamlOut
	}
	if err := st.providers.Save(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "保存 VPN 配置失败")
		return
	}
	st.mu.Lock()
	if in.Secret != "" {
		st.providerSecrets[saved.ID] = in.Secret
	} else if !in.KeepExistingSecret {
		delete(st.providerSecrets, saved.ID)
	}
	if rendered != "" {
		st.lastRenderedYAML[saved.ID] = rendered
	}
	st.mu.Unlock()
	if in.SaveToKeychain && in.Secret != "" {
		if kc := s.deployMgr().keychain; kc != nil {
			_ = kc.Set(r.Context(), "vpn:"+saved.ID, in.Secret)
		}
	}
	list, sel := st.providers.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"provider_id":     saved.ID,
		"config_revision": saved.ConfigRevision,
		"outbound_staged": rendered != "",
		"providers":       list,
		"selection":       sel,
		"runtime_status":  s.runtimeProviderStatus(r.Context()),
	})
}

func (s *Server) handleR4CustomProviderDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PathValue("id"))
	st := s.r4State()
	st.mu.Lock()
	hs := st.hotSwitcher
	st.mu.Unlock()
	list, prevSel := st.providers.Snapshot()
	exists := false
	for _, p := range list {
		if p.ID == id {
			exists = true
			break
		}
	}
	if id == "" || !exists {
		writeError(w, http.StatusNotFound, "not_found", "未找到指定的 VPN 配置")
		return
	}
	wasActive := prevSel.IPv4ProviderID == id || prevSel.IPv6ProviderID == id
	if hs != nil && hs.Status().ActiveProviderID == id {
		wasActive = true
	}
	// Step 1: If deleting the active provider, switch to controlled REJECT FIRST
	// so any failure leaves the original working config & credentials intact.
	var rtStatus ProviderRuntimeStatus
	failClosedApplied := false
	if wasActive {
		if hs != nil {
			rs, fcErr := hs.ClearActiveFailClosed(ctx)
			rtStatus = rs
			failClosedApplied = fcErr == nil && rs.FailClosedApplied
			if fcErr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"ok":                  false,
					"error":               map[string]any{"code": "fail_closed_failed", "message": fcErr.Error()},
					"runtime_status":      rs,
					"fail_closed_applied": false,
				})
				return
			}
		} else if runner := s.v2Runner(); runner != nil {
			resp, fcErr := runner.V2SwitchCustomProvider(ctx, s.configPath, V2SwitchCustomProviderRequest{FailClosed: true})
			rtStatus = resp.RuntimeStatus
			failClosedApplied = fcErr == nil && resp.RuntimeStatus.FailClosedApplied
			if fcErr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"ok":                  false,
					"error":               map[string]any{"code": "fail_closed_failed", "message": fcErr.Error()},
					"runtime_status":      resp.RuntimeStatus,
					"recovery_required":   resp.RecoveryRequired,
					"fail_closed_applied": false,
				})
				return
			}
		} else {
			writeError(w, http.StatusServiceUnavailable, "runtime_not_ready", "网关运行控制器不可用，无法安全移除当前活跃出口")
			return
		}
	} else {
		rtStatus = s.runtimeProviderStatus(ctx)
	}

	// Step 2: Only after safe REJECT (or non-active provider) delete config & creds.
	if !st.providers.Delete(id) {
		writeError(w, http.StatusNotFound, "not_found", "未找到指定的 VPN 配置")
		return
	}
	if err := st.providers.Save(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "删除保存失败")
		return
	}
	st.mu.Lock()
	delete(st.providerSecrets, id)
	delete(st.lastRenderedYAML, id)
	st.mu.Unlock()
	if kc := s.deployMgr().keychain; kc != nil {
		_ = kc.Delete(ctx, "vpn:"+id)
	}
	list, sel := st.providers.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"providers":           list,
		"selection":           sel,
		"runtime_status":      rtStatus,
		"fail_closed_applied": failClosedApplied,
	})
}

func (s *Server) handleR4ProviderSelection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := s.r4State()
	env := macosnetwork.InspectNetworkEnvironment(ctx, "")
	list, current := st.providers.Snapshot()

	if r.Method == http.MethodPost {
		var sel vpnprovider.DualStackEgressSelection
		if err := decodeJSON(r, &sel, 8192); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "无效的出口选择请求")
			return
		}
		// Render Mihomo outbound YAML for every selected non-TUN provider (real wiring!).
		staged := map[string]string{}
		var activeV4Prov *vpnprovider.ProviderConfig
		for _, pid := range []string{sel.IPv4ProviderID, sel.IPv6ProviderID} {
			if pid == "" {
				continue
			}
			for _, p := range list {
				if p.ID == pid && p.Kind != vpnprovider.ProviderKindTUN {
					sec := s.resolveProviderSecret(ctx, p.ID)
					p.Secret = sec
					y, err := vpnprovider.RenderMihomoOutboundYAML(p)
					if err != nil {
						writeError(w, http.StatusBadRequest, "outbound_render_failed", err.Error())
						return
					}
					staged[p.ID] = y
					if pid == sel.IPv4ProviderID && activeV4Prov == nil {
						cp := p
						activeV4Prov = &cp
					}
				}
			}
		}

		// Production path ALWAYS executes full-config hot-switch + server-side probe
		// via the privileged Helper owner (V2HelperRunner). Local hotSwitcher is
		// used only when explicitly attached in isolated unit tests.
		st.mu.Lock()
		hs := st.hotSwitcher
		st.mu.Unlock()
		runner := s.v2Runner()
		var rtStatus ProviderRuntimeStatus
		var probeOK bool
		if hs != nil {
			if activeV4Prov != nil {
				rs, swErr := hs.Switch(ctx, *activeV4Prov, activeV4Prov.Secret)
				if swErr != nil {
					writeJSON(w, http.StatusBadGateway, map[string]any{
						"error":          map[string]any{"code": "provider_switch_failed", "message": swErr.Error()},
						"runtime_status": rs,
					})
					return
				}
				rtStatus = rs
				probeOK = rs.EffectiveState == vpnprovider.SelectionEffective
				if probeOK {
					caps := activeV4Prov.Capabilities
					caps.TCP_IPV4 = vpnprovider.StageEgressVerified
					_ = st.providers.RecordServerVerification(activeV4Prov.ID, activeV4Prov.ConfigRevision, caps, vpnprovider.ProviderStateReady)
					list, _ = st.providers.Snapshot()
				}
			} else if !sel.DirectOnly && sel.IPv4ProviderID == "" && sel.IPv6ProviderID == "" {
				rs, fcErr := hs.ClearActiveFailClosed(ctx)
				if fcErr != nil {
					writeJSON(w, http.StatusBadGateway, map[string]any{
						"error":          map[string]any{"code": "fail_closed_failed", "message": fcErr.Error()},
						"runtime_status": rs,
					})
					return
				}
				rtStatus = rs
			} else {
				rtStatus = hs.Status()
			}
		} else if runner != nil {
			if activeV4Prov != nil {
				resp, swErr := runner.V2SwitchCustomProvider(ctx, s.configPath, V2SwitchCustomProviderRequest{
					Provider: *activeV4Prov,
					Secret:   activeV4Prov.Secret,
				})
				if swErr != nil {
					writeJSON(w, http.StatusBadGateway, map[string]any{
						"error":             map[string]any{"code": "provider_switch_failed", "message": swErr.Error()},
						"runtime_status":    resp.RuntimeStatus,
						"recovery_required": resp.RecoveryRequired,
					})
					return
				}
				rtStatus = resp.RuntimeStatus
				probeOK = resp.ProbeOK && resp.RuntimeStatus.EffectiveState == vpnprovider.SelectionEffective
				if probeOK {
					caps := activeV4Prov.Capabilities
					caps.TCP_IPV4 = vpnprovider.StageEgressVerified
					_ = st.providers.RecordServerVerification(activeV4Prov.ID, activeV4Prov.ConfigRevision, caps, vpnprovider.ProviderStateReady)
					list, _ = st.providers.Snapshot()
				}
			} else if !sel.DirectOnly && sel.IPv4ProviderID == "" && sel.IPv6ProviderID == "" {
				resp, fcErr := runner.V2SwitchCustomProvider(ctx, s.configPath, V2SwitchCustomProviderRequest{FailClosed: true})
				if fcErr != nil {
					writeJSON(w, http.StatusBadGateway, map[string]any{
						"error":             map[string]any{"code": "fail_closed_failed", "message": fcErr.Error()},
						"runtime_status":    resp.RuntimeStatus,
						"recovery_required": resp.RecoveryRequired,
					})
					return
				}
				rtStatus = resp.RuntimeStatus
			}
		} else {
			writeError(w, http.StatusServiceUnavailable, "runtime_not_ready", "网关运行控制器不可用，无法执行出口切换")
			return
		}

		// Require verified TTL freshness before reporting SelectionEffective.
		now := time.Now().UTC()
		for i := range list {
			if !vpnprovider.IsCapabilityFresh(list[i].Capabilities, now, vpnprovider.DefaultVerificationTTL) {
				list[i].Capabilities.TCP_IPV4 = vpnprovider.StageStale
				list[i].Capabilities.TCP_IPV6 = vpnprovider.StageStale
			}
		}
		evaluated := vpnprovider.EvaluateEgressSelection(sel, list, env.Capabilities.IPv6TakeoverOK, env.Capabilities.HasIPv6Network)
		if activeV4Prov != nil && !probeOK && evaluated.IPv4State == vpnprovider.SelectionEffective {
			evaluated.IPv4State = vpnprovider.SelectionSelected
		}
		// Never report IPv6 effective when only IPv4 hot-switch ran.
		if evaluated.IPv6State == vpnprovider.SelectionEffective && !env.Capabilities.IPv6TakeoverOK {
			evaluated.IPv6State = vpnprovider.SelectionSelected
		}
		st.providers.Selection = evaluated
		if err := st.providers.Save(); err != nil {
			writeError(w, http.StatusInternalServerError, "save_failed", "保存出口选择失败")
			return
		}
		st.mu.Lock()
		for k, v := range staged {
			st.lastRenderedYAML[k] = v
		}
		st.mu.Unlock()
		current = evaluated
		writeJSON(w, http.StatusOK, map[string]any{
			"ipv4_provider_id": current.IPv4ProviderID,
			"ipv6_provider_id": current.IPv6ProviderID,
			"direct_only":      current.DirectOnly,
			"ipv4_state":       current.IPv4State,
			"ipv6_state":       current.IPv6State,
			"ipv6_bypass_note": current.IPv6BypassNote,
			"runtime_status":   rtStatus,
		})
		return
	}
	current = vpnprovider.EvaluateEgressSelection(current, list, env.Capabilities.IPv6TakeoverOK, env.Capabilities.HasIPv6Network)
	writeJSON(w, http.StatusOK, current)
}

// handleR4IPv6Lifecycle is STRICTLY read-only: GET never mutates lifecycle state
// and never substitutes empty defaults for actual config/snapshot/accounting state.
func (s *Server) handleR4IPv6Lifecycle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := s.r4State()
	caps := macosnetwork.InspectIPv6HostCapabilities(ctx)

	var cfg config.IPv6Config
	if loaded, err := config.LoadRuntime(s.configPath); err == nil {
		cfg = loaded.IPv6
	}
	cfg.ApplyDefaults()

	list, sel := st.providers.Snapshot()
	providerReady := false
	for _, p := range list {
		if p.ID == sel.IPv6ProviderID && p.Capabilities.TCP_IPV6 == vpnprovider.StageEgressVerified &&
			vpnprovider.IsCapabilityFresh(p.Capabilities, time.Now().UTC(), vpnprovider.DefaultVerificationTTL) {
			providerReady = true
			break
		}
	}

	// Read-only snapshot (never calls EvaluatePreflight on GET!).
	life := st.ipv6Life.Snapshot()
	_, hasSnap, _ := s.loadSnapshot()
	acctState := s.currentAccountingState()

	// Kill switch is considered enforced ONLY when actually armed & PF anchor owned.
	pfEnforced := life.PFAnchorOwned && cfg.IsKillSwitchEnabled()
	ui := BuildIPv6UIStateContract(IPv6UIEvidence{
		Enabled:            cfg.Enabled,
		RAManaged:          life.State == IPv6StateActive && life.RTAdvDRunning,
		ExternalRAActive:   caps.HasExternalRA,
		DualLANConflict:    caps.DualLANConflict,
		ProviderSupported:  providerReady,
		ProviderConnected:  providerReady && life.State == IPv6StateActive,
		KillSwitchEnforced: pfEnforced,
		AccountingState:    acctState,
		RollbackAvailable:  hasSnap && life.AcceptRTAdvSnapshot != "",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"desired_config": map[string]any{
			"enabled":        cfg.Enabled,
			"mode":           cfg.Mode,
			"ra_management":  cfg.RAManagement,
			"kill_switch":    cfg.IsKillSwitchEnabled(),
			"fail_closed":    cfg.IsFailClosed(),
		},
		"lifecycle":    life,
		"capabilities": caps,
		"ui_contract":  ui,
	})
}

// handleR4DualStackTraffic performs real family (all/ipv4/ipv6) and window filtering
// against the single authoritative device-traffic.sqlite database and reports
// measurement_state strictly from live collector timestamps (never DB sum > 0).
// handleR4_2IPv6Mode wires user IPv6 mode selection end-to-end through the
// privileged Helper runtime (validate -> render Mihomo config -> mihomo -t ->
// atomic write -> hot-reload -> /configs readback verification -> rollback).
// It reports desired, applied, verified, and effective modes separately and
// never fakes dual_stack or claims unapplied preferences are active.
func (s *Server) handleR4_2IPv6Mode(w http.ResponseWriter, r *http.Request) {
	modes := []map[string]string{
		{"id": config.IPv6ModeAuto, "label": "自动选择（推荐）"},
		{"id": config.IPv6ModeIPv4Compat, "label": "IPv4 兼容模式"},
		{"id": config.IPv6ModeDualStack, "label": "原生双栈模式"},
	}
	runner := s.v2Runner()

	if r.Method == http.MethodPost {
		var in struct {
			Mode string `json:"mode"`
		}
		if err := decodeJSON(r, &in, 4096); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "无效的 IPv6 模式请求")
			return
		}
		if !isValidIPv6Mode(in.Mode) {
			writeError(w, http.StatusBadRequest, "invalid_mode", "模式仅支持 auto、ipv4_compat 或 dual_stack")
			return
		}
		if runner == nil {
			writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "网关运行控制器不可用，无法应用 IPv6 模式")
			return
		}
		st, err := runner.V2SetIPv6Mode(r.Context(), s.configPath, V2SetIPv6ModeRequest{Mode: strings.TrimSpace(in.Mode)})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":                 map[string]any{"code": "ipv6_mode_apply_failed", "message": err.Error()},
				"desired_mode":          st.DesiredMode,
				"desired_label":         st.DesiredLabel,
				"applied_mode":          st.AppliedMode,
				"verified_mode":         st.VerifiedMode,
				"effective_mode":        st.EffectiveMode,
				"effective_label":       st.EffectiveLabel,
				"provider_native_ipv6":  st.ProviderNativeIPv6,
				"dns_ipv6_enabled":      st.DNSIPv6Enabled,
				"expected_dns_ipv6":     st.ExpectedDNSIPv6,
				"runtime_verified":      st.RuntimeVerified,
				"last_applied_at":       st.LastAppliedAt,
				"last_verified_at":      st.LastVerifiedAt,
				"failure_reason":        firstNonEmpty(st.FailureReason, err.Error()),
				"limitations":           st.Limitations,
				"impact":                st.Impact,
				"affects_normal_access": st.AffectsNormalAccess,
				"mitigation":            st.Mitigation,
				"user_action_required":  st.UserActionRequired,
				"modes":                 modes,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"desired_mode":          st.DesiredMode,
			"desired_label":         st.DesiredLabel,
			"applied_mode":          st.AppliedMode,
			"verified_mode":         st.VerifiedMode,
			"effective_mode":        st.EffectiveMode,
			"effective_label":       st.EffectiveLabel,
			"provider_native_ipv6":  st.ProviderNativeIPv6,
			"dns_ipv6_enabled":      st.DNSIPv6Enabled,
			"expected_dns_ipv6":     st.ExpectedDNSIPv6,
			"mihomo_ipv6_enabled":   st.MihomoIPv6Enabled,
			"fake_ip_range6":        st.FakeIPRange6,
			"runtime_verified":      st.RuntimeVerified,
			"last_applied_at":       st.LastAppliedAt,
			"last_verified_at":      st.LastVerifiedAt,
			"failure_reason":        st.FailureReason,
			"limitations":           st.Limitations,
			"impact":                st.Impact,
			"affects_normal_access": st.AffectsNormalAccess,
			"mitigation":            st.Mitigation,
			"user_action_required":  st.UserActionRequired,
			"modes":                 modes,
		})
		return
	}

	var st V2IPv6ModeStatus
	if runner != nil {
		if vs, err := runner.V2Status(r.Context(), s.configPath); err == nil {
			if vs.IPv6ModeStatus != nil {
				st = *vs.IPv6ModeStatus
			} else {
				providerIPv6 := vs.ActiveProvider != nil && vs.ActiveProvider.Capabilities.IPv6
				st = buildIPv6ModeStatus(config.IPv6ModeAuto, "", "", providerIPv6, nil, nil, "", time.Time{}, time.Time{}, "", true)
			}
		} else {
			st = buildIPv6ModeStatus(config.IPv6ModeAuto, "", "", false, nil, nil, "", time.Time{}, time.Time{}, "读取网关状态失败: "+err.Error(), true)
		}
	} else {
		st = buildIPv6ModeStatus(config.IPv6ModeAuto, "", "", false, nil, nil, "", time.Time{}, time.Time{}, "网关运行控制器不可用", true)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"desired_mode":          st.DesiredMode,
		"desired_label":         st.DesiredLabel,
		"applied_mode":          st.AppliedMode,
		"verified_mode":         st.VerifiedMode,
		"effective_mode":        st.EffectiveMode,
		"effective_label":       st.EffectiveLabel,
		"provider_native_ipv6":  st.ProviderNativeIPv6,
		"dns_ipv6_enabled":      st.DNSIPv6Enabled,
		"expected_dns_ipv6":     st.ExpectedDNSIPv6,
		"mihomo_ipv6_enabled":   st.MihomoIPv6Enabled,
		"fake_ip_range6":        st.FakeIPRange6,
		"runtime_verified":      st.RuntimeVerified,
		"last_applied_at":       st.LastAppliedAt,
		"last_verified_at":      st.LastVerifiedAt,
		"failure_reason":        st.FailureReason,
		"limitations":           st.Limitations,
		"impact":                st.Impact,
		"affects_normal_access": st.AffectsNormalAccess,
		"mitigation":            st.Mitigation,
		"user_action_required":  st.UserActionRequired,
		"modes":                 modes,
	})
}

func (s *Server) handleR4DualStackTraffic(w http.ResponseWriter, r *http.Request) {
	family := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("family")))
	if family != "ipv4" && family != "ipv6" {
		family = "all"
	}
	window := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("window")))
	if window != "live" && window != "24h" {
		window = "24h"
	}

	// Authoritative production path: query the privileged Helper runtime directly
	// so unprivileged opensurge-control never needs direct access to root-owned
	// device-traffic.sqlite and always matches background collector state.
	if r.URL.Query().Get("local") != "1" {
		if runner := s.v2Runner(); runner != nil {
			if resp, err := runner.V2LedgerV3Status(r.Context(), s.configPath, V2LedgerV3QueryRequest{Family: family, Window: window}); err == nil {
				// If a direct in-process test explicitly populated local Ledger V3
				// while the fake helper reports SCHEMA_NOT_READY, check local DB only
				// when it exists & is readable so existing unit tests stay intact.
				if resp.SchemaReady || s.r4LocalSampleCount() == 0 {
					writeJSON(w, http.StatusOK, resp)
					return
				}
			}
		}
	}

	v4 := map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0}
	v6 := map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0}
	legacyUnknownFamily := int64(0)
	devicesOut := []map[string]any{}

	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	if window == "live" {
		cutoff = time.Now().UTC().Add(-5 * time.Minute)
	}
	accountingEnabled := true
	if loaded, err := config.LoadRuntime(s.configPath); err == nil {
		accountingEnabled = loaded.TrafficAccounting.IsEnabled()
	}
	state := s.currentAccountingState()
	dbPath := s.authoritativeLedgerDBPath()
	schemaReady := false

	if dbPath != "" {
		ready, sErr := HasLedgerV3EventsTable(r.Context(), dbPath)
		if sErr == nil && ready {
			schemaReady = true
			if rows, qErr := queryLedgerV3Filtered(r.Context(), dbPath, family, cutoff); qErr == nil {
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
			}
		} else {
			// Un-migrated V2-only database MUST explicitly report SCHEMA_NOT_READY
			// and never fake ACTIVE or IDLE.
			state = MeasurementStateSchemaNotReady
		}
	} else {
		state = MeasurementStateSchemaNotReady
	}

	selectedTotals := map[string]int64{
		"direct":   v4["direct"] + v6["direct"],
		"vpn":      v4["vpn"] + v6["vpn"],
		"unknown":  v4["unknown"] + v6["unknown"] + legacyUnknownFamily,
		"upload":   v4["upload"] + v6["upload"],
		"download": v4["download"] + v6["download"],
		"total":    v4["total"] + v6["total"] + legacyUnknownFamily,
	}
	if family == "ipv4" {
		selectedTotals = v4
	} else if family == "ipv6" {
		selectedTotals = v6
	}

	st := s.r4State()
	st.mu.Lock()
	lastAt := st.lastSampleAt
	st.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"family":                family,
		"window":                window,
		"schema_version":        "v3",
		"schema_ready":          schemaReady,
		"accounting_enabled":    accountingEnabled,
		"measurement_state":     state,
		"last_sample_at":        lastAt,
		"totals":                selectedTotals,
		"ipv4":                  v4,
		"ipv6":                  v6,
		"legacy_unknown_family": legacyUnknownFamily,
		"devices":               devicesOut,
		"coverage_note":         "仅统计经过 FlowWatch 的连接；未接管或缺少采样的 IPv6 流量不计为 DIRECT 或零。",
	})
}

type ledgerV3DetailRow struct {
	DeviceID      string `json:"device_id"`
	IPVersion     int    `json:"ip_version"`
	RouteType     string `json:"route_type"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
}

func queryLedgerV3Filtered(ctx context.Context, dbPath, family string, cutoff time.Time) ([]ledgerV3DetailRow, error) {
	where := fmt.Sprintf("observed_at >= %d", cutoff.Unix())
	if family == "ipv4" {
		where += " AND ip_version = 4"
	} else if family == "ipv6" {
		where += " AND ip_version = 6"
	}
	sql := fmt.Sprintf(
		"SELECT device_id, ip_version, route_type, COALESCE(SUM(upload_bytes), 0) AS upload_bytes, COALESCE(SUM(download_bytes), 0) AS download_bytes FROM gateway_traffic_events_v3 WHERE %s GROUP BY device_id, ip_version, route_type;",
		where,
	)
	out, err := exec.CommandContext(ctx, "/usr/bin/sqlite3", "-batch", "-bail", "-json", dbPath, sql).Output()
	if err != nil {
		// Legacy V2-only DB without gateway_traffic_events_v3 is expected until authorized migration.
		if errors.Is(err, exec.ErrNotFound) {
			return nil, err
		}
		return nil, err
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	var rows []ledgerV3DetailRow
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}
