package controlapi

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"open-mihomo-gateway/internal/mihomo"
)

type proxyInput struct {
	Enabled    *bool  `json:"enabled"`
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Name       string `json:"name"`
	Individual bool   `json:"individual"` // older clients
}

type proxyResult struct {
	OK      bool              `json:"ok"`
	ID      string            `json:"id"`
	Name    string            `json:"name,omitempty"`
	Enabled bool              `json:"enabled"`
	Result  string            `json:"result_state"`
	State   V2EnrollmentState `json:"enrollment_state"`
	Error   string            `json:"error,omitempty"`
}

type proxyPlan struct {
	status                  V2RuntimeStatus
	index                   v2IdentityIndex
	settings                V2SettingsState
	before, devices         []V2EnrolledDevice
	sync, unified, defaults bool
}

func (s *Server) newProxyPlan(ctx context.Context) (*proxyPlan, error) {
	if ok, _, reason := s.DeploymentPolicyMutable(); !ok {
		return nil, errors.New(reason)
	}
	runner := s.v2Runner()
	if runner == nil {
		return nil, errors.New("helper unavailable")
	}
	st, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		return nil, err
	}
	mode := s.resolveDeploymentMode(ctx, &st)
	if st.GatewayState != "running" || st.RouterIP == "" || st.LANIP == "" {
		return nil, errors.New("网关或局域网状态未确认")
	}
	ns, err := s.v2Neighbors(ctx, st)
	if err != nil {
		return nil, err
	}
	x, settings, err := s.deviceIndex(ctx, ns, st)
	if err != nil {
		return nil, err
	}
	ds, err := s.store.V2Devices()
	if err != nil {
		return nil, err
	}
	p := &proxyPlan{unified: mode.Unified, status: st, index: x, settings: settings, devices: ds}
	p.sync = x.reconcile(ds, st.LANIP, st.RouterIP)
	// Never restore a superseded or protected binding, even on rollback.
	p.before = append([]V2EnrolledDevice(nil), ds...)
	return p, nil
}

// Stage changes against a single live identity snapshot. No Helper or disk writes here.
func (s *Server) applyV2DeviceProxyLocked(p *proxyPlan, id string, req proxyInput) proxyResult {
	m := deviceIDMAC(id)
	ip := p.index.byMAC[m]
	result := proxyResult{ID: id, Enabled: *req.Enabled, Result: "failed", State: V2StateUnknown, Error: "当前局域网无法确认设备身份"}
	if ip == "" && m != "" && !p.index.protected[m] && !p.index.host.ProtectedMACs[m] {
		for i := range p.devices {
			d := &p.devices[i]
			if d.ID != id || clientMAC(d.MAC) != m || (d.Suspended && !d.OfflinePreference) || p.index.arp[d.IP] != "" || p.index.host.ProtectedIPs[d.IP] || d.IP == p.status.RouterIP || !sameLANSourceIPv4(d.IP, p.status.LANIP) || req.IP != "" && req.IP != d.IP || req.MAC != "" && clientMAC(req.MAC) != m {
				continue
			}
			// Only a known client may queue a preference. Withhold its historical
			// address from PF until reconciliation validates the current binding.
			d.ProxyEnabled, d.Suspended, d.OfflinePreference, d.LastConfirmedAt = *req.Enabled, true, true, nil
			p.sync = true
			return proxyResult{ID: id, Name: firstNonEmpty(d.Alias, d.Name, id), Enabled: *req.Enabled, OK: true, Result: "pending", State: V2StatePending}
		}
	}
	if m == "" || p.index.protected[m] || p.index.host.ProtectedIPs[ip] || p.index.arp[ip] != m || ip == p.status.RouterIP || !sameLANSourceIPv4(ip, p.status.LANIP) || req.IP != "" && req.IP != ip || req.MAC != "" && clientMAC(req.MAC) != m {
		return result
	}
	if *req.Enabled && !p.status.TUNVerified {
		result.Error = "VPN 分流通道未就绪（当前仅基础直连转发）"
		return result
	}
	var d *V2EnrolledDevice
	for i := range p.devices {
		old := &p.devices[i]
		if old.ID == id {
			if d != nil || old.Suspended || old.IP != ip || clientMAC(old.MAC) != m {
				return result
			}
			d = old
		} else if clientMAC(old.MAC) == m || !old.Suspended && old.IP == ip {
			return result
		}
	}
	now := time.Now().UTC()
	if d == nil {
		p.devices = append(p.devices, V2EnrolledDevice{ID: id, IP: ip, MAC: m, Name: firstNonEmpty(strings.TrimSpace(req.Name), p.index.info[m].Hostname, "设备 · "+ip), Alias: p.settings.Aliases[id], EnrollmentMode: V2EnrollmentManualGateway, EnrolledAt: now, BindingSince: now})
		d = &p.devices[len(p.devices)-1]
		p.sync = true
	}
	if p.status.Selectors["device/"+id+"/foreign"] == "" {
		p.sync = true
	}
	d.ProxyEnabled, d.OfflinePreference = *req.Enabled, false
	result.Name = firstNonEmpty(d.Alias, d.Name, p.index.info[m].Hostname, id)
	result.OK, result.Error, result.Result, result.State = true, "", "pending", V2StatePending
	recordV2Observation(d, p.status.RecentSources[sourceKey(*d)], now)
	if p.status.TUNVerified && confirmedV2(*d, now, p.unified) {
		result.Result = "effective"
		result.State = V2StateEnrolledDirectOnly
		if d.ProxyEnabled {
			result.State = V2StateEnrolledSmartSplit
		}
	}
	return result
}

func recoveryRequired(err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(strings.ReplaceAll(err.Error(), " ", "_")), "RECOVERY_REQUIRED")
}

func (s *Server) persistProxyPlan(p *proxyPlan, ds []V2EnrolledDevice, results []proxyResult) error {
	st := p.settings
	st.ManualPolicyOverrides = maps.Clone(st.ManualPolicyOverrides)
	now := time.Now().UTC()
	for _, r := range results {
		if !r.OK {
			continue
		}
		src := PolicySourceManualDirect
		if r.Enabled {
			src = PolicySourceManualSmartSplit
		}
		if p.defaults && st.ManualPolicyOverrides[r.ID] != PolicySourceManualSmartSplit {
			src = PolicySourceDefaultSmartSplit
		}
		st.override(r.ID, src)
		for i := range ds {
			if ds[i].ID == r.ID {
				ds[i].setPolicy(src, now)
				break
			}
		}
	}
	if err := s.store.SaveV2Devices(ds); err != nil {
		return err
	}
	if !maps.Equal(st.ManualPolicyOverrides, p.settings.ManualPolicyOverrides) {
		if err := s.store.SaveV2Settings(st); err != nil {
			return errors.Join(err, s.store.SaveV2Devices(p.before))
		}
	}
	s.lastPolicy = policyDigest(ds)
	s.nudgePolicyCoordinator()
	return nil
}

// Existing selectors use PF. New bindings share a single hot reload.
func (s *Server) commitProxyPlan(ctx context.Context, p *proxyPlan, results []proxyResult) (committed, attempted int, err error) {
	runner := s.v2Runner()

	for i, r := range results {
		if !r.OK {
			continue
		}
		attempted++
		if p.sync {
			continue
		}
		err = runner.V2SetDeviceProxy(ctx, s.configPath, V2SetDeviceProxyRequest{DeviceID: r.ID, Enabled: r.Enabled})
		if recoveryRequired(err) {
			// Recovery forbids further helper writes. Persist only successful toggles.
			if attempted > 1 {
				for _, done := range results[:i] {
					if !done.OK {
						continue
					}
					for j := range p.before {
						if p.before[j].ID == done.ID {
							p.before[j].ProxyEnabled = done.Enabled
						}
					}
				}
				if saveErr := s.persistProxyPlan(p, p.before, results[:i]); saveErr != nil {
					return 0, attempted, errors.Join(err, saveErr)
				}
			}
			return attempted - 1, attempted, err
		}
		if err != nil {
			p.sync = true
		}
	}
	if attempted == 0 {
		return 0, 0, nil
	}
	if !p.status.TUNVerified {
		for _, r := range results {
			if r.OK && r.Enabled {
				return 0, attempted, errors.New("VPN 分流通道未就绪，无法启用分流")
			}
		}
		p.sync = true
	}
	if p.sync {
		_, err = runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(p.devices)})
	}
	if err == nil {
		err = s.persistProxyPlan(p, p.devices, results)
	}
	if err != nil {
		if !recoveryRequired(err) {
			err = s.restoreV2DevicePolicy(ctx, runner, p.before, err)
		}
		return 0, attempted, err
	}
	now := time.Now().UTC()
	for _, r := range results {
		if r.OK {
			_ = s.store.SaveOperation(Operation{SchemaVersion: SchemaVersion, ID: randomToken(12), Kind: fmt.Sprintf("设备策略 %s · 智能分流 %t", r.ID, r.Enabled), State: "succeeded", CreatedAt: now, UpdatedAt: now})
		}
	}
	return attempted, attempted, nil
}

func (s *Server) handleV2DeviceProxy(w http.ResponseWriter, r *http.Request) {
	var req proxyInput
	if decodeJSON(r, &req, 8<<10) != nil || req.Enabled == nil {
		writeError(w, 400, "invalid_request", "enabled 必须为布尔值")
		return
	}
	if ok, code, reason := s.DeploymentPolicyMutable(); !ok {
		writeError(w, 409, "deployment_state_blocked_"+code, reason)
		return
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	p, err := s.newProxyPlan(r.Context())
	if err != nil {
		writeError(w, 409, "identity_unavailable", err.Error())
		return
	}
	result := s.applyV2DeviceProxyLocked(p, r.PathValue("id"), req)
	if !result.OK {
		writeError(w, 409, "identity_unknown", result.Error)
		return
	}
	if _, _, err = s.commitProxyPlan(r.Context(), p, []proxyResult{result}); err != nil {
		writeError(w, 502, "device_proxy_failed", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) handleV2BatchProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled         *bool    `json:"enabled"`
		ResetExceptions bool     `json:"reset_exceptions,omitempty"`
		All             bool     `json:"all"`
		IDs             []string `json:"device_ids"`
	}
	if decodeJSON(r, &req, 128<<10) != nil || req.Enabled == nil {
		writeError(w, 400, "invalid_request", "批量请求无效")
		return
	}
	if ok, code, reason := s.DeploymentPolicyMutable(); !ok {
		writeError(w, 409, "deployment_state_blocked_"+code, reason)
		return
	}
	summary, err := s.batchProxy(r.Context(), *req.Enabled, req.All, req.IDs, req.ResetExceptions)
	if err != nil && summary.Results == nil {
		writeError(w, 409, "identity_unavailable", err.Error())
		return
	}
	writeJSON(w, 200, summary)
}

type BatchProxySummary struct {
	OK          bool          `json:"ok"`
	Enabled     bool          `json:"enabled"`
	TargetCount int           `json:"target_count"`
	Effective   int           `json:"effective"`
	Pending     int           `json:"pending"`
	Failed      int           `json:"failed"`
	Aborted     bool          `json:"aborted"`
	NotExecuted int           `json:"not_executed"`
	Results     []proxyResult `json:"results"`
}

func (s *Server) EnableAllEligibleDevices(ctx context.Context) (BatchProxySummary, error) {
	// Only pre-migration callers use R9's reset-all semantics.
	st, err := s.store.V2Settings()
	if err != nil {
		return BatchProxySummary{}, err
	}
	return s.batchProxy(ctx, true, true, nil, st.PolicySchemaVersion < 2)
}

func (s *Server) batchProxy(ctx context.Context, enabled, all bool, ids []string, reset bool) (BatchProxySummary, error) {
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	p, err := s.newProxyPlan(ctx)
	if err != nil {
		return BatchProxySummary{}, err
	}
	traffic, _ := s.v2Runner().V2Traffic(ctx, s.configPath, V2TrafficWindowRequest{Window: "24h"})
	views, _ := buildV2DeviceViews(p.devices, p.index, mihomo.ConnectionsSnapshot{}, deviceSnapshot(traffic), p.status.LANIP, p.status.RouterIP, p.status.RecentSources, p.unified)
	protected := map[string]bool{"host_gateway": true}

	p.defaults = all && enabled
	if all {
		ids = nil
	}
	for _, v := range views {
		if v.Role != "client" {
			protected[v.ID] = true
			continue
		}
		if p.defaults && !reset && p.settings.ManualPolicyOverrides[v.ID] == PolicySourceManualDirect {
			continue
		}
		if all && v.IP != "" && deviceIDMAC(v.ID) != "" && deviceIDMAC(v.ID) == clientMAC(v.MAC) {
			if v.ProxyEnabled == nil && p.index.byMAC[v.MAC] == "" && p.index.arp[v.IP] == "" && sameLANSourceIPv4(v.IP, p.status.LANIP) {
				now := time.Now().UTC()
				p.devices = append(p.devices, V2EnrolledDevice{ID: v.ID, IP: v.IP, MAC: v.MAC, Name: v.Name, Alias: p.settings.Aliases[v.ID], EnrolledAt: now, BindingSince: now, EnrollmentMode: V2EnrollmentManualGateway, Suspended: true, OfflinePreference: true})
			}
			ids = append(ids, v.ID)
		}
	}
	results := []proxyResult{}
	for _, id := range ids {
		if protected[id] || p.index.protected[deviceIDMAC(id)] {
			continue
		}
		if enabled && !reset && p.settings.ManualPolicyOverrides[id] == PolicySourceManualDirect {
			continue
		}
		protected[id] = true
		results = append(results, s.applyV2DeviceProxyLocked(p, id, proxyInput{Enabled: &enabled}))
	}
	committed, attempted, err := s.commitProxyPlan(ctx, p, results)
	effective, pending, failed, remaining := 0, 0, 0, 0
	for i := range results {
		result := &results[i]
		if result.OK && committed > 0 {
			committed--
			attempted--
		} else if err != nil && result.OK {
			result.OK = false
			result.State = V2StateUnknown
			result.Error = err.Error()
			result.Result = "failed"
			if attempted == 0 {
				result.Result = "not_executed"
			} else {
				attempted--
			}
		}
		switch result.Result {
		case "effective":
			effective++
		case "pending":
			pending++
		case "not_executed":
			remaining++
		default:
			failed++
		}
	}
	return BatchProxySummary{OK: err == nil && failed == 0, Enabled: enabled, TargetCount: len(results), Effective: effective, Pending: pending, Failed: failed, Aborted: recoveryRequired(err), NotExecuted: remaining, Results: results}, err
}
