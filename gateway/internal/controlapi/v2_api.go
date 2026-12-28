package controlapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/vpnprovider"
)

func init() {
	enableAllHook = func(ctx context.Context, s *Server) error {
		summary, err := s.batchProxy(ctx, true, true, nil, false)
		if err != nil {
			return err
		}
		if summary.Failed > 0 || summary.Aborted {
			return fmt.Errorf("部分设备开启分流失败（生效 %d · 待生效 %d · 失败 %d）", summary.Effective, summary.Pending, summary.Failed)
		}
		return nil
	}
}

type V2HelperRunner interface {
	V2Start(ctx context.Context, configPath string, req V2StartRequest) (V2RuntimeStatus, error)
	V2Stop(ctx context.Context, configPath string) (V2RuntimeStatus, error)
	V2Reload(ctx context.Context, configPath string, req V2StartRequest) (V2RuntimeStatus, error)
	V2Status(ctx context.Context, configPath string) (V2RuntimeStatus, error)
	V2SyncDevices(ctx context.Context, configPath string, req V2SyncDevicesRequest) (V2RuntimeStatus, error)
	V2SetDeviceProxy(ctx context.Context, configPath string, req V2SetDeviceProxyRequest) error
	V2Traffic(ctx context.Context, configPath string, req V2TrafficWindowRequest) (V2LedgerSnapshot, error)
	V2Logs(ctx context.Context, configPath string) (V2LogsPayload, error)
	V2SwitchCustomProvider(ctx context.Context, configPath string, req V2SwitchCustomProviderRequest) (V2SwitchCustomProviderResponse, error)
	V2LedgerV3Status(ctx context.Context, configPath string, req V2LedgerV3QueryRequest) (V2LedgerV3StatusResponse, error)
	V2SetIPv6Mode(ctx context.Context, configPath string, req V2SetIPv6ModeRequest) (V2IPv6ModeStatus, error)
}

type V2DeviceView struct {
	PolicySource     string                   `json:"policy_source,omitempty"`
	PendingReason    string                   `json:"pending_reason,omitempty"`
	IdentityGroup    string                   `json:"identity_group,omitempty"` // current, history, identity_pending, protected
	SameNameCount    int                      `json:"same_name_count,omitempty"`
	PolicyPreference string                   `json:"policy_preference,omitempty"` // smart_split, direct, none
	EffectiveState   string                   `json:"effective_state,omitempty"`   // smart_split, direct, pending_dhcp, pending_traffic, pending_apply, unmanaged, failed, unknown
	Role             string                   `json:"role,omitempty"`
	Interfaces       []V2HostInterface        `json:"interfaces,omitempty"`
	DeviceType       string                   `json:"device_type,omitempty"`
	NameSource       string                   `json:"name_source,omitempty"`
	Vendor           string                   `json:"vendor,omitempty"`
	Hourly           []*int64                 `json:"hourly,omitempty"`
	IPv6             []string                 `json:"ipv6,omitempty"`
	IPv6Status       string                   `json:"ipv6_status,omitempty"`
	Presence         string                   `json:"presence"`
	LastSeen         *time.Time               `json:"last_seen,omitempty"`
	Live             *V2TrafficAmounts        `json:"live,omitempty"`
	Parts            []DeviceTrafficEgressRow `json:"parts,omitempty"`
	Protected        bool                     `json:"protected,omitempty"`
	ID               string                   `json:"id"`
	Name             string                   `json:"name,omitempty"`
	Alias            string                   `json:"alias,omitempty"`
	IP               string                   `json:"ip"`
	MAC              string                   `json:"mac,omitempty"`
	EnrollmentState  V2EnrollmentState        `json:"enrollment_state"`
	EnrollmentMethod V2EnrollmentMode         `json:"enrollment_method,omitempty"`
	ProxyEnabled     *bool                    `json:"proxy_enabled,omitempty"`
	Traffic          *V2TrafficAmounts        `json:"traffic,omitempty"`
}

type V2OverviewResponse struct {
	DeploymentState      string                  `json:"deployment_state,omitempty"`
	DeploymentStateLabel string                  `json:"deployment_state_label,omitempty"`
	GatewayStateLabel    string                  `json:"gateway_state_label,omitempty"`
	VPNState             string                  `json:"vpn_state,omitempty"`
	VPNStateLabel        string                  `json:"vpn_state_label,omitempty"`
	WarningCount          int                     `json:"warning_count"`
	ErrorCount            int                     `json:"error_count"`
	DiagnosticNoticeCount int                     `json:"diagnostic_notice_count"`
	RecentIssues          []V2LogEntry            `json:"recent_issues,omitempty"`
	FlowWatchRSSBytes    *uint64                 `json:"flowwatch_rss_bytes,omitempty"`
	TrafficState         string                  `json:"traffic_state,omitempty"`
	TrafficNote          string                  `json:"traffic_note,omitempty"`
	MihomoRSS            *uint64                 `json:"mihomo_rss,omitempty"`
	Router               string                  `json:"router"`
	StartedAt            string                  `json:"started_at"`
	PolicyMode           string                  `json:"policy_mode"`
	LANIPv6              string                  `json:"lan_ipv6,omitempty"`
	UpstreamIPv4         string                  `json:"upstream_ipv4,omitempty"`
	UpstreamIPv6         string                  `json:"upstream_ipv6,omitempty"`
	IPv6Mode              string                  `json:"ipv6_mode,omitempty"`
	IPv6Policy            string                  `json:"ipv6_policy,omitempty"`
	IPv6Status            string                  `json:"ipv6_status,omitempty"`
	IPv6StatusReport      *IPv6StatusReport       `json:"ipv6_status_report,omitempty"`
	Connections          *int                    `json:"connections,omitempty"`
	Today                *int64                  `json:"today,omitempty"`
	Clients              []V2DeviceView          `json:"clients"`
	Gateway              V2SettingsGateway       `json:"gateway"`
	DNS                  V2SettingsDNS           `json:"dns"`
	TUN                  V2SettingsTUN           `json:"tun"`
	BackgroundServices   V2BackgroundServices    `json:"background_services"`
	Version              string                  `json:"version"`
	Commit               string                  `json:"commit"`
	Host                 V2HostMetrics           `json:"host"`
	ActiveProvider       *vpnprovider.Descriptor `json:"active_provider,omitempty"`
	Devices              V2DeviceCounts          `json:"devices"`
	Live                 V2TrafficAmounts        `json:"live"`
	Traffic24h           *V2TrafficTotals        `json:"traffic_24h"`
	Warnings             []string                `json:"warnings"`
	Healthy              bool                    `json:"healthy"`
}

type V2SettingsGateway struct {
	State     string `json:"state"`
	LANIP     string `json:"lan_ip"`
	LANIPv6   string `json:"lan_ipv6,omitempty"`
	Interface string `json:"interface"`
	IPv6Mode  string `json:"ipv6_mode,omitempty"`
}

func describeIPv6Policy(status V2RuntimeStatus) string {
	return buildIPv6StatusReport(status, "", "").Label
}

func routerIPv6FromViews(views []V2DeviceView) string {
	for _, v := range views {
		if v.Role == "main_router" && len(v.IPv6) > 0 {
			return strings.Join(v.IPv6, "、")
		}
	}
	return ""
}

type V2SettingsDNS struct {
	State    string `json:"state"`
	Upstream string `json:"upstream"`
	Hijack   bool   `json:"hijack"`
}

type V2SettingsTUN struct {
	Interface          string `json:"interface,omitempty"`
	Verified           bool   `json:"verified"`
	Active             bool   `json:"active"`
	VerificationStatus string `json:"verification_status,omitempty"`
}

type V2BackgroundServices struct {
	Helper  string `json:"helper"`
	Control string `json:"control"`
}

type V2SettingsResponse struct {
	RouterIP             string               `json:"router_ip"`
	RouterModel          string               `json:"router_model"`
	RouterAuthMode       string               `json:"router_auth_mode"`
	KeychainSaved        bool                 `json:"keychain_saved"`
	DefaultPolicy        string               `json:"default_policy"`
	DeploymentState      string               `json:"deployment_state,omitempty"`
	DeploymentStateLabel string               `json:"deployment_state_label,omitempty"`
	GatewayStateLabel    string               `json:"gateway_state_label,omitempty"`
	ShortCommit          string               `json:"short_commit,omitempty"`
	AllowedActions       map[string]bool      `json:"allowed_actions,omitempty"`
	DisabledReasons      map[string]string    `json:"disabled_reasons,omitempty"`
	DiagnosticsExportURL string               `json:"diagnostics_export_url,omitempty"`
	Gateway              V2SettingsGateway    `json:"gateway"`
	DNS                  V2SettingsDNS        `json:"dns"`
	TUN                  V2SettingsTUN        `json:"tun"`
	BackgroundServices   V2BackgroundServices `json:"background_services"`
	IPv6Status           string               `json:"ipv6_status,omitempty"`
	IPv6Policy           string               `json:"ipv6_policy,omitempty"`
	IPv6StatusReport     *IPv6StatusReport    `json:"ipv6_status_report,omitempty"`
	Version              string               `json:"version"`
	Commit               string               `json:"commit"`
}

type V2DeviceCounts struct {
	ManualDirect    int `json:"manual_direct"`
	AwaitingNetwork int `json:"awaiting_network"`
	Failed          int `json:"failed"`
	Enrolled        int `json:"enrolled"`
	SmartSplit      int `json:"smart_split"`
	Discovered      int `json:"discovered"`
	Pending         int `json:"pending"`
	TotalRecords    int `json:"total_records"`
	CurrentClients  int `json:"current_clients"`
	OnlineConfirmed int `json:"online_confirmed"`
	Manageable      int `json:"manageable"`
	HistoryOffline  int `json:"history_offline"`
	IdentityPending int `json:"identity_pending"`
	ProtectedCount  int `json:"protected_count"`
}

type V2ProviderServiceGroup struct {
	ServiceKey       string                   `json:"service_key"`
	Name             string                   `json:"name"`
	Available        bool                     `json:"available"`
	ActiveConnection bool                     `json:"active_connection"`
	Protocols        []vpnprovider.Descriptor `json:"protocols"`
}

type V2LogEntry struct {
	Timestamp   string `json:"timestamp,omitempty"`
	Source      string `json:"source"`
	Stream      string `json:"stream,omitempty"`
	Level       string `json:"level"` // info, warn, error
	OperationID string `json:"operation_id,omitempty"`
	DeviceName  string `json:"device_name,omitempty"`
	Result      string `json:"result,omitempty"`
	Message     string `json:"message"`
}

type V2HostMetrics struct {
	DiskFree   *uint64 `json:"disk_free,omitempty"`
	ControlRSS *uint64 `json:"control_rss,omitempty"`

	CPUPercent       float64 `json:"cpu_percent,omitempty"`
	MemoryUsedBytes  uint64  `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes uint64  `json:"memory_total_bytes,omitempty"`
}

func computeDeviceCounts(views []V2DeviceView) V2DeviceCounts {
	counts := V2DeviceCounts{TotalRecords: len(views)}
	for _, v := range views {
		if v.Role == "identity_conflict" {
			// Disjoint partition: identity_conflict counts ONLY in IdentityPending,
			// never double-counted under ProtectedCount.
			counts.IdentityPending++
			continue
		}
		if v.Protected || (v.Role != "" && v.Role != "client") {
			counts.ProtectedCount++
			continue
		}
		counts.Discovered++
		if v.PolicySource == PolicySourceManualDirect {
			counts.ManualDirect++
		}
		if v.EnrollmentState == V2StateUnknown || v.EffectiveState == "failed" {
			counts.Failed++
		}
		if v.EnrollmentState == V2StatePending && (v.PendingReason == "offline" || v.EffectiveState != "pending_apply") {
			counts.AwaitingNetwork++
		}
		if v.Presence == "online" {
			counts.OnlineConfirmed++
		}
		if v.Presence == "offline" {
			counts.HistoryOffline++
		} else {
			counts.CurrentClients++
		}
		if v.ID != "" && v.IP != "" && v.MAC != "" && v.Presence != "offline" {
			counts.Manageable++
		}
		switch v.EnrollmentState {
		case V2StateEnrolledSmartSplit:
			counts.Enrolled++
			counts.SmartSplit++
		case V2StateEnrolledDirectOnly:
			counts.Enrolled++
		case V2StatePending:
			counts.Pending++
		}
	}
	return counts
}

func shortCommit(commit string) string {
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}

func (s *Server) v2Runner() V2HelperRunner {
	if s.v2Helper != nil {
		return s.v2Helper
	}
	if hr, ok := s.runner.(V2HelperRunner); ok {
		return hr
	}
	return nil
}

// Ledger reads are independent of policy. Never cache binding or selector evidence.
type ledgerReadKey struct {
	server *Server
	window string
}
type ledgerRead struct {
	done chan struct{}
	snap V2LedgerSnapshot
	err  error
}

var ledgerReads sync.Map

func (s *Server) readLedger(ctx context.Context, runner V2HelperRunner, window string) (V2LedgerSnapshot, error) {
	key := ledgerReadKey{s, window}
	v, loaded := ledgerReads.LoadOrStore(key, &ledgerRead{done: make(chan struct{})})
	read := v.(*ledgerRead)
	if loaded {
		select {
		case <-ctx.Done():
			return V2LedgerSnapshot{}, ctx.Err()
		case <-read.done:
		}
	} else {
		read.snap, read.err = runner.V2Traffic(ctx, s.configPath, V2TrafficWindowRequest{Window: window})
		if read.err != nil || read.snap.Unavailable {
			ledgerReads.Delete(key)
		} else {
			ttl := 1500 * time.Millisecond
			if window == "24h" {
				ttl = 3 * time.Second
			}
			time.AfterFunc(ttl, func() { ledgerReads.CompareAndDelete(key, read) })
		}
		close(read.done)
	}
	snap := read.snap
	// Labels and aliases are applied separately for each request.
	snap.Devices = slices.Clone(snap.Devices)
	return snap, read.err
}

func (s *Server) handleV2Overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	liveTraffic, liveErr := s.readLedger(ctx, runner, "live")
	dailyTraffic, dailyErr := s.readLedger(ctx, runner, "24h")
	logs, logsErr := runner.V2Logs(ctx, s.configPath)
	// Serialize only the authoritative binding read and reconciliation with policy changes.
	s.v2DevicesMu.Lock()
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		s.v2DevicesMu.Unlock()
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	s.resolveDeploymentMode(ctx, &status)
	neighbors, _ := s.v2Neighbors(ctx, status)

	conns := mihomo.ConnectionsSnapshot{}
	for _, c := range logs.Connections {
		conns.Connections = append(conns.Connections, mihomo.Connection{
			ID:       c.ID,
			Metadata: map[string]any{"sourceIP": c.SourceIP},
		})
	}
	views, err := s.refreshV2DeviceViews(ctx, neighbors, conns, deviceSnapshot(dailyTraffic), status)
	s.v2DevicesMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_refresh_failed", err.Error())
		return
	}
	counts := computeDeviceCounts(views)
	depState, depLabel, _, _, _ := s.DeploymentStateSnapshot()
	vpnState, vpnLabel := vpnStateFromStatus(status)

	hostMetrics := s.readHostMetrics(ctx)
	svcStatus := s.readBackgroundServices(ctx)
	warnings := append([]string(nil), status.Warnings...)
	if status.ActiveProvider == nil || !status.ActiveProvider.Available {
		warnings = append(warnings, "当前未检测到可用的 VPN Provider 代理出口")
	}
	var fwRSS *uint64
	if hostMetrics.ControlRSS != nil || status.MihomoRSS != nil {
		var total uint64
		if hostMetrics.ControlRSS != nil {
			total += *hostMetrics.ControlRSS
		}
		if status.MihomoRSS != nil {
			total += *status.MihomoRSS
		}
		fwRSS = &total
	}
	recentEntries := s.buildUnifiedLogEntries(logs, nil, nil, nil, config.Config{})
	warnCount, errCount, diagNoiseCount := 0, 0, 0
	var recentIssues []V2LogEntry
	for _, entry := range recentEntries {
		if isBenignSystemNoise(entry.Message) {
			diagNoiseCount++
			continue
		}
		if entry.Level == "error" {
			errCount++
			if len(recentIssues) < 3 {
				recentIssues = append(recentIssues, entry)
			}
		} else if entry.Level == "warn" {
			warnCount++
			if len(recentIssues) < 3 {
				recentIssues = append(recentIssues, entry)
			}
		}
	}
	if len(warnings) > warnCount {
		warnCount = len(warnings)
	}
	ipv6Rep := buildIPv6StatusReport(status, "", "")

	tunStatus := V2SettingsTUN{
		Interface:          status.TUNDevice,
		Verified:           status.TUNVerified,
		Active:             status.GatewayState == "running" && status.TUNDevice != "",
		VerificationStatus: "UNVERIFIED_EXTERNAL_TUN",
	}
	if status.TUNVerified {
		tunStatus.VerificationStatus = "FLOWWATCH_TUN_READY"
	}

	liveDown := liveTraffic.Totals.Download
	liveUp := liveTraffic.Totals.Upload
	liveTot := liveTraffic.Totals.Total
	resp := V2OverviewResponse{
		DeploymentState:      depState,
		DeploymentStateLabel: depLabel,
		GatewayStateLabel:    gatewayStateLabel(status.GatewayState),
		VPNState:             vpnState,
		VPNStateLabel:        vpnLabel,
		WarningCount:          warnCount,
		ErrorCount:            errCount,
		DiagnosticNoticeCount: diagNoiseCount,
		RecentIssues:          recentIssues,
		FlowWatchRSSBytes:    fwRSS,
		TrafficState:         firstNonEmpty(dailyTraffic.MeasurementState, liveTraffic.MeasurementState),
		TrafficNote:          firstNonEmpty(liveTraffic.MissingNote, dailyTraffic.MissingNote),
		MihomoRSS:            status.MihomoRSS,
		Clients:              views,
		StartedAt:            status.StartedAt,
		Router:               status.RouterIP,
		PolicyMode:           status.PolicyMode,
		LANIPv6:              status.LANIPv6,
		UpstreamIPv4:         status.RouterIP,
		UpstreamIPv6:         routerIPv6FromViews(views),
		IPv6Mode:             status.IPv6Mode,
		IPv6Policy:           ipv6Rep.Label,
		IPv6Status:           ipv6Rep.Code,
		IPv6StatusReport:     &ipv6Rep,
		Today:                dailyTraffic.Today,
		Gateway: V2SettingsGateway{
			State:     status.GatewayState,
			LANIP:     status.LANIP,
			LANIPv6:   status.LANIPv6,
			Interface: status.LANInterface,
			IPv6Mode:  status.IPv6Mode,
		},
		DNS: V2SettingsDNS{
			State:    status.DNSState,
			Upstream: status.DNSUpstream,
			Hijack:   status.DNSHijack,
		},
		TUN:                tunStatus,
		BackgroundServices: svcStatus,
		Version:            s.version,
		Commit:             s.commit,
		Host:               hostMetrics,
		ActiveProvider:     status.ActiveProvider,
		Devices:            counts,
		Live:               V2TrafficAmounts{Download: &liveDown, Upload: &liveUp, Total: &liveTot},
		Traffic24h:         &dailyTraffic.Totals,
		Warnings:           warnings,
		Healthy:            status.GatewayState == "running" && len(warnings) == 0,
	}
	if liveErr != nil || liveTraffic.Unavailable || status.GatewayState != "running" {
		resp.Live = V2TrafficAmounts{}
		if status.GatewayState != "running" {
			resp.TrafficState = "stopped"
			resp.TrafficNote = "网关未运行，当前无实时采样"
		}
	}
	if dailyErr != nil || dailyTraffic.Unavailable {
		resp.Traffic24h = nil
	}
	if logsErr == nil && len(logs.Errors) == 0 && status.GatewayState == "running" {
		n := len(logs.Connections)
		resp.Connections = &n
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleV2Devices(w http.ResponseWriter, r *http.Request) {
	// Serialize the observation with policy updates so an older poll cannot restore a stale address.
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	mode := s.resolveDeploymentMode(ctx, &status)
	dailyTraffic, dailyErr := s.readLedger(ctx, runner, "24h")
	logs, logsErr := runner.V2Logs(ctx, s.configPath)
	neighbors, _ := s.v2Neighbors(ctx, status)

	conns := mihomo.ConnectionsSnapshot{}
	for _, c := range logs.Connections {
		conns.Connections = append(conns.Connections, mihomo.Connection{
			ID:       c.ID,
			Metadata: map[string]any{"sourceIP": c.SourceIP},
		})
	}
	if dailyErr != nil {
		dailyTraffic = V2LedgerSnapshot{}
	}
	if logsErr != nil {
		conns = mihomo.ConnectionsSnapshot{}
	}
	ledgerSnap := deviceSnapshot(dailyTraffic)
	views, err := s.refreshV2DeviceViews(ctx, neighbors, conns, ledgerSnap, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_refresh_failed", err.Error())
		return
	}
	for i := range views {
		for _, d := range dailyTraffic.Devices {
			if views[i].Traffic != nil && ((views[i].MAC != "" && clientMAC(d.MAC) == views[i].MAC) || (views[i].MAC == "" && d.MAC == "" && d.IP == views[i].IP)) {
				views[i].Hourly = d.Hourly
				break
			}
		}
	}
	depState, _, _, _, _ := s.DeploymentStateSnapshot()
	mutable, _, blockedReason := s.DeploymentPolicyMutable()
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":          views,
		"default_policy":   PolicySourceDefaultSmartSplit,
		"counts":           computeDeviceCounts(views),
		"deployment_state": depState,
		"gateway_state":    status.GatewayState,
		"policy_mutable":   mutable && status.GatewayState == "running",
		"policy_blocked_reason": firstNonEmpty(blockedReason, func() string {
			if status.GatewayState != "running" {
				return "网关未运行，分流操作暂不可用"
			}
			return ""
		}()),
		"unified":            mode.Unified,
		"deployment_mode":    mode.Mode,
		"verification_state": mode.Verification,
		"router_ip":          status.RouterIP,
		"gateway_lan_ip":     status.LANIP,
		"recommended_dns":    mode.DNS,
	})
}

func (s *Server) refreshV2DeviceViews(ctx context.Context, neighbors []macosnetwork.Neighbor, conns mihomo.ConnectionsSnapshot, ledger *DeviceTrafficLogicalSnapshot, status V2RuntimeStatus) ([]V2DeviceView, error) {
	enrolled, err := s.store.V2Devices()
	if err != nil {
		return nil, err
	}
	index, settings, err := s.deviceIndex(ctx, neighbors, status)
	if err != nil {
		return nil, err
	}
	mutable, _, _ := s.DeploymentPolicyMutable()
	// Prevent policy resurrection from GET/discovery polls during draining,
	// deployment transitions, pending verification, recovery, or stopped gateway.
	if mutable && status.GatewayState == "running" && (status.TUNVerified || settings.PolicySchemaVersion < 2) && index.reconcile(enrolled, status.LANIP, status.RouterIP) {
		if _, err := s.v2Runner().V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(enrolled)}); err != nil {
			return nil, fmt.Errorf("RECOVERY_REQUIRED: device policy sync: %w", err)
		}
		if err := s.store.SaveV2Devices(enrolled); err != nil {
			return nil, fmt.Errorf("RECOVERY_REQUIRED: persist synchronized bindings: %w", err)
		}
		s.lastPolicy = policyDigest(enrolled)
	}
	views, changed := buildV2DeviceViews(enrolled, index, conns, ledger, status.LANIP, status.RouterIP, status.RecentSources, s.resolveDeploymentMode(ctx, &status).Unified)
	for i := range views {
		if views[i].EnrollmentState == V2StateNotEnrolled {
			views[i].Alias = settings.Aliases[views[i].ID]
			if views[i].Alias == "" && views[i].Role == "gateway_host" {
				for _, nic := range views[i].Interfaces {
					if a := settings.Aliases[normalizeV2DeviceID(nic.MAC, nic.IPv4)]; a != "" {
						views[i].Alias = a
						break
					}
				}
			}
		}
	}
	applySelectors(views, status)
	for i := range views {
		v := &views[i]
		v.PolicySource = policySource(settings, v.ID, v.Protected || v.Role != "" && v.Role != "client")
		if (!mutable || !status.TUNVerified || status.GatewayState != "running") && !v.Protected && v.PolicyPreference != "none" {
			v.EnrollmentState = V2StatePending
			v.EffectiveState = "pending_apply"
			v.ProxyEnabled = nil
			v.IPv6Status = deviceIPv6Status(*v, status)
		}
	}
	if changed && mutable && status.GatewayState == "running" {
		return views, s.store.SaveV2Devices(enrolled)
	}
	return views, nil
}

func (s *Server) handleV2DeviceEnroll(w http.ResponseWriter, r *http.Request) {
	if ok, code, reason := s.DeploymentPolicyMutable(); !ok {
		writeError(w, http.StatusConflict, "deployment_state_blocked_"+code, reason)
		return
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	var req struct {
		IP   string           `json:"ip"`
		MAC  string           `json:"mac"`
		Name string           `json:"name"`
		Mode V2EnrollmentMode `json:"mode"`
	}
	if err := decodeJSON(r, &req, 32<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	cleanIP, cleanMAC, mode, err := validateV2EnrollInput(req.IP, req.MAC, req.Mode, status.LANIP, status.RouterIP)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid_device", err.Error())
		return
	}
	if status.RouterIP == "" || !sameLANSourceIPv4(cleanIP, status.LANIP) || mode != V2EnrollmentManualGateway {
		writeError(w, 422, "invalid_device", "仅支持本地普通客户端手动接入")
		return
	}
	if local, e := net.InterfaceAddrs(); e == nil {
		for _, a := range local {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.String() == cleanIP {
				writeError(w, 422, "local_address", "本机地址受保护")
				return
			}
		}
	}
	neighbors, lookupErr := s.v2Neighbors(ctx, status)
	matched := false
	for _, n := range neighbors {
		if normalizeTrafficIP(n.IP) == cleanIP && n.MAC != "" {
			if cleanMAC != "" && cleanMAC != clientMAC(n.MAC) {
				writeError(w, 409, "identity_changed", "设备地址冲突")
				return
			}
			cleanMAC = clientMAC(n.MAC)
			matched = true
		}
	}
	index, settings, err := s.deviceIndex(ctx, neighbors, status)
	if err != nil {
		writeError(w, 503, "identity_unavailable", err.Error())
		return
	}
	if index.host.ProtectedIPs[cleanIP] || index.protected[cleanMAC] || lookupErr != nil || !matched || cleanMAC == "" || status.LANInterface == "" {
		writeError(w, 409, "identity_unknown", "当前局域网无法确认设备身份")
		return
	}
	for _, n := range neighbors {
		if clientMAC(n.MAC) == cleanMAC && net.ParseIP(n.IP).To4() != nil && normalizeTrafficIP(n.IP) != cleanIP {
			writeError(w, 409, "identity_changed", "同一设备存在多个 IPv4 地址")
			return
		}
	}

	enrolled, err := s.store.V2Devices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_read_failed", err.Error())
		return
	}
	index.reconcile(enrolled, status.LANIP, status.RouterIP)
	previous := append([]V2EnrolledDevice(nil), enrolled...)
	id := normalizeV2DeviceID(cleanMAC, cleanIP)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = firstNonEmpty(index.info[cleanMAC].Hostname, "设备 · "+cleanIP)
	}
	for _, d := range enrolled {
		if d.ID == id || (!d.Suspended && d.IP == cleanIP) || clientMAC(d.MAC) == cleanMAC {
			writeError(w, 409, "identity_exists", "设备已登记，请核验身份后使用现有开关")
			return
		}
	}
	now := time.Now().UTC()
	source := policySource(settings, id, false)
	enrolled = append(enrolled, V2EnrolledDevice{Alias: settings.Aliases[id], PolicySource: source, PolicyUpdatedAt: &now,
		ID:             id,
		Name:           name,
		IP:             cleanIP,
		MAC:            cleanMAC,
		EnrollmentMode: mode,
		ProxyEnabled:   source != PolicySourceManualDirect,
		EnrolledAt:     now,
	})
	if _, err := runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(enrolled)}); err != nil {
		writeError(w, http.StatusBadGateway, "sync_devices_failed", s.restoreV2DevicePolicy(ctx, runner, previous, err).Error())
		return
	}
	if err := s.store.SaveV2Devices(enrolled); err != nil {
		writeError(w, http.StatusInternalServerError, "devices_save_failed", s.restoreV2DevicePolicy(ctx, runner, previous, err).Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleV2DeviceUnenroll(w http.ResponseWriter, r *http.Request) {
	if ok, code, reason := s.DeploymentPolicyMutable(); !ok {
		writeError(w, 409, "deployment_state_blocked_"+code, reason)
		return
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	enrolled, err := s.store.V2Devices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_read_failed", err.Error())
		return
	}
	previous := append([]V2EnrolledDevice(nil), enrolled...)
	filtered := make([]V2EnrolledDevice, 0, len(enrolled))
	found := false
	for _, item := range enrolled {
		if item.ID == id {
			// Preserve overrides from older versions that only updated the enrollment.
			if err := s.store.saveDeviceAlias(id, item.Alias); err != nil {
				writeError(w, 500, "settings_save_failed", err.Error())
				return
			}
			found = true
			continue
		}
		filtered = append(filtered, item)
	}
	if !found {
		writeError(w, http.StatusNotFound, "device_not_found", "enrolled device not found")
		return
	}
	if _, err := runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(filtered)}); err != nil {
		writeError(w, http.StatusBadGateway, "sync_devices_failed", s.restoreV2DevicePolicy(ctx, runner, previous, err).Error())
		return
	}
	if err := s.store.SaveV2Devices(filtered); err != nil {
		writeError(w, http.StatusInternalServerError, "devices_save_failed", s.restoreV2DevicePolicy(ctx, runner, previous, err).Error())
		return
	}
	s.lastPolicy = nil
	s.nudgePolicyCoordinator()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleV2DeviceResetPolicy(w http.ResponseWriter, r *http.Request) {
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	if ok, code, reason := s.DeploymentPolicyMutable(); !ok {
		writeError(w, http.StatusConflict, "deployment_state_blocked_"+code, reason)
		return
	}
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	s.resolveDeploymentMode(ctx, &status)
	id := strings.TrimSpace(r.PathValue("id"))
	settings, err := s.store.V2Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "settings_read_failed", err.Error())
		return
	}
	enrolled, err := s.store.V2Devices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_read_failed", err.Error())
		return
	}
	neighbors, _ := s.v2Neighbors(ctx, status)
	idxObj, _, idxErr := s.deviceIndex(ctx, neighbors, status)
	if idxErr != nil {
		writeError(w, http.StatusInternalServerError, "identity_index_failed", idxErr.Error())
		return
	}
	views, _ := buildV2DeviceViews(enrolled, idxObj, mihomo.ConnectionsSnapshot{}, nil, status.LANIP, status.RouterIP, status.RecentSources, classifyDeployment(status, s.deploymentRecord()).Unified)
	var view *V2DeviceView
	for i := range views {
		if views[i].ID == id {
			view = &views[i]
			break
		}
	}
	idx := -1
	for i := range enrolled {
		if enrolled[i].ID == id {
			idx = i
			break
		}
	}
	if view == nil || idx < 0 {
		if _, hasOverride := settings.ManualPolicyOverrides[id]; hasOverride {
			writeError(w, http.StatusConflict, "identity_unverified", "未核验到对应的当前普通设备，拒绝删除历史策略覆盖")
			return
		}
		writeError(w, http.StatusNotFound, "device_not_found", "未找到该设备的手动策略记录")
		return
	}
	if view.Protected || view.Role != "client" || view.IdentityGroup == "identity_pending" || enrolled[idx].PolicySource == PolicySourceProtected || enrolled[idx].Suspended {
		writeError(w, http.StatusConflict, "device_protected", "受保护或身份待核验设备不允许恢复默认策略")
		return
	}
	prevSettings := settings
	if prevSettings.ManualPolicyOverrides != nil {
		copied := make(map[string]string, len(prevSettings.ManualPolicyOverrides))
		for k, v := range prevSettings.ManualPolicyOverrides {
			copied[k] = v
		}
		prevSettings.ManualPolicyOverrides = copied
	}
	previous := append([]V2EnrolledDevice(nil), enrolled...)
	now := time.Now().UTC()
	settings.override(id, PolicySourceDefaultSmartSplit)
	enrolled[idx].setPolicy(PolicySourceDefaultSmartSplit, now)
	if _, err := runner.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(enrolled)}); err != nil {
		writeError(w, http.StatusBadGateway, "sync_devices_failed", s.restoreV2DevicePolicy(ctx, runner, previous, err).Error())
		return
	}
	rollbackAll := func(cause error) error {
		s.lastPolicy = nil
		s.nudgePolicyCoordinator()
		rbErr := s.restoreV2DevicePolicy(ctx, runner, previous, cause)
		if devErr := s.store.SaveV2Devices(previous); devErr != nil {
			rbErr = fmt.Errorf("%w; RECOVERY_REQUIRED: restore v2-devices.json: %v", rbErr, devErr)
		}
		if setErr := s.store.SaveV2Settings(prevSettings); setErr != nil {
			rbErr = fmt.Errorf("%w; RECOVERY_REQUIRED: restore v2-settings.json: %v", rbErr, setErr)
		}
		return rbErr
	}
	if err := s.store.SaveV2Devices(enrolled); err != nil {
		writeError(w, http.StatusInternalServerError, "devices_save_failed", rollbackAll(err).Error())
		return
	}
	if err := s.store.SaveV2Settings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "settings_save_failed", rollbackAll(err).Error())
		return
	}
	s.lastPolicy = nil
	s.nudgePolicyCoordinator()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "policy_source": PolicySourceDefaultSmartSplit})
}

func (s *Server) restoreV2DevicePolicy(ctx context.Context, runner V2HelperRunner, devices []V2EnrolledDevice, cause error) error {
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if _, err := runner.V2SyncDevices(restoreCtx, s.configPath, V2SyncDevicesRequest{Devices: policyDevices(devices)}); err != nil {
		return fmt.Errorf("%w; RECOVERY_REQUIRED: restore device policy: %v", cause, err)
	}
	return cause
}

func (s *Server) handleV2Traffic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window != "live" && window != "24h" {
		window = "24h"
	}
	snap, err := s.readLedger(ctx, runner, window)
	if err != nil {
		writeError(w, http.StatusBadGateway, "traffic_failed", err.Error())
		return
	}
	if snap.Unavailable {
		writeError(w, 503, "unavailable", "流量采样不可用")
		return
	}
	byMAC, _ := s.deviceLabels(ctx, runner)
	settings, _ := s.store.V2Settings()
	for i := range snap.Devices {
		d := &snap.Devices[i]
		alias := settings.Aliases[d.DeviceID]
		if v, ok := byMAC[clientMAC(d.MAC)]; ok {
			d.DisplayName = firstNonEmpty(alias, v.Alias, v.Name, d.Hostname, d.DisplayName, d.Name)
			d.Name, d.DeviceType = d.DisplayName, v.DeviceType
			d.Vendor, d.NameSource = v.Vendor, v.NameSource
		} else if alias != "" {
			d.DisplayName = alias
			d.Name = alias
		}
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleV2Providers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	settings, _ := s.store.V2Settings()
	configuredID := settings.ActiveProviderID
	effectiveID := ""
	var effectiveProvider *vpnprovider.Descriptor
	if status.GatewayState == "running" && status.TUNVerified && status.ActiveProvider != nil && status.ActiveProvider.Available {
		effectiveID = status.ActiveProvider.ID
		p := *status.ActiveProvider
		effectiveProvider = &p
	}
	var lastCheck time.Time
	groupIndex := map[string]int{}
	var services []V2ProviderServiceGroup
	var externalTUN *V2SettingsTUN
	for _, p := range status.Providers {
		if p.VerifiedAt.After(lastCheck) {
			lastCheck = p.VerifiedAt
		}
		if p.Kind == vpnprovider.ProviderKindTUN && p.TUN != nil {
			externalTUN = &V2SettingsTUN{
				Interface:          p.TUN.Interface,
				Verified:           p.Available && p.TUN.VerificationStatus == vpnprovider.VerificationStatusVerifiedEgress,
				Active:             p.Available,
				VerificationStatus: p.TUN.VerificationStatus,
			}
		}
		key := firstNonEmpty(p.ServiceKey, p.Source, p.ID)
		idx, exists := groupIndex[key]
		if !exists {
			idx = len(services)
			groupIndex[key] = idx
			services = append(services, V2ProviderServiceGroup{
				ServiceKey: key,
				Name:       firstNonEmpty(p.Name, key),
			})
		}
		services[idx].Protocols = append(services[idx].Protocols, p)
		services[idx].Available = services[idx].Available || p.Available
		services[idx].ActiveConnection = services[idx].ActiveConnection || (effectiveID != "" && p.ID == effectiveID)
	}
	if services == nil {
		services = []V2ProviderServiceGroup{}
	}
	activeID := configuredID
	if effectiveID != "" {
		activeID = effectiveID
	}
	ipv6Rep := buildIPv6StatusReport(status, "", "")
	udpStatus := "unknown"
	udpDetail := ""
	if effectiveProvider != nil {
		udpStatus = firstNonEmpty(effectiveProvider.Capabilities.UDPState, "unknown")
		udpDetail = effectiveProvider.Capabilities.UDPDetail
	}
	out := map[string]any{
		"providers":              status.Providers,
		"services":               services,
		"active_provider_id":     activeID,
		"configured_provider_id": configuredID,
		"effective_provider_id":  effectiveID,
		"effective_provider":     effectiveProvider,
		"gateway_state":          status.GatewayState,
		"tun":                    externalTUN,
		"policy_mode":            "国内直连 (CN Split) · 国外代理",
		"ipv6_status":            ipv6Rep.Code,
		"ipv6_policy":            ipv6Rep.Label,
		"ipv6_status_report":     ipv6Rep,
		"ipv6_limitation":        ipv6Rep.Summary,
		"udp_status":             udpStatus,
		"udp_detail":             udpDetail,
	}
	if !lastCheck.IsZero() {
		out["last_health_check_at"] = lastCheck
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleV2ProvidersRefresh(w http.ResponseWriter, r *http.Request) {
	s.handleV2Providers(w, r)
}

func (s *Server) handleV2ProvidersSelect(w http.ResponseWriter, r *http.Request) {
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	var req struct {
		ProviderID string `json:"provider_id"`
	}
	if err := decodeJSON(r, &req, 16<<10); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	providerID := strings.TrimSpace(req.ProviderID)
	if providerID == "" {
		writeError(w, http.StatusBadRequest, "invalid_provider", "provider_id is required")
		return
	}
	if allowed, code, reason := s.DeploymentPolicyMutable(); !allowed {
		writeError(w, http.StatusConflict, "deployment_state_blocked_"+code, reason)
		return
	}
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, err := runner.V2Status(r.Context(), s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	var matched *vpnprovider.Descriptor
	for i := range status.Providers {
		if status.Providers[i].ID == providerID {
			matched = &status.Providers[i]
			break
		}
	}
	if matched == nil || !matched.Available {
		writeError(w, http.StatusUnprocessableEntity, "provider_unavailable", "selected provider is not available")
		return
	}
	if matched.Kind == vpnprovider.ProviderKindTUN {
		writeError(w, http.StatusUnprocessableEntity, "tun_unverified", "external VPN TUN egress is not verified")
		return
	}
	settings, err := s.store.V2Settings()
	if err != nil {
		writeError(w, 500, "settings_read_failed", err.Error())
		return
	}
	enrolled, err := s.store.V2Devices()
	if err != nil {
		writeError(w, 500, "devices_read_failed", err.Error())
		return
	}
	prevRuntimeID := ""
	if status.GatewayState == "running" {
		if status.ActiveProvider == nil || status.ActiveProvider.ID == "" {
			writeError(w, http.StatusConflict, "provider_rollback_unavailable", "当前运行中的旧出口未知，无法建立可靠回滚点，已拒绝切换")
			return
		}
		prevRuntimeID = status.ActiveProvider.ID
	}
	rollbackID := prevRuntimeID
	safeDevs := s.safePolicyDevices(r.Context(), status, settings, enrolled)
	rollbackRuntime := func() string {
		if status.GatewayState != "running" || rollbackID == "" || rollbackID == providerID {
			return ""
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
		defer cancel()
		if _, rbErr := runner.V2Reload(rbCtx, s.configPath, V2StartRequest{
			ProviderID: rollbackID,
			PolicyMode: settings.PolicyMode,
			Devices:    safeDevs,
		}); rbErr != nil {
			return "（回滚旧出口失败：" + rbErr.Error() + "）"
		}
		rbStatus, rbVerifyErr := runner.V2Status(rbCtx, s.configPath)
		if rbVerifyErr != nil || rbStatus.GatewayState != "running" || !rbStatus.TUNVerified || rbStatus.ActiveProvider == nil || rbStatus.ActiveProvider.ID != rollbackID {
			return "（已执行回滚但旧出口核验未通过，请立即检查网关状态）"
		}
		return "（已回滚并核验旧生效出口）"
	}
	// Transactional switch: validate -> apply -> verify (non-nil exact match) -> commit settings.
	// Never persist the new provider ID before runtime application and verification succeed.
	if status.GatewayState == "running" {
		if _, err := runner.V2Reload(r.Context(), s.configPath, V2StartRequest{
			ProviderID: providerID,
			PolicyMode: settings.PolicyMode,
			Devices:    safeDevs,
		}); err != nil {
			writeError(w, http.StatusBadGateway, "provider_switch_failed", err.Error()+rollbackRuntime())
			return
		}
		verified, vErr := runner.V2Status(r.Context(), s.configPath)
		if vErr != nil || verified.GatewayState != "running" || !verified.TUNVerified || verified.ActiveProvider == nil || verified.ActiveProvider.ID != providerID {
			writeError(w, http.StatusBadGateway, "provider_verify_failed", "新出口应用后核验未通过（要求实际出口精确匹配且 TUN 已验证）"+rollbackRuntime())
			return
		}
	}
	settings.ActiveProviderID = providerID
	if err := s.store.SaveV2Settings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "settings_save_failed", err.Error()+rollbackRuntime())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"active_provider_id":     providerID,
		"configured_provider_id": providerID,
		"effective_provider_id": func() string {
			if status.GatewayState == "running" {
				return providerID
			}
			return ""
		}(),
		"applied_live": status.GatewayState == "running",
	})
}

var benignMallocStackPattern = regexp.MustCompile(`^opensurge-(?:helper|control)\(\d+\) MallocStackLogging: can't turn off malloc stack logging because it was not enabled\.$`)

func isBenignSystemNoise(line string) bool {
	return benignMallocStackPattern.MatchString(line)
}

func classifyLogLevel(stream, line string) string {
	lower := strings.ToLower(line)
	if isBenignSystemNoise(line) {
		return "info"
	}
	if stream == "stderr" {
		return "error"
	}
	switch {
	case strings.Contains(lower, "fatal"), strings.Contains(lower, "error"), strings.Contains(lower, "failed"), strings.Contains(lower, "panic"), strings.Contains(lower, "recovery_required"), strings.Contains(lower, "失败"):
		return "error"
	case strings.Contains(lower, "warn"), strings.Contains(lower, "degraded"), strings.Contains(lower, "timeout"), strings.Contains(lower, "超时"), strings.Contains(lower, "拒绝"):
		return "warn"
	default:
		return "info"
	}
}

func extractLogTimestamp(line string) string {
	line = strings.TrimSpace(line)
	if len(line) >= 20 && line[4] == '-' && line[7] == '-' && (line[10] == 'T' || line[10] == ' ') {
		end := strings.IndexAny(line, " \t")
		if end >= 19 {
			return line[:end]
		}
		return line[:20]
	}
	if strings.HasPrefix(line, "time=\"") {
		if end := strings.Index(line[6:], "\""); end > 0 {
			return line[6 : 6+end]
		}
	}
	return ""
}

func (s *Server) buildUnifiedLogEntries(logs V2LogsPayload, controlOut, controlErr []string, ops []Operation, cfg config.Config) []V2LogEntry {
	var entries []V2LogEntry
	appendLines := func(source, stream string, lines []string) {
		for _, raw := range lines {
			line := strings.TrimSpace(redactSecretLine(raw, cfg))
			if line == "" {
				continue
			}
			entries = append(entries, V2LogEntry{
				Timestamp: extractLogTimestamp(line),
				Source:    source,
				Stream:    stream,
				Level:     classifyLogLevel(stream, line),
				Message:   line,
			})
		}
	}
	appendLines("control", "stderr", controlErr)
	appendLines("helper", "stderr", logs.HelperErr)
	appendLines("mihomo", "stdout", logs.Mihomo)
	appendLines("helper", "stdout", logs.Helper)
	appendLines("control", "stdout", controlOut)
	for _, op := range ops {
		lvl := "info"
		if op.State == "failed" {
			lvl = "error"
		} else if op.State == "draining" || op.State == "running" {
			lvl = "warn"
		}
		msg := redactSecretLine(op.Kind, cfg)
		if op.Error != "" {
			msg += " · " + redactSecretLine(op.Error, cfg)
		}
		entries = append(entries, V2LogEntry{
			Timestamp:   op.UpdatedAt.UTC().Format(time.RFC3339),
			Source:      "lifecycle",
			Stream:      "event",
			Level:       lvl,
			OperationID: redactSecretLine(op.ID, cfg),
			Result:      redactSecretLine(op.State, cfg),
			Message:     msg,
		})
	}
	rank := func(lvl string) int {
		switch lvl {
		case "error":
			return 0
		case "warn":
			return 1
		default:
			return 2
		}
	}
	slices.SortStableFunc(entries, func(a, b V2LogEntry) int {
		if a.Timestamp != "" && b.Timestamp != "" && a.Timestamp != b.Timestamp {
			if a.Timestamp > b.Timestamp {
				return -1
			}
			return 1
		}
		if ra, rb := rank(a.Level), rank(b.Level); ra != rb {
			return ra - rb
		}
		return 0
	})
	if len(entries) > 200 {
		entries = entries[:200]
	}
	return entries
}

func (s *Server) handleV2Logs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	logs, err := runner.V2Logs(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "logs_failed", err.Error())
		return
	}
	_, byIP := s.deviceLabels(ctx, runner)
	for i := range logs.Connections {
		c := &logs.Connections[i]
		v := byIP[normalizeTrafficIP(c.SourceIP)]
		c.Vendor, c.NameSource = v.Vendor, v.NameSource
		c.DeviceID, c.DeviceName, c.DeviceType = v.ID, firstNonEmpty(v.Alias, v.Name), v.DeviceType
	}
	ops, opsErr := s.store.OperationsBounded(20, 64)
	fileErrors := append([]string(nil), logs.FileErrors...)
	if opsErr != nil {
		fileErrors = append(fileErrors, "操作记录读取失败: "+opsErr.Error())
	}
	cfg, _ := config.LoadRuntime(s.configPath)
	controlLines := []string{}
	controlErrLines := []string{}
	if s.controlLogPath != "" {
		var cErr error
		if controlLines, cErr = tailLinesWithErr(s.controlLogPath, 80, cfg); cErr != nil && !os.IsNotExist(cErr) {
			fileErrors = append(fileErrors, "control.log 读取失败: "+cErr.Error())
		}
		errPath := strings.TrimSuffix(s.controlLogPath, ".log") + "-error.log"
		if errPath != s.controlLogPath {
			if controlErrLines, cErr = tailLinesWithErr(errPath, 80, cfg); cErr != nil && !os.IsNotExist(cErr) {
				fileErrors = append(fileErrors, "control-error.log 读取失败: "+cErr.Error())
			}
		}
	}
	redactSlice := func(lines []string) []string {
		out := make([]string, len(lines))
		for i, line := range lines {
			out[i] = redactSecretLine(line, cfg)
		}
		return out
	}
	safeMihomo := redactSlice(logs.Mihomo)
	safeHelper := redactSlice(logs.Helper)
	safeHelperErr := redactSlice(logs.HelperErr)
	entries := s.buildUnifiedLogEntries(logs, controlLines, controlErrLines, ops, cfg)
	warnCount, errCount, diagNoiseCount := 0, 0, 0
	for _, entry := range entries {
		if isBenignSystemNoise(entry.Message) {
			diagNoiseCount++
			continue
		}
		switch entry.Level {
		case "error":
			errCount++
		case "warn":
			warnCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"gateway":                   []string{},
		"control":                   controlLines,
		"control_err":               controlErrLines,
		"mihomo":                    safeMihomo,
		"helper":                    safeHelper,
		"helper_err":                safeHelperErr,
		"entries":                   entries,
		"warning_count":             warnCount,
		"error_count":               errCount,
		"diagnostic_notice_count":   diagNoiseCount,
		"file_errors":               fileErrors,
		"active_connections_state":  firstNonEmpty(logs.ActiveConnectionsState, "ok"),
		"active_connections_reason": logs.ActiveConnectionsReason,
		"connections":               logs.Connections,
		"operations":                ops,
		"errors":                    logs.Errors,
	})
}

func (s *Server) handleV2Settings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, err := runner.V2Status(ctx, s.configPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, "helper_status_failed", err.Error())
		return
	}
	depState, depLabel, _, _, _ := s.DeploymentStateSnapshot()
	allowed := map[string]bool{}
	reasons := map[string]string{}
	for _, act := range []string{"start", "stop", "reload"} {
		ok, _, reason := s.DeploymentActionGuard(act, status.GatewayState)
		allowed[act] = ok
		if !ok && reason != "" {
			reasons[act] = reason
		}
	}
	m := s.deployMgr()
	m.Lock()
	auth := m.authStatus(status.RouterIP)
	m.Unlock()
	ipv6Rep := buildIPv6StatusReport(status, "", "")
	writeJSON(w, http.StatusOK, V2SettingsResponse{
		RouterIP: auth.RouterIP, RouterModel: auth.RouterModel, RouterAuthMode: auth.Mode, KeychainSaved: auth.KeychainSaved, DefaultPolicy: PolicySourceDefaultSmartSplit,
		DeploymentState:      depState,
		DeploymentStateLabel: depLabel,
		GatewayStateLabel:    gatewayStateLabel(status.GatewayState),
		ShortCommit:          shortCommit(s.commit),
		AllowedActions:       allowed,
		DisabledReasons:      reasons,
		DiagnosticsExportURL: "/api/v1/v2/diagnostics/export",
		Gateway: V2SettingsGateway{
			State:     status.GatewayState,
			LANIP:     status.LANIP,
			LANIPv6:   status.LANIPv6,
			Interface: status.LANInterface,
			IPv6Mode:  status.IPv6Mode,
		},
		DNS: V2SettingsDNS{
			State:    status.DNSState,
			Upstream: status.DNSUpstream,
			Hijack:   status.DNSHijack,
		},
		TUN: V2SettingsTUN{
			Interface: status.TUNDevice,
			Verified:  status.TUNVerified,
			Active:    status.GatewayState == "running" && status.TUNDevice != "",
		},
		BackgroundServices: s.readBackgroundServices(ctx),
		IPv6Status:         ipv6Rep.Code,
		IPv6Policy:         ipv6Rep.Label,
		IPv6StatusReport:   &ipv6Rep,
		Version:            s.version,
		Commit:             s.commit,
	})
}

func (s *Server) handleV2DiagnosticsExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="flowwatch-diagnostics-redacted.json"`)
	ctx := r.Context()
	runner := s.v2Runner()
	if runner == nil {
		writeError(w, http.StatusServiceUnavailable, "helper_unavailable", "V2 helper runner is unavailable")
		return
	}
	status, stErr := runner.V2Status(ctx, s.configPath)
	logs, lErr := runner.V2Logs(ctx, s.configPath)
	depState, depLabel, opID, blocker, gen := s.DeploymentStateSnapshot()
	ops, _ := s.store.OperationsBounded(20, 64)
	cfg, _ := config.LoadRuntime(s.configPath)
	controlOut, controlErr := []string{}, []string{}
	if s.controlLogPath != "" {
		controlOut = tailLines(s.controlLogPath, 40, cfg)
		controlErr = tailLines(strings.TrimSuffix(s.controlLogPath, ".log")+"-error.log", 40, cfg)
	}
	redactAll := func(items []string) []string {
		out := make([]string, len(items))
		for i, item := range items {
			out[i] = redactSecretLine(item, cfg)
		}
		return out
	}
	bg := s.readBackgroundServices(ctx)
	bg.Helper = redactSecretLine(bg.Helper, cfg)
	bg.Control = redactSecretLine(bg.Control, cfg)
	bundle := map[string]any{
		"exported_at":            time.Now().UTC().Format(time.RFC3339),
		"version":                redactSecretLine(s.version, cfg),
		"commit":                 redactSecretLine(s.commit, cfg),
		"deployment_state":       depState,
		"deployment_state_label": redactSecretLine(depLabel, cfg),
		"operation_id":           redactSecretLine(opID, cfg),
		"generation":             gen,
		"blocker_reason":         redactSecretLine(blocker, cfg),
		"gateway_state":          redactSecretLine(status.GatewayState, cfg),
		"lan_interface":          redactSecretLine(status.LANInterface, cfg),
		"tun_device":             redactSecretLine(status.TUNDevice, cfg),
		"tun_verified":           status.TUNVerified,
		"ipv6_mode":              redactSecretLine(status.IPv6Mode, cfg),
		"ipv6_policy":            redactSecretLine(describeIPv6Policy(status), cfg),
		"forwarding":             redactSecretLine(status.Forwarding, cfg),
		"warnings":               redactAll(status.Warnings),
		"background_services":    bg,
		"file_errors":            redactAll(logs.FileErrors),
		"recent_entries":         s.buildUnifiedLogEntries(logs, controlOut, controlErr, ops, cfg),
	}
	if stErr != nil {
		bundle["status_error"] = redactSecretLine(stErr.Error(), cfg)
	}
	if lErr != nil {
		bundle["logs_error"] = redactSecretLine(lErr.Error(), cfg)
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) runV2GatewayAction(ctx context.Context, action string) error {
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	runner := s.v2Runner()
	if runner == nil {
		return fmt.Errorf("V2 helper runner is unavailable")
	}
	if action == "stop" {
		_, err := runner.V2Stop(ctx, s.configPath)
		return err
	}
	enrolled, err := s.store.V2Devices()
	if err != nil {
		return err
	}
	settings, err := s.store.V2Settings()
	if err != nil {
		return err
	}
	var st V2RuntimeStatus
	if s.v2Runner() != nil {
		st, _ = runner.V2Status(ctx, s.configPath)
	}
	req := V2StartRequest{
		ProviderID: settings.ActiveProviderID,
		PolicyMode: settings.PolicyMode,
		Devices:    s.safePolicyDevices(ctx, st, settings, enrolled),
	}
	if settings.PolicySchemaVersion >= 2 {
		if state, _, _, _, _ := s.DeploymentStateSnapshot(); state != DeployStateDeployed {
			req.Devices = nil
		}
	}
	switch action {
	case "start":
		_, err := runner.V2Start(ctx, s.configPath, req)
		if err == nil {
			s.lastPolicy = policyDigest(req.Devices)
			s.nudgePolicyCoordinator()
		}
		return err
	case "reload":
		_, err := runner.V2Reload(ctx, s.configPath, req)
		return err
	default:
		return fmt.Errorf("unsupported V2 gateway action %q", action)
	}
}

func (s *Server) safePolicyDevices(ctx context.Context, st V2RuntimeStatus, settings V2SettingsState, enrolled []V2EnrolledDevice) []V2EnrolledDevice {
	host, _ := s.discoverHostIdentity(ctx)
	var ns []macosnetwork.Neighbor
	if st.LANInterface != "" {
		ns, _ = s.v2Neighbors(ctx, st)
	}
	x := indexV2Neighbors(ns, st.LANIP, st.RouterIP, s.routerHints())
	x.protect(host, settings.ConfirmedInfrastructure, settings.ConfirmedInfrastructureIPs)
	if len(ns) > 0 && st.RouterIP != "" {
		x.reconcile(enrolled, st.LANIP, st.RouterIP)
		return policyDevices(enrolled)
	}
	out := make([]V2EnrolledDevice, 0, len(enrolled))
	for _, d := range policyDevices(enrolled) {
		m := clientMAC(d.MAC)
		if x.protected[m] || x.host.ProtectedIPs[d.IP] || (st.RouterIP != "" && d.IP == st.RouterIP) {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (s *Server) readHostMetrics(ctx context.Context) V2HostMetrics {
	if s.hostMetrics != nil {
		return s.hostMetrics(ctx)
	}
	s.metricsMu.Lock()
	defer s.metricsMu.Unlock()
	if time.Since(s.metricsAt) > 15*time.Second {
		s.metrics = collectMacOSHostMetrics(ctx)
		s.metricsAt = time.Now()
	}
	return s.metrics
}

func (s *Server) readBackgroundServices(ctx context.Context) V2BackgroundServices {
	if s.serviceStatus != nil {
		return s.serviceStatus(ctx)
	}
	s.serviceMu.Lock()
	defer s.serviceMu.Unlock()
	if time.Since(s.serviceAt) > 15*time.Second || s.serviceAt.IsZero() {
		s.cachedServices = collectMacOSBackgroundServices(ctx)
		s.serviceAt = time.Now()
	}
	return s.cachedServices
}

func collectMacOSHostMetrics(ctx context.Context) V2HostMetrics {
	var m V2HostMetrics
	cmdCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	m.ControlRSS = processRSS(cmdCtx, os.Getpid())
	if out, e := exec.CommandContext(cmdCtx, "/bin/df", "-k", "/").Output(); e == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 1 {
			fields := strings.Fields(lines[1])
			if len(fields) > 3 {
				if kb, e := strconv.ParseUint(fields[3], 10, 64); e == nil {
					n := kb * 1024
					m.DiskFree = &n
				}
			}
		}
	}
	if out, err := exec.CommandContext(cmdCtx, "/usr/sbin/sysctl", "-n", "hw.memsize").Output(); err == nil {
		if total, pErr := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); pErr == nil {
			m.MemoryTotalBytes = total
		}
	}
	if out, err := exec.CommandContext(cmdCtx, "/usr/bin/vm_stat").Output(); err == nil {
		lines := strings.Split(string(out), "\n")
		var pageSize uint64 = 16384
		if len(lines) > 0 && strings.Contains(lines[0], "page size of ") {
			fields := strings.Fields(lines[0])
			for i, f := range fields {
				if f == "of" && i+1 < len(fields) {
					if ps, pErr := strconv.ParseUint(fields[i+1], 10, 64); pErr == nil && ps > 0 {
						pageSize = ps
					}
				}
			}
		}
		var active, wired, compressed uint64
		for _, line := range lines[1:] {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			valStr := strings.TrimSuffix(strings.TrimSpace(v), ".")
			val, pErr := strconv.ParseUint(valStr, 10, 64)
			if pErr != nil {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Pages active":
				active = val
			case "Pages wired down":
				wired = val
			case "Pages occupied by compressor":
				compressed = val
			}
		}
		m.MemoryUsedBytes = (active + wired + compressed) * pageSize
	}
	if out, err := exec.CommandContext(cmdCtx, "/usr/bin/top", "-l", "1", "-n", "0", "-s", "0").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "CPU usage:") {
				// Example: CPU usage: 4.12% user, 6.21% sys, 89.66% idle
				parts := strings.Split(line, ",")
				for _, part := range parts {
					if strings.Contains(part, "idle") {
						fields := strings.Fields(part)
						for _, f := range fields {
							if strings.HasSuffix(f, "%") {
								if idle, pErr := strconv.ParseFloat(strings.TrimSuffix(f, "%"), 64); pErr == nil {
									used := 100.0 - idle
									if used < 0 {
										used = 0
									}
									m.CPUPercent = used
								}
							}
						}
					}
				}
				break
			}
		}
	}
	return m
}

func collectMacOSBackgroundServices(ctx context.Context) V2BackgroundServices {
	cmdCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	helperState := "stopped"
	if err := exec.CommandContext(cmdCtx, "/bin/launchctl", "print", "system/com.flowwatch.gateway-helper").Run(); err == nil {
		helperState = "running"
	}
	controlState := "running"
	uid := os.Getuid()
	if err := exec.CommandContext(cmdCtx, "/bin/launchctl", "print", fmt.Sprintf("gui/%d/com.flowwatch.web-control", uid)).Run(); err != nil {
		controlState = "running (foreground)"
	} else {
		controlState = "running (launchd)"
	}
	return V2BackgroundServices{
		Helper:  helperState,
		Control: controlState,
	}
}

// Helper for callers in tests or diagnostics.
var _ = macosnetwork.Discover
var _ = json.Marshal

func processRSS(ctx context.Context, pid int) *uint64 {
	if pid <= 0 {
		return nil
	}
	out, e := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "rss=").Output()
	if e != nil {
		return nil
	}
	kb, e := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if e != nil {
		return nil
	}
	n := kb * 1024
	return &n
}

// Prefer the Helper's current LAN ARP snapshot. Never treat a privacy
// placeholder as a device identity or combine divergent IPv4 snapshots.
func (s *Server) v2Neighbors(ctx context.Context, st V2RuntimeStatus) ([]macosnetwork.Neighbor, error) {
	local, err := s.discoverNeighbors(ctx, st.LANInterface)
	rows := []macosnetwork.Neighbor{}
	for _, n := range st.LANNeighbors {
		if n.Interface == st.LANInterface && clientMAC(n.MAC) != "" {
			rows = append(rows, n)
		}
	}
	authoritative := false
	hasNDP := false
	for _, n := range rows {
		if net.ParseIP(n.IP).To4() != nil {
			authoritative = true
		} else {
			hasNDP = true
		}
	}
	if authoritative {
		err = nil
	}
	for _, n := range local {
		if (hasNDP && net.ParseIP(n.IP).To4() == nil) || clientMAC(n.MAC) == "" || (n.Interface != "" && n.Interface != st.LANInterface) {
			continue
		}
		if authoritative && net.ParseIP(n.IP).To4() != nil {
			// Bonjour caches are process-local. Only supplement the helper's exact binding.
			for i := range rows {
				h := &rows[i]
				if h.IP == n.IP && clientMAC(h.MAC) == clientMAC(n.MAC) {
					if h.Hostname == "" && n.Hostname != "" {
						h.Hostname, h.NameSource = n.Hostname, n.NameSource
					}
					h.Vendor = firstNonEmpty(h.Vendor, n.Vendor)
					h.DeviceType = firstNonEmpty(h.DeviceType, n.DeviceType)
				}
			}
			continue
		}
		rows = append(rows, n)
	}
	return rows, err
}
