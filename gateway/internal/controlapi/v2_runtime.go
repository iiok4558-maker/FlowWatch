package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/process"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/vpnprovider"
)

type V2StartRequest struct {
	ProviderID string             `json:"provider_id,omitempty"`
	PolicyMode string             `json:"policy_mode,omitempty"`
	Devices    []V2EnrolledDevice `json:"devices,omitempty"`
}

type V2SyncDevicesRequest struct {
	Devices []V2EnrolledDevice `json:"devices"`
}

type V2SetDeviceProxyRequest struct {
	DeviceID string `json:"device_id"`
	Enabled  bool   `json:"enabled"`
}

type V2RuntimeState struct {
	IPv6Prefix              string   `json:"ipv6_prefix,omitempty"`
	ProviderIPv6            bool     `json:"provider_ipv6,omitempty"`
	IPv6DesiredMode         string   `json:"ipv6_desired_mode,omitempty"`
	IPv6AppliedMode         string   `json:"ipv6_applied_mode,omitempty"`
	IPv6VerifiedMode        string   `json:"ipv6_verified_mode,omitempty"`
	IPv6DNSIPv6Actual       *bool    `json:"ipv6_dns_ipv6_actual,omitempty"`
	IPv6AppliedAt           string   `json:"ipv6_applied_at,omitempty"`
	IPv6VerifiedAt          string   `json:"ipv6_verified_at,omitempty"`
	IPv6LastError           string   `json:"ipv6_last_error,omitempty"`
	Running                 bool     `json:"running"`
	MihomoPID               int      `json:"mihomo_pid,omitempty"`
	TUNDevice               string   `json:"tun_device,omitempty"`
	LANInterface            string   `json:"lan_interface,omitempty"`
	LANIP                   string   `json:"lan_ip,omitempty"`
	LANMask                 string   `json:"lan_mask,omitempty"`
	LanCIDR                 string   `json:"lan_cidr,omitempty"`
	RouterIP                string   `json:"router_ip,omitempty"`
	ActiveProviderID        string   `json:"active_provider_id,omitempty"`
	ActiveProviderName      string   `json:"active_provider_name,omitempty"`
	ActiveProviderKind      string   `json:"active_provider_kind,omitempty"`
	ProviderSource          string   `json:"provider_source,omitempty"`
	ProviderHost            string   `json:"provider_host,omitempty"`
	ProviderPort            int      `json:"provider_port,omitempty"`
	ProviderUDP             bool     `json:"provider_udp,omitempty"`
	ProviderOutboundYAML    string   `json:"-"` // Runtime-only validated YAML; never persisted to JSON state.
	ProviderFailClosed      bool     `json:"provider_fail_closed,omitempty"`
	PolicyMode              string   `json:"policy_mode,omitempty"`
	TailscaleOuterEndpoints []string `json:"tailscale_outer_endpoints,omitempty"`
	StartedAt               string   `json:"started_at,omitempty"`
}

type V2RuntimeStatus struct {
	IPv6Mode       string                     `json:"ipv6_mode"`
	IPv6ModeStatus *V2IPv6ModeStatus          `json:"ipv6_mode_status,omitempty"`
	IPv6Prefix     string                     `json:"ipv6_prefix,omitempty"`
	LANIPv6       string                     `json:"lan_ipv6,omitempty"`
	Host          *macosnetwork.HostIdentity `json:"host,omitempty"`
	LANNeighbors  []macosnetwork.Neighbor    `json:"lan_neighbors,omitempty"`
	RecentSources map[string]time.Time       `json:"recent_sources"`
	MihomoRSS     *uint64                    `json:"mihomo_rss,omitempty"`
	StartedAt     string                     `json:"started_at,omitempty"`
	PolicyMode    string                     `json:"policy_mode,omitempty"`
	Selectors     map[string]string          `json:"selectors"`

	GatewayState     string                   `json:"gateway_state"`
	LANInterface     string                   `json:"lan_interface"`
	LANIP            string                   `json:"lan_ip"`
	LANMask          string                   `json:"lan_mask,omitempty"`
	RouterIP         string                   `json:"router_ip,omitempty"`
	TUNDevice        string                   `json:"tun_device,omitempty"`
	TUNVerified      bool                     `json:"tun_verified"`
	DNSState         string                   `json:"dns_state"`
	DNSUpstream      string                   `json:"dns_upstream"`
	DNSHijack        bool                     `json:"dns_hijack"`
	MihomoVersion    string                   `json:"mihomo_version,omitempty"`
	PFAnchor         string                   `json:"pf_anchor"`
	Forwarding       string                   `json:"forwarding"`
	ActiveProvider   *vpnprovider.Descriptor  `json:"active_provider,omitempty"`
	Providers        []vpnprovider.Descriptor `json:"providers,omitempty"`
	ConnectionsCount int                      `json:"connections_count"`
	Warnings         []string                 `json:"warnings,omitempty"`
	ProviderRuntime  *ProviderRuntimeStatus   `json:"provider_runtime,omitempty"`
}

type V2TrafficWindowRequest struct {
	Window  string             `json:"window"`
	Devices []V2EnrolledDevice `json:"devices,omitempty"`
}

type V2TrafficTotals struct {
	Download int64            `json:"download"`
	Upload   int64            `json:"upload"`
	Total    int64            `json:"total"`
	Direct   V2TrafficAmounts `json:"direct"`
	VPN      V2TrafficAmounts `json:"vpn"`
	Unknown  V2TrafficAmounts `json:"unknown"`
}

type V2TrafficAmounts struct {
	Download *int64 `json:"download,omitempty"`
	Upload   *int64 `json:"upload,omitempty"`
	Total    *int64 `json:"total,omitempty"`
}

type V2TrafficSubject struct {
	Vendor       string                   `json:"vendor,omitempty"`
	NameSource   string                   `json:"name_source,omitempty"`
	DeviceType   string                   `json:"device_type,omitempty"`
	Hourly       []*int64                 `json:"hourly,omitempty"`
	Parts        []DeviceTrafficEgressRow `json:"parts,omitempty"`
	LastSeen     *time.Time               `json:"last_seen,omitempty"`
	Hostname     string                   `json:"hostname,omitempty"`
	ID           string                   `json:"id,omitempty"`
	DeviceID     string                   `json:"device_id,omitempty"`
	Name         string                   `json:"name,omitempty"`
	AppName      string                   `json:"app_name,omitempty"`
	DisplayName  string                   `json:"display_name,omitempty"`
	Host         string                   `json:"host,omitempty"`
	IP           string                   `json:"ip,omitempty"`
	MAC          string                   `json:"mac,omitempty"`
	Download     *int64                   `json:"download,omitempty"`
	Upload       *int64                   `json:"upload,omitempty"`
	Total        *int64                   `json:"total,omitempty"`
	UploadRate   float64                  `json:"upload_rate,omitempty"`
	DownloadRate float64                  `json:"download_rate,omitempty"`
	Upload24h    int64                    `json:"upload_24h,omitempty"`
	Download24h  int64                    `json:"download_24h,omitempty"`
}

type V2LedgerSnapshot struct {
	Today             *int64                        `json:"today,omitempty"`
	Unavailable       bool                          `json:"unavailable,omitempty"`
	MeasurementState  string                        `json:"measurement_state,omitempty"` // active, stopped, stale, unavailable, zero_measured
	Historical        bool                          `json:"historical,omitempty"`
	LastValidSampleAt string                        `json:"last_valid_sample_at,omitempty"`
	DataSource        string                        `json:"data_source,omitempty"`
	CoverageScope     string                        `json:"coverage_scope,omitempty"`
	UnattributedBytes *int64                        `json:"unattributed_bytes,omitempty"`
	MissingNote       string                        `json:"missing_note,omitempty"`
	GatewayState      string                        `json:"gateway_state"`
	SampledAt         string                        `json:"sampled_at"`
	Totals            V2TrafficTotals               `json:"totals"`
	Devices           []V2TrafficSubject            `json:"devices"`
	HostApps          []V2TrafficSubject            `json:"host_apps"`
	CoverageNote      string                        `json:"coverage_note,omitempty"`
	RawSnapshot       *DeviceTrafficLogicalSnapshot `json:"-"`
}

type V2ConnectionView struct {
	Vendor      string   `json:"vendor,omitempty"`
	NameSource  string   `json:"name_source,omitempty"`
	DeviceType  string   `json:"device_type,omitempty"`
	DeviceName  string   `json:"device_name,omitempty"`
	DeviceID    string   `json:"device_id,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
	Address     string   `json:"address,omitempty"`
	Start       string   `json:"start,omitempty"`
	Route       string   `json:"route"`
	ID          string   `json:"id"`
	SourceIP    string   `json:"source_ip"`
	Destination string   `json:"destination"`
	Rule        string   `json:"rule"`
	Chains      []string `json:"chains,omitempty"`
	Provider    string   `json:"provider,omitempty"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
}

type V2LogsPayload struct {
	Mihomo                  []string           `json:"mihomo"`
	Helper                  []string           `json:"helper"`
	HelperErr               []string           `json:"helper_err,omitempty"`
	FileErrors              []string           `json:"file_errors,omitempty"`
	ActiveConnectionsState  string             `json:"active_connections_state,omitempty"` // ok, gateway_stopped, unavailable
	ActiveConnectionsReason string             `json:"active_connections_reason,omitempty"`
	Connections             []V2ConnectionView `json:"connections"`
	Errors                  []string           `json:"errors,omitempty"`
}

type V2HelperRuntime struct {
	ipv6ByMAC      map[string][]string
	selectedIPv6   []string
	ipv6SyncErr    error
	mu             sync.Mutex
	configPath     string
	prodRoot       string
	owner             *ProductionOwner
	ledger                   *DeviceTrafficLedger
	ledgerV3                 *LedgerV3Ingestor
	ledgerV3LastAt           time.Time
	ledgerV3LastAttemptAt    time.Time
	ledgerV3LastSuccessAt    time.Time
	ledgerV3LastState        string
	ledgerV3LastErr          string
	providerRuntimeStatus    ProviderRuntimeStatus
	providerRecoveryRequired bool
	providerProbeFn          func(ctx context.Context, p vpnprovider.ProviderConfig) error
	testDisableTUN           bool // unexported: allows unprivileged loopback acceptance tests without root utun
	samplerCancel            context.CancelFunc
	sampleUploads  map[string]int64
	recentSources  map[string]time.Time
	devices        []V2EnrolledDevice
	selectorsDirty bool
	state          V2RuntimeState
}

func NewV2HelperRuntime(ctx context.Context, configPath string) (*V2HelperRuntime, error) {
	cfg, err := config.LoadRuntime(configPath)
	if err != nil {
		return nil, fmt.Errorf("load v2 config %s: %w", configPath, err)
	}
	prodRoot, _, err := runtime.ResolveProductionRoot(cfg.Runtime.Dir)
	if err != nil {
		return nil, err
	}
	paths := runtime.NewPaths(cfg)
	if err := runtime.Ensure(paths); err != nil {
		return nil, err
	}
	l2Ctrl := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
		LeaseDuration: l2takeover.DefaultLeaseDuration,
		EnableIPv4ARP: true,
	})
	owner, err := NewLiveProductionOwnerWithOpts(prodRoot, cfg, paths, P2OwnerOptions{
		L2Controller: l2Ctrl,
	})
	if err != nil {
		_ = l2Ctrl.ReleaseAll()
		return nil, err
	}
	r := &V2HelperRuntime{
		configPath: configPath,
		prodRoot:   prodRoot,
		owner:      owner,
		ledger:     newDeviceTrafficLedgerInDir(prodRoot, paths.Dir),
	}
	if err := r.startupCleanup(ctx, cfg, paths); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *V2HelperRuntime) v2StatePath(paths runtime.Paths) string {
	return filepath.Join(paths.Dir, "v2-runtime-state.json")
}

func (r *V2HelperRuntime) startupCleanup(ctx context.Context, cfg config.Config, paths runtime.Paths) error {
	data, err := os.ReadFile(r.v2StatePath(paths))
	if err == nil {
		var prev V2RuntimeState
		if err := json.Unmarshal(data, &prev); err != nil {
			return fmt.Errorf("read V2 recovery state: %w", err)
		}
		if err := stopOwnedV2Mihomo(ctx, cfg, paths, prev.MihomoPID); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := r.owner.StartupRecover(ctx); err != nil {
		return fmt.Errorf("v2 startup recovery failed: %w", err)
	}
	return r.clearRecoveredState(cfg, paths)
}

func stopOwnedV2Mihomo(ctx context.Context, cfg config.Config, paths runtime.Paths, pid int) error {
	ownedState := func() (bool, error) {
		if !process.IsAlive(pid) {
			return false, nil
		}
		out, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "stat=", "-o", "uid=", "-o", "command=").Output()
		if err != nil && !process.IsAlive(pid) {
			return false, nil
		}
		stat, command, ok := strings.Cut(strings.TrimSpace(string(out)), " ")
		if err == nil && ok && strings.HasPrefix(stat, "Z") {
			return false, nil
		}
		expected := "0 " + cfg.Mihomo.Binary + " -d " + filepath.Dir(paths.MihomoConfig) + " -f " + paths.MihomoConfig
		if err != nil || !ok || strings.TrimSpace(command) != expected {
			return false, fmt.Errorf("RECOVERY_REQUIRED: could not verify V2 Mihomo process %d", pid)
		}
		return true, nil
	}
	running, err := ownedState()
	if err != nil || !running {
		return err
	}
	if err := mihomo.New(cfg, paths).Stop(pid); err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		running, err := ownedState()
		if err != nil || !running {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("RECOVERY_REQUIRED: V2 Mihomo process %d did not stop", pid)
}

func (r *V2HelperRuntime) clearRecoveredState(cfg config.Config, paths runtime.Paths) error {
	if err := VerifyPostRecoveryCleanState(paths, nil, cfg); err != nil {
		return err
	}
	if err := os.Remove(r.v2StatePath(paths)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r.recentSources = nil
	r.sampleUploads = nil
	r.state = V2RuntimeState{}
	return nil
}

func (r *V2HelperRuntime) ensureMihomoSecret(paths runtime.Paths, cfg config.Config) (string, error) {
	if strings.TrimSpace(cfg.Mihomo.Secret) != "" {
		return strings.TrimSpace(cfg.Mihomo.Secret), nil
	}
	secretPath := filepath.Join(paths.Dir, "mihomo.secret")
	if data, err := os.ReadFile(secretPath); err == nil {
		if val := strings.TrimSpace(string(data)); val != "" {
			return val, nil
		}
	}
	secret := randomToken(16)
	if err := writeAtomic(secretPath, []byte(secret+"\n"), 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

func (r *V2HelperRuntime) loadEffectiveConfig() (config.Config, runtime.Paths, error) {
	cfg, err := config.LoadRuntime(r.configPath)
	if err != nil {
		return config.Config{}, runtime.Paths{}, err
	}
	paths := runtime.NewPaths(cfg)
	secret, err := r.ensureMihomoSecret(paths, cfg)
	if err != nil {
		return config.Config{}, runtime.Paths{}, err
	}
	cfg.Mihomo.Secret = secret
	return cfg, paths, nil
}

func (r *V2HelperRuntime) Start(ctx context.Context, req V2StartRequest) (V2RuntimeStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.state.Running && (r.state.baseOnly() || process.IsAlive(r.state.MihomoPID)) {
		return r.statusLocked(ctx, true), nil
	}
	if r.state.MihomoPID > 0 {
		return V2RuntimeStatus{}, errors.New("RECOVERY_REQUIRED: stop the previous V2 runtime before starting again")
	}

	cfg, paths, err := r.loadEffectiveConfig()
	if err != nil {
		return V2RuntimeStatus{}, err
	}
	if err := runtime.Ensure(paths); err != nil {
		return V2RuntimeStatus{}, err
	}

	netSnap, lanCIDR, m6IPs, err := discoverM6HostNetwork(ctx, cfg.Gateway.Interface)
	if err != nil {
		return V2RuntimeStatus{}, fmt.Errorf("discover host LAN network: %w", err)
	}
	for _, addr := range m6IPs {
		if addr == netSnap.Router {
			return V2RuntimeStatus{}, fmt.Errorf("refusing self-referential LAN gateway")
		}
	}
	tailscalePeers := discoverTailscaleOuterEndpoints(ctx)

	providers, _ := vpnprovider.DiscoverAll(ctx, vpnprovider.DiscoveryOptions{
		DirectIPv6: cachedDirectIPv6(ctx, netSnap.Interface+"|"+netSnap.IPv4+"|"+netSnap.Router),
		ForceProbe: true,
	})
	selectedProvider, providerErr := selectReadyVPNProvider(providers, req.ProviderID)
	baseOnly := providerErr != nil || selectedProvider.Kind == vpnprovider.ProviderKindTUN
	if baseOnly {
		selectedProvider = vpnprovider.Descriptor{}
	}

	policyMode := strings.TrimSpace(req.PolicyMode)
	if policyMode == "" {
		policyMode = config.UpstreamProxyModeCNSplit
	}
	r.devices = policyDevices(req.Devices)
	if len(r.devices) > 0 {
		ns, err := macosnetwork.DiscoverNeighbors(ctx, netSnap.Interface)
		if err != nil {
			return V2RuntimeStatus{}, fmt.Errorf("verify enrolled addresses: %w", err)
		}
		host, err := macosnetwork.LocalIdentity()
		if err != nil {
			return V2RuntimeStatus{}, err
		}
		x := indexV2Neighbors(ns, netSnap.IPv4, netSnap.Router)
		x.protect(host, nil)
		x.reconcile(r.devices, netSnap.IPv4, netSnap.Router)
		r.devices = policyDevices(r.devices)
	}

	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.Gateway.Interface = netSnap.Interface
	cfg.Gateway.UpstreamInterface = netSnap.Interface
	cfg.Gateway.LANIP = netSnap.IPv4
	cfg.Gateway.LANSubnetMask = netSnap.SubnetMask
	cfg.DHCP.Enabled = false
	cfg.Transparent.Mode = config.TransparentModeTUN
	cfg.Transparent.TUNStack = "gvisor"
	cfg.Transparent.TUNAutoRoute = false
	cfg.Transparent.TUNAutoDetectInterface = false
	cfg.Transparent.TUNStrictRoute = false
	cfg.Transparent.TUNDevice = ""
	cfg.PF.AnchorName = pf.PathBAnchorName
	cfg.UpstreamProxy = config.UpstreamProxyConfig{
		Enabled:                 true,
		Source:                  config.UpstreamProxySourceProvider,
		Mode:                    policyMode,
		Name:                    sanitizeProviderProxyName(selectedProvider),
		Type:                    string(selectedProvider.Kind),
		RuntimeEndpoint:         &config.RuntimeProxyEndpoint{Server: selectedProvider.Endpoint.Host, Port: selectedProvider.Endpoint.Port, UDP: selectedProvider.Capabilities.UDP},
		TailscaleOuterEndpoints: tailscalePeers,
	}

	if !cfg.UpstreamProxy.ManagedGlobal() || cfg.Mihomo.ProfileMode != config.MihomoProfileModeManaged {
		return V2RuntimeStatus{}, errors.New("V2 requires managed all or cn_split routing")
	}
	desiredIPv6Mode := loadPersistedIPv6Mode(paths.Dir)
	cfg.IPv6.Mode = desiredIPv6Mode
	if selectedProvider.Capabilities.IPv6 {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderVerified
	} else {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderUnsupported
	}
	effectiveIPv6Mode := cfg.IPv6.EffectiveMode(selectedProvider.Capabilities.IPv6)
	bundle, err := compileV2DevicePolicyBundle(r.devices)
	if err != nil {
		return V2RuntimeStatus{}, fmt.Errorf("compile enrolled devices: %w", err)
	}
	cfg.DevicePolicy.File = ""
	cfg.DevicePolicy.Bundle = bundle

	mihomoMgr := mihomo.New(cfg, paths)
	if !baseOnly {
		if err := mihomoMgr.WriteConfig(); err != nil {
			return V2RuntimeStatus{}, fmt.Errorf("write mihomo config: %w", err)
		}
		if err := mihomoMgr.ValidateWrittenConfig(); err != nil {
			return V2RuntimeStatus{}, err
		}

	}
	// Acquire Option C PF & sysctl ownership BEFORE launching dataplane.
	if resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveB2PreflightCapture,
	}); !resp.OK {
		return V2RuntimeStatus{}, fmt.Errorf("PF preflight capture failed: %s", resp.Message)
	}
	if resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFOwnershipAcquire,
	}); !resp.OK {
		return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, fmt.Errorf("PF ownership acquire failed: %s", resp.Message))
	}
	_, prefix6 := lanV6(netSnap.Interface)
	if baseOnly {
		prefix6 = ""
	}
	r.selectedIPv6, r.ipv6ByMAC, r.ipv6SyncErr = nil, nil, nil
	utunBefore := listUTUNInterfaces()
	startNow := time.Now().UTC().Format(time.RFC3339)
	r.state = V2RuntimeState{
		IPv6Prefix: prefix6, ProviderIPv6: selectedProvider.Capabilities.IPv6,
		IPv6DesiredMode:         desiredIPv6Mode,
		IPv6AppliedMode:         effectiveIPv6Mode,
		IPv6AppliedAt:           startNow,
		LANInterface:            netSnap.Interface,
		LANIP:                   netSnap.IPv4,
		LANMask:                 netSnap.SubnetMask,
		LanCIDR:                 lanCIDR,
		RouterIP:                netSnap.Router,
		ActiveProviderID:        selectedProvider.ID,
		ActiveProviderName:      selectedProvider.Name,
		ActiveProviderKind:      string(selectedProvider.Kind),
		ProviderSource:          selectedProvider.Source,
		ProviderHost:            selectedProvider.Endpoint.Host,
		ProviderPort:            selectedProvider.Endpoint.Port,
		PolicyMode:              policyMode,
		ProviderUDP:             selectedProvider.Capabilities.UDP,
		TailscaleOuterEndpoints: tailscalePeers,
		StartedAt:               startNow,
	}
	var tunDevice string
	if !baseOnly {
		_, err = mihomoMgr.StartWithPID(func(pid int) error {
			r.state.MihomoPID = pid
			data, err := json.Marshal(r.state)
			if err != nil {
				return err
			}
			return writeAtomic(r.v2StatePath(paths), append(data, '\n'), 0o600)
		})
		if err != nil {
			return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, fmt.Errorf("start mihomo TUN: %w", err))
		}

		tunDevice, err = resolveCreatedTUNDevice(ctx, cfg, utunBefore)
		if err != nil {
			return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, err)
		}

		if err := r.syncMihomoDeviceSelectorsLocked(ctx, cfg); err != nil {
			return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, err)
		}
	}
	selectedIPs := enrolledIPv4List(r.devices)
	dnsIntercept := uniqueNonEmptyStrings([]string{netSnap.IPv4, netSnap.Router})
	dnsEnabled := !baseOnly
	if baseOnly {
		dnsIntercept = nil
	}
	b2Resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{
		ContractVersion:         OwnerBoundaryContractVersion,
		Primitive:               HelperPrimitiveB2RootLoad,
		AnchorName:              pf.PathBAnchorName,
		Interface:               netSnap.Interface,
		TUNDevice:               tunDevice,
		BaseLAN:                 lanCIDR,
		RequireVPNBlock:         baseOnly,
		LanCIDR:                 lanCIDR,
		LanIPv6Prefix:           prefix6,
		FullTraffic:             true,
		SelectedIPv4:            selectedIPs,
		DNSInterceptIPv4s:       dnsIntercept,
		M6ControlIPv4s:          m6IPs,
		TailscaleOuterEndpoints: tailscalePeers,
		DNSEnabled:              &dnsEnabled,
	})
	if !b2Resp.OK {
		return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, fmt.Errorf("load Option C Path B rules failed: %s", b2Resp.Message))
	}

	// Install and verify the protected selection before enabling forwarding.
	if err := verifyV2Selection(selectedIPs); err != nil {
		return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, err)
	}
	if err := r.refreshIPv6Selection(ctx, r.devices); err != nil {
		return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, err)
	}
	disableRedirect := true
	if resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitiveSysctlSnapshotEnable,
		DisableRedirect: &disableRedirect,
	}); !resp.OK {
		return V2RuntimeStatus{}, r.recoverFailedStart(cfg, paths, fmt.Errorf("sysctl snapshot enable failed: %s", resp.Message))
	}

	r.state.TUNDevice = tunDevice
	r.state.Running = true
	if !baseOnly {
		if rtCfg, rtErr := mihomo.FetchRuntimeConfig(ctx, cfg); rtErr == nil && rtCfg.DNS != nil {
			dv := rtCfg.DNS.IPv6
			r.state.IPv6DNSIPv6Actual = &dv
			wantDNS := effectiveIPv6Mode == config.IPv6ModeDualStack
			if dv == wantDNS {
				r.state.IPv6VerifiedMode = effectiveIPv6Mode
				r.state.IPv6VerifiedAt = time.Now().UTC().Format(time.RFC3339)
				r.state.IPv6LastError = ""
			} else {
				r.state.IPv6LastError = fmt.Sprintf("Mihomo dns.ipv6=%v 与期望模式（%v）不一致", dv, wantDNS)
			}
		}
		_ = r.persistStateLocked(paths)
		r.startSamplerLocked()
	}
	return r.statusLocked(ctx, true), nil
}

func (r *V2HelperRuntime) recoverFailedStart(cfg config.Config, paths runtime.Paths, startErr error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := r.stopLocked(ctx, cfg, paths); err != nil {
		return errors.Join(startErr, fmt.Errorf("RECOVERY_REQUIRED: %w", err))
	}
	return startErr
}

func (r *V2HelperRuntime) syncMihomoDeviceSelectorsLocked(ctx context.Context, cfg config.Config) error {
	for _, d := range r.devices {
		if err := mihomo.SelectProxyGroup(ctx, cfg, "device/"+d.ID+"/foreign", "open-surge-egress"); err != nil {
			return fmt.Errorf("sync selector for %s: %w", d.ID, err)
		}
	}
	if len(r.devices) == 0 {
		return nil
	}
	groups, err := mihomo.FetchProxyGroups(ctx, cfg)
	if err != nil {
		return err
	}
	selected := make(map[string]string)
	for _, g := range groups {
		selected[g.Name] = g.Selected
	}
	for _, d := range r.devices {
		if selected["device/"+d.ID+"/foreign"] != "open-surge-egress" {
			return fmt.Errorf("device selector mismatch for %s", d.ID)
		}
	}
	return nil
}

func (r *V2HelperRuntime) Stop(ctx context.Context) (V2RuntimeStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopSamplerLocked()

	cfg, paths, err := r.loadEffectiveConfig()
	if err != nil {
		return V2RuntimeStatus{}, err
	}
	if err := r.stopLocked(ctx, cfg, paths); err != nil {
		return V2RuntimeStatus{}, err
	}
	return r.statusLocked(ctx, false), nil
}

func (r *V2HelperRuntime) stopLocked(ctx context.Context, cfg config.Config, paths runtime.Paths) error {
	if err := stopOwnedV2Mihomo(ctx, cfg, paths, r.state.MihomoPID); err != nil {
		return err
	}
	if err := r.owner.StartupRecover(ctx); err != nil {
		return err
	}
	return r.clearRecoveredState(cfg, paths)
}

func (r *V2HelperRuntime) Reload(ctx context.Context, req V2StartRequest) (V2RuntimeStatus, error) {
	// Pre-validate candidate provider & managed config BEFORE stopping an active
	// gateway so an invalid candidate never interrupts running traffic.
	r.mu.Lock()
	wasRunning := r.state.Running
	prevState := r.state
	cfg, paths, cfgErr := r.loadEffectiveConfig()
	r.mu.Unlock()
	if cfgErr != nil {
		return V2RuntimeStatus{}, cfgErr
	}
	if req.ProviderID != "" {
		providers, _ := vpnprovider.DiscoverAll(ctx, vpnprovider.DiscoveryOptions{
			DirectIPv6: cachedDirectIPv6(ctx, prevState.LANInterface+"|"+prevState.LANIP+"|"+prevState.RouterIP),
			ForceProbe: true,
		})
		selected, selErr := selectReadyVPNProvider(providers, req.ProviderID)
		if selErr != nil {
			return V2RuntimeStatus{}, fmt.Errorf("candidate provider validation failed: %w", selErr)
		}
		if selected.Kind == vpnprovider.ProviderKindTUN {
			return V2RuntimeStatus{}, errors.New("external VPN TUN egress is not verified")
		}
		candidateCfg := cfg
		candidateCfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
		candidateCfg.UpstreamProxy = config.UpstreamProxyConfig{
			Enabled:         true,
			Source:          config.UpstreamProxySourceProvider,
			Mode:            firstNonEmpty(req.PolicyMode, prevState.PolicyMode, config.UpstreamProxyModeCNSplit),
			Name:            sanitizeProviderProxyName(selected),
			Type:            string(selected.Kind),
			RuntimeEndpoint: &config.RuntimeProxyEndpoint{Server: selected.Endpoint.Host, Port: selected.Endpoint.Port, UDP: selected.Capabilities.UDP},
		}
		if bundle, bErr := compileV2DevicePolicyBundle(policyDevices(req.Devices)); bErr != nil {
			return V2RuntimeStatus{}, fmt.Errorf("candidate device policy invalid: %w", bErr)
		} else {
			candidateCfg.DevicePolicy.Bundle = bundle
		}
		if _, err := mihomo.RenderConfig(candidateCfg); err != nil {
			return V2RuntimeStatus{}, fmt.Errorf("candidate mihomo config invalid: %w", err)
		}
	}
	_ = paths
	if wasRunning {
		if _, err := r.Stop(ctx); err != nil {
			return V2RuntimeStatus{}, err
		}
	}
	return r.Start(ctx, req)
}

func (r *V2HelperRuntime) SyncDevices(ctx context.Context, req V2SyncDevicesRequest) (status V2RuntimeStatus, syncErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	previous := r.devices
	defer func() {
		if syncErr != nil {
			r.devices = previous
		}
	}()
	r.devices = policyDevices(req.Devices)
	if !r.state.Running {
		return r.statusLocked(ctx, false), nil
	}
	if !r.state.baseOnly() && !process.IsAlive(r.state.MihomoPID) {
		return V2RuntimeStatus{}, errors.New("Mihomo unavailable, recovery required")
	}

	// A sync (including rollback) may carry a pre-reuse store snapshot.
	if len(r.devices) > 0 {
		ns, err := macosnetwork.DiscoverNeighbors(ctx, r.state.LANInterface)
		if err != nil {
			return V2RuntimeStatus{}, err
		}
		host, err := macosnetwork.LocalIdentity()
		if err != nil {
			return V2RuntimeStatus{}, err
		}
		x := indexV2Neighbors(ns, r.state.LANIP, r.state.RouterIP)
		x.protect(host, nil)
		x.reconcile(r.devices, r.state.LANIP, r.state.RouterIP)
		r.devices = policyDevices(r.devices)
	}
	// PF controls DIRECT vs split. No config change for an existing binding.
	if !r.state.baseOnly() {
		cfg, paths, err := r.runtimeMihomoConfigLocked()
		if err != nil {
			return V2RuntimeStatus{}, err
		}
		if !cfg.UpstreamProxy.ManagedGlobal() || cfg.Mihomo.ProfileMode != config.MihomoProfileModeManaged {
			return V2RuntimeStatus{}, errors.New("V2 requires managed all or cn_split routing")
		}
		if r.selectorsDirty || !sameBindings(policyDigest(previous), policyDigest(r.devices)) {
			// Force a full rollback if config installation succeeds but later verification fails.
			r.selectorsDirty = true
			bundle, err := compileV2DevicePolicyBundle(r.devices)
			if err != nil {
				return V2RuntimeStatus{}, err
			}
			cfg.DevicePolicy.File = ""
			cfg.DevicePolicy.Bundle = bundle

			mihomoMgr := mihomo.New(cfg, paths)
			if err := mihomoMgr.WriteConfig(); err != nil {
				return V2RuntimeStatus{}, err
			}
			if err := mihomoMgr.ValidateWrittenConfig(); err != nil {
				return V2RuntimeStatus{}, err
			}
			if err := mihomo.HotReloadConfig(ctx, cfg); err != nil {
				return V2RuntimeStatus{}, fmt.Errorf("mihomo hot-reload failed: %w", err)
			}
		}
		tun, err := mihomo.FetchTUNRuntimeState(ctx, cfg)
		if err != nil || !tun.Enabled || tun.Device != r.state.TUNDevice {
			return V2RuntimeStatus{}, errors.New("TUN changed during device sync")
		}
		if err := r.syncMihomoDeviceSelectorsLocked(ctx, cfg); err != nil {
			r.selectorsDirty = true
			return V2RuntimeStatus{}, err
		}
	}
	if err := r.syncSelection(ctx, r.devices); err != nil {
		return V2RuntimeStatus{}, err
	}
	r.selectorsDirty = false
	return r.statusLocked(ctx, true), nil
}

func (r *V2HelperRuntime) syncSelection(ctx context.Context, devices []V2EnrolledDevice) error {
	selectedIPs := enrolledIPv4List(devices)
	_, lan, err := net.ParseCIDR(r.state.LanCIDR)
	if err != nil {
		return err
	}
	for _, ip := range selectedIPs {
		if !lan.Contains(net.ParseIP(ip)) {
			return errors.New("selected client outside base LAN")
		}
	}
	resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Primitive:       HelperPrimitivePFTableSyncSelected,
		AnchorName:      pf.PathBAnchorName,
		TableName:       "fw_selected_v4",
		SelectedIPv4:    selectedIPs,
	})
	if !resp.OK {
		return fmt.Errorf("PF table sync failed: %s", resp.Message)
	}
	if err := verifyV2Selection(selectedIPs); err != nil {
		return err
	}
	return r.refreshIPv6Selection(ctx, devices)
}

func (st V2RuntimeState) baseOnly() bool {
	return st.Running && st.MihomoPID == 0 && st.TUNDevice == "" && st.ActiveProviderID == ""
}

func verifyV2Selection(want []string) error {
	return verifyV2Table("fw_selected_v4", want)
}
func verifyV2Table(table string, want []string) error {
	out, err := process.Output("/sbin/pfctl", "-a", pf.PathBAnchorName, "-t", table, "-T", "show")
	if err != nil {
		return fmt.Errorf("PF selection readback: %w", err)
	}
	return checkV2Selection(want, string(out))
}

func checkV2Selection(want []string, raw string) error {
	got := strings.Fields(raw)
	if len(got) != len(want) {
		return errors.New("PF selection count mismatch")
	}
	expected := make(map[string]bool, len(want))
	for _, ip := range want {
		expected[ip] = true
	}
	for _, ip := range got {
		if !expected[ip] {
			return errors.New("PF selection address mismatch")
		}
		delete(expected, ip)
	}
	return nil
}

func (r *V2HelperRuntime) SetDeviceProxy(ctx context.Context, req V2SetDeviceProxyRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	candidate := append([]V2EnrolledDevice(nil), r.devices...)
	found := false
	for i := range r.devices {
		if r.devices[i].ID == req.DeviceID {
			candidate[i].ProxyEnabled = req.Enabled
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("device %q is not enrolled in helper runtime", req.DeviceID)
	}
	if !r.state.Running || r.state.baseOnly() || !process.IsAlive(r.state.MihomoPID) {
		return errors.New("verified VPN runtime unavailable")
	}
	cfg, _, err := r.runtimeMihomoConfigLocked()
	if err != nil {
		return err
	}
	tun, err := mihomo.FetchTUNRuntimeState(ctx, cfg)
	if err != nil || !tun.Enabled || tun.Device != r.state.TUNDevice {
		return errors.New("TUN readback mismatch")
	}
	groups, err := mihomo.FetchProxyGroups(ctx, cfg)
	if err != nil {
		return err
	}
	verified := false
	for _, g := range groups {
		if g.Name == "device/"+req.DeviceID+"/foreign" && g.Selected == "open-surge-egress" {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("device selector readback mismatch")
	}
	if err := r.syncSelection(ctx, candidate); err != nil {
		return err
	}
	r.devices = candidate
	return nil
}

func (r *V2HelperRuntime) Status(ctx context.Context) V2RuntimeStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.statusLocked(ctx, true)
}

func (r *V2HelperRuntime) Traffic(ctx context.Context, req V2TrafficWindowRequest) V2LedgerSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	ownerStatus := r.ownerStatusLocked(ctx)
	sampledAt := time.Now().UTC()
	r.ledger.mu.Lock()
	recent := time.Since(r.ledger.liveObservedAt) < 1500*time.Millisecond
	r.ledger.mu.Unlock()
	if r.samplerCancel == nil && !recent {
		cfg, _, err := r.runtimeMihomoConfigLocked()
		var conns mihomo.ConnectionsSnapshot
		var connErr error
		if err == nil && ownerStatus.State == OwnerStateOn && !r.state.baseOnly() {
			conns, connErr = mihomo.FetchConnections(ctx, cfg)
		} else {
			connErr = fmt.Errorf("gateway is not running")
		}
		sampledAt = time.Now().UTC()
		r.ledger.recordSample(ownerStatus, cfg, conns, connErr, sampledAt)
	}
	snap := r.ledger.readSnapshot(ctx, ownerStatus, true)

	isLive := strings.EqualFold(req.Window, "live")
	gwState := strings.ToLower(string(ownerStatus.State))
	out := V2LedgerSnapshot{
		GatewayState:  gwState,
		SampledAt:     snap.SampledAt.UTC().Format(time.RFC3339),
		DataSource:    "DeviceTrafficLedger (Mihomo /connections)",
		CoverageScope: "仅统计经网关 Mihomo 处理的逻辑会话；不含内核直接转发、未过 TUN 的 IPv6 和直连主路由流量",
		RawSnapshot:   &snap,
	}
	if !snap.SampledAt.IsZero() && snap.ConnectionError == "" {
		out.LastValidSampleAt = snap.SampledAt.UTC().Format(time.RFC3339)
	}
	out.Unavailable = snap.ConnectionError != "" && (isLive || len(snap.Devices) == 0)
	var hourly map[string][]*int64
	if !isLive && (!out.Unavailable || len(snap.Devices) > 0) {
		out.Today, hourly = r.ledger.dashboardHistory(ctx, sampledAt.Local())
	}
	var directDown, directUp, vpnDown, vpnUp, unkDown, unkUp, unattrBytes int64
	for _, row := range snap.Devices {
		if row.SubjectType == SubjectTypeSystemUnattributed {
			unattrBytes += row.Download24h + row.Upload24h
		}
		for _, part := range row.EgressBreakdown {
			switch part.EgressType {
			case EgressTypeDirect:
				if isLive {
					directDown += int64(part.DownloadRate)
					directUp += int64(part.UploadRate)
				} else {
					directDown += part.Download
					directUp += part.Upload
				}
			case EgressTypeVPN:
				if isLive {
					vpnDown += int64(part.DownloadRate)
					vpnUp += int64(part.UploadRate)
				} else {
					vpnDown += part.Download
					vpnUp += part.Upload
				}
			default:
				if isLive {
					unkDown += int64(part.DownloadRate)
					unkUp += int64(part.UploadRate)
				} else {
					unkDown += part.Download
					unkUp += part.Upload
				}
			}
		}

		var downVal, upVal, totalVal int64
		if isLive {
			downVal = int64(row.DownloadRate)
			upVal = int64(row.UploadRate)
		} else {
			downVal = row.Download24h
			upVal = row.Upload24h
		}
		totalVal = downVal + upVal
		subj := V2TrafficSubject{Hourly: hourly[row.DeviceID], Parts: row.EgressBreakdown, LastSeen: row.LastSeen, Hostname: row.Hostname,
			ID:           row.DeviceID,
			DeviceID:     row.DeviceID,
			Name:         row.DisplayName,
			DisplayName:  row.DisplayName,
			IP:           row.IP,
			MAC:          row.MAC,
			Download:     &downVal,
			Upload:       &upVal,
			Total:        &totalVal,
			UploadRate:   float64(row.UploadRate),
			DownloadRate: float64(row.DownloadRate),
			Upload24h:    row.Upload24h,
			Download24h:  row.Download24h,
		}
		if row.SubjectType == SubjectTypeClient {
			out.Devices = append(out.Devices, subj)
		} else {
			subj.AppName = row.DisplayName
			if row.SubjectType == SubjectTypeHost {
				subj.AppName = "Mac mini 网关主机"
				subj.Host = row.IP
			}
			out.HostApps = append(out.HostApps, subj)
		}
	}
	if out.Devices == nil {
		out.Devices = []V2TrafficSubject{}
	}
	if out.HostApps == nil {
		out.HostApps = []V2TrafficSubject{}
	}
	directTot := directDown + directUp
	vpnTot := vpnDown + vpnUp
	unkTot := unkDown + unkUp
	out.Totals = V2TrafficTotals{
		Download: directDown + vpnDown + unkDown,
		Upload:   directUp + vpnUp + unkUp,
		Total:    directTot + vpnTot + unkTot,
		Direct:   V2TrafficAmounts{Download: &directDown, Upload: &directUp, Total: &directTot},
		VPN:      V2TrafficAmounts{Download: &vpnDown, Upload: &vpnUp, Total: &vpnTot},
		Unknown:  V2TrafficAmounts{Download: &unkDown, Upload: &unkUp, Total: &unkTot},
	}
	if unattrBytes > 0 || gwState == "running" {
		v := unattrBytes
		out.UnattributedBytes = &v
	}
	switch {
	case ownerStatus.State != OwnerStateOn:
		out.MeasurementState = "stopped"
		out.Historical = !isLive && out.Totals.Total > 0
		out.MissingNote = "网关未运行，当前无实时采样"
	case out.Unavailable:
		out.MeasurementState = "unavailable"
		out.MissingNote = "采样暂不可用：" + snap.ConnectionError
	case !snap.SampledAt.IsZero() && time.Since(snap.SampledAt) > 30*time.Second:
		out.MeasurementState = "stale"
		out.MissingNote = "采样已过期，显示上次有效记录"
	case out.Totals.Total == 0:
		out.MeasurementState = "zero_measured"
	default:
		out.MeasurementState = "active"
	}
	out.CoverageNote = "基于 DeviceTrafficLedger 逻辑会话账本统计（Mihomo /connections）；内核基础直连、未经过 TUN 的 IPv6 和直连路由器流量不计入。"
	return out
}

func (r *V2HelperRuntime) Logs(ctx context.Context) V2LogsPayload {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, paths, err := r.runtimeMihomoConfigLocked()
	payload := V2LogsPayload{
		Mihomo:                 []string{},
		Helper:                 []string{},
		HelperErr:              []string{},
		FileErrors:             []string{},
		ActiveConnectionsState: "gateway_stopped",
		Connections:            []V2ConnectionView{},
		Errors:                 []string{},
	}
	if err != nil {
		payload.Errors = append(payload.Errors, err.Error())
		payload.ActiveConnectionsState = "unavailable"
		payload.ActiveConnectionsReason = err.Error()
		return payload
	}
	var fileErr error
	if payload.Mihomo, fileErr = tailLinesWithErr(paths.MihomoLog, 120, cfg); fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
		payload.FileErrors = append(payload.FileErrors, "mihomo.log 读取失败: "+fileErr.Error())
	}
	if payload.Helper, fileErr = tailLinesWithErr("/Library/Logs/FlowWatch/helper.log", 80, cfg); fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
		payload.FileErrors = append(payload.FileErrors, "helper.log 读取失败: "+fileErr.Error())
	}
	if payload.HelperErr, fileErr = tailLinesWithErr("/Library/Logs/FlowWatch/helper-error.log", 80, cfg); fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
		payload.FileErrors = append(payload.FileErrors, "helper-error.log 读取失败: "+fileErr.Error())
	}
	if !r.state.Running || r.state.MihomoPID <= 0 || !process.IsAlive(r.state.MihomoPID) {
		payload.ActiveConnectionsState = "gateway_stopped"
		payload.ActiveConnectionsReason = "Mihomo 数据面未运行，无活跃连接采样"
		return payload
	}
	conns, cErr := mihomo.FetchConnections(ctx, cfg)
	if cErr != nil {
		payload.ActiveConnectionsState = "unavailable"
		payload.ActiveConnectionsReason = "无法读取 Mihomo 活跃连接：" + cErr.Error()
		payload.Errors = append(payload.Errors, cErr.Error())
		return payload
	}
	payload.ActiveConnectionsState = "ok"
	for _, c := range conns.Connections {
		dest := metadataString(c.Metadata, "host")
		if dest == "" {
			dest = metadataString(c.Metadata, "destinationIP")
		}
		if port := metadataString(c.Metadata, "destinationPort"); port != "" && dest != "" {
			dest += ":" + port
		}
		route, provider := EgressTypeUnknown, ""
		if len(c.Chains) > 0 {
			switch c.Chains[0] {
			case "DIRECT", "PASS":
				route = EgressTypeDirect
			case "open-surge-egress", cfg.UpstreamProxy.Name:
				if c.Chains[0] != "" {
					route, provider = EgressTypeVPN, r.state.ActiveProviderName
				}
			}
		}
		payload.Connections = append(payload.Connections, V2ConnectionView{Route: route, Protocol: metadataString(c.Metadata, "network"), Address: metadataString(c.Metadata, "destinationIP"), Start: c.Start,
			ID:          c.ID,
			SourceIP:    metadataString(c.Metadata, "sourceIP"),
			Destination: dest,
			Rule:        c.Rule,
			Chains:      c.Chains,
			Provider:    provider,
			Upload:      c.Upload,
			Download:    c.Download,
		})
	}
	return payload
}

func (r *V2HelperRuntime) startSamplerLocked() {
	r.stopSamplerLocked()
	samplerCtx, cancel := context.WithCancel(context.Background())
	r.samplerCancel = cancel
	go func() {
		ticker := time.NewTicker(deviceLedgerSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-samplerCtx.Done():
				return
			case <-ticker.C:
				r.sampleOnce(samplerCtx)
			}
		}
	}()
}

func (r *V2HelperRuntime) stopSamplerLocked() {
	r.recentSources = nil
	r.sampleUploads = nil
	if r.samplerCancel != nil {
		r.samplerCancel()
		r.samplerCancel = nil
	}
}

func (r *V2HelperRuntime) sampleOnce(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.state.Running || r.state.MihomoPID <= 0 || !process.IsAlive(r.state.MihomoPID) {
		return
	}
	cfg, _, err := r.runtimeMihomoConfigLocked()
	if err != nil {
		return
	}
	status := r.ownerStatusLocked(ctx)
	if r.state.IPv6Prefix != "" && ctx.Err() == nil && status.State == OwnerStateOn {
		want := enrolledIPv6List(r.devices, r.ipv6ByMAC)
		if !slices.Equal(want, r.selectedIPv6) || r.ipv6SyncErr != nil {
			r.ipv6SyncErr = r.syncIPv6(ctx, want)
		}
	}
	conns, connErr := mihomo.FetchConnections(ctx, cfg)
	now := time.Now().UTC()
	if connErr == nil {
		r.observeSourcesLocked(conns, now)
	}
	r.ledger.recordSample(status, cfg, conns, connErr, now)
	r.recordLedgerV3SampleLocked(ctx, cfg, conns, connErr == nil, now)
}

func (r *V2HelperRuntime) recordLedgerV3SampleLocked(ctx context.Context, cfg config.Config, conns mihomo.ConnectionsSnapshot, sourceOK bool, now time.Time) {
	if r.ledgerV3 == nil {
		r.ledgerV3 = NewLedgerV3Ingestor("helper-live", NewDeviceAddressRegistry(24*time.Hour))
	}
	for _, d := range r.devices {
		if mac := normalizeMAC(d.MAC); mac != "" {
			r.ledgerV3.registry.UpsertDevice(DeviceIdentityRecord{
				DeviceID:   d.ID,
				MACAddress: mac,
				Online:     !d.Suspended,
			})
			if ip := normalizeTrafficIP(d.IP); ip != "" {
				r.ledgerV3.registry.BindAddress(d.ID, mac, ip, AttrSourceDHCPLease, ConfidenceHigh, false, now, 24*time.Hour)
			}
			for _, ip6 := range r.ipv6ByMAC[mac] {
				r.ledgerV3.registry.BindAddress(d.ID, mac, ip6, AttrSourceNDPNeighbor, ConfidenceMedium, true, now, 6*time.Hour)
			}
		}
	}
	proxyByDev := make(map[string]bool, len(r.devices))
	for _, d := range r.devices {
		proxyByDev[d.ID] = d.ProxyEnabled
	}
	opts := IngestOptions{
		ObservedAt:           now,
		SourceAvailable:      sourceOK,
		HasIPv6BypassGap:     !r.state.ProviderIPv6 || r.state.IPv6Prefix == "",
		ProviderID:           r.state.ActiveProviderID,
		ProviderReady:        r.state.ActiveProviderID != "",
		ProviderIPv6Verified: r.state.ProviderIPv6,
		FailClosedArmed:      cfg.IPv6.IsFailClosed(),
		ProxyRequestedByDev:  proxyByDev,
	}
	// Traffic accounting persistence is controlled independently by
	// cfg.TrafficAccounting.IsEnabled() (default true) and completely decoupled
	// from IPv6.Enabled / IPv6.AccountingEnabled. Never auto-migrate an existing
	// production V2 SQLite schema without explicit authorization.
	if cfg.TrafficAccounting.IsEnabled() && r.ledger != nil && r.ledger.dbPath != "" {
		r.ledgerV3LastAttemptAt = now
		ready, sErr := HasLedgerV3EventsTable(ctx, r.ledger.dbPath)
		if sErr != nil {
			r.ledgerV3LastAt = now
			r.ledgerV3LastState = MeasurementStateUnavailable
			r.ledgerV3LastErr = sErr.Error()
			return
		}
		if !ready {
			_ = r.ledgerV3.IngestSnapshot(conns, opts)
			r.ledgerV3LastAt = now
			r.ledgerV3LastState = MeasurementStateSchemaNotReady
			r.ledgerV3LastErr = ""
			return
		}
		res, err := r.ledgerV3.IngestAndPersist(ctx, r.ledger.dbPath, conns, opts)
		r.ledgerV3LastAt = now
		r.ledgerV3LastState = res.MeasurementState
		if err != nil {
			r.ledgerV3LastErr = err.Error()
		} else {
			r.ledgerV3LastSuccessAt = now
			r.ledgerV3LastErr = ""
		}
		return
	}
	r.ledgerV3LastAttemptAt = now
	res := r.ledgerV3.IngestSnapshot(conns, opts)
	r.ledgerV3LastAt = now
	r.ledgerV3LastSuccessAt = now
	r.ledgerV3LastState = res.MeasurementState
	r.ledgerV3LastErr = ""
}

func sourceKey(d V2EnrolledDevice) string {
	return d.ID + "/" + d.IP + "/" + normalizeMAC(d.MAC)
}

// Keep short connections observed between UI polls. Replace the map so a
// returned status remains immutable while the next sample is collected.
func (r *V2HelperRuntime) observeSourcesLocked(conns mihomo.ConnectionsSnapshot, now time.Time) {
	// A socket can survive a client switching back to its original router.
	// Only new streams and client-originated progress renew the lease.
	active := map[string]bool{}
	fresh := map[string]bool{}
	uploads := make(map[string]int64, len(conns.Connections))
	for _, c := range conns.Connections {
		ip := normalizeTrafficIP(metadataString(c.Metadata, "sourceIP"))
		if ip == "" {
			continue
		}
		k := ip + "/" + c.ID + "/" + c.Start
		prev, ok := r.sampleUploads[k]
		if !ok || c.Upload > prev {
			// Existing proxy streams can keep uploading after a switch to direct.
			// Accept a new stream, or progress on an explicitly direct/DNS stream.
			direct := fmt.Sprint(c.Metadata["destinationPort"]) == "53" || slices.Contains(c.Chains, "DIRECT")
			started, err := time.Parse(time.RFC3339Nano, c.Start)
			if ok || err != nil || (!started.After(now) && now.Sub(started) <= 5*time.Minute) {
				active[ip] = true
				fresh[ip] = fresh[ip] || !ok || direct
			}
		}
		uploads[k] = c.Upload
	}
	r.sampleUploads = uploads
	recent := make(map[string]time.Time)
	for _, d := range r.devices {
		key := sourceKey(d)
		seen := fresh
		if d.ProxyEnabled {
			seen = active
		}
		observed := seen[d.IP]
		for _, addr := range r.ipv6ByMAC[clientMAC(d.MAC)] {
			observed = observed || seen[addr]
		}
		if !d.Suspended && observed {
			recent[key] = now
		} else if at, ok := r.recentSources[key]; ok && now.Sub(at) <= 5*time.Minute {
			recent[key] = at
		}
	}
	r.recentSources = recent
}

func (r *V2HelperRuntime) runtimeMihomoConfigLocked() (config.Config, runtime.Paths, error) {
	cfg, paths, err := r.loadEffectiveConfig()
	if err != nil {
		return config.Config{}, runtime.Paths{}, err
	}
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	if r.state.LANInterface != "" {
		cfg.Gateway.Interface = r.state.LANInterface
		cfg.Gateway.UpstreamInterface = r.state.LANInterface
	}
	if r.state.LANIP != "" {
		cfg.Gateway.LANIP = r.state.LANIP
	}
	if r.state.LANMask != "" {
		cfg.Gateway.LANSubnetMask = r.state.LANMask
	}
	cfg.DHCP.Enabled = false
	cfg.IPv6.Mode = r.desiredIPv6ModeLocked(paths)
	if r.testDisableTUN {
		cfg.Gateway.Mode = config.GatewayModeIsolatedLAN
		cfg.Transparent.Mode = config.TransparentModeOff
	} else {
		cfg.Transparent.Mode = config.TransparentModeTUN
		cfg.Transparent.TUNStack = "gvisor"
		cfg.Transparent.TUNAutoRoute = false
		cfg.Transparent.TUNDevice = r.state.TUNDevice
	}
	cfg.PF.AnchorName = pf.PathBAnchorName
	if r.state.ProviderFailClosed {
		cfg.UpstreamProxy = config.UpstreamProxyConfig{
			Enabled:                 true,
			Source:                  config.UpstreamProxySourceProvider,
			Mode:                    firstNonEmpty(r.state.PolicyMode, config.UpstreamProxyModeCNSplit),
			Name:                    "REJECT",
			Type:                    "reject",
			TailscaleOuterEndpoints: r.state.TailscaleOuterEndpoints,
			RuntimeEndpoint:         &config.RuntimeProxyEndpoint{FailClosed: true},
		}
	} else if r.state.ProviderHost != "" && r.state.ProviderPort > 0 {
		cfg.UpstreamProxy = config.UpstreamProxyConfig{
			Enabled:                 true,
			Source:                  config.UpstreamProxySourceProvider,
			Mode:                    firstNonEmpty(r.state.PolicyMode, config.UpstreamProxyModeCNSplit),
			Name:                    sanitizeProviderProxyName(vpnprovider.Descriptor{Name: r.state.ActiveProviderName, Kind: vpnprovider.ProviderKind(r.state.ActiveProviderKind), Source: r.state.ProviderSource}),
			Type:                    firstNonEmpty(r.state.ActiveProviderKind, "socks5"),
			TailscaleOuterEndpoints: r.state.TailscaleOuterEndpoints,
			RuntimeEndpoint:         &config.RuntimeProxyEndpoint{Server: r.state.ProviderHost, Port: r.state.ProviderPort, UDP: r.state.ProviderUDP, OutboundYAML: r.state.ProviderOutboundYAML},
		}
	}
	if r.state.ProviderIPv6 {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderVerified
	} else {
		cfg.IPv6.ProviderCapability = config.IPv6ProviderUnsupported
	}
	return cfg, paths, nil
}

func (r *V2HelperRuntime) ownerStatusLocked(ctx context.Context) OwnerGatewayStatus {
	state := OwnerStateOff
	if r.state.Running && (r.state.baseOnly() || process.IsAlive(r.state.MihomoPID)) {
		state = OwnerStateOn
	}
	// Enrollment intent is not evidence of the current IP owner.
	now := time.Now().UTC()
	devices := []OwnerDeviceStatus{}
	if state == OwnerStateOn {
		ns, _ := macosnetwork.DiscoverNeighbors(ctx, r.state.LANInterface)
		ns = append(ns, macosnetwork.IPv6Neighbors(ctx, r.state.LANInterface)...)
		x := indexV2Neighbors(ns, r.state.LANIP, r.state.RouterIP)
		aliases := uniqueLANIPv6(x)
		r.ipv6ByMAC = boundIPv6(x, aliases, r.devices)
		for m, ips := range aliases {
			if x.byMAC[m] == "" {
				devices = append(devices, OwnerDeviceStatus{MAC: m, IPv6s: ips, Hostname: x.info[m].Hostname, Online: true, LastSeen: now})
			}
		}
		for ip, m := range x.arp {
			if x.protected[m] {
				continue
			}
			devices = append(devices, OwnerDeviceStatus{IPv6s: aliases[m], DeviceID: normalizeV2DeviceID(m, ip), MAC: m, IP: ip, Hostname: x.info[m].Hostname, Online: true, LastSeen: now})
		}
	}
	provState := OwnerProviderReady
	if r.state.ActiveProviderID == "" {
		provState = OwnerProviderUnknown
	}
	return OwnerGatewayStatus{
		ContractVersion:     OwnerBoundaryContractVersion,
		ObservedAt:          now,
		State:               state,
		LANInterface:        r.state.LANInterface,
		LANInterfaceActive:  r.state.LANInterface != "",
		ProviderID:          r.state.ActiveProviderID,
		ProviderDisplayName: r.state.ActiveProviderName,
		ProviderKind:        r.state.ActiveProviderKind,
		ProviderState:       provState,
		Devices:             devices,
	}
}

func (r *V2HelperRuntime) statusLocked(ctx context.Context, probeProviders bool) V2RuntimeStatus {
	cfg, paths, err := r.runtimeMihomoConfigLocked()
	gwState := "stopped"
	tunVerified := false
	mihomoVer := ""
	connsCount := 0
	warnings := []string{}

	if r.state.baseOnly() {
		gwState = "running"
		warnings = append(warnings, "仅 IPv4 基础转发，所选分流设备外网已配置阻断。恢复 VPN 后需重新加载网关")
	} else if r.state.Running {
		if r.state.MihomoPID > 0 && process.IsAlive(r.state.MihomoPID) {
			gwState = "running"
			if err == nil {
				if ver, vErr := mihomo.FetchVersion(ctx, cfg); vErr == nil {
					mihomoVer = ver.Version
				}
				if tunState, tErr := mihomo.FetchTUNRuntimeState(ctx, cfg); tErr == nil && tunState.Enabled && tunState.Device == r.state.TUNDevice {
					tunVerified = true
				}
				if conns, cErr := mihomo.FetchConnections(ctx, cfg); cErr == nil {
					connsCount = len(conns.Connections)
					r.observeSourcesLocked(conns, time.Now().UTC())
				}
			}
		} else {
			gwState = "degraded"
			warnings = append(warnings, "Mihomo TUN 进程已不在运行")
		}
	}

	lanIface := r.state.LANInterface
	lanIP := r.state.LANIP
	routerIP := r.state.RouterIP
	if lanIface == "" && err == nil {
		if snap, _, _, dErr := discoverM6HostNetwork(ctx, cfg.Gateway.Interface); dErr == nil {
			lanIface = snap.Interface
			lanIP = snap.IPv4
			routerIP = snap.Router
		}
	}

	var providers []vpnprovider.Descriptor
	var activeProvider *vpnprovider.Descriptor
	if probeProviders {
		var ownIfaces []string
		if r.state.TUNDevice != "" {
			ownIfaces = append(ownIfaces, r.state.TUNDevice)
		}
		providers, _ = vpnprovider.DiscoverAll(ctx, vpnprovider.DiscoveryOptions{
			TUN:        vpnprovider.TUNProvider{OwnInterfaces: ownIfaces},
			DirectIPv6: cachedDirectIPv6(ctx, lanIface+"|"+lanIP+"|"+routerIP),
		})
		for i := range providers {
			if r.state.ActiveProviderID != "" && providers[i].ID == r.state.ActiveProviderID {
				p := providers[i]
				if !p.Available || !tunVerified {
					warnings = append(warnings, "当前 VPN Provider 或 TUN 不可用")
					break
				}
				activeProvider = &p
				if p.Kind == vpnprovider.ProviderKindSOCKS5 && r.state.ProviderUDP != p.Capabilities.UDP {
					if r.state.ProviderUDP && !p.Capabilities.UDP {
						warnings = append(warnings, "当前运行配置启用了 UDP，但最新探测未验证 UDP 中继（"+firstNonEmpty(p.Capabilities.UDPState, "unknown")+"），建议重载网关以恢复严格保护")
					} else if !r.state.ProviderUDP && p.Capabilities.UDP && p.Capabilities.UDPState == vpnprovider.CapabilityStateVerified {
						warnings = append(warnings, "检测到上游 UDP 中继已验证可用（当前运行配置未启用 UDP），重载网关后可同步生效")
					}
				}
				break
			}
		}
		// Custom providers hot-switched via SwitchCustomProvider are not returned
		// by DiscoverAll(); surface the verified active custom provider honestly so
		// Overview / Providers / Settings never report "no VPN detected".
		if activeProvider == nil && r.state.ProviderSource == "custom" && r.state.ActiveProviderID != "" && !r.state.ProviderFailClosed && tunVerified && r.providerRuntimeStatus.EffectiveState == vpnprovider.SelectionEffective {
			kind := vpnprovider.ProviderKind(r.state.ActiveProviderKind)
			customDesc := vpnprovider.Descriptor{
				ID:               r.state.ActiveProviderID,
				Name:             firstNonEmpty(r.state.ActiveProviderName, r.state.ActiveProviderID),
				ServiceKey:       "custom",
				ProtocolLabel:    strings.ToUpper(r.state.ActiveProviderKind),
				Kind:             kind,
				Source:           "custom",
				State:            vpnprovider.ProviderStateReady,
				Available:        true,
				ActiveConnection: true,
				EgressSummary:    fmt.Sprintf("%s via %s:%d", r.state.ActiveProviderKind, r.state.ProviderHost, r.state.ProviderPort),
				Endpoint:         vpnprovider.Endpoint{Host: r.state.ProviderHost, Port: r.state.ProviderPort},
				Capabilities: vpnprovider.ProtocolCapabilities{
					TCP:  true,
					UDP:  r.state.ProviderUDP,
					IPv4: true,
					IPv6: r.state.ProviderIPv6,
				},
				Detail:     "自定义 VPN 出口已在 Mihomo 运行态核验生效",
				VerifiedAt: r.providerRuntimeStatus.LastSwitchedAt,
			}
			activeProvider = &customDesc
		}
	}
	dnsState := "stopped"
	dnsUpstream := ""
	if tunVerified {
		dnsUpstream = "223.5.5.5 / 119.29.29.29 (CN) + Proxy DNS (Foreign)"
		dnsState = "running (mihomo dns-hijack)"
	}
	pfAnchor := "unloaded"
	if gwState == "running" {
		pfAnchor = pf.PathBAnchorName + " (Option C Path B)"
	}
	forwarding := "ipv4=unknown"
	if out, sErr := process.Output("/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"); sErr == nil {
		switch strings.TrimSpace(string(out)) {
		case "1":
			forwarding = "ipv4=enabled"
		case "0":
			forwarding = "ipv4=disabled"
		default:
			forwarding = "ipv4=" + strings.TrimSpace(string(out))
		}
	}
	selectors := map[string]string{}
	if gwState == "running" && (forwarding != "ipv4=enabled" || (!r.state.baseOnly() && !tunVerified)) {
		gwState = "degraded"
		warnings = append(warnings, "无法确认 IPv4 转发或 TUN 状态")
	}
	if gwState == "running" {
		if err := verifyV2Selection(enrolledIPv4List(r.devices)); err != nil {
			gwState = "degraded"
			warnings = append(warnings, err.Error())
		} else if tunVerified && len(r.devices) > 0 {
			groups, _ := mihomo.FetchProxyGroups(ctx, cfg)
			for _, d := range r.devices {
				key := "device/" + d.ID + "/foreign"
				for _, g := range groups {
					if g.Name == key && g.Selected == "open-surge-egress" {
						selectors[key] = g.Selected
						if !d.ProxyEnabled {
							selectors[key] = "DIRECT"
						}
						break
					}
				}
			}
		}
	}
	var rss *uint64
	if gwState == "running" && r.state.MihomoPID > 0 {
		rss = processRSS(ctx, r.state.MihomoPID)
	}
	// The unprivileged launch agent may see redacted link-layer addresses.
	neighbors, _ := macosnetwork.DiscoverNeighbors(ctx, lanIface)
	if lanIface != "" {
		neighbors = append(neighbors, macosnetwork.IPv6Neighbors(ctx, lanIface)...)
	}
	recent := make(map[string]time.Time, len(r.recentSources))
	for ip, at := range r.recentSources {
		recent[ip] = at
	}
	var hostPtr *macosnetwork.HostIdentity
	if hostSnap, hErr := macosnetwork.DiscoverHostIdentity(ctx); hErr == nil {
		hostPtr = &hostSnap
	}
	lan6, prefix6 := lanV6(lanIface)
	mode6 := "uncontrolled"
	if r.ipv6SyncErr != nil {
		warnings = append(warnings, r.ipv6SyncErr.Error())
	}
	if gwState == "running" && tunVerified && prefix6 != "" && prefix6 == r.state.IPv6Prefix && r.ipv6SyncErr == nil {
		if err := verifyV2Table("fw_selected_v6", r.selectedIPv6); err != nil {
			warnings = append(warnings, err.Error())
		} else {
			mode6 = "controlled_compat"
			// Require fresh verified provider evidence (never fall back to stale
			// r.state.ProviderIPv6 boolean when probeProviders is false).
			supported := false
			if probeProviders {
				supported = ipv6ProviderVerified(activeProvider)
				if activeProvider != nil && activeProvider.Capabilities.IPv6State == vpnprovider.CapabilityStateUnsupported {
					mode6 = "vpn_unsupported"
				} else if activeProvider != nil && activeProvider.Capabilities.IPv6State == vpnprovider.CapabilityStateProbeFailed {
					mode6 = "probe_failed"
				}
			}
			if out, err := process.Output("/usr/sbin/sysctl", "-n", "net.inet6.ip6.forwarding"); err == nil && strings.TrimSpace(string(out)) == "1" && supported {
				mode6 = "full_proxy"
			}
		}
	} else if gwState == "running" && probeProviders && activeProvider != nil {
		switch activeProvider.Capabilities.IPv6State {
		case vpnprovider.CapabilityStateUnsupported:
			mode6 = "vpn_unsupported"
		case vpnprovider.CapabilityStateProbeFailed:
			mode6 = "probe_failed"
		}
	}
	if r.state.LANMask != "" {
		setActiveLANSubnetMask(r.state.LANMask)
	}
	var provRuntime *ProviderRuntimeStatus
	if r.providerRuntimeStatus.ActiveProviderID != "" || r.providerRuntimeStatus.FailClosedApplied || r.providerRuntimeStatus.LastError != "" || r.providerRecoveryRequired {
		pr := r.providerRuntimeStatus
		provRuntime = &pr
	}
	ipv6ModeStatus := r.readIPv6ModeStatusLocked(ctx, cfg, paths, gwState == "running" && tunVerified)
	return V2RuntimeStatus{IPv6Mode: mode6, IPv6ModeStatus: &ipv6ModeStatus, IPv6Prefix: prefix6, LANIPv6: lan6, LANMask: r.state.LANMask, Host: hostPtr, LANNeighbors: neighbors, RecentSources: recent, MihomoRSS: rss, StartedAt: r.state.StartedAt, PolicyMode: r.state.PolicyMode, Selectors: selectors,
		GatewayState:     gwState,
		LANInterface:     lanIface,
		LANIP:            lanIP,
		RouterIP:         routerIP,
		TUNDevice:        r.state.TUNDevice,
		TUNVerified:      tunVerified,
		DNSState:         dnsState,
		DNSUpstream:      dnsUpstream,
		DNSHijack:        tunVerified,
		MihomoVersion:    mihomoVer,
		PFAnchor:         pfAnchor,
		Forwarding:       forwarding,
		ActiveProvider:   activeProvider,
		Providers:        providers,
		ConnectionsCount: connsCount,
		Warnings:         warnings,
		ProviderRuntime:  provRuntime,
	}
}

func discoverM6HostNetwork(ctx context.Context, preferredIface string) (macosnetwork.Snapshot, string, []string, error) {
	candidates := []string{}
	if strings.TrimSpace(preferredIface) != "" {
		candidates = append(candidates, strings.TrimSpace(preferredIface))
	}
	if routeSel, err := macosnetwork.LookupRoute(ctx, "1.1.1.1"); err == nil && routeSel.Interface != "" {
		candidates = append([]string{routeSel.Interface}, candidates...)
	}
	if host, err := macosnetwork.LocalIdentity(); err == nil {
		for _, p := range host.Interfaces {
			if p.IPv4 != "" {
				candidates = append(candidates, p.Interface)
			}
		}
	}

	var m6IPs []string
	hostIPSet := map[string]bool{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, nic := range ifaces {
			if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := nic.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ipAddr net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ipAddr = v.IP
				case *net.IPAddr:
					ipAddr = v.IP
				}
				if ip4 := ipAddr.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() && !ip4.IsMulticast() {
					m6IPs = append(m6IPs, ip4.String())
					hostIPSet[ip4.String()] = true
				}
			}
		}
	}

	var snap macosnetwork.Snapshot
	var lastErr error
	for _, iface := range uniqueNonEmptyStrings(candidates) {
		s, err := macosnetwork.Discover(ctx, "", iface)
		if err != nil {
			lastErr = err
			continue
		}
		if s.IPv4 == "" || s.SubnetMask == "" || s.Router == "" {
			continue
		}
		// Skip interfaces whose default gateway points back to one of this host's own IPv4 addresses.
		if hostIPSet[s.Router] {
			lastErr = fmt.Errorf("skipping self-referential interface %s (router=%s)", iface, s.Router)
			continue
		}
		snap = s
		break
	}
	if snap.IPv4 == "" {
		if lastErr != nil {
			return macosnetwork.Snapshot{}, "", nil, lastErr
		}
		return macosnetwork.Snapshot{}, "", nil, fmt.Errorf("no active IPv4 LAN interface discovered")
	}
	ip := net.ParseIP(snap.IPv4).To4()
	maskIP := net.ParseIP(snap.SubnetMask).To4()
	mask := net.IPMask(maskIP)
	lanNet := &net.IPNet{IP: ip.Mask(mask), Mask: mask}

	m6IPs = uniqueNonEmptyStrings(append([]string{snap.IPv4}, m6IPs...))
	return snap, lanNet.String(), m6IPs, nil
}

func discoverTailscaleOuterEndpoints(ctx context.Context) []string {
	bin := ""
	for _, candidate := range []string{
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
		"/usr/local/bin/tailscale",
		"/opt/homebrew/bin/tailscale",
	} {
		if _, err := os.Stat(candidate); err == nil {
			bin = candidate
			break
		}
	}
	if bin == "" {
		if p, err := exec.LookPath("tailscale"); err == nil {
			bin = p
		}
	}
	if bin == "" {
		return nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, bin, "status", "--json").Output()
	if err != nil {
		return nil
	}
	var parsed struct {
		Peer map[string]struct {
			CurAddr string `json:"CurAddr"`
			Online  bool   `json:"Online"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil
	}
	endpoints := []string{}
	for _, peer := range parsed.Peer {
		if strings.TrimSpace(peer.CurAddr) == "" {
			continue
		}
		host, _, err := net.SplitHostPort(strings.TrimSpace(peer.CurAddr))
		if err != nil {
			host = strings.TrimSpace(peer.CurAddr)
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			endpoints = append(endpoints, ip.To4().String())
		}
	}
	sort.Strings(endpoints)
	return uniqueNonEmptyStrings(endpoints)
}

func selectReadyVPNProvider(providers []vpnprovider.Descriptor, preferredID string) (vpnprovider.Descriptor, error) {
	if strings.TrimSpace(preferredID) != "" {
		for _, p := range providers {
			if p.ID == preferredID {
				if !p.Available {
					return vpnprovider.Descriptor{}, fmt.Errorf("selected VPN provider %q is %s (%s)", p.Name, p.State, p.Detail)
				}
				return p, nil
			}
		}
		return vpnprovider.Descriptor{}, fmt.Errorf("selected VPN provider is missing")
	}
	for _, p := range providers {
		if p.Available && p.ActiveConnection && p.Kind != vpnprovider.ProviderKindTUN {
			return p, nil
		}
	}
	for _, p := range providers {
		if p.Available && p.Kind != vpnprovider.ProviderKindTUN {
			return p, nil
		}
	}
	return vpnprovider.Descriptor{}, fmt.Errorf("no ready VPN proxy provider detected (configure a SOCKS5, HTTP CONNECT, or Mihomo native provider)")
}

func sanitizeProviderProxyName(p vpnprovider.Descriptor) string {
	base := strings.ToLower(strings.TrimSpace(p.Source))
	if base == "" {
		base = "vpn"
	}
	kind := strings.ToLower(strings.TrimSpace(string(p.Kind)))
	if kind == "" {
		kind = "proxy"
	}
	return base + "-" + kind
}

func listUTUNInterfaces() map[string]bool {
	out := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if strings.HasPrefix(iface.Name, "utun") {
			out[iface.Name] = true
		}
	}
	return out
}

func resolveCreatedTUNDevice(ctx context.Context, cfg config.Config, before map[string]bool) (string, error) {
	if state, err := mihomo.FetchTUNRuntimeState(ctx, cfg); err == nil && state.Enabled && strings.HasPrefix(state.Device, "utun") {
		return state.Device, nil
	}
	after := listUTUNInterfaces()
	var added []string
	for name := range after {
		if !before[name] {
			added = append(added, name)
		}
	}
	sort.Strings(added)
	if len(added) == 1 {
		return added[0], nil
	}
	return "", fmt.Errorf("could not uniquely identify dynamic Mihomo TUN interface (new=%v)", added)
}

func enrolledIPv4List(devices []V2EnrolledDevice) []string {
	ips := make([]string, 0, len(devices))
	for _, d := range devices {
		if ip := normalizeTrafficIP(d.IP); d.ProxyEnabled && net.ParseIP(ip).To4() != nil && !d.Suspended && clientMAC(d.MAC) != "" {
			ips = append(ips, ip)
		}
	}
	return uniqueNonEmptyStrings(ips)
}

func uniqueNonEmptyStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		val := strings.TrimSpace(item)
		if val == "" || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, val)
	}
	return out
}

func lanV6(iface string) (string, string) {
	var addr, prefix string
	for _, p := range mihomo.LANIPv6Addresses(iface) {
		addr, prefix = p.Addr().String(), p.Masked().String()
		if !p.Addr().IsPrivate() {
			break
		}
	}
	return addr, prefix
}

// Never assign an ambiguous NDP address to either claimant.
func uniqueLANIPv6(x v2IdentityIndex) map[string][]string {
	owners := map[string]string{}
	for mac, ips := range x.ipv6 {
		for _, raw := range ips {
			ip := net.ParseIP(raw)
			if !ip.IsGlobalUnicast() || ip.To4() != nil {
				continue
			}
			key := ip.String()
			if prev, ok := owners[key]; ok && prev != mac {
				owners[key] = ""
			} else {
				owners[key] = mac
			}
		}
	}
	out := map[string][]string{}
	for ip, mac := range owners {
		if mac != "" && !x.protected[mac] && !x.host.ProtectedIPs[ip] {
			out[mac] = append(out[mac], ip)
		}
	}
	return out
}

// NDP alone can identify a ledger subject. Policy and confirmation also
// require the enrolled IPv4 binding to remain current.
func boundIPv6(x v2IdentityIndex, aliases map[string][]string, ds []V2EnrolledDevice) map[string][]string {
	out := map[string][]string{}
	for _, d := range ds {
		m := clientMAC(d.MAC)
		if !d.Suspended && m != "" && x.arp[d.IP] == m && x.byMAC[m] == d.IP {
			out[m] = aliases[m]
		}
	}
	return out
}

func enrolledIPv6List(ds []V2EnrolledDevice, byMAC map[string][]string) []string {
	var ips []string
	for _, d := range ds {
		if d.ProxyEnabled && !d.Suspended && clientMAC(d.MAC) != "" {
			ips = append(ips, byMAC[clientMAC(d.MAC)]...)
		}
	}
	sort.Strings(ips)
	return slices.Compact(ips)
}

func (r *V2HelperRuntime) refreshIPv6Selection(ctx context.Context, ds []V2EnrolledDevice) error {
	if r.state.IPv6Prefix == "" {
		return nil
	}
	ns, err := macosnetwork.DiscoverNeighbors(ctx, r.state.LANInterface)
	if err != nil {
		return err
	}
	ns = append(ns, macosnetwork.IPv6Neighbors(ctx, r.state.LANInterface)...)
	x := indexV2Neighbors(ns, r.state.LANIP, r.state.RouterIP)
	r.ipv6ByMAC = boundIPv6(x, uniqueLANIPv6(x), ds)
	r.ipv6SyncErr = r.syncIPv6(ctx, enrolledIPv6List(ds, r.ipv6ByMAC))
	return r.ipv6SyncErr
}

func (r *V2HelperRuntime) syncIPv6(ctx context.Context, want []string) error {
	// The named-table primitive uses SelectedIPv4 as its generic entry list.
	resp := r.owner.ExecutePrimitive(ctx, HelperPrimitiveRequest{ContractVersion: OwnerBoundaryContractVersion, Primitive: HelperPrimitivePFTableSyncSelected, AnchorName: pf.PathBAnchorName, TableName: "fw_selected_v6", SelectedIPv4: want})
	if !resp.OK {
		return fmt.Errorf("IPv6 PF table sync failed: %s", resp.Message)
	}
	if err := verifyV2Table("fw_selected_v6", want); err != nil {
		return err
	}
	r.selectedIPv6 = want
	return nil
}
