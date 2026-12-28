package controlapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
)

// OwnerBoundaryContractVersion is the version of the deliberately small
// FlowWatch-facing owner protocol. It is separate from the legacy Web GUI
// schema so a client cannot silently decode a broader, incompatible API.
const OwnerBoundaryContractVersion = 1

const (
	DefaultOwnerHelperSocket = "/var/run/veeegateway/owner-control.sock"
	DefaultProductionRoot    = "/Library/Application Support/VeeeGateway/production"
	DefaultOwnerListenAddr   = "127.0.0.1:61767"
)

type OwnerOperation string

const (
	OwnerOperationStatus              OwnerOperation = "STATUS"
	OwnerOperationStart               OwnerOperation = "START"
	OwnerOperationStop                OwnerOperation = "STOP"
	OwnerOperationDeviceTrafficLive   OwnerOperation = "DEVICE_TRAFFIC_LIVE"
	OwnerOperationDeviceTraffic24Hour OwnerOperation = "DEVICE_TRAFFIC_24H"
	OwnerOperationSnapshotStatus      OwnerOperation = "SNAPSHOT_STATUS"
	OwnerOperationRecoveryCheck       OwnerOperation = "RECOVERY_CHECK"
	OwnerOperationHelperPrimitive     OwnerOperation = "HELPER_PRIMITIVE"
)

func (o OwnerOperation) valid() bool {
	switch o {
	case OwnerOperationStatus,
		OwnerOperationStart,
		OwnerOperationStop,
		OwnerOperationDeviceTrafficLive,
		OwnerOperationDeviceTraffic24Hour,
		OwnerOperationSnapshotStatus,
		OwnerOperationRecoveryCheck,
		OwnerOperationHelperPrimitive:
		return true
	default:
		return false
	}
}

type OwnerGatewayState string

const (
	OwnerStateOff      OwnerGatewayState = "OFF"
	OwnerStateStarting OwnerGatewayState = "STARTING"
	OwnerStateOn       OwnerGatewayState = "ON"
	OwnerStateDegraded OwnerGatewayState = "DEGRADED"
	OwnerStateStopping OwnerGatewayState = "STOPPING"
	OwnerStateFailed   OwnerGatewayState = "FAILED"
	OwnerStateUnknown  OwnerGatewayState = "UNKNOWN"
)

type OwnerProviderState string

const (
	OwnerProviderDisabled OwnerProviderState = "DISABLED"
	OwnerProviderStarting OwnerProviderState = "STARTING"
	OwnerProviderReady    OwnerProviderState = "READY"
	OwnerProviderDegraded OwnerProviderState = "DEGRADED"
	OwnerProviderFailed   OwnerProviderState = "FAILED"
	OwnerProviderUnknown  OwnerProviderState = "UNKNOWN"
)

type OwnerProviderHealth string

const (
	OwnerProviderHealthy     OwnerProviderHealth = "HEALTHY"
	OwnerProviderDegradedH   OwnerProviderHealth = "DEGRADED"
	OwnerProviderUnavailable OwnerProviderHealth = "UNAVAILABLE"
	OwnerProviderUnknownH    OwnerProviderHealth = "UNKNOWN"
)

type OwnerErrorCode string

const (
	OwnerErrorNotInstalled      OwnerErrorCode = "NOT_INSTALLED"
	OwnerErrorNotRunning        OwnerErrorCode = "NOT_RUNNING"
	OwnerErrorAlreadyRunning    OwnerErrorCode = "ALREADY_RUNNING"
	OwnerErrorAlreadyStopped    OwnerErrorCode = "ALREADY_STOPPED"
	OwnerErrorStartFailed       OwnerErrorCode = "START_FAILED"
	OwnerErrorStopFailed        OwnerErrorCode = "STOP_FAILED"
	OwnerErrorOwnerConflict     OwnerErrorCode = "OWNER_CONFLICT"
	OwnerErrorPrivilege         OwnerErrorCode = "PRIVILEGE_ERROR"
	OwnerErrorTimeout           OwnerErrorCode = "TIMEOUT"
	OwnerErrorProviderUnhealthy OwnerErrorCode = "PROVIDER_UNHEALTHY"
	OwnerErrorEthernetInactive  OwnerErrorCode = "ETHERNET_INACTIVE"
	OwnerErrorInternal          OwnerErrorCode = "INTERNAL_ERROR"
	OwnerErrorUnauthenticated   OwnerErrorCode = "UNAUTHENTICATED"
	OwnerErrorInvalidOperation  OwnerErrorCode = "INVALID_OPERATION"
	OwnerErrorProtocol          OwnerErrorCode = "PROTOCOL_VERSION_MISMATCH"
	OwnerErrorHelperUnavailable OwnerErrorCode = "HELPER_UNAVAILABLE"
	OwnerErrorOwnerUnavailable  OwnerErrorCode = "OWNER_UNAVAILABLE"
	OwnerErrorFeatureDisabled   OwnerErrorCode = "FEATURE_DISABLED"
)

type OwnerBoundaryRequest struct {
	ContractVersion int                     `json:"contract_version"`
	Operation       OwnerOperation          `json:"operation"`
	Primitive       *HelperPrimitiveRequest `json:"primitive,omitempty"`
}

type OwnerBoundaryResponse struct {
	ContractVersion int                           `json:"contract_version"`
	Operation       OwnerOperation                `json:"operation"`
	OK              bool                          `json:"ok"`
	Result          string                        `json:"result,omitempty"`
	ErrorCode       OwnerErrorCode                `json:"error_code,omitempty"`
	Message         string                        `json:"message,omitempty"`
	Status          *OwnerGatewayStatus           `json:"status,omitempty"`
	Snapshot        *OwnerSnapshotStatus          `json:"snapshot,omitempty"`
	PrimitiveResult *OwnerPrimitiveResult         `json:"primitive_result,omitempty"`
	DeviceTraffic   *DeviceTrafficLogicalSnapshot `json:"device_traffic,omitempty"`
	EgressTrace     []EgressTraceRecord           `json:"egress_trace,omitempty"`
}

// OwnerPrimitiveResult reports the bounded status of an OwnerHelper fixed
// primitive execution without leaking host internals or arbitrary command output.
type OwnerPrimitiveResult struct {
	Primitive HelperPrimitiveOp `json:"primitive"`
	Status    string            `json:"status"`
	Token     string            `json:"token,omitempty"`
	Detail    string            `json:"detail,omitempty"`
}

// OwnerSnapshotStatus exposes bounded, path-free pre-start snapshot and
// recovery health for the single canonical Gateway instance.
type OwnerSnapshotStatus struct {
	StatePresent       bool   `json:"state_present"`
	GatewayMode        string `json:"gateway_mode,omitempty"`
	RecoveryStage      string `json:"recovery_stage,omitempty"`
	RecoveryRequired   bool   `json:"recovery_required"`
	SameBootSession    bool   `json:"same_boot_session"`
	PFAnchorLoaded     bool   `json:"pf_anchor_loaded"`
	PFOwnershipState   string `json:"pf_ownership_state,omitempty"`
	L2TakeoverActive   bool   `json:"l2_takeover_active"`
	SysctlModifiedKeys int    `json:"sysctl_modified_keys"`
}

// OwnerGatewayStatus is the only status shape the future FlowWatch client is
// allowed to consume. Raw PF/TUN/process details remain in owner diagnostics,
// not in this contract.
type OwnerGatewayStatus struct {
	ContractVersion      int                 `json:"contract_version"`
	EngineRevision       string              `json:"engine_revision"`
	ObservedAt           time.Time           `json:"observed_at"`
	State                OwnerGatewayState   `json:"state"`
	LANInterface         string              `json:"lan_interface"`
	LANInterfaceKind     string              `json:"lan_interface_kind"`
	LANInterfaceActive   bool                `json:"lan_interface_active"`
	ProviderID           string              `json:"provider_id"`
	ProviderDisplayName  string              `json:"provider_display_name,omitempty"`
	ProviderKind         string              `json:"provider_kind,omitempty"`
	ProviderState        OwnerProviderState  `json:"provider_state"`
	ProviderHealth       OwnerProviderHealth `json:"provider_health"`
	ProviderDetail       string              `json:"provider_detail,omitempty"`
	ProviderEgress       string              `json:"provider_egress,omitempty"`
	ProviderDetected     bool                `json:"provider_detected"`
	ConnectedClientCount int                 `json:"connected_client_count"`
	PolicyDirect         string              `json:"policy_direct,omitempty"`
	PolicyVPN            string              `json:"policy_vpn,omitempty"`
	AccountingOwner      string              `json:"accounting_owner"`
	AccountingRevision   string              `json:"accounting_revision"`
	LastError            string              `json:"last_error,omitempty"`
	Devices              []OwnerDeviceStatus `json:"devices,omitempty"`
}

// OwnerDeviceStatus is a live identity observation sourced from the existing
// Production DHCP lease file. It is deliberately not a traffic record: G1
// exposes device identity/online state only, while the logical device ledger
// remains a later owner-side accounting phase.
type OwnerDeviceStatus struct {
	DeviceID  string     `json:"device_id,omitempty"`
	MAC       string     `json:"mac,omitempty"`
	IP        string     `json:"ip,omitempty"`
	IPv6s     []string   `json:"ipv6s,omitempty"`
	Hostname  string     `json:"hostname,omitempty"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  time.Time  `json:"last_seen"`
	Online    bool       `json:"online"`
}

type OwnerBoundaryExecutor interface {
	Execute(context.Context, OwnerOperation) OwnerBoundaryResponse
}

type OwnerPrimitiveExecutor interface {
	ExecutePrimitive(context.Context, HelperPrimitiveRequest) OwnerBoundaryResponse
}

// OwnerHelperClient is the user-side client for the fixed-function root
// helper. The request contains neither a command string nor a path. The
// helper chooses the installed Production paths itself.
type OwnerHelperClient struct {
	SocketPath string
}

func (c OwnerHelperClient) Execute(ctx context.Context, operation OwnerOperation) OwnerBoundaryResponse {
	if !operation.valid() {
		return OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			Operation:       operation,
			ErrorCode:       OwnerErrorInvalidOperation,
			Message:         "operation is not part of the owner allowlist",
		}
	}
	if operation == OwnerOperationHelperPrimitive {
		return OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			Operation:       operation,
			ErrorCode:       OwnerErrorInvalidOperation,
			Message:         "helper primitive execution requires a structured primitive request",
		}
	}
	return c.sendRequest(ctx, OwnerBoundaryRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Operation:       operation,
	})
}

func (c OwnerHelperClient) ExecutePrimitive(ctx context.Context, req HelperPrimitiveRequest) OwnerBoundaryResponse {
	if req.ContractVersion == 0 {
		req.ContractVersion = OwnerBoundaryContractVersion
	}
	if req.ContractVersion != OwnerBoundaryContractVersion {
		return OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			Operation:       OwnerOperationHelperPrimitive,
			ErrorCode:       OwnerErrorProtocol,
			Message:         "unsupported helper primitive contract version",
		}
	}
	if err := ValidateHelperPrimitiveRequest(req); err != nil {
		return OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			Operation:       OwnerOperationHelperPrimitive,
			ErrorCode:       OwnerErrorInvalidOperation,
			Message:         err.Error(),
		}
	}
	return c.sendRequest(ctx, OwnerBoundaryRequest{
		ContractVersion: OwnerBoundaryContractVersion,
		Operation:       OwnerOperationHelperPrimitive,
		Primitive:       &req,
	})
}

func (c OwnerHelperClient) sendRequest(ctx context.Context, request OwnerBoundaryRequest) OwnerBoundaryResponse {
	response := OwnerBoundaryResponse{
		ContractVersion: OwnerBoundaryContractVersion,
		Operation:       request.Operation,
	}
	socket := c.SocketPath
	if socket == "" {
		socket = DefaultOwnerHelperSocket
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		response.ErrorCode = OwnerErrorHelperUnavailable
		response.Message = "privileged owner helper is unavailable"
		return response
	}
	defer conn.Close()
	deadline := time.Now().Add(3 * time.Minute)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		response.ErrorCode = OwnerErrorHelperUnavailable
		response.Message = "owner helper request failed"
		return response
	}
	decoder := json.NewDecoder(bufio.NewReader(conn))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		response.OK = false
		response.ErrorCode = OwnerErrorHelperUnavailable
		response.Message = "owner helper returned an invalid response"
		return response
	}
	if response.ContractVersion != OwnerBoundaryContractVersion || response.Operation != request.Operation {
		response.OK = false
		response.ErrorCode = OwnerErrorProtocol
		response.Message = "owner helper returned an incompatible response"
		response.ContractVersion = OwnerBoundaryContractVersion
		response.Operation = request.Operation
		return response
	}
	return response
}

// ProductionOwner executes only fixed absolute scripts from the installed
// VeeeGateway Production root. It is intentionally not configurable by an
// IPC request; tests use a private constructor in this package.
type ProductionOwner struct {
	root string
	// launchdLabel is populated only for the installed canonical Production
	// root. Tests that use a private temporary root retain an injected command
	// path. The production path must be started by its LaunchDaemon so the
	// watchdog remains owned by the single canonical Gateway lifecycle rather
	// than becoming a child of the control helper.
	launchdLabel     string
	statusTimeout    time.Duration
	lifecycleTimeout time.Duration
	now              func() time.Time
	bootSessionID    func() (string, error)
	command          func(context.Context, string, string, time.Duration) ([]byte, error)
	mu               *sync.Mutex
	lifecycleMu      *sync.Mutex
	primitiveOps     *ownerPrimitiveOps
	activeSysctlSnap *runtime.SysctlSnapshot
	recoverPaths     *runtime.Paths
	pfMgrForRecovery *pf.Manager
	pfConfPath       string
	appleAnchorPath  string
	lastJournalSeq   uint64
	deviceLedger     *DeviceTrafficLedger
	trafficStatus    OwnerGatewayStatus
	trafficStatusAt  time.Time
}

func NewProductionOwner() *ProductionOwner {
	return productionOwnerForRoot(DefaultProductionRoot)
}

func productionOwnerForRoot(root string) *ProductionOwner {
	owner := &ProductionOwner{
		root:             root,
		launchdLabel:     "",
		statusTimeout:    8 * time.Second,
		lifecycleTimeout: 3 * time.Minute,
		now:              func() time.Time { return time.Now().UTC() },
		bootSessionID:    runtime.BootSessionID,
		mu:               &sync.Mutex{},
		lifecycleMu:      &sync.Mutex{},
	}
	if root == DefaultProductionRoot {
		owner.launchdLabel = "system/com.veeegateway.production"
	}
	owner.command = owner.runScript
	return owner
}

func (p *ProductionOwner) acquireLifecycleExclusion() (func(), error) {
	if p.lifecycleMu == nil {
		return func() {}, nil
	}
	if !p.lifecycleMu.TryLock() {
		return nil, fmt.Errorf("another gateway lifecycle operation is already active")
	}
	var lockFile *os.File
	if strings.TrimSpace(p.root) != "" {
		if info, err := os.Stat(p.root); err == nil && info.IsDir() {
			f, openErr := os.OpenFile(filepath.Join(p.root, "owner-lifecycle.lock"), os.O_CREATE|os.O_RDWR, 0o600)
			if openErr == nil {
				if flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); flockErr != nil {
					_ = f.Close()
					p.lifecycleMu.Unlock()
					return nil, fmt.Errorf("owner lifecycle lock is held by another process")
				}
				lockFile = f
			}
		}
	}
	return func() {
		if lockFile != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}
		p.lifecycleMu.Unlock()
	}, nil
}

func (p *ProductionOwner) Execute(ctx context.Context, operation OwnerOperation) OwnerBoundaryResponse {
	response := OwnerBoundaryResponse{
		ContractVersion: OwnerBoundaryContractVersion,
		Operation:       operation,
	}
	if !operation.valid() {
		return ownerFailure(response, OwnerErrorInvalidOperation, "operation is not part of the owner allowlist", nil)
	}
	if operation == OwnerOperationStart || operation == OwnerOperationStop || operation == OwnerOperationRecoveryCheck {
		releaseLock, lockErr := p.acquireLifecycleExclusion()
		if lockErr != nil {
			return ownerFailure(response, OwnerErrorOwnerConflict, lockErr.Error(), nil)
		}
		defer releaseLock()
	}
	if operation == OwnerOperationSnapshotStatus || operation == OwnerOperationRecoveryCheck {
		if p.mu == nil {
			p.mu = &sync.Mutex{}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.executeSnapshotOrRecovery(operation, response)
	}
	if p.mu == nil {
		p.mu = &sync.Mutex{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	status, statusErr := p.readStatus(ctx)
	if statusErr != nil {
		return ownerFailure(response, statusErr.code, statusErr.message, nil)
	}
	if operation == OwnerOperationStatus {
		response.OK = true
		response.Result = "STATUS"
		response.Status = &status
		p.trafficStatus = status
		p.trafficStatusAt = time.Now().UTC()
		return response
	}

	switch operation {
	case OwnerOperationStart:
		if status.State == OwnerStateOn {
			response.OK = true
			response.Result = string(OwnerErrorAlreadyRunning)
			response.Status = &status
			return response
		}
		if status.State != OwnerStateOff {
			return ownerFailure(response, OwnerErrorOwnerConflict, "gateway is not in a safe stopped state for start", &status)
		}
		if status.LANInterfaceKind != "ETHERNET" || !status.LANInterfaceActive {
			return ownerFailure(response, OwnerErrorEthernetInactive, "selected Ethernet interface is not active", &status)
		}
		if _, err := p.command(ctx, "start-production.sh", "start", p.lifecycleTimeout); err != nil {
			return ownerFailure(response, lifecycleErrorCode(err, OwnerErrorStartFailed), "canonical Production start failed", &status)
		}
		after, statusErr := p.waitForState(ctx, OwnerStateOn)
		if statusErr != nil {
			return ownerFailure(response, OwnerErrorStartFailed, "gateway start did not reach ON", &status)
		}
		if after.State != OwnerStateOn {
			return ownerFailure(response, OwnerErrorStartFailed, "canonical Production did not reach ON", &after)
		}
		response.OK = true
		response.Result = "STARTED"
		response.Status = &after
		p.trafficStatus = after
		p.trafficStatusAt = time.Now().UTC()
		return response

	case OwnerOperationStop:
		if status.State == OwnerStateOff {
			response.OK = true
			response.Result = string(OwnerErrorAlreadyStopped)
			response.Status = &status
			return response
		}
		if status.State == OwnerStateStarting || status.State == OwnerStateStopping {
			return ownerFailure(response, OwnerErrorOwnerConflict, "gateway lifecycle is already changing", &status)
		}
		if _, err := p.command(ctx, "stop-production.sh", "stop", p.lifecycleTimeout); err != nil {
			return ownerFailure(response, lifecycleErrorCode(err, OwnerErrorStopFailed), "canonical Production stop failed", &status)
		}
		after, statusErr := p.waitForState(ctx, OwnerStateOff)
		if statusErr != nil {
			return ownerFailure(response, OwnerErrorStopFailed, "gateway stop did not reach OFF", &status)
		}
		if after.State != OwnerStateOff {
			return ownerFailure(response, OwnerErrorStopFailed, "canonical Production did not reach OFF", &after)
		}
		response.OK = true
		response.Result = "STOPPED"
		response.Status = &after
		p.trafficStatus = after
		p.trafficStatusAt = time.Now().UTC()
		return response

	case OwnerOperationDeviceTrafficLive, OwnerOperationDeviceTraffic24Hour:
		p.trafficStatus = status
		p.trafficStatusAt = time.Now().UTC()
		traffic, egressTrace, err := p.readDeviceTrafficLocked(ctx, status)
		if err != nil {
			return ownerFailure(response, OwnerErrorOwnerUnavailable, "device traffic ledger is unavailable", &status)
		}
		response.OK = true
		response.Result = string(operation)
		response.Status = &status
		response.DeviceTraffic = &traffic
		response.EgressTrace = egressTrace
		return response
	}
	return ownerFailure(response, OwnerErrorInvalidOperation, "operation is not part of the owner allowlist", nil)
}

type ownerStatusError struct {
	code    OwnerErrorCode
	message string
}

func (e *ownerStatusError) Error() string { return e.message }

func (p *ProductionOwner) readStatus(ctx context.Context) (OwnerGatewayStatus, *ownerStatusError) {
	output, err := p.command(ctx, "status-production.sh", "status", p.statusTimeout)
	if err != nil {
		return OwnerGatewayStatus{}, &ownerStatusError{code: lifecycleErrorCode(err, OwnerErrorOwnerUnavailable), message: "canonical Production status is unavailable"}
	}
	status, err := ParseProductionStatus(output, p.now())
	if err != nil {
		return OwnerGatewayStatus{}, &ownerStatusError{code: OwnerErrorInternal, message: "canonical Production status response is invalid"}
	}
	status.Devices = p.readLeaseDevices(status.ObservedAt)
	return status, nil
}

func (p *ProductionOwner) readDeviceTrafficLocked(ctx context.Context, status OwnerGatewayStatus) (DeviceTrafficLogicalSnapshot, []EgressTraceRecord, error) {
	if p.deviceLedger == nil {
		p.deviceLedger = newDeviceTrafficLedger(p.root)
	}
	configPath := filepath.Join(p.root, "runtime", "os5-production", "config-production.yaml")
	cfg, err := config.LoadRuntime(configPath)
	if err != nil {
		return unavailableDeviceTrafficSnapshot(status, p.now(), "device ledger configuration is unavailable"), nil, err
	}
	var connections mihomo.ConnectionsSnapshot
	var connectionErr error
	if status.State == OwnerStateOn {
		connections, connectionErr = mihomo.FetchConnections(ctx, cfg)
	}
	status = enrichOwnerDevicesWithNeighbors(ctx, status, cfg.Gateway.LANIP, cfg.Gateway.Interface, connections)
	sampledAt := p.now()
	egressTrace := p.deviceLedger.buildEgressTraceRecords(status, cfg, connections, sampledAt)
	p.deviceLedger.recordSample(status, cfg, connections, connectionErr, sampledAt)
	p.deviceLedger.upgradeKnownProvisionalByNeighbors(ctx, cfg.Gateway.LANIP, cfg.Gateway.Interface, p.now())
	return p.deviceLedger.readSnapshot(ctx, status, true), egressTrace, nil
}

// startDeviceTrafficSampler keeps the owner-side ledger alive independently of
// FlowWatch UI lifetime. It only reads the existing Mihomo logical connection
// API and the existing lease/config files; it never starts, stops, or rewrites
// any Gateway dataplane component.
func (p *ProductionOwner) startDeviceTrafficSampler(ctx context.Context) {
	if p.mu == nil {
		p.mu = &sync.Mutex{}
	}
	go func() {
		ticker := time.NewTicker(deviceLedgerSampleInterval)
		defer ticker.Stop()
		for {
			p.sampleDeviceTraffic(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (p *ProductionOwner) sampleDeviceTraffic(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.deviceLedger == nil {
		p.deviceLedger = newDeviceTrafficLedger(p.root)
	}
	status := p.trafficStatus
	if status.ObservedAt.IsZero() || time.Since(p.trafficStatusAt) > 10*time.Second {
		fresh, err := p.readStatus(ctx)
		if err != nil {
			return
		}
		status = fresh
		p.trafficStatus = fresh
		p.trafficStatusAt = time.Now().UTC()
	}
	configPath := filepath.Join(p.root, "runtime", "os5-production", "config-production.yaml")
	cfg, err := config.LoadRuntime(configPath)
	if err != nil {
		return
	}
	var connections mihomo.ConnectionsSnapshot
	var connectionErr error
	if status.State == OwnerStateOn {
		connections, connectionErr = mihomo.FetchConnections(ctx, cfg)
	}
	status = enrichOwnerDevicesWithNeighbors(ctx, status, cfg.Gateway.LANIP, cfg.Gateway.Interface, connections)
	p.deviceLedger.recordSample(status, cfg, connections, connectionErr, p.now())
}

// enrichOwnerDevicesWithNeighbors fills a missing MAC only for LAN source IPs
// that are present in the current logical connection snapshot.  The existing
// DHCP lease remains the preferred identity source.  ARP/neighbor data is
// observation-only; it is never used to scan, mutate, or create a forwarding
// path, and stale neighbors that have no current logical flow are ignored.
func enrichOwnerDevicesWithNeighbors(ctx context.Context, status OwnerGatewayStatus, gatewayIP, interfaceName string, connections mihomo.ConnectionsSnapshot) OwnerGatewayStatus {
	if strings.TrimSpace(interfaceName) == "" || len(connections.Connections) == 0 {
		return status
	}
	neighbors, err := macosnetwork.DiscoverNeighbors(ctx, interfaceName)
	if err != nil {
		return status
	}
	return enrichOwnerDevicesFromNeighbors(status, gatewayIP, interfaceName, neighbors, connections)
}

func enrichOwnerDevicesFromNeighbors(status OwnerGatewayStatus, gatewayIP, interfaceName string, neighbors []macosnetwork.Neighbor, connections mihomo.ConnectionsSnapshot) OwnerGatewayStatus {
	macByIP := make(map[string]string, len(neighbors))
	for _, neighbor := range neighbors {
		if strings.TrimSpace(neighbor.Interface) != "" && neighbor.Interface != interfaceName {
			continue
		}
		ip := normalizeTrafficIP(neighbor.IP)
		mac := normalizeMAC(neighbor.MAC)
		if ip != "" && mac != "" {
			macByIP[ip] = mac
		}
	}
	if len(macByIP) == 0 {
		return status
	}

	byIP := make(map[string]int, len(status.Devices))
	for index := range status.Devices {
		if ip := normalizeTrafficIP(status.Devices[index].IP); ip != "" {
			byIP[ip] = index
		}
	}
	seenSources := map[string]struct{}{}
	for _, connection := range connections.Connections {
		ip := normalizeTrafficIP(metadataString(connection.Metadata, "sourceIP"))
		if ip == "" || !sameLANSourceIPv4(ip, gatewayIP) {
			continue
		}
		if _, seen := seenSources[ip]; seen {
			continue
		}
		seenSources[ip] = struct{}{}
		mac := macByIP[ip]
		if mac == "" {
			continue
		}
		if index, exists := byIP[ip]; exists {
			if normalizeMAC(status.Devices[index].MAC) == "" {
				status.Devices[index].MAC = mac
				status.Devices[index].DeviceID = "mac:" + mac
			}
			continue
		}
		status.Devices = append(status.Devices, OwnerDeviceStatus{
			DeviceID: "mac:" + mac,
			MAC:      mac,
			IP:       ip,
			LastSeen: status.ObservedAt,
			Online:   true,
		})
		byIP[ip] = len(status.Devices) - 1
	}
	return status
}

// readLeaseDevices is intentionally the only device source used by the owner
// boundary. It reads the already-owned dnsmasq lease file and never invokes a
// network scanner, ARP mutation, or separate DHCP implementation.
func (p *ProductionOwner) readLeaseDevices(observedAt time.Time) []OwnerDeviceStatus {
	leasePath := filepath.Join(p.root, "runtime", "os5-production", "dnsmasq.leases")
	file, err := os.Open(leasePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	devices := make([]OwnerDeviceStatus, 0)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		ip := fields[2]
		if net.ParseIP(ip) == nil {
			continue
		}
		mac := normalizeMAC(fields[1])
		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}
		device := OwnerDeviceStatus{
			MAC:      mac,
			IP:       ip,
			Hostname: hostname,
			LastSeen: observedAt.UTC(),
			Online:   expiry == 0 || expiry > observedAt.Unix(),
		}
		if mac != "" {
			device.DeviceID = "mac:" + mac
		}
		devices = append(devices, device)
	}
	sort.SliceStable(devices, func(i, j int) bool {
		left := firstNonEmpty(devices[i].DeviceID, devices[i].MAC, devices[i].IP)
		right := firstNonEmpty(devices[j].DeviceID, devices[j].MAC, devices[j].IP)
		return left < right
	})
	return devices
}

func normalizeMAC(value string) string {
	// macOS arp(8) may omit a leading zero in an individual octet, e.g.
	// 2:42:10:20:30:08. Parse six separated octets so the observation still
	// resolves to the stable identity 02:42:10:20:30:08.
	parts := strings.FieldsFunc(strings.TrimSpace(value), func(r rune) bool {
		return r == ':' || r == '-' || r == '.'
	})
	if len(parts) != 6 {
		return ""
	}
	canonical := make([]string, 0, 6)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if len(part) == 0 || len(part) > 2 {
			return ""
		}
		for _, r := range part {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return ""
			}
		}
		if len(part) == 1 {
			part = "0" + part
		}
		canonical = append(canonical, strings.ToLower(part))
	}
	return strings.Join(canonical, ":")
}

func (p *ProductionOwner) waitForState(ctx context.Context, desired OwnerGatewayState) (OwnerGatewayStatus, *ownerStatusError) {
	deadline := time.Now().Add(p.lifecycleTimeout)
	var lastStatus OwnerGatewayStatus
	var lastErr *ownerStatusError
	for {
		status, err := p.readStatus(ctx)
		if err == nil {
			lastStatus = status
			if status.State == desired {
				return status, nil
			}
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			if lastErr != nil {
				return lastStatus, lastErr
			}
			return lastStatus, &ownerStatusError{code: OwnerErrorTimeout, message: "gateway did not reach the requested state before timeout"}
		}
		wait := 250 * time.Millisecond
		remaining := time.Until(deadline)
		if remaining < wait {
			wait = remaining
		}
		select {
		case <-ctx.Done():
			return lastStatus, &ownerStatusError{code: OwnerErrorTimeout, message: "gateway lifecycle request timed out"}
		case <-time.After(wait):
		}
	}
}

func (p *ProductionOwner) runScript(ctx context.Context, scriptName, _ string, timeout time.Duration) ([]byte, error) {
	if filepath.IsAbs(scriptName) || filepath.Base(scriptName) != scriptName {
		return nil, errors.New("owner script is not a fixed basename")
	}
	script := filepath.Join(p.root, "mac-mini", "scripts", scriptName)
	if _, err := os.Stat(script); err != nil {
		return nil, err
	}
	if scriptName == "start-production.sh" {
		if p.launchdLabel != "" {
			// The canonical Production LaunchDaemon owns the long-lived
			// start-production.sh/watchdog process. Kickstarting the fixed
			// label preserves that ownership and avoids orphaning the watchdog
			// under this root helper. The owner status poll below is the
			// completion signal.
			commandCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			command := exec.CommandContext(commandCtx, "/bin/launchctl", "kickstart", p.launchdLabel)
			command.Dir = p.root
			command.Stdout = io.Discard
			command.Stderr = io.Discard
			if err := command.Run(); err != nil {
				if commandCtx.Err() != nil {
					return nil, commandCtx.Err()
				}
				return nil, err
			}
			return nil, nil
		}
		// The canonical start entry owns the long-lived watchdog. It must be
		// detached from the helper request; waiting on Output would hold the
		// control call open until the watchdog exits and would then kill it on
		// timeout. The owner status poll below is the completion signal.
		devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		defer devNull.Close()
		command := exec.Command("/bin/bash", script)
		command.Dir = p.root
		command.Stdout = devNull
		command.Stderr = devNull
		if err := command.Start(); err != nil {
			return nil, err
		}
		if err := command.Process.Release(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(commandCtx, "/bin/bash", script)
	command.Dir = p.root
	command.Stderr = io.Discard
	output, err := command.Output()
	if commandCtx.Err() != nil {
		return nil, commandCtx.Err()
	}
	if err != nil {
		return nil, err
	}
	return output, nil
}

func lifecycleErrorCode(err error, fallback OwnerErrorCode) OwnerErrorCode {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return OwnerErrorTimeout
	}
	if errors.Is(err, os.ErrNotExist) {
		return OwnerErrorNotInstalled
	}
	return fallback
}

func ownerFailure(response OwnerBoundaryResponse, code OwnerErrorCode, message string, status *OwnerGatewayStatus) OwnerBoundaryResponse {
	response.OK = false
	response.ErrorCode = code
	response.Message = message
	response.Status = status
	return response
}

// ParseProductionStatus is deliberately pure. The only input accepted by the
// owner boundary is the key=value output of the canonical status script.
func ParseProductionStatus(data []byte, observedAt time.Time) (OwnerGatewayStatus, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) == "" {
			return OwnerGatewayStatus{}, fmt.Errorf("invalid status line")
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if len(values) == 0 {
		return OwnerGatewayStatus{}, fmt.Errorf("empty status")
	}
	state := mapProductionState(values)
	providerState, providerHealth := mapProviderState(values["veee_status"])
	// The Gateway dataplane can remain healthy for DIRECT traffic while the
	// configured VPN egress is unavailable.  Preserve that distinction in the
	// owner contract: this is a degraded Gateway, not an OFF/FAILED Gateway.
	// The production status source also emits fail_closed_mode=ACTIVE for this
	// case, so foreign traffic cannot silently fall back to DIRECT.
	if state == OwnerStateOn && providerHealth != OwnerProviderHealthy {
		state = OwnerStateDegraded
	}
	interfaceName := firstNonEmpty(values["selected_interface"], values["lan_interface"], values["interface"])
	interfaceKind := firstNonEmpty(values["interface_kind"], interfaceKindFor(interfaceName))
	interfaceActive := values["interface_active"] == "yes" || values["interface_active"] == "true" || values["interface_active"] == "1"
	engineRevision := values["engine_revision"]
	if engineRevision == "" {
		engineRevision = "unknown"
	}
	providerID := firstNonEmpty(values["provider_id"], values["provider"])
	if providerID == "" {
		providerID = "unknown"
	}
	return OwnerGatewayStatus{
		ContractVersion:      OwnerBoundaryContractVersion,
		EngineRevision:       engineRevision,
		ObservedAt:           observedAt.UTC(),
		State:                state,
		LANInterface:         interfaceName,
		LANInterfaceKind:     interfaceKind,
		LANInterfaceActive:   interfaceActive,
		ProviderID:           providerID,
		ProviderDisplayName:  firstNonEmpty(values["provider_display_name"], values["provider_name"]),
		ProviderKind:         firstNonEmpty(values["provider_kind"], "VPN"),
		ProviderState:        providerState,
		ProviderHealth:       providerHealth,
		ProviderDetail:       values["veee_status"],
		ProviderEgress:       firstNonEmpty(values["provider_egress"], "VPN"),
		ProviderDetected:     values["provider_detected"] == "yes" || values["provider_detected"] == "true" || values["provider_detected"] == "1" || providerState != OwnerProviderUnknown,
		ConnectedClientCount: parseNonNegativeInt(values["client_count"]),
		PolicyDirect:         firstNonEmpty(values["cn_direct"], values["private_direct"]),
		PolicyVPN:            firstNonEmpty(values["foreign_egress"], values["non_cn_egress"]),
		AccountingOwner:      "VeeeGateway",
		AccountingRevision:   "NOT_IMPLEMENTED_BY_DESIGN",
		LastError:            firstNonEmpty(values["last_error"], values["safe_error_code"]),
	}, nil
}

func mapProductionState(values map[string]string) OwnerGatewayState {
	runtime := strings.ToUpper(firstNonEmpty(values["production_runtime"], values["runtime"]))
	gateway := strings.ToLower(values["gateway"])
	switch runtime {
	case "RUNNING":
		return OwnerStateOn
	case "STARTING":
		return OwnerStateStarting
	case "STOPPING":
		return OwnerStateStopping
	case "DEGRADED", "ORPHANED":
		return OwnerStateDegraded
	case "FAILED":
		return OwnerStateFailed
	case "STOPPED":
		return OwnerStateOff
	}
	switch gateway {
	case "running":
		return OwnerStateOn
	case "degraded":
		return OwnerStateDegraded
	case "stopped":
		return OwnerStateOff
	default:
		return OwnerStateUnknown
	}
}

func mapProviderState(raw string) (OwnerProviderState, OwnerProviderHealth) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "READY", "ENABLED":
		return OwnerProviderReady, OwnerProviderHealthy
	case "DISABLED":
		return OwnerProviderDisabled, OwnerProviderUnavailable
	case "LISTENER_MISSING", "INVALID_ENDPOINT":
		return OwnerProviderFailed, OwnerProviderUnavailable
	case "HEALTH_FAILED":
		return OwnerProviderDegraded, OwnerProviderDegradedH
	case "STARTING":
		return OwnerProviderStarting, OwnerProviderUnknownH
	default:
		return OwnerProviderUnknown, OwnerProviderUnknownH
	}
}

func interfaceKindFor(name string) string {
	if strings.HasPrefix(name, "en") && len(name) > 2 {
		for _, r := range name[2:] {
			if r < '0' || r > '9' {
				return "UNKNOWN"
			}
		}
		return "ETHERNET"
	}
	return "UNKNOWN"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func parseNonNegativeInt(value string) int {
	var parsed int
	if _, err := fmt.Sscanf(strings.TrimSpace(value), "%d", &parsed); err != nil || parsed < 0 {
		return 0
	}
	return parsed
}

type ownerHelperOptions struct {
	socketPath  string
	socketGroup string
	requireRoot bool
	ownerRoot   string
	owner       OwnerBoundaryExecutor
	peerCreds   func(net.Conn) (ownerPeerCredentials, error)
	authorize   func(ownerPeerCredentials) bool
}

// ServeOwnerHelper is the fixed-function mode of the existing helper
// executable. It intentionally does not call ServeHelper, so legacy broad
// Web GUI actions cannot be reached through an R1-installed socket.
func ServeOwnerHelper(ctx context.Context, socketPath, socketGroup string) error {
	return serveOwnerHelper(ctx, ownerHelperOptions{
		socketPath:  socketPath,
		socketGroup: socketGroup,
		requireRoot: true,
		ownerRoot:   DefaultProductionRoot,
	})
}

// ServeOwnerHelperWithExecutor launches the owner helper Unix socket backed by
// an explicitly initialized ProductionOwner executor (e.g. P2 live Path B + L2).
func ServeOwnerHelperWithExecutor(ctx context.Context, socketPath, socketGroup string, requireRoot bool, ownerRoot string, executor OwnerBoundaryExecutor) error {
	return serveOwnerHelper(ctx, ownerHelperOptions{
		socketPath:  socketPath,
		socketGroup: socketGroup,
		requireRoot: requireRoot,
		ownerRoot:   ownerRoot,
		owner:       executor,
	})
}

func serveOwnerHelper(ctx context.Context, opts ownerHelperOptions) error {
	if opts.requireRoot && os.Geteuid() != 0 {
		return fmt.Errorf("owner helper must run as root")
	}
	socketPath := opts.socketPath
	if socketPath == "" {
		socketPath = DefaultOwnerHelperSocket
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		return err
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("owner helper socket path must not be a symlink")
		}
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("owner helper socket path is not a Unix socket")
		}
		probe, dialErr := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
		if dialErr == nil {
			_ = probe.Close()
			return fmt.Errorf("owner helper is already running")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return fmt.Errorf("owner helper socket is not provably stale: %w", dialErr)
		}
		if err := os.Remove(socketPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(socketPath)
	var expectedGID *int
	if opts.socketGroup != "" {
		// The owner helper uses the existing group-based local IPC deployment
		// convention. Installation owns the socket directory and plist.
		gid, gidErr := lookupGroup(opts.socketGroup)
		if gidErr != nil {
			return gidErr
		}
		if err := os.Chown(socketPath, 0, gid); err != nil {
			return err
		}
		expectedGID = &gid
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return err
	}
	socketInfo, err := os.Lstat(socketPath)
	if err != nil {
		return err
	}
	if socketInfo.Mode()&os.ModeSymlink != 0 || socketInfo.Mode().Perm() != 0o660 {
		return fmt.Errorf("owner helper socket permissions mismatch: got %o", socketInfo.Mode().Perm())
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	executor := opts.owner
	if executor == nil {
		root := opts.ownerRoot
		if root == "" {
			root = DefaultProductionRoot
		}
		prodOwner := productionOwnerForRoot(root)
		prodOwner.startDeviceTrafficSampler(ctx)
		executor = prodOwner
	}
	peerCredsFn := opts.peerCreds
	if peerCredsFn == nil {
		peerCredsFn = readUnixPeerCredentials
	}
	authorizeFn := opts.authorize
	if authorizeFn == nil {
		helperUID := uint32(os.Geteuid())
		authorizeFn = func(creds ownerPeerCredentials) bool {
			return authorizeOwnerPeer(creds, helperUID, expectedGID)
		}
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleOwnerHelperConnWithAuth(ctx, conn, executor, peerCredsFn, authorizeFn)
	}
}

func authorizeOwnerPeer(creds ownerPeerCredentials, helperUID uint32, allowedGID *int) bool {
	if !creds.Supported || !creds.Valid {
		return false
	}
	if creds.UID == 0 || creds.UID == helperUID {
		return true
	}
	if allowedGID != nil && *allowedGID >= 0 && creds.hasGID(uint32(*allowedGID)) {
		return true
	}
	return false
}

func handleOwnerHelperConn(ctx context.Context, conn net.Conn, owner OwnerBoundaryExecutor) {
	handleOwnerHelperConnWithAuth(ctx, conn, owner, readUnixPeerCredentials, func(creds ownerPeerCredentials) bool {
		return authorizeOwnerPeer(creds, uint32(os.Geteuid()), nil)
	})
}

func handleOwnerHelperConnWithAuth(
	ctx context.Context,
	conn net.Conn,
	owner OwnerBoundaryExecutor,
	peerCreds func(net.Conn) (ownerPeerCredentials, error),
	authorize func(ownerPeerCredentials) bool,
) {
	defer conn.Close()
	startedAt := time.Now()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	if peerCreds == nil {
		_ = json.NewEncoder(conn).Encode(OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			ErrorCode:       OwnerErrorUnauthenticated,
			Message:         "peer credential reader is not configured",
		})
		return
	}
	creds, credErr := peerCreds(conn)
	if credErr != nil || (authorize != nil && !authorize(creds)) {
		response := OwnerBoundaryResponse{
			ContractVersion: OwnerBoundaryContractVersion,
			ErrorCode:       OwnerErrorUnauthenticated,
			Message:         "caller peer credentials are not authorized for the owner helper",
		}
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	decoder := json.NewDecoder(io.LimitReader(conn, 8<<10))
	decoder.DisallowUnknownFields()
	var request OwnerBoundaryRequest
	response := OwnerBoundaryResponse{ContractVersion: OwnerBoundaryContractVersion}
	if err := decoder.Decode(&request); err != nil {
		response.ErrorCode = OwnerErrorInternal
		response.Message = "invalid owner request"
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	if request.ContractVersion != OwnerBoundaryContractVersion {
		response.Operation = request.Operation
		response.ErrorCode = OwnerErrorProtocol
		response.Message = "unsupported owner contract version"
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	if !request.Operation.valid() {
		response.Operation = request.Operation
		response.ErrorCode = OwnerErrorInvalidOperation
		response.Message = "operation is not part of the owner allowlist"
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	if request.Operation == OwnerOperationHelperPrimitive {
		if request.Primitive == nil {
			response.Operation = request.Operation
			response.ErrorCode = OwnerErrorInvalidOperation
			response.Message = "helper primitive payload is required"
			_ = json.NewEncoder(conn).Encode(response)
			return
		}
		if request.Primitive.ContractVersion != OwnerBoundaryContractVersion {
			response.Operation = request.Operation
			response.ErrorCode = OwnerErrorProtocol
			response.Message = "unsupported helper primitive contract version"
			_ = json.NewEncoder(conn).Encode(response)
			return
		}
		if err := ValidateHelperPrimitiveRequest(*request.Primitive); err != nil {
			response.Operation = request.Operation
			response.ErrorCode = OwnerErrorInvalidOperation
			response.Message = err.Error()
			_ = json.NewEncoder(conn).Encode(response)
			return
		}
		primExec, ok := owner.(OwnerPrimitiveExecutor)
		if !ok {
			response.Operation = request.Operation
			response.ErrorCode = OwnerErrorInvalidOperation
			response.Message = "owner executor does not support fixed helper primitives"
			_ = json.NewEncoder(conn).Encode(response)
			return
		}
		response = primExec.ExecutePrimitive(ctx, *request.Primitive)
		log.Printf("owner operation=%s primitive=%s ok=%t result=%s error_code=%s duration_ms=%d", request.Operation, request.Primitive.Primitive, response.OK, response.Result, response.ErrorCode, time.Since(startedAt).Milliseconds())
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	if request.Primitive != nil {
		response.Operation = request.Operation
		response.ErrorCode = OwnerErrorInvalidOperation
		response.Message = "helper primitive payload is not allowed for non-primitive operation"
		_ = json.NewEncoder(conn).Encode(response)
		return
	}
	response = owner.Execute(ctx, request.Operation)
	log.Printf("owner operation=%s ok=%t result=%s error_code=%s duration_ms=%d", request.Operation, response.OK, response.Result, response.ErrorCode, time.Since(startedAt).Milliseconds())
	_ = json.NewEncoder(conn).Encode(response)
}

func chownSocketGroup(path, groupName string) error {
	group, err := lookupGroup(groupName)
	if err != nil {
		return err
	}
	return os.Chown(path, 0, group)
}

func lookupGroup(groupName string) (int, error) {
	group, err := user.LookupGroup(groupName)
	if err != nil {
		return 0, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, fmt.Errorf("invalid gid for group %q", groupName)
	}
	return gid, nil
}

func (s *Server) ownerHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/owner/status", s.ownerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleOwnerOperation(w, r, OwnerOperationStatus)
	})))
	mux.Handle("POST /api/v1/owner/start", s.ownerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleOwnerOperation(w, r, OwnerOperationStart)
	})))
	mux.Handle("POST /api/v1/owner/stop", s.ownerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleOwnerOperation(w, r, OwnerOperationStop)
	})))
	mux.Handle("GET /api/v1/owner/device-traffic/live", s.ownerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleOwnerOperation(w, r, OwnerOperationDeviceTrafficLive)
	})))
	mux.Handle("GET /api/v1/owner/device-traffic/history", s.ownerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleOwnerOperation(w, r, OwnerOperationDeviceTraffic24Hour)
	})))
	return s.securityHeaders(mux)
}

func (s *Server) ownerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if bearer == "" || !secureEqual(bearer, s.token) {
			writeError(w, http.StatusUnauthorized, "authentication_required", "owner authentication is required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleOwnerOperation(w http.ResponseWriter, r *http.Request, operation OwnerOperation) {
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "request body could not be read")
			return
		}
		if strings.TrimSpace(string(body)) != "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "owner operations do not accept request data")
			return
		}
	}
	if s.ownerExecutor == nil {
		writeError(w, http.StatusServiceUnavailable, string(OwnerErrorOwnerUnavailable), "owner control boundary is unavailable")
		return
	}
	response := s.ownerExecutor.Execute(r.Context(), operation)
	writeJSON(w, ownerHTTPStatus(response), response)
}

func ownerHTTPStatus(response OwnerBoundaryResponse) int {
	if response.OK {
		return http.StatusOK
	}
	switch response.ErrorCode {
	case OwnerErrorInvalidOperation, OwnerErrorProtocol, OwnerErrorUnauthenticated:
		return http.StatusBadRequest
	case OwnerErrorOwnerConflict, OwnerErrorStartFailed, OwnerErrorStopFailed, OwnerErrorProviderUnhealthy, OwnerErrorEthernetInactive, OwnerErrorFeatureDisabled:
		return http.StatusConflict
	case OwnerErrorHelperUnavailable, OwnerErrorOwnerUnavailable, OwnerErrorNotInstalled, OwnerErrorNotRunning, OwnerErrorPrivilege, OwnerErrorTimeout:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}
