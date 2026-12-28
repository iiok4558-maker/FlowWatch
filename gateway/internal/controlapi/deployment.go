package controlapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/routeradapter"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const legacyDeployment = "/Library/Application Support/FlowWatch/deployment.json"

// Authoritative deployment state machine values.
const (
	DeployStateUndeployed          = "undeployed"
	DeployStateDeploying           = "deploying"
	DeployStateDeployed            = "deployed"
	DeployStateDraining            = "draining"
	DeployStatePendingVerification = "pending_verification"
	DeployStateRecoveryRequired    = "recovery_required"
)

// Desired lifecycle intent persisted for restart reconciliation.
const (
	DesiredUndeployed = "undeployed"
	DesiredDeployed   = "deployed"
	DesiredDraining   = "draining"
)

const (
	defaultDrainPollInterval    = 15 * time.Second
	defaultDrainMaxAttempts     = 20
	defaultDrainMaxWindow       = 12 * time.Minute
	defaultRecoveryMaxAttempts  = 3
	defaultRecoveryInitialDelay = 5 * time.Second
)

type ReconciliationReport struct {
	OperationID         string    `json:"operation_id"`
	SnapshotOperationID string    `json:"snapshot_operation_id,omitempty"`
	SnapshotGeneration  uint64    `json:"snapshot_generation,omitempty"`
	CheckedAt           time.Time `json:"checked_at"`
	RouterReadOK        bool      `json:"router_read_ok"`
	RouterDHCPMatches   bool      `json:"router_dhcp_matches_original"`
	RouterGateway       string    `json:"router_gateway,omitempty"`
	RouterPool          string    `json:"router_pool,omitempty"`
	ExpectedGateway     string    `json:"expected_gateway,omitempty"`
	ExpectedPool        string    `json:"expected_pool,omitempty"`
	MacRestored         bool      `json:"mac_restored"`
	GatewayState        string    `json:"gateway_state"`
	LegacyClients       []string  `json:"pending_lease_clients,omitempty"`
	ReservedConflict    bool      `json:"reserved_conflict"`
	CanConfirmRestore   bool      `json:"can_confirm_restore"`
	CanCancelDrain      bool      `json:"can_cancel_drain"`
	CanResumeDrain      bool      `json:"can_resume_drain"`
	Diffs               []string  `json:"diffs,omitempty"`
	SystemRecordFound   bool      `json:"system_record_found,omitempty"`
	SystemRecordPhase   string    `json:"system_record_phase,omitempty"`
}

type deploymentSnapshot struct {
	MacInterfaces          []macosnetwork.MacNetworkSnapshot
	R5                     bool
	RestoredR5At           string
	Mac                    macosnetwork.MacNetworkSnapshot
	Router                 routeradapter.Snapshot
	Gateway, Phase, At     string
	FirstDeployedAt        string `json:"first_deployed_at,omitempty"`
	LastDeployedAt         string `json:"last_deployed_at,omitempty"`
	DrainStarted           time.Time
	OperationID            string                `json:"operation_id,omitempty"`
	Generation             uint64                `json:"generation,omitempty"`
	DesiredState           string                `json:"desired_state,omitempty"`
	UpdatedAt              time.Time             `json:"updated_at,omitzero"`
	PoolShrunk             bool                  `json:"pool_shrunk,omitempty"`
	ReservedIPs            []string              `json:"reserved_ips,omitempty"`
	RouterVerified         bool                  `json:"router_verified,omitempty"`
	RouterVerifiedAt       time.Time             `json:"router_verified_at,omitzero"`
	RouterLastPool         string                `json:"router_last_pool,omitempty"`
	RouterLastGateway      string                `json:"router_last_gateway,omitempty"`
	RouterVerificationNote string                `json:"router_verification_note,omitempty"`
	DrainAttempts          int                   `json:"drain_attempts,omitempty"`
	DrainNextCheckAt       time.Time             `json:"drain_next_check_at,omitzero"`
	DrainDeadlineAt        time.Time             `json:"drain_deadline_at,omitzero"`
	DrainLeaseVerified     bool                  `json:"drain_lease_verified,omitempty"`
	DrainLeaseVerifiedOpID string                `json:"drain_lease_verified_op_id,omitempty"`
	DrainLeaseVerifiedGen  uint64                `json:"drain_lease_verified_gen,omitempty"`
	MacReleased            bool                  `json:"mac_released,omitempty"`
	RouterPoolRestored     bool                  `json:"router_pool_restored,omitempty"`
	LegacyClients          []string              `json:"pending_lease_clients,omitempty"`
	BlockerCode            string                `json:"blocker_code,omitempty"`
	BlockerReason          string                `json:"blocker_reason,omitempty"`
	NextStep               string                `json:"next_step,omitempty"`
	LastAction             string                `json:"last_action,omitempty"`
	LastActionStatus       string                `json:"last_action_status,omitempty"`
	Reconciliation         *ReconciliationReport `json:"reconciliation,omitempty"`
}

type deploymentManager struct {
	sync.Mutex
	progress                              atomic.Pointer[deploymentProgress]
	adapter                               routeradapter.Adapter
	network                               macosnetwork.Configurator
	sessionIP, token, pw                  string
	routerIP, routerModel, routerFirmware string
	authMode, savedIP                     string
	keychain                              routerKeychain
	expiry                                time.Time
	plan                                  deploymentSnapshot
	cache                                 atomicRouterCache
	nowFn                                 func() time.Time
	drainInterval                         time.Duration
	drainMaxAttempts                      int
	drainWorkerCancel                     context.CancelFunc
	drainWorkerSeq                        uint64
	drainWorkerRunning                    atomic.Bool
	recoveryCancel                        context.CancelFunc
	recoverySeq                           uint64
	lifecycleCtx                          context.Context
	policyCancel                          context.CancelFunc
	workerWG                              sync.WaitGroup
	closed                                bool
	recoveryAttempts                      int
	recoveryLastErr                       string
	recoveryExhausted                     bool
	idempotency                           map[string]cachedDeployResponse
}

type cachedDeployResponse struct {
	Status int
	Body   map[string]any
	At     time.Time
}

type atomicRouterCache struct {
	sync.RWMutex
	snap routeradapter.Snapshot
	at   time.Time
}

var deploymentManagers sync.Map

// Set once during package initialization. The hook must use batch-proxy eligibility checks.
var enableAllHook func(context.Context, *Server) error

type helperRouterTransport struct {
	helper     HelperClient
	configPath string
}

func (t helperRouterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(req.Body, 64*1024))
		if err != nil {
			return nil, err
		}
	}
	res, err := t.helper.V2RouterHTTP(req.Context(), t.configPath, V2RouterHTTPRequest{
		Method:      req.Method,
		URL:         req.URL.String(),
		ContentType: req.Header.Get("Content-Type"),
		Referer:     req.Header.Get("Referer"),
		Body:        body,
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode:    res.StatusCode,
		Status:        fmt.Sprintf("%d %s", res.StatusCode, http.StatusText(res.StatusCode)),
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(res.Body)),
		ContentLength: int64(len(res.Body)),
		Request:       req,
	}, nil
}

func (s *Server) deployMgr() *deploymentManager {
	if v, ok := deploymentManagers.Load(s); ok {
		return v.(*deploymentManager)
	}
	reg := routeradapter.NewDefaultRegistry(func() routeradapter.Adapter {
		tp := &routeradapter.TPLinkXDR6010Adapter{}
		if hc, ok := s.v2Runner().(HelperClient); ok && hc.SocketPath != "" {
			tp.HTTPClient = &http.Client{
				Timeout:   6 * time.Second,
				Transport: helperRouterTransport{helper: hc, configPath: s.configPath},
			}
		}
		return tp
	})
	adapter := routeradapter.NewDynamicAdapter(reg)
	mgr := &deploymentManager{
		adapter:          adapter,
		nowFn:            func() time.Time { return time.Now().UTC() },
		drainInterval:    defaultDrainPollInterval,
		drainMaxAttempts: defaultDrainMaxAttempts,
		idempotency:      map[string]cachedDeployResponse{},
	}
	if _, ok := s.v2Runner().(HelperClient); ok {
		mgr.keychain = securityKeychain{}
	}
	v, _ := deploymentManagers.LoadOrStore(s, mgr)
	return v.(*deploymentManager)
}

func (m *deploymentManager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (m *deploymentManager) stopBackgroundWorkersLocked() {
	if m.drainWorkerCancel != nil {
		m.drainWorkerCancel()
		m.drainWorkerCancel = nil
	}
	if m.recoveryCancel != nil {
		m.recoveryCancel()
		m.recoveryCancel = nil
	}
}

func (m *deploymentManager) stopBackgroundWorkers() {
	m.Lock()
	m.closed = true
	if m.policyCancel != nil {
		m.policyCancel()
	}
	m.stopBackgroundWorkersLocked()
	m.Unlock()
	m.workerWG.Wait()
}

// StopBackgroundWorkers cancels and awaits all deployment/recovery background
// goroutines tied to this server instance, and permanently blocks future
// worker registration even if called before the manager was lazily created.
func (s *Server) StopBackgroundWorkers() {
	s.deployMgr().stopBackgroundWorkers()
}

func (s *Server) CachedRouterClients() ([]routeradapter.ClientEntry, *routeradapter.IPv6Config) {
	c := &s.deployMgr().cache
	c.RLock()
	defer c.RUnlock()
	if c.snap.Router == "" {
		return nil, nil
	}
	v := c.snap.IPv6
	return append([]routeradapter.ClientEntry(nil), c.snap.Clients...), &v
}

func (s *Server) recordPath() string {
	if s.deploymentRecordPath != "" {
		return s.deploymentRecordPath
	}
	return filepath.Join(s.store.dir, "deployment.json")
}

func (s *Server) snapshotPath() string {
	return filepath.Join(filepath.Dir(s.recordPath()), "v2-deployment-snapshot.json")
}

func recordFromSnapshot(snap deploymentSnapshot, phase string) deploymentRecord {
	first := firstNonEmpty(snap.FirstDeployedAt, snap.At)
	last := firstNonEmpty(snap.LastDeployedAt, snap.At)
	return deploymentRecord{
		At:              last,
		FirstDeployedAt: first,
		LastDeployedAt:  last,
		RestoredR5At:    snap.RestoredR5At,
		Router:          snap.Router.Router,
		Gateway:         snap.Gateway,
		Pool:            snap.RouterLastPool,
		DNS:             snap.Router.DHCP.DNS,
		Phase:           phase,
		OperationID:     snap.OperationID,
		Generation:      snap.Generation,
	}
}

func (s *Server) loadRecord() (rec deploymentRecord, err error) {
	err = readJSON(s.recordPath(), &rec)
	if s.deploymentRecordPath == "" && errors.Is(err, os.ErrNotExist) {
		// Legacy system deployment.json is consulted ONLY when the store record
		// does not exist yet; an existing store record (including restored) always wins.
		err = readJSON(legacyDeployment, &rec)
	}
	return
}

func (s *Server) loadSnapshot() (deploymentSnapshot, bool, error) {
	var snap deploymentSnapshot
	err := readJSON(s.snapshotPath(), &snap)
	if errors.Is(err, os.ErrNotExist) {
		return snap, false, nil
	}
	if err != nil {
		return snap, false, err
	}
	return snap, true, nil
}

func (s *Server) deploymentRecord() deploymentRecord { rec, _ := s.loadRecord(); return rec }

func saveDeployment(path string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writeAtomic(path, data, 0600)
}

func newDeployOpID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UTC().Unix(), hex.EncodeToString(b[:]))
}

var (
	errRouterAuthFailed  = errors.New("router authentication failed")
	errRouterUnavailable = errors.New("router unavailable")
	errRouterMismatch    = errors.New("router identity mismatch")
)

func (m *deploymentManager) read(ctx context.Context, ip, pw string) (routeradapter.Snapshot, error) {
	var zero routeradapter.Snapshot
	if pw != "" {
		m.sessionIP = ""
		fromKeychain := m.authMode == "keychain" && pw == m.pw
		m.pw, m.authMode = "", "none"
		if e := m.adapter.Probe(ctx, ip); e != nil {
			return zero, fmt.Errorf("%w: %v", errRouterUnavailable, e)
		}
		if e := m.adapter.Login(ctx, pw); e != nil {
			switch {
			case errors.Is(e, routeradapter.ErrUnavailable):
				return zero, fmt.Errorf("%w: %v", errRouterUnavailable, e)
			case errors.Is(e, routeradapter.ErrMismatch):
				return zero, fmt.Errorf("%w: %v", errRouterMismatch, e)
			default:
				return zero, fmt.Errorf("%w: %v", errRouterAuthFailed, e)
			}
		}
		m.sessionIP, m.pw, m.authMode = ip, pw, "session"
		if fromKeychain {
			m.authMode = "keychain"
		}
	}
	if m.sessionIP != ip {
		return zero, fmt.Errorf("%w: 需要路由器授权", errRouterAuthFailed)
	}
	r, e := m.adapter.ReadSnapshot(ctx)
	if e != nil {
		m.sessionIP = ""
		return zero, fmt.Errorf("%w: %v", errRouterUnavailable, e)
	}
	if r.Router != ip {
		m.sessionIP = ""
		return zero, fmt.Errorf("%w: 无法核验路由器会话或 LAN 地址", errRouterMismatch)
	}
	m.routerIP, m.routerModel, m.routerFirmware = ip, r.Model, r.Firmware
	m.cache.Lock()
	m.cache.snap = r
	m.cache.at = m.now()
	m.cache.Unlock()
	return r, nil
}

type deploymentProgress struct {
	OperationID string   `json:"operation_id,omitempty"`
	Progress    int      `json:"progress"`
	Current     string   `json:"current_step"`
	Steps       []string `json:"steps"`
}

func deploymentError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}, "message": msg})
}

func classifyMachineState(exists bool, snap deploymentSnapshot, rec deploymentRecord, recExists bool, restored bool, snapErr, recErr error) (string, string) {
	if snapErr != nil || recErr != nil {
		return DeployStateRecoveryRequired, "异常待恢复"
	}
	if exists {
		if snap.Router.Router == "" || snap.Router.Router != snap.Mac.Router || snap.Gateway == "" || snap.Mac.Mode == "" {
			return DeployStateRecoveryRequired, "异常待恢复"
		}
		switch snap.Phase {
		case "deploying":
			return DeployStateDeploying, "部署中"
		case "prepared":
			return DeployStatePendingVerification, "待核验"
		case "deployed":
			return DeployStateDeployed, "已部署"
		case "draining":
			return DeployStateDraining, "解除中"
		case "pending_verification":
			return DeployStatePendingVerification, "待核验"
		case "recovery_required":
			return DeployStateRecoveryRequired, "异常待恢复"
		default:
			return DeployStatePendingVerification, "待核验"
		}
	}
	if restored || !recExists {
		return DeployStateUndeployed, "未部署"
	}
	return DeployStatePendingVerification, "待核验"
}

func gatewayStateLabel(st string) string {
	switch st {
	case "running":
		return "运行中"
	case "stopped":
		return "已停止"
	case "degraded":
		return "已降级"
	default:
		return "未知"
	}
}

func vpnStateFromStatus(st V2RuntimeStatus) (string, string) {
	if st.ActiveProvider != nil && st.ActiveProvider.Available {
		if st.GatewayState == "running" && st.TUNVerified {
			return "effective", "已生效"
		}
		return "ready_inactive", "服务可用（网关未运行）"
	}
	for _, p := range st.Providers {
		if p.Available && p.Kind != "tun" {
			return "ready_inactive", "服务可用（未生效）"
		}
	}
	return "unavailable", "不可用"
}

// DeploymentStateSnapshot returns the current authoritative machine state
// without mutating records or acquiring router locks.
func (s *Server) DeploymentStateSnapshot() (machineState, label, opID, blocker string, generation uint64) {
	snap, exists, snapErr := s.loadSnapshot()
	rec, recErr := s.loadRecord()
	recExists := recErr == nil
	restored := recExists && rec.Phase == "restored"
	if errors.Is(recErr, os.ErrNotExist) {
		recErr = nil
	}
	machineState, label = classifyMachineState(exists, snap, rec, recExists, restored, snapErr, recErr)
	return machineState, label, snap.OperationID, snap.BlockerReason, snap.Generation
}

// DeploymentPolicyMutable reports whether live device proxy switches may be
// applied immediately to the data plane.
func (s *Server) DeploymentPolicyMutable() (bool, string, string) {
	state, _, _, _, _ := s.DeploymentStateSnapshot()
	switch state {
	case DeployStateUndeployed:
		// Preserve standalone R9 manual-gateway mode until R10 migration.
		if st, err := s.store.V2Settings(); err != nil || st.PolicySchemaVersion >= 2 || s.deploymentRecord().Phase == "restored" {
			return false, "undeployed", "尚未部署，无法启用实时分流"
		}
	case DeployStateDraining:
		return false, "draining", "正在解除部署，禁止启用或同步实时分流"
	case DeployStateDeploying:
		return false, "deploying", "正在部署中，请等待完成"
	case DeployStateRecoveryRequired:
		return false, "recovery_required", "部署处于异常待恢复状态，请先核验并恢复"
	case DeployStatePendingVerification:
		return false, "pending_verification", "部署状态待核验，请先在首页重新核验路由器与网关状态"
	}
	return true, "", ""
}

// DeploymentActionGuard enforces shared state-machine rules for low-level
// Settings actions (start, stop, reload).
func (s *Server) DeploymentActionGuard(action string, gwState string) (bool, string, string) {
	state, _, _, _, _ := s.DeploymentStateSnapshot()
	switch action {
	case "start":
		if state == DeployStateDraining {
			return false, "deployment_draining", "正在解除部署，禁止启动网关（如需恢复请使用“取消解除并恢复部署”）"
		}
		if state == DeployStateDeploying {
			return false, "deployment_deploying", "部署正在进行中，禁止重复启动"
		}
		if state == DeployStatePendingVerification || state == DeployStateRecoveryRequired {
			return false, "deployment_unverified", "部署状态未核验或待恢复，请先在首页核验配置"
		}
		if gwState == "running" {
			return false, "already_running", "网关已在运行中"
		}
		return true, "", ""
	case "stop":
		if gwState == "stopped" {
			return false, "already_stopped", "网关已停止"
		}
		if state == DeployStateDeployed {
			return false, "deployment_active", "当前处于统一 DHCP 已部署状态，直接停止可能导致局域网客户端断网，请使用“一键解除”"
		}
		if state == DeployStateDraining {
			return false, "deployment_draining", "正在等待客户端续租，禁止提前停止转发服务"
		}
		if state == DeployStateDeploying {
			return false, "deployment_deploying", "部署正在进行中，禁止直接停止"
		}
		return true, "", ""
	case "reload":
		if gwState != "running" {
			return false, "gateway_not_running", "网关未运行，无法重载"
		}
		if state == DeployStateDraining || state == DeployStateDeploying || state == DeployStateRecoveryRequired || state == DeployStatePendingVerification {
			return false, "deployment_state_blocked", "当前部署状态不允许重载网关，请先完成核验或解除流程"
		}
		return true, "", ""
	default:
		return false, "invalid_action", "不支持的控制动作"
	}
}

// StartReconcileOnStartup launches startup reconciliation tracked inside the
// deployment manager's shutdown barrier so StopBackgroundWorkers cannot race
// with startup snapshot writes or worker registration.
func (s *Server) StartReconcileOnStartup(ctx context.Context) {
	if !s.v2Mode || s.v2Runner() == nil {
		return
	}
	m := s.deployMgr()
	m.Lock()
	if m.closed || m.policyCancel != nil {
		m.Unlock()
		return
	}
	ctx, m.policyCancel = context.WithCancel(ctx)
	m.lifecycleCtx = ctx
	m.workerWG.Add(2)
	m.Unlock()
	go func() {
		defer m.workerWG.Done()
		s.runQualityRefresher(ctx)
	}()
	go func() {
		defer m.workerWG.Done()
		s.v2DevicesMu.Lock()
		_ = s.migrateR10PoliciesLocked()
		s.v2DevicesMu.Unlock()
		if ctx.Err() == nil {
			s.reconcileOnStartupBody(ctx)
		}
		s.runPolicyCoordinator(ctx)
	}()
}

// ReconcileOnStartup inspects persisted desired state and starts bounded
// reconciliation without ever enabling the data plane when undeployed/draining.
func (s *Server) ReconcileOnStartup(ctx context.Context) {
	if !s.v2Mode || s.v2Runner() == nil {
		return
	}
	m := s.deployMgr()
	m.Lock()
	if m.closed {
		m.Unlock()
		return
	}
	m.lifecycleCtx = ctx
	m.Unlock()
	s.reconcileOnStartupBody(ctx)
}

func (s *Server) reconcileOnStartupBody(ctx context.Context) {
	m := s.deployMgr()
	// Run bounded housekeeping using only the ID for protection, then discard
	// the pre-prune snapshot before re-loading under m.Lock().
	protected := map[string]bool{}
	if preSnap, preExists, preErr := s.loadSnapshot(); preErr == nil && preExists && preSnap.OperationID != "" {
		protected[preSnap.OperationID] = true
	}
	_, _ = s.store.PruneOperations(100, 30*24*time.Hour, protected)
	if ctx != nil && ctx.Err() != nil {
		return
	}
	m.Lock()
	if m.closed || (ctx != nil && ctx.Err() != nil) {
		m.Unlock()
		return
	}
	snap, exists, err := s.loadSnapshot()
	if err != nil || !exists {
		m.Unlock()
		return
	}
	if snap.Phase == "draining" {
		snap.DesiredState = DesiredDraining
		if snap.BlockerCode == "" {
			snap.BlockerCode = "router_auth_required"
			snap.BlockerReason = "服务重启后已暂停自动推进解除：需要重新授权路由器以核验 DHCP 与旧租约"
			snap.NextStep = "在首页输入路由器密码并点击“重新核验”"
		}
		snap.UpdatedAt = m.now()
		_ = saveDeployment(s.snapshotPath(), snap)
		m.Unlock()
		return
	}
	if snap.Phase == "deployed" && (snap.DesiredState == "" || snap.DesiredState == DesiredDeployed) {
		m.startRecoveryWorkerLocked(s, ctx, snap.Generation)
	}
	m.Unlock()
}

func (m *deploymentManager) startRecoveryWorker(s *Server, parentCtx context.Context, expectedGen uint64) {
	m.Lock()
	defer m.Unlock()
	m.startRecoveryWorkerLocked(s, parentCtx, expectedGen)
}

func (m *deploymentManager) startRecoveryWorkerLocked(s *Server, parentCtx context.Context, expectedGen uint64) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if m.closed || m.recoveryCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	m.recoverySeq++
	seq := m.recoverySeq
	m.recoveryCancel = cancel
	m.workerWG.Add(1)
	go func() {
		defer m.workerWG.Done()
		defer func() {
			m.Lock()
			if m.recoverySeq == seq {
				m.recoveryCancel = nil
			}
			m.Unlock()
		}()
		delay := defaultRecoveryInitialDelay
		for attempt := 1; attempt <= defaultRecoveryMaxAttempts; attempt++ {
			if ctx.Err() != nil {
				return
			}
			// Serialize state check, start attempt, and snapshot write under m.Lock()
			// to prevent TOCTOU races with restore / cancel_drain / shutdown.
			m.Lock()
			snap, exists, err := s.loadSnapshot()
			if err != nil || !exists || snap.Phase != "deployed" || snap.Generation != expectedGen || (snap.DesiredState != "" && snap.DesiredState != DesiredDeployed) {
				m.Unlock()
				return
			}
			st, stErr := s.v2Runner().V2Status(ctx, s.configPath)
			if stErr == nil && st.GatewayState == "running" {
				m.recoveryAttempts = 0
				m.recoveryLastErr = ""
				m.recoveryExhausted = false
				m.Unlock()
				return
			}
			m.recoveryAttempts = attempt
			startErr := s.runV2GatewayAction(ctx, "start")
			if startErr == nil {
				stAfter, vErr := s.v2Runner().V2Status(ctx, s.configPath)
				if vErr == nil && stAfter.GatewayState == "running" {
					m.recoveryLastErr = ""
					m.recoveryExhausted = false
					m.Unlock()
					return
				}
			} else {
				m.recoveryLastErr = startErr.Error()
			}
			if attempt == defaultRecoveryMaxAttempts {
				// Re-read before writing recovery_required so we never clobber a newer state.
				latest, ok, lErr := s.loadSnapshot()
				if lErr == nil && ok && latest.Phase == "deployed" && latest.Generation == expectedGen && (latest.DesiredState == "" || latest.DesiredState == DesiredDeployed) {
					m.recoveryExhausted = true
					latest.Phase = "recovery_required"
					latest.BlockerCode = "auto_recovery_exhausted"
					latest.BlockerReason = fmt.Sprintf("数据面自动恢复已重试 %d 次仍未成功，已停止自动重启以避免抖动", defaultRecoveryMaxAttempts)
					latest.NextStep = "请核验 VPN 服务与本机网络状态后执行重新核验或安全解除"
					latest.UpdatedAt = m.now()
					_ = saveDeployment(s.snapshotPath(), latest)
					_ = s.store.SaveOperation(Operation{
						SchemaVersion: SchemaVersion,
						ID:            newDeployOpID("recover"),
						Kind:          "部署状态自动恢复耗尽",
						State:         "failed",
						Error:         latest.BlockerReason,
						CreatedAt:     m.now(),
						UpdatedAt:     m.now(),
					})
				}
				m.Unlock()
				return
			}
			m.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
				delay *= 3
			}
		}
	}()
}

// Private pre-release records lack a portable restore snapshot.
// Never infer original network settings on another installation.
func r5Snapshot(deploymentRecord, routeradapter.Snapshot, []macosnetwork.MacNetworkSnapshot) (deploymentSnapshot, error) {
	return deploymentSnapshot{}, errors.New("旧版部署缺少可移植的恢复快照，请先用原版本恢复网络")
}
func r5Record(deploymentRecord) bool { return false }

func formatPool(d routeradapter.DHCPConfig) string {
	if d.Start == "" || d.End == "" {
		return ""
	}
	return d.Start + " - " + d.End
}

func poolContains(start, end, ip string) bool {
	a, ae := netip.ParseAddr(ip)
	lo, le := netip.ParseAddr(start)
	hi, he := netip.ParseAddr(end)
	if ae != nil || le != nil || he != nil || !a.Is4() || !lo.Is4() || !hi.Is4() {
		return false
	}
	return a.Compare(lo) >= 0 && a.Compare(hi) <= 0
}

func collectLegacyClients(st V2RuntimeStatus, r routeradapter.Snapshot, snap deploymentSnapshot) []string {
	selfIPs := map[string]bool{snap.Gateway: true, r.Router: true}
	for _, m := range snap.MacInterfaces {
		if m.IPv4 != "" {
			selfIPs[m.IPv4] = true
		}
	}
	for _, ip := range snap.ReservedIPs {
		if ip != "" {
			selfIPs[ip] = true
		}
	}
	if st.LANIP != "" {
		selfIPs[st.LANIP] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range r.Clients {
		if c.IP == "" || selfIPs[c.IP] || c.IsMeshNode {
			continue
		}
		if c.Online || c.Source == "dhcp_clients" {
			if !seen[c.IP] {
				seen[c.IP] = true
				out = append(out, c.IP)
			}
		}
	}
	sort.Strings(out)
	return out
}

func macInterfaceRestored(m macosnetwork.MacNetworkSnapshot, list []macosnetwork.MacNetworkSnapshot) bool {
	for _, cur := range list {
		if cur.Interface != m.Interface || cur.NetworkService != m.NetworkService {
			continue
		}
		if m.Mode == macosnetwork.IPv4ModeDHCP {
			return cur.Mode == macosnetwork.IPv4ModeDHCP
		}
		return cur.Mode == m.Mode && cur.IPv4 == m.IPv4 && cur.Router == m.Router && cur.SubnetMask == m.SubnetMask
	}
	return false
}

func (s *Server) tryFinalizeDrainLocked(ctx context.Context, m *deploymentManager, snap *deploymentSnapshot, mac macosnetwork.MacNetworkSnapshot, router routeradapter.Snapshot) (done bool, statusCode int, msg string) {
	h := s.v2Runner()
	if h == nil {
		snap.BlockerCode = "helper_unavailable"
		snap.BlockerReason = "Gateway 控制服务不可用，保留恢复快照"
		snap.NextStep = "检查 Helper 服务状态后重新核验"
		return false, 409, snap.BlockerReason
	}
	st, stErr := h.V2Status(ctx, s.configPath)
	if stErr != nil {
		snap.BlockerCode = "gateway_status_unknown"
		snap.BlockerReason = "无法读取网关运行状态，保留转发与快照"
		snap.NextStep = "等待网关状态可核验后自动重试"
		return false, 202, snap.BlockerReason
	}
	if st.GatewayState == "running" && (st.LANInterface != mac.Interface || st.RouterIP != mac.Router || st.LANIP != snap.Gateway) {
		snap.BlockerCode = "gateway_mismatch"
		snap.BlockerReason = "当前网关与恢复快照不匹配，禁止继续写入"
		snap.NextStep = "请核对当前网络接口与快照记录"
		return false, 409, snap.BlockerReason
	}
	legacy := collectLegacyClients(st, router, *snap)
	snap.LegacyClients = legacy
	snap.RouterVerified = true
	snap.RouterVerifiedAt = m.now()
	snap.RouterLastPool = formatPool(router.DHCP)
	snap.RouterLastGateway = router.DHCP.Gateway

	// Enforce strict evidence gates: stopped gateway, zero connections, ARP
	// disappearance, or fixed 5-minute sleep DO NOT prove old DHCP leases released.
	if st.GatewayState == "stopped" && len(legacy) > 0 && !leaseExemptionValid(*snap) {
		snap.BlockerCode = "stopped_with_pending_leases"
		snap.BlockerReason = fmt.Sprintf("网关已停止，但主路由 DHCP 列表仍有 %d 台设备存在租约记录，无法证明旧租约已释放", len(legacy))
		snap.NextStep = "请确认相关客户端已续租并脱离旧网关地址，再执行重新核验"
		return false, 202, snap.BlockerReason
	}
	if deploymentBusy(st) {
		snap.BlockerCode = "active_connections"
		snap.BlockerReason = "仍有客户端流量经过本机或状态未知，继续保持直连转发"
		snap.NextStep = "后台将自动继续核验，无需重复点击"
		return false, 202, snap.BlockerReason
	}
	if !leaseExemptionValid(*snap) && pendingLeases(st, router, *snap) {
		snap.BlockerCode = "pending_leases"
		snap.BlockerReason = fmt.Sprintf("主路由 DHCP 列表仍有 %d 台设备未确认释放旧租约，保留收缩地址池与快照", len(legacy))
		snap.NextStep = "后台将按有界周期自动核验，或在客户端续租后重新核验"
		return false, 202, snap.BlockerReason
	}

	interfaces := snap.MacInterfaces
	if len(interfaces) == 0 {
		interfaces = []macosnetwork.MacNetworkSnapshot{snap.Mac}
	}
	// Restore auxiliary interfaces before the primary forwarding interface.
	for _, v := range interfaces {
		if v.Interface == snap.Mac.Interface {
			continue
		}
		if m.network.Restore(ctx, v) != nil {
			snap.BlockerCode = "aux_interface_restore_failed"
			snap.BlockerReason = "辅助网卡恢复未核验，保留快照与地址池保护"
			snap.NextStep = "请检查辅助网卡设置后重新执行核验"
			return false, 409, snap.BlockerReason
		}
	}
	if m.network.Restore(ctx, snap.Mac) != nil {
		snap.BlockerCode = "primary_interface_restore_failed"
		snap.BlockerReason = "Mac 主网卡恢复未核验，保留快照与地址池保护"
		snap.NextStep = "请检查主网卡设置后重新执行核验"
		return false, 409, snap.BlockerReason
	}
	snap.MacReleased = true

	// Only restore full original DHCP pool AFTER Mac has safely released reserved IPs.
	if router.DHCP != snap.Router.DHCP {
		if m.pw != "" {
			_, _ = m.read(ctx, mac.Router, m.pw)
		}
		if m.adapter.RestoreSnapshot(ctx, snap.Router) != nil {
			snap.BlockerCode = "pool_restore_failed"
			snap.BlockerReason = "路由器完整地址池恢复未核验，保留快照"
			snap.NextStep = "请授权路由器并重新核验地址池"
			return false, 409, snap.BlockerReason
		}
		if verified, ve := m.read(ctx, mac.Router, ""); ve != nil || verified.DHCP != snap.Router.DHCP {
			snap.BlockerCode = "pool_readback_mismatch"
			snap.BlockerReason = "路由器地址池回读不一致，保留快照"
			snap.NextStep = "请重新核验路由器地址池配置"
			return false, 409, snap.BlockerReason
		}
	}
	snap.RouterPoolRestored = true

	if st.GatewayState != "stopped" && !s.stopDeployment(ctx) {
		snap.BlockerCode = "gateway_stop_failed"
		snap.BlockerReason = "Gateway 停止失败，保留快照"
		snap.NextStep = "请检查 Helper 服务后重试"
		return false, 409, snap.BlockerReason
	}
	auditID := "audit-" + newDeployOpID("restore")
	if _, aErr := s.store.ArchiveSnapshot(auditID, snap); aErr != nil {
		snap.BlockerCode = "audit_archive_failed"
		snap.BlockerReason = "无法写入并校验审计归档，保留原快照"
		snap.NextStep = "请检查本地存储权限后重试"
		return false, 409, snap.BlockerReason
	}
	if saveDeployment(s.recordPath(), recordFromSnapshot(*snap, "restored")) != nil || os.Remove(s.snapshotPath()) != nil {
		snap.BlockerCode = "cleanup_failed"
		snap.BlockerReason = "网络已恢复，但清理快照记录失败"
		snap.NextStep = "请检查本地存储权限"
		return false, 409, snap.BlockerReason
	}
	opID := snap.OperationID
	if validateSafeFileID(opID) != nil {
		opID = newDeployOpID("restore")
	}
	_ = s.store.SaveOperation(Operation{
		SchemaVersion: SchemaVersion,
		ID:            opID,
		Kind:          "一键解除部署",
		State:         "succeeded",
		CreatedAt:     snap.DrainStarted,
		UpdatedAt:     m.now(),
	})
	_, _ = s.store.PruneOperations(100, 30*24*time.Hour, nil)
	return true, 200, "已解除部署，主路由与本机配置均已核验恢复"
}

func (m *deploymentManager) startDrainWorkerLocked(s *Server, expectedOpID string) {
	if m.closed || m.drainWorkerCancel != nil {
		return
	}
	if m.sessionIP == "" && m.pw == "" {
		return
	}
	interval := m.drainInterval
	if interval <= 0 {
		interval = defaultDrainPollInterval
	}
	maxAttempts := m.drainMaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultDrainMaxAttempts
	}
	parent := m.lifecycleCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	m.drainWorkerSeq++
	seq := m.drainWorkerSeq
	m.drainWorkerCancel = cancel
	m.drainWorkerRunning.Store(true)
	m.workerWG.Add(1)
	go func() {
		defer m.workerWG.Done()
		defer func() {
			m.Lock()
			if m.drainWorkerSeq == seq {
				m.drainWorkerCancel = nil
				m.drainWorkerRunning.Store(false)
			}
			m.Unlock()
		}()
		attempt := 0
		for attempt < maxAttempts {
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
			if !m.TryLock() {
				continue
			}
			snap, exists, err := s.loadSnapshot()
			if err != nil || !exists || snap.Phase != "draining" || (expectedOpID != "" && snap.OperationID != expectedOpID) {
				m.Unlock()
				return
			}
			attempt++
			checkCtx, done := context.WithTimeout(ctx, 25*time.Second)
			list, discErr := m.network.Discover(checkCtx)
			mac, pErr := m.network.Primary(checkCtx, list, snap.Mac.Interface)
			if discErr != nil || pErr != nil || mac.Router != snap.Mac.Router {
				snap.DrainAttempts++
				snap.BlockerCode = "network_discovery_failed"
				snap.BlockerReason = "自动推进解除时无法核验本机 LAN 服务"
				snap.DrainNextCheckAt = m.now().Add(interval)
				snap.UpdatedAt = m.now()
				if attempt >= maxAttempts {
					snap.BlockerCode = "drain_window_exhausted"
					snap.BlockerReason = "已达到自动核验上限，但无法持续核验本机 LAN 服务，保留保护快照"
					snap.DrainNextCheckAt = time.Time{}
				}
				_ = saveDeployment(s.snapshotPath(), snap)
				done()
				m.Unlock()
				continue
			}
			router, rErr := m.read(checkCtx, mac.Router, "")
			if rErr != nil && m.pw != "" {
				router, rErr = m.read(checkCtx, mac.Router, m.pw)
			}
			if rErr != nil {
				snap.DrainAttempts++
				snap.BlockerCode = "router_auth_required"
				snap.BlockerReason = "路由器会话已失效，后台自动解除已暂停"
				snap.NextStep = "请在首页重新授权路由器以继续核验"
				snap.DrainNextCheckAt = time.Time{}
				snap.UpdatedAt = m.now()
				_ = saveDeployment(s.snapshotPath(), snap)
				done()
				m.Unlock()
				return
			}
			snap.DrainAttempts++
			snap.DrainNextCheckAt = m.now().Add(interval)
			snap.UpdatedAt = m.now()
			finished, _, _ := s.tryFinalizeDrainLocked(checkCtx, m, &snap, mac, router)
			done()
			if finished {
				m.Unlock()
				return
			}
			if attempt >= maxAttempts {
				snap.BlockerCode = "drain_window_exhausted"
				snap.BlockerReason = "已达到自动核验上限，但仍有旧租约或证据不足，继续保留保护快照"
				snap.NextStep = "确认客户端续租后点击“重新核验”或“取消解除并恢复部署”"
				snap.DrainNextCheckAt = time.Time{}
			}
			_ = saveDeployment(s.snapshotPath(), snap)
			_ = saveDeployment(s.recordPath(), recordFromSnapshot(snap, "draining"))
			m.Unlock()
		}
	}()
}

func (s *Server) deployment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		Action      string `json:"action"`
		Token       string `json:"token"`
		Interface   string `json:"interface"`
		OperationID string `json:"operation_id"`
		Password    string `json:"router_password"`
		All         bool   `json:"enable_all_devices"`
	}
	if r.Method == "POST" {
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			deploymentError(w, 400, "invalid_action", "无效部署操作")
			return
		}
		switch q.Action {
		case "preview", "deploy", "restore", "migrate", "cancel_drain", "reconcile", "confirm_restored":
		default:
			deploymentError(w, 400, "invalid_action", "无效部署操作")
			return
		}
	} else if r.Method != "GET" {
		deploymentError(w, 405, "invalid_method", "请求方法不支持")
		return
	}
	idemKey := strings.TrimSpace(firstNonEmpty(r.Header.Get("Idempotency-Key"), q.OperationID))
	if idemKey != "" && validateSafeFileID(idemKey) != nil {
		deploymentError(w, 400, "invalid_operation_id", "操作标识包含非法字符或长度超限")
		return
	}
	m := s.deployMgr()
	if !m.TryLock() {
		if q.Action == "" {
			if current := m.progress.Load(); current != nil {
				writeJSON(w, 200, map[string]any{
					"state": "部署中", "deployment_state": DeployStateDeploying,
					"message": current.Current, "details": []string{}, "phase": "busy",
					"operation_id": current.OperationID,
					"progress":     current.Progress, "current_step": current.Current, "steps": current.Steps,
					"canDeploy": false, "can_deploy": false, "canRestore": false, "can_restore": false,
				})
				return
			}
		}
		deploymentError(w, 409, "operation_busy", "部署操作正在进行")
		return
	}
	defer m.Unlock()
	defer m.progress.Store(nil)

	if q.Action != "" && idemKey != "" {
		if prev, ok := m.idempotency[idemKey]; ok && m.now().Sub(prev.At) < 10*time.Minute {
			writeJSON(w, prev.Status, prev.Body)
			return
		}
	}

	progress := deploymentProgress{Steps: []string{"检查网络", "核验路由器", "保存快照", "配置本机", "启动网关", "应用 DHCP", "完成"}}
	if q.Action == "migrate" || q.Action == "preview" || q.Action == "reconcile" {
		progress.Steps = []string{"检查网络", "核验路由器", "核验配置", "完成"}
	} else if q.Action == "cancel_drain" {
		progress.Steps = []string{"检查网络", "核验路由器", "确认网关", "重新下发 DHCP", "完成"}
	}
	restoreSteps := []string{"检查网络", "核验路由器", "恢复 DHCP", "回读路由器", "等待续租", "恢复本机", "停止网关", "完成"}
	if q.Action == "restore" {
		progress.Steps = restoreSteps
	}
	step := func(i int) {
		if i < 0 {
			i = 0
		}
		if i >= len(progress.Steps) {
			i = len(progress.Steps) - 1
		}
		progress.Current = progress.Steps[i]
		if len(progress.Steps) > 1 {
			progress.Progress = i * 100 / (len(progress.Steps) - 1)
		}
		v := progress
		m.progress.Store(&v)
	}
	step(0)

	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	path := s.snapshotPath()
	snap, exists, err := s.loadSnapshot()
	rec, re := s.loadRecord()
	recExists := re == nil
	restored := recExists && rec.Phase == "restored"
	previous := rec
	if restored {
		rec = deploymentRecord{}
		re = os.ErrNotExist
	}
	var sysRec deploymentRecord
	sysRecErr := readJSON(legacyDeployment, &sysRec)
	sysRecFound := s.deploymentRecordPath == "" && sysRecErr == nil && sysRec.At != ""

	var liveGW V2RuntimeStatus
	if h := s.v2Runner(); h != nil {
		if st, sErr := h.V2Status(ctx, s.configPath); sErr == nil {
			liveGW = st
		}
	}
	vpnState, vpnLabel := vpnStateFromStatus(liveGW)
	normRecErr := re
	if errors.Is(normRecErr, os.ErrNotExist) {
		normRecErr = nil
	}
	machineState, machineLabel := classifyMachineState(exists, snap, rec, recExists, restored, err, normRecErr)

	ipv6Rep := buildIPv6StatusReport(liveGW, "", "")
	lastDeployed := firstNonEmpty(snap.LastDeployedAt, rec.LastDeployedAt, snap.At, rec.At)
	firstDeployed := firstNonEmpty(snap.FirstDeployedAt, rec.FirstDeployedAt, snap.At, rec.At)
	out := map[string]any{
		"state":                 machineLabel,
		"deployment_state":      machineState,
		"machine_state":         machineState,
		"gateway_state":         firstNonEmpty(liveGW.GatewayState, "unknown"),
		"gateway_state_label":   gatewayStateLabel(liveGW.GatewayState),
		"vpn_state":             vpnState,
		"vpn_state_label":       vpnLabel,
		"message":               "请预览并授权路由器",
		"phase":                 "idle",
		"operation_id":          snap.OperationID,
		"generation":            snap.Generation,
		"desired_state":         snap.DesiredState,
		"deployed_at":           lastDeployed,
		"first_deployed_at":     firstDeployed,
		"last_deployed_at":      lastDeployed,
		"updated_at":            snap.UpdatedAt,
		"details":               []string{"续租后客户端依赖本机转发，停机可能断网", "保留原 DNS、Wi-Fi、Mesh 和 IPv6 RA"},
		"token":                 "",
		"canDeploy":             false,
		"canRestore":            false,
		"canCancelDrain":        false,
		"canReconcile":          exists || (recExists && !restored),
		"canConfirmRestore":     false,
		"canEnableAll":          enableAllHook != nil,
		"auth_required":         m.sessionIP == "",
		"router":                rec.Router,
		"gateway":               rec.Gateway,
		"dhcp":                  rec.Pool,
		"dns":                   rec.DNS,
		"ipv4_status":           "待核验",
		"ipv6_status":           ipv6Rep.Code,
		"ipv6_status_label":     ipv6Rep.Label,
		"ipv6_policy":           ipv6Rep.Label,
		"ipv6_status_report":    ipv6Rep,
		"router_verified":       snap.RouterVerified,
		"router_verified_at":    snap.RouterVerifiedAt,
		"blocker_code":          snap.BlockerCode,
		"blocker_reason":        snap.BlockerReason,
		"next_step":             snap.NextStep,
		"pool_shrunk":           snap.PoolShrunk,
		"reserved_ips":          snap.ReservedIPs,
		"pending_lease_clients": snap.LegacyClients,
		"drain_attempts":        snap.DrainAttempts,
		"drain_next_check_at":   snap.DrainNextCheckAt,
		"auto_drain_active":     m.drainWorkerRunning.Load(),
		"recovery_attempts":     m.recoveryAttempts,
		"recovery_exhausted":    m.recoveryExhausted,
		"reconciliation":        snap.Reconciliation,
		"stats":                 map[string]int{},
	}
	if snap.RouterVerifiedAt.IsZero() {
		delete(out, "router_verified_at")
	}
	if snap.UpdatedAt.IsZero() {
		delete(out, "updated_at")
	}
	if snap.DrainNextCheckAt.IsZero() {
		delete(out, "drain_next_check_at")
	}
	if !snap.DrainStarted.IsZero() {
		out["drain_started_at"] = snap.DrainStarted
	}
	if sysRecFound {
		out["system_record_phase"] = sysRec.Phase
		out["system_record_at"] = sysRec.At
		out["system_record_legacy"] = true
	}

	reply := func(code int, msg string) {
		if code == 200 && q.Action == "cancel_drain" {
			s.nudgePolicyCoordinator()
		}
		if out["phase"] == "restored" {
			out["deployed_at"] = ""
		}
		if exists {
			if first := firstNonEmpty(snap.FirstDeployedAt, snap.At); first != "" {
				out["first_deployed_at"] = first
			}
			if last := firstNonEmpty(snap.LastDeployedAt, snap.At); last != "" {
				out["last_deployed_at"] = last
				if out["phase"] != "restored" {
					out["deployed_at"] = last
				}
			}
			if !snap.UpdatedAt.IsZero() {
				out["updated_at"] = snap.UpdatedAt
			}
			if !snap.RouterVerifiedAt.IsZero() {
				out["router_verified_at"] = snap.RouterVerifiedAt
			}
		}
		if msg != "" {
			out["message"] = msg
		}
		routerIP, _ := out["router"].(string)
		auth := m.authStatus(firstNonEmpty(routerIP, liveGW.RouterIP))
		out["auth_required"] = !auth.Authenticated
		out["router_ip"], out["router_model"], out["router_auth_mode"], out["keychain_saved"], out["default_policy"] = auth.RouterIP, firstNonEmpty(auth.RouterModel, snap.Router.Model), auth.Mode, auth.KeychainSaved, PolicySourceDefaultSmartSplit
		if code >= 400 {
			out["error"] = map[string]string{"code": "deployment_conflict", "message": msg}
		}
		if code == 200 && (q.Action != "" || exists && snap.Phase == "deployed" || restored) {
			step(len(progress.Steps) - 1)
		}
		out["progress"], out["steps"], out["current_step"] = progress.Progress, progress.Steps, progress.Current
		out["can_restore"] = out["canRestore"]
		out["can_deploy"] = out["canDeploy"]
		out["can_cancel_drain"] = out["canCancelDrain"]
		out["can_reconcile"] = out["canReconcile"]
		out["can_confirm_restore"] = out["canConfirmRestore"]
		out["can_migrate"] = out["migration_available"] == true
		if q.Action != "" && idemKey != "" && code < 500 && out["blocker_code"] != "router_auth_required" {
			if len(m.idempotency) > 64 {
				for k, v := range m.idempotency {
					if m.now().Sub(v.At) > 10*time.Minute {
						delete(m.idempotency, k)
					}
				}
			}
			copied := make(map[string]any, len(out))
			for k, v := range out {
				copied[k] = v
			}
			m.idempotency[idemKey] = cachedDeployResponse{Status: code, Body: copied, At: m.now()}
		}
		writeJSON(w, code, out)
	}
	fail := func(msg string) { reply(409, msg) }

	if err != nil && !errors.Is(err, os.ErrNotExist) || normRecErr != nil {
		out["phase"] = DeployStateRecoveryRequired
		out["blocker_code"] = "corrupted_record"
		out["blocker_reason"] = "部署记录损坏或不可读，请人工核验"
		fail("记录损坏或不可读，请人工核验")
		return
	}
	if exists {
		if snap.Router.Router == "" || snap.Router.Router != snap.Mac.Router || snap.Gateway == "" || snap.Mac.Mode == "" {
			out["phase"] = DeployStateRecoveryRequired
			out["blocker_code"] = "invalid_snapshot"
			fail("快照不完整，禁止写入")
			return
		}
		out["state"], out["phase"], out["canRestore"], out["message"] = machineLabel, snap.Phase, true, "已有恢复快照"
		out["router"], out["gateway"] = snap.Router.Router, snap.Gateway
		out["first_deployed_at"] = firstNonEmpty(snap.FirstDeployedAt, snap.At)
		out["last_deployed_at"] = firstNonEmpty(snap.LastDeployedAt, snap.At)
		out["deployed_at"] = firstNonEmpty(snap.LastDeployedAt, snap.At)
		if !snap.UpdatedAt.IsZero() {
			out["updated_at"] = snap.UpdatedAt
		}
		out["dhcp"] = firstNonEmpty(snap.RouterLastPool, formatPool(snap.Router.DHCP))
		out["dns"] = snap.Router.DHCP.DNS
		if snap.Phase == "draining" {
			out["canCancelDrain"] = true
			if q.Action == "" {
				progress.Steps = restoreSteps
				step(4)
				out["state"] = "解除中"
				out["message"] = firstNonEmpty(snap.BlockerReason, "路由器已恢复，后台正在等待客户端续租并核验旧租约")
				if snap.RouterVerifiedAt.IsZero() {
					out["ipv4_status"] = "待重新核验路由器"
				} else {
					out["ipv4_status"] = "已回读路由器（待租约释放）"
				}
				if !m.drainWorkerRunning.Load() && m.sessionIP == "" {
					out["blocker_code"] = firstNonEmpty(snap.BlockerCode, "router_auth_required")
					out["next_step"] = firstNonEmpty(snap.NextStep, "输入路由器密码并点击“重新核验”以核实实际网络状态")
				}
			}
		}
		if snap.Phase == "deployed" {
			out["state"] = "已部署"
			out["message"] = "已部署，客户端续租后生效"
			out["ipv4_status"] = "DHCP 已回读"
			if snap.RouterVerifiedAt.IsZero() {
				out["ipv4_status"] = "待重新核验"
			}
		}
		if snap.Phase == "pending_verification" {
			out["state"] = "待核验"
			out["message"] = firstNonEmpty(snap.BlockerReason, "现网状态与记录待核验，请先重新核验路由器")
			if snap.Reconciliation != nil && snap.Reconciliation.CanConfirmRestore {
				out["canConfirmRestore"] = true
			}
			if snap.Reconciliation != nil && snap.Reconciliation.CanCancelDrain {
				out["canCancelDrain"] = true
			}
		}
		if snap.Phase == "recovery_required" {
			out["state"] = "异常待恢复"
			out["message"] = firstNonEmpty(snap.BlockerReason, "部署处于异常待恢复状态，请先核验并选择安全恢复动作")
		}
	} else if !restored && recExists {
		out["state"], out["phase"] = "待核验", "migration_required"
		out["deployment_state"], out["machine_state"] = DeployStatePendingVerification, DeployStatePendingVerification
		out["needs_migration"], out["migration_available"] = true, r5Record(rec)
		if q.Action == "deploy" || q.Action == "restore" || q.Action == "cancel_drain" || q.Action == "confirm_restored" {
			fail("缺少原始快照，禁止推测旧版配置")
			return
		}
		out["message"] = "请授权路由器以核验原始配置"
	}
	if q.Action == "" {
		reply(200, "")
		return
	}
	if q.Action == "confirm_restored" {
		if !exists || snap.Reconciliation == nil || !snap.Reconciliation.CanConfirmRestore {
			fail("当前核验结果不满足安全收尾条件，禁止清理快照")
			return
		}
		if snap.Reconciliation.SnapshotOperationID != snap.OperationID || snap.Reconciliation.SnapshotGeneration != snap.Generation || m.now().Sub(snap.Reconciliation.CheckedAt) > 3*time.Minute {
			snap.Reconciliation = nil
			snap.BlockerCode = "reconciliation_expired"
			snap.BlockerReason = "核验报告已过期或快照代际已变更，请重新核验后再确认恢复"
			_ = saveDeployment(path, snap)
			fail(snap.BlockerReason)
			return
		}
		listNow, discErr := m.network.Discover(ctx)
		macNow, pErr := m.network.Primary(ctx, listNow, snap.Mac.Interface)
		if discErr != nil || pErr != nil || macNow.Router != snap.Mac.Router || macNow.NetworkService != snap.Mac.NetworkService {
			fail("无法重新核验本机网络配置，禁止确认恢复完成")
			return
		}
		routerNow, rErr := m.read(ctx, macNow.Router, q.Password)
		if rErr != nil {
			out["auth_required"] = true
			out["blocker_code"] = "router_auth_required"
			fail("确认恢复前需要重新核验路由器，请提供有效授权")
			return
		}
		h := s.v2Runner()
		if h == nil {
			fail("Gateway 服务不可用，禁止确认恢复完成")
			return
		}
		stNow, stErr := h.V2Status(ctx, s.configPath)
		if stErr != nil || stNow.GatewayState != "stopped" {
			fail("网关未处于停止状态，禁止确认恢复完成")
			return
		}
		legacyNow := collectLegacyClients(stNow, routerNow, snap)
		interfacesNow := snap.MacInterfaces
		if len(interfacesNow) == 0 {
			interfacesNow = []macosnetwork.MacNetworkSnapshot{snap.Mac}
		}
		allRestoredNow := true
		for _, want := range interfacesNow {
			if !macInterfaceRestored(want, listNow) {
				allRestoredNow = false
				break
			}
		}
		reservedConflictNow := false
		for _, rip := range snap.ReservedIPs {
			for _, c := range routerNow.Clients {
				if c.IP == rip && !c.IsMeshNode {
					reservedConflictNow = true
				}
			}
		}
		if routerNow.DHCP != snap.Router.DHCP || !allRestoredNow || reservedConflictNow || len(legacyNow) > 0 {
			snap.Reconciliation.CanConfirmRestore = false
			snap.Reconciliation.LegacyClients = legacyNow
			snap.Reconciliation.ReservedConflict = reservedConflictNow
			snap.Reconciliation.RouterDHCPMatches = routerNow.DHCP == snap.Router.DHCP
			snap.Reconciliation.MacRestored = allRestoredNow
			snap.BlockerCode = "confirm_evidence_invalidated"
			snap.BlockerReason = "现网状态已变化或仍有未释放的旧 DHCP 租约，拒绝收尾并保留快照"
			_ = saveDeployment(path, snap)
			fail(snap.BlockerReason)
			return
		}
		m.stopBackgroundWorkersLocked()
		auditID := "reconcile-" + newDeployOpID("close")
		audit := map[string]any{
			"archived_at":    m.now(),
			"operation_id":   auditID,
			"snapshot_op_id": snap.OperationID,
			"reason":         "verified_reconciliation_confirm_restored",
			"snapshot":       snap,
			"reconciliation": snap.Reconciliation,
		}
		if _, aErr := s.store.ArchiveSnapshot(auditID, audit); aErr != nil {
			fail("无法归档并校验审计记录，保留原快照")
			return
		}
		if saveDeployment(s.recordPath(), recordFromSnapshot(snap, "restored")) != nil || os.Remove(path) != nil {
			fail("写入恢复完成记录失败，请检查存储权限")
			return
		}
		_ = s.store.SaveOperation(Operation{
			SchemaVersion: SchemaVersion,
			ID:            newDeployOpID("op-close"),
			Kind:          "核验并确认解除完成",
			State:         "succeeded",
			CreatedAt:     m.now(),
			UpdatedAt:     m.now(),
		})
		_, _ = s.store.PruneOperations(100, 30*24*time.Hour, nil)
		out["state"], out["deployment_state"], out["machine_state"], out["phase"] = "未部署", DeployStateUndeployed, DeployStateUndeployed, "restored"
		out["canRestore"], out["canConfirmRestore"], out["canCancelDrain"], out["gateway"], out["deployed_at"], out["ipv4_status"] = false, false, false, snap.Router.DHCP.Gateway, "", "已核验恢复"
		out["blocker_code"], out["blocker_reason"], out["next_step"] = "", "", ""
		reply(200, "已归档旧快照并确认恢复完成")
		return
	}
	if q.Action == "migrate" {
		if exists {
			reply(200, "已有恢复快照")
			return
		}
		if !r5Record(rec) || q.Password == "" {
			fail("需要匹配的部署记录和路由器授权")
			return
		}
	}
	if q.Action == "restore" && restored && !exists {
		out["phase"] = "restored"
		out["deployment_state"], out["machine_state"] = DeployStateUndeployed, DeployStateUndeployed
		reply(200, "已解除部署")
		return
	}
	if q.Action == "restore" && !exists {
		fail("无恢复快照")
		return
	}
	if q.Action == "cancel_drain" && (!exists || (snap.Phase != "draining" && snap.Phase != "pending_verification")) {
		fail("当前状态不支持取消解除并恢复部署")
		return
	}
	autoPreview := q.Action == "deploy" && q.Token == ""
	if autoPreview {
		q.All = true
	}
	if q.Action == "deploy" {
		valid := !exists && (autoPreview || m.token != "" && m.token == q.Token && m.now().Before(m.expiry))
		m.token = ""
		if !valid || q.All && enableAllHook == nil {
			fail("预览失效或批量分流不可用")
			return
		}
	} else if q.Action == "preview" {
		m.token = ""
	}
	// One-click deploy builds a preview, then repeats all LAN, DHCP and
	// address checks under the same lock before any network mutation.
validateNetwork:
	list, e := m.network.Discover(ctx)
	iface := q.Interface
	if exists {
		iface = snap.Mac.Interface
	} else if q.Action == "deploy" && !autoPreview && iface == "" {
		iface = m.plan.Mac.Interface
	} else if q.Action == "migrate" {
		iface = "en0"
	}
	mac, primaryErr := m.network.Primary(ctx, list, iface)
	if e != nil || primaryErr != nil {
		fail("无法核验主 LAN 服务，请指定活动网卡")
		return
	}
	out["interface"] = mac.Interface
	step(1)
	if q.Action == "deploy" && !autoPreview && (mac.Interface != m.plan.Mac.Interface || mac.Router != m.plan.Mac.Router) {
		fail("预览后主网卡或路由器已变化")
		return
	}
	if q.Action == "migrate" && mac.Router != rec.Router {
		fail("路由器地址不匹配")
		return
	}
	out["router"] = mac.Router
	if exists && (mac.Router != snap.Mac.Router || mac.Interface != snap.Mac.Interface || mac.NetworkService != snap.Mac.NetworkService) {
		fail("当前 LAN 与快照不符")
		return
	}
	if m.sessionIP != "" && m.sessionIP != mac.Router {
		m.clearSession()
	}
	fromKeychain := false
	if q.Password == "" && m.sessionIP == "" && m.keychain != nil {
		if pw, getErr := m.keychain.Get(ctx, mac.Router); getErr == nil && pw != "" {
			q.Password = pw
			fromKeychain = true
			m.savedIP = mac.Router
		}
	}
	if q.Action == "preview" && q.Password == "" && m.sessionIP == "" {
		reply(200, "请授权路由器以读取 DHCP")
		return
	}
	router, e := m.read(ctx, mac.Router, q.Password)
	if e != nil {
		m.clearSession()
		out["blocker_code"] = "router_auth_required"
		out["auth_required"] = true
		fail("路由器授权失败或型号、固件、地址不匹配")
		return
	}
	if fromKeychain {
		m.authMode = "keychain"
	}
	if q.Action != "migrate" {
		_ = s.syncConfirmedInfrastructure(router.Clients, router)
	}
	d := router.DHCP
	out["dhcp"], out["dns"], out["router_ipv6_status"] = formatPool(d), d.DNS, router.IPv6.Status
	ipv6WithRouter := buildIPv6StatusReport(liveGW, router.IPv6.Status, "")
	out["ipv6_status"], out["ipv6_status_label"], out["ipv6_policy"], out["ipv6_status_report"] = ipv6WithRouter.Code, ipv6WithRouter.Label, ipv6WithRouter.Label, ipv6WithRouter
	var used []string
	for _, c := range router.Clients {
		used = append(used, c.IP)
	}
	out["stats"] = map[string]int{"client_entries": len(used)}
	if q.Action == "preview" && (exists || (!restored && recExists)) {
		reply(200, "已读取路由器，保留原始记录")
		return
	}
	h := s.v2Runner()
	if h == nil {
		fail("Gateway 服务不可用")
		return
	}
	st, e := h.V2Status(ctx, s.configPath)
	if e != nil {
		fail("无法读取 Gateway 状态")
		return
	}
	if q.Action == "reconcile" {
		step(2)
		if !exists {
			reply(200, "已读取路由器与本机状态，当前无恢复快照")
			return
		}
		legacy := collectLegacyClients(st, router, snap)
		routerMatches := router.DHCP == snap.Router.DHCP
		interfaces := snap.MacInterfaces
		if len(interfaces) == 0 {
			interfaces = []macosnetwork.MacNetworkSnapshot{snap.Mac}
		}
		allRestored := true
		var diffs []string
		if !routerMatches {
			diffs = append(diffs, fmt.Sprintf("路由器 DHCP 当前为 %s / 网关 %s，原快照为 %s / 网关 %s", formatPool(router.DHCP), router.DHCP.Gateway, formatPool(snap.Router.DHCP), snap.Router.DHCP.Gateway))
		}
		for _, want := range interfaces {
			if !macInterfaceRestored(want, list) {
				allRestored = false
				diffs = append(diffs, fmt.Sprintf("本机接口 %s (%s) 尚未恢复为原始模式 %s", want.Interface, want.NetworkService, want.Mode))
			}
		}
		if st.GatewayState != "stopped" {
			diffs = append(diffs, fmt.Sprintf("网关当前仍为 %s", gatewayStateLabel(st.GatewayState)))
		}
		reservedConflict := false
		for _, rip := range snap.ReservedIPs {
			for _, c := range router.Clients {
				if c.IP == rip && !c.IsMeshNode {
					reservedConflict = true
					diffs = append(diffs, fmt.Sprintf("保留地址 %s 在路由器列表中存在占用记录", rip))
				}
			}
		}
		if len(legacy) > 0 {
			diffs = append(diffs, fmt.Sprintf("仍有 %d 台设备在 DHCP 列表中待确认释放旧租约", len(legacy)))
		}
		canConfirm := routerMatches && allRestored && st.GatewayState == "stopped" && !reservedConflict && len(legacy) == 0
		canCancelDrain := router.DHCP.Gateway == snap.Router.DHCP.Gateway || router.DHCP.Gateway == snap.Gateway
		rep := &ReconciliationReport{
			OperationID:         newDeployOpID("reconcile"),
			SnapshotOperationID: snap.OperationID,
			SnapshotGeneration:  snap.Generation,
			CheckedAt:           m.now(),
			RouterReadOK:        true,
			RouterDHCPMatches:   routerMatches,
			RouterGateway:       router.DHCP.Gateway,
			RouterPool:          formatPool(router.DHCP),
			ExpectedGateway:     snap.Router.DHCP.Gateway,
			ExpectedPool:        formatPool(snap.Router.DHCP),
			MacRestored:         allRestored,
			GatewayState:        st.GatewayState,
			LegacyClients:       legacy,
			ReservedConflict:    reservedConflict,
			CanConfirmRestore:   canConfirm,
			CanCancelDrain:      canCancelDrain && !reservedConflict,
			CanResumeDrain:      !canConfirm && (router.DHCP.Gateway == snap.Gateway || router.DHCP.Gateway == snap.Router.DHCP.Gateway),
			Diffs:               diffs,
			SystemRecordFound:   sysRecFound,
			SystemRecordPhase:   sysRec.Phase,
		}
		snap.Reconciliation = rep
		snap.RouterVerified = true
		snap.RouterVerifiedAt = rep.CheckedAt
		snap.RouterLastPool = rep.RouterPool
		snap.RouterLastGateway = rep.RouterGateway
		snap.LegacyClients = legacy
		snap.MacReleased = allRestored
		snap.RouterPoolRestored = routerMatches
		snap.UpdatedAt = rep.CheckedAt
		if snap.Phase == "draining" || snap.Phase == "recovery_required" || snap.Phase == "pending_verification" {
			snap.Phase = "pending_verification"
		}
		if canConfirm {
			snap.BlockerCode = ""
			snap.BlockerReason = ""
			snap.NextStep = "现网已与原始配置一致，可点击“确认并归档恢复”"
		} else {
			snap.BlockerCode = "reconciliation_diff"
			snap.BlockerReason = strings.Join(diffs, "；")
			snap.NextStep = "请根据差异执行“继续解除”或“取消解除并恢复部署”"
		}
		if saveDeployment(path, snap) != nil {
			fail("无法保存核验报告")
			return
		}
		newState, newLabel := classifyMachineState(true, snap, rec, recExists, restored, nil, nil)
		out["reconciliation"] = rep
		out["canConfirmRestore"] = canConfirm
		out["canCancelDrain"] = rep.CanCancelDrain
		out["state"], out["deployment_state"], out["machine_state"], out["phase"] = newLabel, newState, newState, snap.Phase
		out["router_verified"], out["router_verified_at"] = true, rep.CheckedAt
		out["blocker_code"], out["blocker_reason"], out["next_step"] = snap.BlockerCode, snap.BlockerReason, snap.NextStep
		reply(200, firstNonEmpty(snap.NextStep, "已完成现网核验"))
		return
	}
	if q.Action == "cancel_drain" {
		if d.Gateway != snap.Gateway && d.Gateway != snap.Router.DHCP.Gateway {
			fail("路由器网关已被外部修改，禁止取消解除")
			return
		}
		for _, c := range router.Clients {
			if c.IP == snap.Gateway && !c.IsMeshNode && mac.IPv4 != snap.Gateway {
				fail("原网关地址可能已被其他设备占用，请重新核验")
				return
			}
		}
		origMac := mac
		prevRouter := router
		macAttempted, startAttempted, routerAttempted := false, false, false
		compensate := func(reason string) {
			undo, done := context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			var rbErrs []string
			// Router rollback MUST succeed and verify (or live router DHCP must be
			// proven not to point at snap.Gateway) before stopping forwarding or
			// removing the gateway IP; otherwise clients could be blackholed.
			if routerAttempted {
				if m.pw != "" {
					_, _ = m.read(undo, mac.Router, m.pw)
				}
				rbErr := m.adapter.RestoreSnapshot(undo, prevRouter)
				rbRouter, rbReadErr := m.read(undo, mac.Router, "")
				if rbErr != nil || rbReadErr != nil || rbRouter.DHCP != prevRouter.DHCP {
					snap.Phase = "recovery_required"
					snap.BlockerCode = "cancel_drain_router_rollback_failed"
					snap.BlockerReason = reason + "；路由器回滚未核验，已保留网关转发与本机地址"
					snap.NextStep = "请核验主路由 DHCP 配置并确认旧租约状态后再继续处理"
					snap.UpdatedAt = m.now()
					if sErr := saveDeployment(path, snap); sErr != nil {
						snap.BlockerReason += "；恢复状态落盘失败：" + sErr.Error()
					}
					fail(snap.BlockerReason)
					return
				}
			} else {
				curRouter, curReadErr := m.read(undo, mac.Router, "")
				if curReadErr != nil || curRouter.DHCP.Gateway == snap.Gateway {
					snap.Phase = "recovery_required"
					snap.BlockerCode = "cancel_drain_router_points_to_gateway"
					snap.BlockerReason = reason + "；当前路由器仍指向本机网关或无法核验，已保留网关转发与本机地址"
					snap.NextStep = "请核验主路由 DHCP 配置并确认旧租约状态后再继续处理"
					snap.UpdatedAt = m.now()
					if sErr := saveDeployment(path, snap); sErr != nil {
						snap.BlockerReason += "；恢复状态落盘失败：" + sErr.Error()
					}
					fail(snap.BlockerReason)
					return
				}
			}
			if startAttempted {
				curSt, stCheckErr := h.V2Status(undo, s.configPath)
				if (stCheckErr != nil || curSt.GatewayState != "stopped") && !s.stopDeployment(undo) {
					rbErrs = append(rbErrs, "网关停止回滚失败")
				}
			}
			if macAttempted {
				curList, dErr := m.network.Discover(undo)
				curMac, pErr := m.network.Primary(undo, curList, origMac.Interface)
				if dErr != nil || pErr != nil || curMac.IPv4 != origMac.IPv4 || curMac.Mode != origMac.Mode {
					if err := m.network.Restore(undo, origMac); err != nil {
						rbErrs = append(rbErrs, "本机网卡回滚失败")
					}
				}
			}
			if len(rbErrs) > 0 {
				snap.Phase = "recovery_required"
				snap.BlockerCode = "cancel_drain_rollback_failed"
				snap.BlockerReason = reason + "；" + strings.Join(rbErrs, "、")
			} else {
				snap.BlockerCode = "cancel_drain_failed"
				snap.BlockerReason = reason + "（已回滚变更并保留原快照）"
			}
			snap.UpdatedAt = m.now()
			if sErr := saveDeployment(path, snap); sErr != nil {
				snap.BlockerReason += "；恢复状态落盘失败：" + sErr.Error()
			}
			fail(snap.BlockerReason)
		}
		step(1)
		if mac.IPv4 != snap.Gateway {
			macAttempted = true
			if m.network.Apply(ctx, mac, snap.Gateway) != nil {
				compensate("无法重新配置本机网关地址")
				return
			}
		}
		step(2)
		if st.GatewayState != "running" {
			startAttempted = true
			if s.runV2GatewayAction(ctx, "start") != nil {
				compensate("网关启动失败")
				return
			}
			st, e = h.V2Status(ctx, s.configPath)
			if e != nil || st.GatewayState != "running" || st.LANIP != snap.Gateway || st.RouterIP != mac.Router {
				compensate("网关状态核验失败")
				return
			}
		}
		step(3)
		if d.Gateway != snap.Gateway {
			if m.pw != "" {
				_, _ = m.read(ctx, mac.Router, m.pw)
			}
			applyBefore := snap.Router
			if d.Start != "" && d.End != "" {
				applyBefore.DHCP = d
			}
			routerAttempted = true
			if m.adapter.ApplyGateway(ctx, routeradapter.ApplyPlan{Before: applyBefore, Gateway: snap.Gateway}) != nil {
				compensate("取消解除时写入路由器失败")
				return
			}
		}
		prevSnap := snap
		redeployNow := m.now()
		redeployRFC := redeployNow.UTC().Format(time.RFC3339)
		if snap.FirstDeployedAt == "" {
			snap.FirstDeployedAt = snap.At
		}
		snap.LastDeployedAt = redeployRFC
		snap.Generation++
		snap.OperationID = newDeployOpID("redeploy")
		snap.Phase = "deployed"
		snap.DesiredState = DesiredDeployed
		snap.DrainStarted = time.Time{}
		snap.DrainAttempts = 0
		snap.DrainNextCheckAt = time.Time{}
		snap.DrainLeaseVerified = false
		snap.DrainLeaseVerifiedOpID = ""
		snap.DrainLeaseVerifiedGen = 0
		snap.BlockerCode = ""
		snap.BlockerReason = ""
		snap.NextStep = ""
		snap.RouterVerified = true
		snap.RouterVerifiedAt = redeployNow
		snap.RouterLastGateway = snap.Gateway
		snap.UpdatedAt = redeployNow
		rec = deploymentRecord{At: redeployRFC, FirstDeployedAt: snap.FirstDeployedAt, LastDeployedAt: redeployRFC, Router: mac.Router, Gateway: snap.Gateway, Pool: firstNonEmpty(snap.RouterLastPool, formatPool(d)), DNS: d.DNS, Phase: "deployed", OperationID: snap.OperationID, Generation: snap.Generation}
		if saveDeployment(path, snap) != nil || saveDeployment(s.recordPath(), rec) != nil {
			snap = prevSnap
			compensate("取消解除后保存状态失败")
			return
		}
		m.stopBackgroundWorkersLocked()
		_ = s.store.SaveOperation(Operation{SchemaVersion: SchemaVersion, ID: snap.OperationID, Kind: "取消解除并恢复部署", State: "succeeded", CreatedAt: redeployNow, UpdatedAt: redeployNow})
		out["state"], out["deployment_state"], out["machine_state"], out["phase"] = "已部署", DeployStateDeployed, DeployStateDeployed, "deployed"
		out["canCancelDrain"], out["canRestore"], out["generation"], out["operation_id"] = false, true, snap.Generation, snap.OperationID
		out["first_deployed_at"], out["last_deployed_at"], out["deployed_at"], out["router_verified_at"], out["updated_at"] = snap.FirstDeployedAt, snap.LastDeployedAt, snap.LastDeployedAt, snap.RouterVerifiedAt, snap.UpdatedAt
		out["blocker_code"], out["blocker_reason"], out["next_step"] = "", "", ""
		reply(200, "已取消解除并恢复部署")
		return
	}
	if q.Action == "migrate" {
		original, err := r5Snapshot(rec, router, list)
		if err != nil || st.GatewayState != "running" || st.RouterIP != rec.Router || st.LANIP != rec.Gateway || st.LANInterface != "en0" {
			fail("双网卡、路由器或网关状态与部署记录不符")
			return
		}
		step(2)
		if saveDeployment(path, original) != nil {
			fail("无法保存恢复快照")
			return
		}
		out["state"], out["deployment_state"], out["machine_state"], out["phase"], out["canRestore"] = "已部署", DeployStateDeployed, DeployStateDeployed, "deployed", true
		out["needs_migration"], out["migration_available"] = false, false
		reply(200, "已核验并保存原始配置")
		return
	}
	cleanup := func() error {
		if restored {
			if err := saveDeployment(s.recordPath(), previous); err != nil {
				return err
			}
			return os.Remove(path)
		}
		for _, p := range []string{s.recordPath(), path} {
			if e := os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
		return nil
	}
	if q.Action == "restore" {
		if st.GatewayState == "running" && (st.LANInterface != mac.Interface || st.RouterIP != mac.Router || st.LANIP != snap.Gateway) {
			fail("当前网关与恢复快照不匹配")
			return
		}
		if d.Gateway != snap.Gateway && d.Gateway != snap.Router.DHCP.Gateway {
			fail("路由器网关已被其他操作修改")
			return
		}
		step(2)
		drainRouter := snap.Router
		if router.DHCP.Start != "" && router.DHCP.End != "" {
			drainRouter.DHCP.Start = router.DHCP.Start
			drainRouter.DHCP.End = router.DHCP.End
		}
		if m.adapter.RestoreSnapshot(ctx, drainRouter) != nil {
			fail("路由器恢复未核验，保留网关")
			return
		}
		step(3)
		router, e = m.read(ctx, mac.Router, "")
		if e != nil || router.DHCP != drainRouter.DHCP {
			fail("路由器回读不一致，保留网关")
			return
		}
		wasPrepared := snap.Phase == "prepared" && d.Gateway != snap.Gateway
		if snap.DrainStarted.IsZero() || d.Gateway == snap.Gateway {
			snap.DrainStarted = m.now()
		}
		if snap.OperationID == "" || snap.Phase != "draining" {
			snap.OperationID = newDeployOpID("restore")
		}
		progress.OperationID = snap.OperationID
		snap.Phase = "draining"
		snap.DesiredState = DesiredDraining
		snap.RouterVerified = true
		snap.RouterVerifiedAt = m.now()
		snap.RouterLastPool = formatPool(drainRouter.DHCP)
		snap.RouterLastGateway = drainRouter.DHCP.Gateway
		snap.DrainDeadlineAt = snap.DrainStarted.Add(defaultDrainMaxWindow)
		snap.DrainNextCheckAt = m.now().Add(m.drainInterval)
		snap.UpdatedAt = m.now()
		if wasPrepared {
			snap.DrainLeaseVerified = true
			snap.DrainLeaseVerifiedOpID = snap.OperationID
			snap.DrainLeaseVerifiedGen = snap.Generation
		} else {
			snap.DrainLeaseVerified = false
			snap.DrainLeaseVerifiedOpID = ""
			snap.DrainLeaseVerifiedGen = 0
		}
		out["state"], out["deployment_state"], out["machine_state"], out["ipv4_status"] = "解除中", DeployStateDraining, DeployStateDraining, "路由器已恢复"
		out["dhcp"], out["dns"] = formatPool(drainRouter.DHCP), drainRouter.DHCP.DNS
		out["phase"], out["operation_id"], out["canCancelDrain"] = "draining", snap.OperationID, true
		if saveDeployment(path, snap) != nil || saveDeployment(s.recordPath(), recordFromSnapshot(snap, "draining")) != nil {
			fail("无法保存恢复进度")
			return
		}
		step(4)
		if st.GatewayState == "running" {
			s.v2DevicesMu.Lock()
			_, syncErr := h.V2SyncDevices(ctx, s.configPath, V2SyncDevicesRequest{Devices: []V2EnrolledDevice{}})
			s.v2DevicesMu.Unlock()
			if syncErr != nil {
				fail("无法确认直连转发，保留网关")
				return
			}
		}
		finished, code, msg := s.tryFinalizeDrainLocked(ctx, m, &snap, mac, router)
		if !finished {
			_ = saveDeployment(path, snap)
			out["blocker_code"], out["blocker_reason"], out["next_step"] = snap.BlockerCode, snap.BlockerReason, snap.NextStep
			out["pending_lease_clients"] = snap.LegacyClients
			if code == 202 {
				m.startDrainWorkerLocked(s, snap.OperationID)
				out["auto_drain_active"] = m.drainWorkerRunning.Load()
			}
			reply(code, msg)
			return
		}
		m.stopBackgroundWorkersLocked()
		out["state"], out["deployment_state"], out["machine_state"], out["phase"] = "未部署", DeployStateUndeployed, DeployStateUndeployed, "restored"
		out["canRestore"], out["canCancelDrain"], out["gateway"], out["deployed_at"], out["ipv4_status"] = false, false, snap.Router.DHCP.Gateway, "", "已恢复"
		out["blocker_code"], out["blocker_reason"], out["next_step"] = "", "", ""
		reply(200, msg)
		return
	}
	if st.GatewayState != "stopped" || d.Gateway != "" && d.Gateway != "0.0.0.0" && d.Gateway != mac.Router {
		fail("已有活动网关或自定义 DHCP 网关，禁止覆盖")
		return
	}
	for _, v := range list {
		used = append(used, v.IPv4)
	}
	shrunkEnd := ""
	ip, e := m.network.Candidate(ctx, mac, d.Start, d.End, used)
	if e != nil {
		// Factory-default router pools (e.g. .2-.254) can span the entire subnet;
		// try shrinking the pool top by up to 4 addresses when those top IPs are unused.
		if endAddr, ee := netip.ParseAddr(d.End); ee == nil && endAddr.Is4() {
			if startAddr, se := netip.ParseAddr(d.Start); se == nil && startAddr.Is4() {
				candEnd := endAddr
				for sIdx := 0; sIdx < 4 && candEnd.Compare(startAddr) > 0; sIdx++ {
					candEnd = candEnd.Prev()
					if candIP, ce := m.network.Candidate(ctx, mac, d.Start, candEnd.String(), used); ce == nil {
						ip, e = candIP, nil
						shrunkEnd = candEnd.String()
						out["dhcp"] = d.Start + " - " + shrunkEnd
						break
					}
				}
			}
		}
	}
	if e != nil {
		fail("未找到可核验的池外地址")
		return
	}
	beforeClients := router.Clients
	router.Clients = nil
	snap = deploymentSnapshot{
		Mac:           mac,
		MacInterfaces: list,
		Router:        router,
		Gateway:       ip,
		RestoredR5At:  previous.RestoredR5At,
		PoolShrunk:    shrunkEnd != "",
		ReservedIPs:   []string{ip},
	}
	out["gateway"] = ip
	if autoPreview {
		m.plan = snap
		autoPreview = false
		q.Password = ""
		goto validateNetwork
	}
	if q.Action == "preview" {
		m.plan = snap
		m.token = rand.Text()
		m.expiry = m.now().Add(3 * time.Minute)
		out["token"], out["canDeploy"], out["phase"] = m.token, true, "preview"
		out["pool_shrunk"], out["reserved_ips"] = snap.PoolShrunk, snap.ReservedIPs
		reply(200, "已核验候选地址，部署前将重新检查")
		return
	}
	if !reflect.DeepEqual(m.plan.Mac, snap.Mac) || m.plan.Gateway != snap.Gateway || m.plan.Router.DHCP != snap.Router.DHCP || m.plan.Router.Router != snap.Router.Router {
		fail("网络配置已变化，请重新预览")
		return
	}
	opID := newDeployOpID("deploy")
	progress.OperationID = opID
	snap.OperationID = opID
	snap.Generation = previous.Generation + 1
	deployNow := m.now()
	deployRFC := deployNow.UTC().Format(time.RFC3339)
	snap.At = deployRFC
	snap.FirstDeployedAt = deployRFC
	snap.LastDeployedAt = deployRFC
	snap.UpdatedAt = deployNow
	snap.DesiredState = DesiredDeployed
	step(2)
	snap.Phase = "prepared"
	if saveDeployment(path, snap) != nil {
		fail("无法写入恢复快照")
		return
	}
	out["canRestore"], out["phase"], out["operation_id"], out["generation"] = true, snap.Phase, snap.OperationID, snap.Generation
	rollback := func(started, wrote bool) {
		undo, done := context.WithTimeout(context.Background(), 60*time.Second)
		defer done()
		if wrote {
			if m.pw != "" {
				_, _ = m.read(undo, mac.Router, m.pw)
			}
			if m.adapter.RestoreSnapshot(undo, router) != nil {
				snap.Phase = "recovery_required"
				snap.BlockerCode = "rollback_router_failed"
				snap.BlockerReason = "路由器回滚未核验，保留转发及快照"
				_ = saveDeployment(path, snap)
				fail(snap.BlockerReason)
				return
			}
		}
		if wrote {
			status, err := h.V2Status(undo, s.configPath)
			if err != nil || deploymentBusy(status) || pendingLeases(status, routeradapter.Snapshot{Router: router.Router, Clients: beforeClients}, deploymentSnapshot{Gateway: ip, DrainStarted: m.now()}) {
				snap.Phase = "draining"
				snap.DesiredState = DesiredDraining
				snap.DrainStarted = m.now()
				snap.BlockerCode = "rollback_clients_pending"
				snap.BlockerReason = "路由器已回滚，仍有连接或租约未确认，保留转发及快照"
				_ = saveDeployment(path, snap)
				fail(snap.BlockerReason)
				return
			}
		}
		if started && !s.stopDeployment(undo) {
			snap.Phase = "recovery_required"
			snap.BlockerCode = "rollback_stop_failed"
			snap.BlockerReason = "Gateway 回滚失败，保留快照"
			_ = saveDeployment(path, snap)
			fail(snap.BlockerReason)
			return
		}
		if m.network.Restore(undo, mac) != nil || cleanup() != nil {
			snap.Phase = "recovery_required"
			snap.BlockerCode = "rollback_mac_failed"
			snap.BlockerReason = "Mac 回滚未核验，保留快照"
			_ = saveDeployment(path, snap)
			fail(snap.BlockerReason)
			return
		}
		out["canRestore"], out["phase"] = false, "rolled_back"
		out["deployment_state"], out["machine_state"] = DeployStateUndeployed, DeployStateUndeployed
		fail("部署失败，已回滚")
	}
	step(3)
	if m.network.Apply(ctx, mac, ip) != nil {
		rollback(false, false)
		return
	}
	step(4)
	if s.runV2GatewayAction(ctx, "start") != nil {
		rollback(true, false)
		return
	}
	st, e = h.V2Status(ctx, s.configPath)
	if e != nil || st.GatewayState != "running" || st.LANIP != ip || st.RouterIP != mac.Router || st.LANInterface != mac.Interface || st.Forwarding != "ipv4=enabled" {
		rollback(true, false)
		return
	}
	step(5)
	if m.pw != "" {
		if _, re := m.read(ctx, mac.Router, m.pw); re != nil {
			rollback(true, false)
			return
		}
	}
	if m.adapter.ApplyGateway(ctx, routeradapter.ApplyPlan{Before: router, Gateway: ip}) != nil {
		rollback(true, true)
		return
	}
	snap.Phase = "deployed"
	snap.RouterVerified = true
	snap.RouterVerifiedAt = m.now()
	snap.RouterLastGateway = ip
	if shrunkEnd != "" {
		snap.RouterLastPool = d.Start + " - " + shrunkEnd
	} else {
		snap.RouterLastPool = formatPool(d)
	}
	snap.UpdatedAt = m.now()
	rec = deploymentRecord{At: snap.At, FirstDeployedAt: snap.FirstDeployedAt, LastDeployedAt: snap.LastDeployedAt, Router: mac.Router, Gateway: ip, Pool: snap.RouterLastPool, DNS: d.DNS, Phase: snap.Phase, OperationID: snap.OperationID, Generation: snap.Generation}
	if saveDeployment(path, snap) != nil || saveDeployment(s.recordPath(), rec) != nil {
		rollback(true, true)
		return
	}
	_ = s.store.SaveOperation(Operation{SchemaVersion: SchemaVersion, ID: snap.OperationID, Kind: "一键部署统一 DHCP", State: "succeeded", CreatedAt: m.now(), UpdatedAt: m.now()})
	out["state"], out["deployment_state"], out["machine_state"], out["phase"], out["deployed_at"], out["ipv4_status"] = "已部署", DeployStateDeployed, DeployStateDeployed, snap.Phase, snap.LastDeployedAt, "已回读"
	out["first_deployed_at"], out["last_deployed_at"], out["updated_at"] = snap.FirstDeployedAt, snap.LastDeployedAt, snap.UpdatedAt
	out["dhcp"] = snap.RouterLastPool
	out["router_verified"], out["router_verified_at"] = true, snap.RouterVerifiedAt
	s.nudgePolicyCoordinator()
	if q.All && enableAllHook(ctx, s) != nil {
		reply(200, "部署成功，批量分流未完成")
		return
	}
	reply(200, "部署已核验，客户端续租后生效")
}

func (s *Server) stopDeployment(ctx context.Context) bool {
	if s.runV2GatewayAction(ctx, "stop") != nil {
		return false
	}
	st, e := s.v2Runner().V2Status(ctx, s.configPath)
	return e == nil && st.GatewayState == "stopped"
}

func leaseExemptionValid(snap deploymentSnapshot) bool {
	return snap.Phase == "draining" &&
		snap.DrainLeaseVerified &&
		snap.DrainLeaseVerifiedOpID != "" &&
		snap.DrainLeaseVerifiedOpID == snap.OperationID &&
		snap.DrainLeaseVerifiedGen == snap.Generation
}

// Strict lease safety gate: neither a stopped gateway, zero active traffic, nor
// a fixed timeout by itself proves that legacy DHCP clients have renewed away
// from M6. Only verified absence of non-self/non-mesh leases (or a same-operation,
// same-generation prepared-phase exemption) allows automatic full-pool restoration.
func pendingLeases(st V2RuntimeStatus, r routeradapter.Snapshot, snap deploymentSnapshot) bool {
	if leaseExemptionValid(snap) {
		return false
	}
	legacy := collectLegacyClients(st, r, snap)
	if len(legacy) == 0 {
		return false
	}
	// If the gateway is stopped or unverified, we cannot observe whether legacy
	// clients still hold leases; fail closed.
	if st.GatewayState != "running" || !st.TUNVerified {
		return true
	}
	// Even after elapsed time on a running gateway, lingering DHCP leases are
	// not proven released merely by quiet traffic.
	return true
}

func deploymentBusy(st V2RuntimeStatus) bool {
	if st.GatewayState == "stopped" {
		return false
	}
	if st.GatewayState != "running" || st.RecentSources == nil || st.ConnectionsCount > 0 {
		return true
	}
	for _, at := range st.RecentSources {
		if time.Since(at) < 5*time.Minute {
			return true
		}
	}
	return false
}

type deploymentRecord struct {
	At, Router, Pool, Gateway, DNS, Phase, RestoredR5At string
	FirstDeployedAt                                     string `json:"first_deployed_at,omitempty"`
	LastDeployedAt                                      string `json:"last_deployed_at,omitempty"`
	OperationID                                         string `json:"operation_id,omitempty"`
	Generation                                          uint64 `json:"generation,omitempty"`
}

type deploymentMode struct {
	record                  deploymentRecord
	Unified                 bool
	Mode, Verification, DNS string
}

func (s *Server) resolveDeploymentMode(ctx context.Context, st *V2RuntimeStatus) deploymentMode {
	if st.LANIP == "" || st.RouterIP == "" {
		if snap, _, _, err := discoverM6HostNetwork(ctx, st.LANInterface); err == nil && (st.LANIP == "" || st.LANIP == snap.IPv4) && (st.RouterIP == "" || st.RouterIP == snap.Router) {
			st.LANIP, st.RouterIP, st.LANInterface = snap.IPv4, snap.Router, snap.Interface
		}
	}
	return classifyDeployment(*st, s.deploymentRecord())
}

func classifyDeployment(st V2RuntimeStatus, rec deploymentRecord) deploymentMode {
	d := deploymentMode{record: rec, Mode: "manual_default_gateway", Verification: "pending_verification", DNS: "223.5.5.5"}
	if rec.Phase == "restored" || rec.Phase == "draining" {
		return d
	}
	if rec.At != "" && rec.Router != "" && rec.Gateway != "" && rec.Router != rec.Gateway && (st.RouterIP == "" || rec.Router == st.RouterIP) && (st.LANIP == "" || rec.Gateway == st.LANIP) {
		d.Unified = true
		d.Mode = "unified_dhcp"
		d.DNS = firstNonEmpty(rec.DNS, d.DNS)
		if rec.Router == st.RouterIP && rec.Gateway == st.LANIP {
			d.Verification = "verified"
		}
	}
	return d
}
