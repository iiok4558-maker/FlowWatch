package controlapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/sysctl"
)

// HelperPrimitiveOp enumerates the fixed kernel/privileged primitives that
// the single root helper boundary may execute. Arbitrary shell commands,
// executable paths, or arbitrary system file paths are strictly rejected.
type HelperPrimitiveOp string

const (
	HelperPrimitiveSysctlSnapshotEnable HelperPrimitiveOp = "SYSCTL_SNAPSHOT_ENABLE"
	HelperPrimitiveSysctlRestore        HelperPrimitiveOp = "SYSCTL_RESTORE"
	HelperPrimitivePFOwnershipAcquire   HelperPrimitiveOp = "PF_OWNERSHIP_ACQUIRE"
	HelperPrimitivePFAnchorLoad         HelperPrimitiveOp = "PF_ANCHOR_LOAD"
	HelperPrimitivePathBAnchorLoad      HelperPrimitiveOp = "PF_PATHB_ANCHOR_LOAD"
	HelperPrimitiveB2PreflightCapture   HelperPrimitiveOp = "PF_B2_PREFLIGHT_CAPTURE"
	HelperPrimitiveB2RootLoad           HelperPrimitiveOp = "PF_B2_ROOT_LOAD"
	HelperPrimitiveB2RootRollback       HelperPrimitiveOp = "PF_B2_ROOT_ROLLBACK"
	HelperPrimitivePFTableSyncSelected  HelperPrimitiveOp = "PF_TABLE_SYNC_SELECTED"
	HelperPrimitivePFAnchorUnload       HelperPrimitiveOp = "PF_ANCHOR_UNLOAD"
	HelperPrimitivePFOwnershipRelease   HelperPrimitiveOp = "PF_OWNERSHIP_RELEASE"
	HelperPrimitiveL2TakeoverPrepare    HelperPrimitiveOp = "L2_TAKEOVER_PREPARE"
	HelperPrimitiveL2TakeoverSync       HelperPrimitiveOp = "L2_TAKEOVER_SYNC"
	HelperPrimitiveL2TakeoverReleaseAll HelperPrimitiveOp = "L2_TAKEOVER_RELEASE_ALL"
)

var (
	safeHelperInterfacePattern = regexp.MustCompile(`^[a-zA-Z0-9]{2,15}$`)
	safeHelperAnchorPattern    = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?$`)
)

// HelperPrimitiveRequest is a fixed-schema internal request for the
// privileged helper boundary. Unknown fields and non-enum primitives fail
// closed before execution.
type HelperPrimitiveRequest struct {
	ContractVersion         int               `json:"contract_version"`
	Primitive               HelperPrimitiveOp `json:"primitive"`
	AnchorName              string            `json:"anchor_name,omitempty"`
	TableName               string            `json:"table_name,omitempty"`
	Interface               string            `json:"interface,omitempty"`
	TUNDevice               string            `json:"tun_device,omitempty"`
	LanCIDR                 string            `json:"lan_cidr,omitempty"`
	LanIPv6Prefix           string            `json:"lan_ipv6_prefix,omitempty"`
	BaseLAN                 string            `json:"base_lan,omitempty"`
	RequireVPNBlock         bool              `json:"require_vpn_block,omitempty"`
	SelectedIPv4            []string          `json:"selected_ipv4,omitempty"`
	AllowedDestV4           []string          `json:"allowed_dest_v4,omitempty"`
	AllowedDestV6           []string          `json:"allowed_dest_v6,omitempty"`
	TailscaleOuterEndpoints []string          `json:"tailscale_outer_endpoints,omitempty"`
	M6ControlIPv4s          []string          `json:"m6_control_ipv4s,omitempty"`
	DNSInterceptIPv4s       []string          `json:"dns_intercept_ipv4s,omitempty"`
	FullTraffic             bool              `json:"full_traffic,omitempty"`
	PFToken                 string            `json:"pf_token,omitempty"`
	GatewayIP               string            `json:"gateway_ip,omitempty"`
	GatewayMAC              string            `json:"gateway_mac,omitempty"`
	RouterIP                string            `json:"router_ip,omitempty"`
	RouterMAC               string            `json:"router_mac,omitempty"`
	RouterIPv6LL            string            `json:"router_ipv6_ll,omitempty"`
	ClientIPv4              string            `json:"client_ipv4,omitempty"`
	ClientIPv6              string            `json:"client_ipv6,omitempty"`
	ClientMAC               string            `json:"client_mac,omitempty"`
	DNSEnabled              *bool             `json:"dns_enabled,omitempty"`
	DisableRedirect         *bool             `json:"disable_redirect,omitempty"`
	EnableIPv4ARP           *bool             `json:"enable_ipv4_arp,omitempty"`
	EnableIPv6NDP           *bool             `json:"enable_ipv6_ndp,omitempty"`
	LeaseSeconds            int               `json:"lease_seconds,omitempty"`
}

func (op HelperPrimitiveOp) valid() bool {
	switch op {
	case HelperPrimitiveSysctlSnapshotEnable,
		HelperPrimitiveSysctlRestore,
		HelperPrimitivePFOwnershipAcquire,
		HelperPrimitivePFAnchorLoad,
		HelperPrimitivePathBAnchorLoad,
		HelperPrimitiveB2PreflightCapture,
		HelperPrimitiveB2RootLoad,
		HelperPrimitiveB2RootRollback,
		HelperPrimitivePFTableSyncSelected,
		HelperPrimitivePFAnchorUnload,
		HelperPrimitivePFOwnershipRelease,
		HelperPrimitiveL2TakeoverPrepare,
		HelperPrimitiveL2TakeoverSync,
		HelperPrimitiveL2TakeoverReleaseAll:
		return true
	default:
		return false
	}
}

// ValidateHelperPrimitiveRequest enforces the fixed allowlist and rejects any
// path traversal, shell metacharacters, or out-of-scope system targets.
func ValidateHelperPrimitiveRequest(req HelperPrimitiveRequest) error {
	if req.ContractVersion != OwnerBoundaryContractVersion {
		return fmt.Errorf("unsupported helper primitive contract version")
	}
	if !req.Primitive.valid() {
		return fmt.Errorf("helper primitive %q is outside the fixed allowlist", req.Primitive)
	}
	for _, field := range []string{
		req.AnchorName, req.TableName, req.Interface, req.TUNDevice,
		req.BaseLAN, req.LanCIDR, req.LanIPv6Prefix, req.PFToken,
		req.GatewayIP, req.GatewayMAC, req.RouterIP, req.RouterMAC,
		req.RouterIPv6LL, req.ClientIPv4, req.ClientIPv6, req.ClientMAC,
	} {
		if containsUnsafeControlOrShell(field) {
			return fmt.Errorf("helper primitive arguments contain unsafe characters")
		}
	}
	for _, list := range [][]string{
		req.SelectedIPv4, req.AllowedDestV4, req.AllowedDestV6,
		req.TailscaleOuterEndpoints, req.M6ControlIPv4s, req.DNSInterceptIPv4s,
	} {
		for _, item := range list {
			if containsUnsafeControlOrShell(item) {
				return fmt.Errorf("helper primitive list argument contains unsafe characters")
			}
		}
	}

	if req.BaseLAN != "" || req.RequireVPNBlock {
		if req.Primitive != HelperPrimitiveB2RootLoad || req.BaseLAN == "" || req.BaseLAN != req.LanCIDR || !req.FullTraffic || req.AnchorName != pf.PathBAnchorName || req.RequireVPNBlock != (req.TUNDevice == "") {
			return fmt.Errorf("invalid base forwarding scope")
		}
	}
	switch req.Primitive {
	case HelperPrimitivePFAnchorLoad, HelperPrimitivePFAnchorUnload:
		if !validSafeAnchor(req.AnchorName) {
			return fmt.Errorf("pf anchor name %q is not permitted", req.AnchorName)
		}
	case HelperPrimitivePathBAnchorLoad:
		if !validSafeAnchor(req.AnchorName) {
			return fmt.Errorf("pf anchor name %q is not permitted", req.AnchorName)
		}
		if err := pf.ValidatePathBAnchorName(req.AnchorName); err != nil {
			return err
		}
		if !safeHelperInterfacePattern.MatchString(req.Interface) || !safeHelperInterfacePattern.MatchString(req.TUNDevice) {
			return fmt.Errorf("pathb interface %q or tun device %q is not permitted", req.Interface, req.TUNDevice)
		}
		if err := pf.ValidatePathBSpec(pathBSpecFromRequest(req)); err != nil {
			return err
		}
	case HelperPrimitiveB2RootLoad:
		if req.ClientIPv4 != "" || req.ClientIPv6 != "" || req.FullTraffic || len(req.SelectedIPv4) > 0 || req.Interface != "" || req.TUNDevice != "" {
			if !safeHelperInterfacePattern.MatchString(req.Interface) || (!req.RequireVPNBlock && !safeHelperInterfacePattern.MatchString(req.TUNDevice)) {
				return fmt.Errorf("pathb interface %q or tun device %q is not permitted", req.Interface, req.TUNDevice)
			}
			if err := pf.ValidatePathBSpec(pathBSpecFromRequest(req)); err != nil {
				return err
			}
		}
	case HelperPrimitivePFTableSyncSelected:
		if !validSafeAnchor(req.AnchorName) {
			return fmt.Errorf("pf anchor name %q is not permitted", req.AnchorName)
		}
		if req.TableName != "" {
			if err := pf.ValidatePathBTableName(req.TableName); err != nil {
				return err
			}
			if _, err := pf.ValidatePathBTableEntries(req.SelectedIPv4); err != nil {
				return err
			}
			return nil
		}
		if len(req.SelectedIPv4) > 4096 {
			return fmt.Errorf("selected host list exceeds safe capacity")
		}
		for _, ipStr := range req.SelectedIPv4 {
			ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
			if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
				return fmt.Errorf("selected IPv4 %q is invalid", ipStr)
			}
		}
	case HelperPrimitivePFOwnershipRelease:
		if strings.TrimSpace(req.PFToken) == "" {
			return fmt.Errorf("pf_token is required to release PF ownership")
		}
		for _, r := range req.PFToken {
			if r < '0' || r > '9' {
				return fmt.Errorf("pf_token must be numeric")
			}
		}
	case HelperPrimitiveL2TakeoverPrepare:
		if !safeHelperInterfacePattern.MatchString(req.Interface) {
			return fmt.Errorf("interface %q is not permitted", req.Interface)
		}
		if req.LeaseSeconds < 0 || req.LeaseSeconds > 300 {
			return fmt.Errorf("lease_seconds must be within 0..300")
		}
		if err := l2takeover.ValidatePrepareSpec(l2takeover.PrepareSpec{
			Interface:  req.Interface,
			GatewayIP:  req.GatewayIP,
			GatewayMAC: req.GatewayMAC,
			RouterIP:   req.RouterIP,
			RouterMAC:  req.RouterMAC,
		}); err != nil {
			return err
		}
	case HelperPrimitiveL2TakeoverSync:
		if req.ClientMAC != "" {
			if _, err := l2takeover.ParseTargetHost(req.ClientIPv4, req.ClientMAC); err != nil {
				return err
			}
			if req.ClientIPv6 != "" {
				ip6 := net.ParseIP(req.ClientIPv6)
				if ip6 == nil || ip6.To4() != nil || ip6.IsUnspecified() || ip6.IsMulticast() {
					return fmt.Errorf("client_ipv6 %q is invalid", req.ClientIPv6)
				}
			}
		}
	}
	return nil
}

func pathBSpecFromRequest(req HelperPrimitiveRequest) pf.PathBSpec {
	dnsEnabled := true
	if req.DNSEnabled != nil {
		dnsEnabled = *req.DNSEnabled
	}
	return pf.PathBSpec{BaseLAN: req.BaseLAN, RequireVPNBlock: req.RequireVPNBlock,
		Interface:               strings.TrimSpace(req.Interface),
		TUNDevice:               strings.TrimSpace(req.TUNDevice),
		LanCIDR:                 strings.TrimSpace(req.LanCIDR),
		LanIPv6Prefix:           strings.TrimSpace(req.LanIPv6Prefix),
		ClientIPv4:              strings.TrimSpace(req.ClientIPv4),
		SelectedIPv4s:           append([]string(nil), req.SelectedIPv4...),
		FullTraffic:             req.FullTraffic,
		DNSInterceptIPv4s:       append([]string(nil), req.DNSInterceptIPv4s...),
		ClientIPv6:              strings.TrimSpace(req.ClientIPv6),
		AllowedDestV4:           append([]string(nil), req.AllowedDestV4...),
		AllowedDestV6:           append([]string(nil), req.AllowedDestV6...),
		TailscaleOuterEndpoints: append([]string(nil), req.TailscaleOuterEndpoints...),
		M6ControlIPv4s:          append([]string(nil), req.M6ControlIPv4s...),
		DNSEnabled:              dnsEnabled,
	}
}

func validSafeAnchor(anchor string) bool {
	if !safeHelperAnchorPattern.MatchString(anchor) {
		return false
	}
	return !strings.Contains(anchor, "..")
}

func containsUnsafeControlOrShell(value string) bool {
	if strings.ContainsAny(value, ";|&$`<>()\n\r\t\\") {
		return true
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

type ownerPrimitiveOps struct {
	sysctlSnapshotEnable       func(context.Context) (string, error)
	sysctlSnapshotEnableChoice func(context.Context, bool) (string, error)
	sysctlRestore              func(context.Context) (string, error)
	pfAcquire                  func(context.Context) (string, error)
	pfLoadAnchor               func(context.Context, string) error
	pfLoadPathBAnchor          func(context.Context, pf.PathBSpec) error
	pfB2PreflightCapture       func(context.Context) (string, error)
	pfB2RootLoad               func(context.Context, *pf.PathBSpec) (string, error)
	pfB2RootRollback           func(context.Context) (string, error)
	pfSyncSelected             func(context.Context, string, []string) error
	pfSyncTable                func(context.Context, string, string, []string) error
	pfUnloadAnchor             func(context.Context, string) error
	pfRelease                  func(context.Context, string) error
	l2                         l2takeover.Controller
	l2SyncTarget               func(context.Context, []l2takeover.TakeoverTarget) error
	l2SendRestore              func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error
	l2PrepareSpec              *l2takeover.PrepareSpec
	setL2State                 func(bool, []runtime.L2RecoveryPeer) error
	getL2Peers                 func() ([]runtime.L2RecoveryPeer, error)
}

// P2OwnerOptions injects test doubles or non-default system file paths while
// keeping production directory enforcement identical across prod and tests.
type P2OwnerOptions struct {
	L2Controller         l2takeover.Controller
	L2SendRestore        func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error
	PFRunner             pf.Runner
	SysctlRunner         sysctl.Runner
	PFConfPath           string
	AppleAnchorPath      string
	BootSessionID        func() (string, error)
	SysctlCheckpointHook func(stage string, snap runtime.SysctlSnapshot) error
}

// P2HelperLaunchOptions configures startup of the P2 root owner helper with
// mandatory pre-socket startup recovery.
type P2HelperLaunchOptions struct {
	SocketPath       string
	SocketGroup      string
	ConfigPath       string
	ProductionRoot   string
	LeaseSeconds     int
	RequireRoot      bool
	RecoverOnly      bool
	AutoRecoverAfter time.Duration
	RecoverOnExit    bool
	OwnerOpts        P2OwnerOptions
}

// VerifyPostRecoveryCleanState verifies that no leftover runtime state,
// recovery journal, sysctl snapshot, Path B child anchor, or B2 root anchor
// remain before the helper Unix socket begins listening.
func VerifyPostRecoveryCleanState(paths runtime.Paths, pfRunner pf.Runner, cfg config.Config) error {
	for _, p := range []string{paths.StateFile, paths.RecoveryFile, paths.SysctlSnapshotFile} {
		if strings.TrimSpace(p) == "" {
			continue
		}
		_, err := os.Stat(p)
		if err == nil {
			return fmt.Errorf("RECOVERY_REQUIRED: stale recovery artifact still present: %s", p)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("RECOVERY_REQUIRED: check recovery artifact %s: %w", p, err)
		}
	}
	pfMgr := pf.NewWithRunner(cfg, paths, pfRunner)
	if loaded, err := pfMgr.Loaded(pf.PathBAnchorName); err != nil || loaded {
		return fmt.Errorf("RECOVERY_REQUIRED: post-recovery anchor check failed (loaded=%t err=%v)", loaded, err)
	}
	if hasRoot, err := pfMgr.RootHasFlowWatchAnchor(); err != nil || hasRoot {
		return fmt.Errorf("RECOVERY_REQUIRED: post-recovery B2 root hook check failed (has_root=%t err=%v)", hasRoot, err)
	}
	return nil
}

func prepareP2Owner(opts P2HelperLaunchOptions) (string, config.Config, runtime.Paths, *ProductionOwner, P2OwnerOptions, func(), error) {
	cfg, err := config.LoadRuntime(opts.ConfigPath)
	if err != nil {
		return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, err
	}
	prodRoot, _, err := runtime.ResolveProductionRoot(cfg.Runtime.Dir)
	if err != nil {
		return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, err
	}
	if strings.TrimSpace(opts.ProductionRoot) != "" {
		absOverride, err := filepath.Abs(filepath.Clean(opts.ProductionRoot))
		if err != nil {
			return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, fmt.Errorf("resolve production-root %q: %w", opts.ProductionRoot, err)
		}
		if absOverride != prodRoot {
			return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, fmt.Errorf("production-root %q does not match config runtime.dir %q", absOverride, cfg.Runtime.Dir)
		}
	}
	paths := runtime.NewPaths(cfg)
	if err := runtime.Ensure(paths); err != nil {
		return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, err
	}

	ownerOpts := opts.OwnerOpts
	cleanupL2 := func() {}
	if ownerOpts.L2Controller == nil {
		lease := time.Duration(opts.LeaseSeconds) * time.Second
		if lease <= 0 {
			lease = l2takeover.DefaultLeaseDuration
		}
		l2Ctrl := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
			LeaseDuration: lease,
			EnableIPv4ARP: true,
		})
		cleanupL2 = func() { _ = l2Ctrl.ReleaseAll() }
		ownerOpts.L2Controller = l2Ctrl
	}

	owner, err := NewLiveProductionOwnerWithOpts(prodRoot, cfg, paths, ownerOpts)
	if err != nil {
		cleanupL2()
		return "", config.Config{}, runtime.Paths{}, nil, P2OwnerOptions{}, nil, err
	}
	return prodRoot, cfg, paths, owner, ownerOpts, cleanupL2, nil
}

// RecoverP2OwnerState executes mandatory crash/interrupted-run recovery and
// verifies clean post-recovery state WITHOUT binding the Unix helper socket.
func RecoverP2OwnerState(ctx context.Context, opts P2HelperLaunchOptions) error {
	_, cfg, paths, owner, ownerOpts, cleanupL2, err := prepareP2Owner(opts)
	if err != nil {
		return err
	}
	defer cleanupL2()
	if err := owner.StartupRecover(ctx); err != nil {
		return fmt.Errorf("recovery failed: %w", err)
	}
	if err := VerifyPostRecoveryCleanState(paths, ownerOpts.PFRunner, cfg); err != nil {
		return fmt.Errorf("post-recovery verification failed: %w", err)
	}
	return nil
}

// StartP2OwnerHelper executes the canonical startup sequence:
// load config -> enforce production-root/runtime-dir match -> startup crash
// recovery (reconcile acquiring / release L2 / rollback PF / restore sysctl) ->
// post-recovery verification -> bind Unix socket ONLY if clean.
func StartP2OwnerHelper(ctx context.Context, opts P2HelperLaunchOptions) error {
	if opts.RecoverOnly {
		return RecoverP2OwnerState(ctx, opts)
	}
	prodRoot, cfg, paths, owner, ownerOpts, cleanupL2, err := prepareP2Owner(opts)
	if err != nil {
		return err
	}
	defer cleanupL2()
	if err := owner.StartupRecover(ctx); err != nil {
		return fmt.Errorf("startup crash recovery failed; refusing to open helper socket: %w", err)
	}
	if err := VerifyPostRecoveryCleanState(paths, ownerOpts.PFRunner, cfg); err != nil {
		return fmt.Errorf("post-recovery verification failed; refusing to open helper socket: %w", err)
	}
	serveCtx := ctx
	var cancelAuto context.CancelFunc
	if opts.AutoRecoverAfter > 0 {
		serveCtx, cancelAuto = context.WithTimeout(ctx, opts.AutoRecoverAfter)
		defer cancelAuto()
	}
	serveErr := ServeOwnerHelperWithExecutor(serveCtx, opts.SocketPath, opts.SocketGroup, opts.RequireRoot, prodRoot, owner)
	if opts.RecoverOnExit || opts.AutoRecoverAfter > 0 {
		recCtx, recCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer recCancel()
		recErr := owner.StartupRecover(recCtx)
		cleanErr := VerifyPostRecoveryCleanState(paths, ownerOpts.PFRunner, cfg)
		if exitErr := errors.Join(serveErr, recErr, cleanErr); exitErr != nil {
			return exitErr
		}
		return nil
	}
	return serveErr
}

func NewLiveProductionOwner(
	productionRoot string,
	cfg config.Config,
	paths runtime.Paths,
	l2Ctrl l2takeover.Controller,
	pfRunner pf.Runner,
	sysctlRunner sysctl.Runner,
) (*ProductionOwner, error) {
	return NewLiveProductionOwnerWithOpts(productionRoot, cfg, paths, P2OwnerOptions{
		L2Controller: l2Ctrl,
		PFRunner:     pfRunner,
		SysctlRunner: sysctlRunner,
	})
}

// NewLiveProductionOwnerWithOpts wires real bounded sysctl, PF Path B, B2 root
// transaction guards, and optional L2 backends into the single ProductionOwner
// using the canonical <production-root>/runtime directory layout.
func NewLiveProductionOwnerWithOpts(
	productionRoot string,
	cfg config.Config,
	paths runtime.Paths,
	opts P2OwnerOptions,
) (*ProductionOwner, error) {
	if err := runtime.ValidateProductionRootMatchesPaths(productionRoot, paths); err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(filepath.Clean(productionRoot))
	if err != nil {
		return nil, err
	}
	owner := productionOwnerForRoot(absRoot)
	if opts.BootSessionID != nil {
		owner.bootSessionID = opts.BootSessionID
	}

	pfConfPath := strings.TrimSpace(opts.PFConfPath)
	if pfConfPath == "" {
		pfConfPath = "/etc/pf.conf"
	}
	appleAnchorPath := strings.TrimSpace(opts.AppleAnchorPath)
	if appleAnchorPath == "" {
		appleAnchorPath = "/etc/pf.anchors/com.apple"
	}

	pfMgr := pf.NewWithRunner(cfg, paths, opts.PFRunner)
	sysctlMgr := sysctl.NewWithRunner(opts.SysctlRunner)
	snapPath := paths.SysctlSnapshotFile
	if snapPath == "" {
		snapPath = filepath.Join(absRoot, "runtime", "sysctl-snapshot.json")
	}
	statePath := paths.StateFile
	recoveryPath := paths.RecoveryFile
	if recoveryPath == "" {
		recoveryPath = filepath.Join(absRoot, "runtime", "runtime-recovery.json")
	}
	preflightPath := paths.PFB2PreflightFile
	if preflightPath == "" {
		preflightPath = filepath.Join(absRoot, "runtime", "pf-b2-preflight.json")
	}

	bootIDFn := func() string {
		if owner.bootSessionID != nil {
			if id, err := owner.bootSessionID(); err == nil && id != "" {
				return id
			}
		}
		if id, err := runtime.BootSessionID(); err == nil {
			return id
		}
		return ""
	}
	loadRecoveryState := func() (runtime.State, bool, error) {
		st, meta, err := runtime.LoadAuthoritativeState(statePath, recoveryPath)
		if err != nil {
			return runtime.State{}, false, err
		}
		if meta.Exists && st.JournalSeq > owner.lastJournalSeq {
			owner.lastJournalSeq = st.JournalSeq
		}
		return st, meta.Exists, nil
	}
	saveRecoveryState := func(st runtime.State) error {
		if st.GatewayMode == "" {
			st.GatewayMode = cfg.Gateway.Mode
		}
		if st.BootSessionID == "" {
			st.BootSessionID = bootIDFn()
		}
		if st.StartedAt.IsZero() {
			st.StartedAt = owner.now()
		}
		saved, err := runtime.SaveAuthoritativeState(statePath, recoveryPath, st, owner.lastJournalSeq)
		if saved.JournalSeq > owner.lastJournalSeq {
			owner.lastJournalSeq = saved.JournalSeq
		}
		return err
	}
	markRecoveryRequired := func(reason string) error {
		st, meta, err := runtime.LoadAuthoritativeState(statePath, recoveryPath)
		if err != nil {
			// Preserve corrupted files intact rather than overwriting them.
			return fmt.Errorf("RECOVERY_REQUIRED: %s (existing journal unreadable: %v)", reason, err)
		}
		if !meta.Exists {
			st = runtime.State{
				GatewayMode:   cfg.Gateway.Mode,
				BootSessionID: bootIDFn(),
				StartedAt:     owner.now(),
			}
		}
		if owner.activeSysctlSnap != nil {
			st.SysctlBefore = owner.activeSysctlSnap
		}
		st.RecoveryStage = runtime.RecoveryStageRecoveryRequired
		return saveRecoveryState(st)
	}
	cleanupRecoveryStateIfClean := func(st runtime.State) error {
		if st.RecoveryStage == runtime.RecoveryStageRecoveryRequired || st.RecoveryStage == runtime.RecoveryStageRecovering {
			return nil
		}
		if !st.PFAnchorLoaded &&
			!st.B2RootHooksLoaded &&
			(st.PFOwnershipState == "" || st.PFOwnershipState == runtime.PFOwnershipNone) &&
			st.PFReferenceToken == "" &&
			!st.L2TakeoverActive &&
			st.SysctlBefore.ModifiedCount() == 0 {
			return errors.Join(
				runtime.RemoveState(statePath),
				runtime.RemoveState(recoveryPath),
			)
		}
		return nil
	}

	var pOps *ownerPrimitiveOps
	pOps = &ownerPrimitiveOps{
		sysctlSnapshotEnableChoice: func(_ context.Context, disableRedirect bool) (string, error) {
			st, hasState, stateErr := loadRecoveryState()
			if stateErr != nil {
				return "", stateErr
			}
			if hasState && (st.RecoveryStage == runtime.RecoveryStageRecoveryRequired || st.RecoveryStage == runtime.RecoveryStageRecovering) {
				return "", fmt.Errorf("RECOVERY_REQUIRED: cannot start sysctl modification while recovery stage is %q", st.RecoveryStage)
			}
			diskSnap, snapExists, snapErr := runtime.LoadSysctlSnapshot(snapPath)
			if snapErr != nil {
				_ = markRecoveryRequired(snapErr.Error())
				return "", fmt.Errorf("RECOVERY_REQUIRED: load sysctl snapshot: %w", snapErr)
			}
			if !hasState && snapExists {
				return "", fmt.Errorf("RECOVERY_REQUIRED: orphan sysctl-snapshot.json present; run recovery before new sysctl modification")
			}
			if hasState && snapExists && st.SysctlBefore != nil {
				if cErr := sysctlStateAndSnapshotContradict(st.SysctlBefore, *diskSnap); cErr != nil {
					_ = markRecoveryRequired(cErr.Error())
					return "", cErr
				}
			}

			existing := chooseAuthoritativeSysctlSnapshot(owner.activeSysctlSnap, st.SysctlBefore, diskSnap)
			if existing != nil && (existing.ModifiedCount() > 0 || (hasState && st.SysctlSnapshotWritten) || snapExists || owner.activeSysctlSnap != nil) {
				existingRedirectDisabled := sysctlSnapshotDisablesRedirect(*existing)
				if existingRedirectDisabled != disableRedirect {
					return "", fmt.Errorf("SYSCTL_CONFLICT: active sysctl transaction uses disable_redirect=%t (cannot switch to %t without restoring first)", existingRedirectDisabled, disableRedirect)
				}
				if err := verifyExistingSysctlTransaction(opts.SysctlRunner, *existing); err != nil {
					_ = markRecoveryRequired(err.Error())
					return "", err
				}
				return fmt.Sprintf("reused_active modified=%d disable_redirect=%t", existing.ModifiedCount(), disableRedirect), nil
			}

			before, err := sysctlMgr.SnapshotState(true, true)
			if err != nil {
				return "", err
			}
			// Plan intended sysctl changes and restoration ownership BEFORE first write.
			plan := sysctlMgr.PrepareSelectivePlan(before, disableRedirect)
			if err := runtime.SaveSysctlSnapshot(snapPath, plan); err != nil {
				return "", err
			}
			st.SysctlBefore = &plan
			st.SysctlSnapshotWritten = true
			if st.RecoveryStage == "" || st.RecoveryStage == runtime.RecoveryStageClean {
				st.RecoveryStage = runtime.RecoveryStageAcquiring
			}
			if err := saveRecoveryState(st); err != nil {
				return "", err
			}
			if opts.SysctlCheckpointHook != nil {
				if err := opts.SysctlCheckpointHook("before_first_write", plan); err != nil {
					return "", err
				}
			}

			applied, err := sysctlMgr.ApplySelectivePlanned(plan, func(stepSnap runtime.SysctlSnapshot) error {
				owner.activeSysctlSnap = &stepSnap
				if sErr := runtime.SaveSysctlSnapshot(snapPath, stepSnap); sErr != nil {
					return sErr
				}
				st.SysctlBefore = &stepSnap
				if jErr := saveRecoveryState(st); jErr != nil {
					return jErr
				}
				if opts.SysctlCheckpointHook != nil {
					return opts.SysctlCheckpointHook("after_key", stepSnap)
				}
				return nil
			})
			if err != nil {
				owner.activeSysctlSnap = &applied
				// Persist best-effort post-error snapshot state without wiping intent.
				_ = markRecoveryRequired(err.Error())
				return "", err
			}
			owner.activeSysctlSnap = &applied
			if opts.SysctlCheckpointHook != nil {
				if err := opts.SysctlCheckpointHook("after_all_writes_before_snapshot_final", applied); err != nil {
					return "", err
				}
			}
			if err := runtime.SaveSysctlSnapshot(snapPath, applied); err != nil {
				return "", fmt.Errorf("persist final sysctl snapshot: %w", err)
			}
			if opts.SysctlCheckpointHook != nil {
				if err := opts.SysctlCheckpointHook("after_snapshot_final_before_state", applied); err != nil {
					return "", err
				}
			}
			st.SysctlBefore = &applied
			if err := saveRecoveryState(st); err != nil {
				return "", fmt.Errorf("persist final sysctl journal: %w", err)
			}
			return fmt.Sprintf("modified=%d disable_redirect=%t", applied.ModifiedCount(), disableRedirect), nil
		},
		sysctlRestore: func(context.Context) (string, error) {
			st, hasState, stateErr := loadRecoveryState()
			if stateErr != nil {
				return "", stateErr
			}
			diskSnap, snapExists, snapErr := runtime.LoadSysctlSnapshot(snapPath)
			if snapErr != nil {
				_ = markRecoveryRequired(snapErr.Error())
				return "", fmt.Errorf("RECOVERY_REQUIRED: load sysctl snapshot: %w", snapErr)
			}
			if hasState && st.SysctlSnapshotWritten && !snapExists && st.SysctlBefore != nil && st.SysctlBefore.ModifiedCount() > 0 {
				_ = markRecoveryRequired("expected sysctl-snapshot.json missing")
				return "", fmt.Errorf("RECOVERY_REQUIRED: expected sysctl-snapshot.json missing while state holds modified sysctl")
			}
			if hasState && snapExists && st.SysctlBefore != nil {
				if cErr := sysctlStateAndSnapshotContradict(st.SysctlBefore, *diskSnap); cErr != nil {
					_ = markRecoveryRequired(cErr.Error())
					return "", cErr
				}
			}
			snap := chooseAuthoritativeSysctlSnapshot(owner.activeSysctlSnap, st.SysctlBefore, diskSnap)
			if snap == nil {
				return "no-snapshot-clean", nil
			}
			if !hasState && snapExists && !sysctlSnapshotHasOwnership(snap) {
				return "", fmt.Errorf("RECOVERY_REQUIRED: orphan sysctl snapshot %s lacks determinable FlowWatch ownership", snapPath)
			}
			if err := sysctlMgr.RestoreSnapshotChecked(snap); err != nil {
				// Save partial progress (e.g. restored keys Modified=false) and mark RECOVERY_REQUIRED.
				if snapExists {
					_ = runtime.SaveSysctlSnapshot(snapPath, *snap)
				}
				owner.activeSysctlSnap = snap
				_ = markRecoveryRequired(err.Error())
				return "", err
			}
			if opts.SysctlCheckpointHook != nil {
				if err := opts.SysctlCheckpointHook("during_restore_before_persist", *snap); err != nil {
					return "", err
				}
			}
			if snapExists {
				if err := runtime.SaveSysctlSnapshot(snapPath, *snap); err != nil {
					return "", fmt.Errorf("RECOVERY_REQUIRED: persist cleared sysctl snapshot: %w", err)
				}
			}
			owner.activeSysctlSnap = nil
			if hasState {
				st.SysctlBefore = snap
				st.SysctlSnapshotWritten = false
				if err := saveRecoveryState(st); err != nil {
					return "", fmt.Errorf("RECOVERY_REQUIRED: persist cleared sysctl state: %w", err)
				}
				st.JournalSeq = owner.lastJournalSeq
			}
			if hasState && st.RecoveryStage == runtime.RecoveryStageRecovering {
				// RecoverInterruptedState owns final deletion ONLY after all final PF/kernel verifications succeed.
				return "restored", nil
			}
			if err := runtime.RemoveState(snapPath); err != nil {
				return "", fmt.Errorf("RECOVERY_REQUIRED: remove sysctl snapshot %s: %w", snapPath, err)
			}
			if hasState {
				if err := cleanupRecoveryStateIfClean(st); err != nil {
					return "", fmt.Errorf("RECOVERY_REQUIRED: remove clean recovery files: %w", err)
				}
			}
			return "restored", nil
		},
		pfAcquire: func(context.Context) (string, error) {
			before, err := pfMgr.References()
			if err != nil {
				return "", err
			}
			st, _, err := loadRecoveryState()
			if err != nil {
				return "", err
			}
			if st.PFOwnershipState == runtime.PFOwnershipOwned && st.PFReferenceToken != "" {
				return "", fmt.Errorf("FlowWatch PF token %s is already owned; release before reacquiring", st.PFReferenceToken)
			}
			if st.PFOwnershipState == runtime.PFOwnershipAcquiring {
				return "", fmt.Errorf("PF ownership is already in acquiring state; run recovery first")
			}
			st.PFEnabledBefore = before.PFEnabled
			st.PFReferencesBefore = append([]string(nil), before.Tokens...)
			st.PFOwnershipState = runtime.PFOwnershipAcquiring
			st.PFReferenceToken = ""
			st.PFTokenProof = nil
			st.PFAnchorName = pf.PathBAnchorName
			st.RecoveryStage = runtime.RecoveryStageAcquiring
			if err := saveRecoveryState(st); err != nil {
				return "", fmt.Errorf("persist PF acquiring state before pfctl -E: %w", err)
			}
			token, err := pfMgr.AcquireReferenceWithProof(before, func(entry pf.ReferenceEntry) error {
				st.PFTokenProof = &runtime.PFTokenProof{
					Token:       entry.Token,
					ProcessName: entry.ProcessName,
					PID:         entry.PID,
					Timestamp:   entry.Timestamp,
					Source:      "pfctl_E_output",
				}
				return saveRecoveryState(st)
			})
			if err != nil {
				return "", err
			}
			st.PFReferenceToken = token
			st.PFOwnershipState = runtime.PFOwnershipOwned
			if err := saveRecoveryState(st); err != nil {
				_ = pfMgr.ReleaseReference(token)
				return "", fmt.Errorf("persist PF owned token %s: %w", token, err)
			}
			return token, nil
		},
		pfLoadAnchor: func(context.Context, string) error {
			if err := pfMgr.WriteAnchor(); err != nil {
				return err
			}
			return pfMgr.LoadAnchor()
		},
		pfLoadPathBAnchor: func(_ context.Context, spec pf.PathBSpec) error {
			st, exists, err := loadRecoveryState()
			if err != nil {
				return err
			}
			if !exists || st.PFOwnershipState != runtime.PFOwnershipOwned || strings.TrimSpace(st.PFReferenceToken) == "" {
				return fmt.Errorf("PF_OWNERSHIP_REQUIRED: acquire and persist FlowWatch PF token before loading Path B anchor")
			}
			present, err := pfMgr.ReferencePresent(st.PFReferenceToken)
			if err != nil {
				return fmt.Errorf("verify live PF ownership token %s: %w", st.PFReferenceToken, err)
			}
			if !present {
				return fmt.Errorf("PF_OWNERSHIP_MISSING: persisted FlowWatch token %s is not present in live PF", st.PFReferenceToken)
			}
			if err := pfMgr.WritePathBAnchor(spec); err != nil {
				return err
			}
			st.PFAnchorName = pf.PathBAnchorName
			st.PFAnchorLoaded = true
			st.RecoveryStage = runtime.RecoveryStageActive
			if err := saveRecoveryState(st); err != nil {
				return err
			}
			return pfMgr.LoadPathBAnchor(pf.PathBAnchorName)
		},
		pfB2PreflightCapture: func(context.Context) (string, error) {
			snap, err := pfMgr.CaptureRootSnapshot(pfConfPath, appleAnchorPath)
			if err != nil {
				return "", err
			}
			if err := pf.SaveRootSnapshot(preflightPath, snap); err != nil {
				return "", err
			}
			return fmt.Sprintf("anchors=%d tokens=%d pf_enabled=%t", len(snap.Anchors), len(snap.Tokens), snap.PFEnabled), nil
		},
		pfB2RootLoad: func(ctx context.Context, childSpec *pf.PathBSpec) (string, error) {
			st, exists, err := loadRecoveryState()
			if err != nil {
				return "", err
			}
			if !exists || st.PFOwnershipState != runtime.PFOwnershipOwned || strings.TrimSpace(st.PFReferenceToken) == "" {
				return "", fmt.Errorf("PF_OWNERSHIP_REQUIRED: acquire and persist FlowWatch PF token before B2 root load")
			}
			present, err := pfMgr.ReferencePresent(st.PFReferenceToken)
			if err != nil || !present {
				return "", fmt.Errorf("PF_OWNERSHIP_MISSING: FlowWatch PF token %s not active in live PF", st.PFReferenceToken)
			}
			preflight, err := pf.LoadRootSnapshot(preflightPath)
			if err != nil {
				return "", fmt.Errorf("load B2 preflight baseline %s: %w", preflightPath, err)
			}
			liveBefore, err := pfMgr.CaptureRootSnapshot(pfConfPath, appleAnchorPath)
			if err != nil {
				return "", fmt.Errorf("capture live PF baseline before B2 load: %w", err)
			}
			if err := pf.VerifyB2BaselineForApply(preflight, liveBefore, st.PFReferenceToken); err != nil {
				return "", err
			}
			candidateRules, err := pf.BuildB2CandidateRootRuleset(liveBefore)
			if err != nil {
				return "", err
			}
			if err := os.MkdirAll(filepath.Dir(paths.PFB2RootCandidate), 0o755); err != nil {
				return "", err
			}
			if err := os.WriteFile(paths.PFB2RootCandidate, []byte(candidateRules), 0o600); err != nil {
				return "", err
			}
			if err := pfMgr.ValidateRulesetSyntax(paths.PFB2RootCandidate); err != nil {
				return "", fmt.Errorf("B2 candidate root syntax check failed: %w", err)
			}

			st.PFAnchorName = pf.PathBAnchorName
			st.B2RootHooksLoaded = true
			st.RecoveryStage = runtime.RecoveryStageActive
			if err := saveRecoveryState(st); err != nil {
				return "", err
			}
			if err := pfMgr.ApplyRootRulesetFile(paths.PFB2RootCandidate); err != nil {
				return "", err
			}
			if childSpec != nil {
				if err := pOps.pfLoadPathBAnchor(ctx, *childSpec); err != nil {
					if _, rbErr := pOps.pfB2RootRollback(ctx); rbErr != nil {
						if mErr := markRecoveryRequired(fmt.Sprintf("pathB load failed (%v) and automatic B2 rollback failed (%v)", err, rbErr)); mErr != nil {
							return "", fmt.Errorf("RECOVERY_REQUIRED: pathB load failed (%v); automatic B2 rollback failed (%v); mark recovery_required error: %v", err, rbErr, mErr)
						}
						return "", fmt.Errorf("RECOVERY_REQUIRED: pathB load failed (%v); automatic B2 rollback failed (%v)", err, rbErr)
					}
					return "", fmt.Errorf("load com.flowwatch.owner after B2 root load failed (B2 root hooks rolled back cleanly): %w", err)
				}
			}
			return fmt.Sprintf("root_hooks=loaded token=%s", st.PFReferenceToken), nil
		},
		pfB2RootRollback: func(context.Context) (string, error) {
			rbFail := func(msg string, cause error) (string, error) {
				full := msg
				if cause != nil {
					full = fmt.Sprintf("%s: %v", msg, cause)
				}
				if mErr := markRecoveryRequired(full); mErr != nil {
					return "", fmt.Errorf("RECOVERY_REQUIRED: %s (persist recovery_required error: %v)", full, mErr)
				}
				return "", fmt.Errorf("RECOVERY_REQUIRED: %s", full)
			}

			loaded, err := pfMgr.Loaded(pf.PathBAnchorName)
			if err != nil {
				return rbFail("query Path B anchor Loaded state before B2 rollback failed", err)
			}
			if loaded {
				if uErr := pfMgr.UnloadAnchor(pf.PathBAnchorName); uErr != nil {
					return rbFail("unload Path B anchor during B2 rollback failed", uErr)
				}
				stillChildLoaded, verifyErr := pfMgr.Loaded(pf.PathBAnchorName)
				if verifyErr != nil {
					return rbFail("re-query Path B anchor after unload failed", verifyErr)
				}
				if stillChildLoaded {
					return rbFail("Path B child anchor remained loaded after unload", nil)
				}
			}

			liveAtRollback, err := pfMgr.CaptureRootSnapshot(pfConfPath, appleAnchorPath)
			if err != nil {
				return rbFail("capture live PF state for diff-aware B2 rollback failed", err)
			}
			rollbackRules, err := pf.BuildSafeB2RollbackRuleset(liveAtRollback)
			if err != nil {
				return rbFail("build diff-aware B2 rollback ruleset failed", err)
			}
			if err := os.MkdirAll(filepath.Dir(paths.PFB2RootRollback), 0o755); err != nil {
				return rbFail("prepare B2 rollback ruleset directory failed", err)
			}
			if err := os.WriteFile(paths.PFB2RootRollback, []byte(rollbackRules), 0o600); err != nil {
				return rbFail("write B2 rollback ruleset failed", err)
			}
			if err := pfMgr.ValidateRulesetSyntax(paths.PFB2RootRollback); err != nil {
				return rbFail("B2 rollback ruleset syntax check failed", err)
			}
			if err := pfMgr.ApplyRootRulesetFile(paths.PFB2RootRollback); err != nil {
				return rbFail("apply B2 rollback root ruleset failed", err)
			}

			stillHas, err := pfMgr.RootHasFlowWatchAnchor()
			if err != nil {
				return rbFail("verify root PF rules after B2 rollback failed", err)
			}
			if stillHas {
				return rbFail("com.flowwatch.owner root anchor remained referenced after B2 rollback", nil)
			}
			stillChildLoaded, err := pfMgr.Loaded(pf.PathBAnchorName)
			if err != nil {
				return rbFail("verify Path B child anchor unload after B2 rollback failed", err)
			}
			if stillChildLoaded {
				return rbFail("Path B child anchor remained active after B2 rollback", nil)
			}

			afterRollback, err := pfMgr.CaptureRootSnapshot(pfConfPath, appleAnchorPath)
			if err != nil {
				return rbFail("capture post-rollback PF snapshot failed", err)
			}
			var preflightPtr *pf.RootRulesetSnapshot
			if _, statErr := os.Stat(preflightPath); statErr == nil {
				pfSnap, lErr := pf.LoadRootSnapshot(preflightPath)
				if lErr != nil {
					return rbFail("load preflight baseline for post-rollback verification failed", lErr)
				}
				preflightPtr = &pfSnap
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return rbFail("stat preflight baseline for post-rollback verification failed", statErr)
			}
			if err := pf.VerifyB2RollbackResult(liveAtRollback, afterRollback, preflightPtr); err != nil {
				return rbFail("post-rollback PF verification failed", err)
			}

			st, exists, err := loadRecoveryState()
			if err != nil {
				return rbFail("load recovery state after B2 rollback failed", err)
			}
			if exists {
				st.PFAnchorLoaded = false
				st.B2RootHooksLoaded = false
				if err := saveRecoveryState(st); err != nil {
					return rbFail("persist cleared B2 rollback flags failed", err)
				}
				st.JournalSeq = owner.lastJournalSeq
				if err := cleanupRecoveryStateIfClean(st); err != nil {
					return rbFail("cleanup recovery files after B2 rollback failed", err)
				}
			}
			return "b2_root_rolled_back", nil
		},
		pfSyncTable: func(_ context.Context, anchorName, tableName string, entries []string) error {
			if tableName == "" {
				tableName = "fw_selected_v4"
			}
			return pfMgr.SyncPathBTable(anchorName, tableName, entries)
		},
		pfUnloadAnchor: func(_ context.Context, anchorName string) error {
			if err := pfMgr.UnloadAnchor(anchorName); err != nil {
				return err
			}
			stillLoaded, err := pfMgr.Loaded(anchorName)
			if err != nil {
				return err
			}
			if stillLoaded {
				return fmt.Errorf("PF anchor %s remains loaded after unload", anchorName)
			}
			st, exists, err := loadRecoveryState()
			if err != nil {
				return err
			}
			if exists {
				st.PFAnchorLoaded = false
				if err := saveRecoveryState(st); err != nil {
					return err
				}
				st.JournalSeq = owner.lastJournalSeq
				return cleanupRecoveryStateIfClean(st)
			}
			return nil
		},
		pfRelease: func(_ context.Context, token string) error {
			normalized, err := pf.NormalizeToken(token)
			if err != nil {
				return err
			}
			st, exists, err := loadRecoveryState()
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("PF_RELEASE_DENIED: recovery state does not exist")
			}
			if st.PFOwnershipState != runtime.PFOwnershipOwned && st.PFOwnershipState != runtime.PFOwnershipReleasing {
				return fmt.Errorf("PF_RELEASE_DENIED: ownership state is %q (must be owned or releasing)", st.PFOwnershipState)
			}
			if strings.TrimSpace(st.PFReferenceToken) == "" {
				return fmt.Errorf("PF_RELEASE_DENIED: persisted PF token is empty")
			}
			if st.PFReferenceToken != normalized {
				return fmt.Errorf("PF_RELEASE_DENIED: requested token %s != persisted FlowWatch token %s", normalized, st.PFReferenceToken)
			}
			if st.PFAnchorLoaded || st.B2RootHooksLoaded {
				return fmt.Errorf("PF_RELEASE_DENIED: anchor or B2 root hooks remain loaded; unload/rollback before releasing token %s", normalized)
			}
			for _, foreign := range st.PFReferencesBefore {
				if normForeign, nErr := pf.NormalizeToken(foreign); nErr == nil && normForeign == normalized {
					return fmt.Errorf("PF_RELEASE_DENIED: token %s belongs to pre-existing baseline (never releasing foreign token)", normalized)
				}
			}

			beforeRefs, err := pfMgr.References()
			if err != nil {
				return err
			}
			st.PFOwnershipState = runtime.PFOwnershipReleasing
			if err := saveRecoveryState(st); err != nil {
				return err
			}

			if containsStringToken(beforeRefs.Tokens, normalized) {
				if err := pfMgr.ReleaseReference(normalized); err != nil {
					return err
				}
			}
			afterRefs, err := pfMgr.References()
			if err != nil {
				return err
			}
			if containsStringToken(afterRefs.Tokens, normalized) {
				return fmt.Errorf("FlowWatch PF token %s remains present after release", normalized)
			}
			if st.PFAnchorLoaded || st.B2RootHooksLoaded {
				return fmt.Errorf("PF_RELEASE_DENIED: anchor or B2 root hooks remain loaded; unload/rollback before releasing token %s", normalized)
			}
			for _, foreign := range st.PFReferencesBefore {
				if normForeign, nErr := pf.NormalizeToken(foreign); nErr == nil && !containsStringToken(afterRefs.Tokens, normForeign) {
					return fmt.Errorf("baseline external PF token %s missing after release verification", normForeign)
				}
			}
			st.PFReferenceToken = ""
			st.PFOwnershipState = runtime.PFOwnershipNone
			if st.RecoveryStage != runtime.RecoveryStageRecovering &&
				!st.PFAnchorLoaded && !st.B2RootHooksLoaded && !st.L2TakeoverActive && st.SysctlBefore.ModifiedCount() == 0 {
				st.RecoveryStage = runtime.RecoveryStageClean
			}
			if err := saveRecoveryState(st); err != nil {
				return err
			}
			st.JournalSeq = owner.lastJournalSeq
			return cleanupRecoveryStateIfClean(st)
		},
		l2:            opts.L2Controller,
		l2SendRestore: opts.L2SendRestore,
		setL2State: func(active bool, peers []runtime.L2RecoveryPeer) error {
			st, exists, err := loadRecoveryState()
			if err != nil {
				return err
			}
			if !active && len(peers) == 0 && !exists {
				return nil
			}
			st.L2TakeoverActive = active
			if active {
				if len(peers) > 0 {
					st.L2RecoveryPeers = append([]runtime.L2RecoveryPeer(nil), peers...)
				}
				if st.RecoveryStage == "" || st.RecoveryStage == runtime.RecoveryStageClean {
					st.RecoveryStage = runtime.RecoveryStageActive
				}
			} else {
				st.L2RecoveryPeers = nil
			}
			if err := saveRecoveryState(st); err != nil {
				return err
			}
			st.JournalSeq = owner.lastJournalSeq
			return cleanupRecoveryStateIfClean(st)
		},
		getL2Peers: func() ([]runtime.L2RecoveryPeer, error) {
			st, exists, err := loadRecoveryState()
			if err != nil || !exists {
				return nil, err
			}
			return append([]runtime.L2RecoveryPeer(nil), st.L2RecoveryPeers...), nil
		},
	}
	pOps.sysctlSnapshotEnable = func(ctx context.Context) (string, error) {
		return pOps.sysctlSnapshotEnableChoice(ctx, cfg.Gateway.SelectiveL2())
	}
	pOps.pfSyncSelected = func(ctx context.Context, anchorName string, entries []string) error {
		return pOps.pfSyncTable(ctx, anchorName, "fw_selected_v4", entries)
	}
	if syncer, ok := opts.L2Controller.(interface {
		SyncTargets(context.Context, []l2takeover.TakeoverTarget) error
	}); ok {
		pOps.l2SyncTarget = syncer.SyncTargets
	}
	owner.primitiveOps = pOps
	owner.recoverPaths = &paths
	owner.pfMgrForRecovery = &pfMgr
	owner.pfConfPath = pfConfPath
	owner.appleAnchorPath = appleAnchorPath
	return owner, nil
}

func containsStringToken(tokens []string, target string) bool {
	for _, t := range tokens {
		if norm, err := pf.NormalizeToken(t); err == nil && norm == target {
			return true
		}
	}
	return false
}

// StartupRecover runs mandatory crash recovery BEFORE opening the Unix socket.
func (p *ProductionOwner) StartupRecover(ctx context.Context) error {
	return p.RecoverInterruptedState(ctx)
}

// RecoverInterruptedState executes crash / abnormal-exit recovery from
// state.json and runtime-recovery.json, reconciling PF acquiring windows
// cleanly while never touching foreign PF tokens.
func (p *ProductionOwner) RecoverInterruptedState(ctx context.Context) error {
	releaseLock, lockErr := p.acquireLifecycleExclusion()
	if lockErr != nil {
		return lockErr
	}
	defer releaseLock()
	if p.mu == nil {
		p.mu = &sync.Mutex{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	ops := p.primitiveOps
	if ops == nil || p.pfMgrForRecovery == nil || p.recoverPaths == nil {
		return fmt.Errorf("owner recovery dependencies not initialized")
	}
	paths := *p.recoverPaths
	pfMgr := *p.pfMgrForRecovery
	statePath := paths.StateFile
	recoveryPath := paths.RecoveryFile
	if recoveryPath == "" {
		recoveryPath = filepath.Join(p.root, "runtime", "runtime-recovery.json")
	}
	snapPath := paths.SysctlSnapshotFile
	if snapPath == "" {
		snapPath = filepath.Join(p.root, "runtime", "sysctl-snapshot.json")
	}

	st, journalMeta, err := runtime.LoadAuthoritativeState(statePath, recoveryPath)
	if err != nil {
		return err
	}
	if journalMeta.Exists && st.JournalSeq > p.lastJournalSeq {
		p.lastJournalSeq = st.JournalSeq
	}
	diskSnap, snapExists, snapErr := runtime.LoadSysctlSnapshot(snapPath)
	if snapErr != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: load sysctl snapshot %s: %w", snapPath, snapErr)
	}

	// Cross-check state files and sysctl-snapshot.json even before proceeding.
	if !journalMeta.Exists {
		if snapExists {
			if !sysctlSnapshotHasOwnership(diskSnap) {
				return fmt.Errorf("RECOVERY_REQUIRED: orphan sysctl snapshot %s lacks determinable FlowWatch ownership", snapPath)
			}
			if ops.sysctlRestore == nil {
				return fmt.Errorf("RECOVERY_REQUIRED: sysctl restore backend unavailable for orphan snapshot")
			}
			if _, err := ops.sysctlRestore(ctx); err != nil {
				return err
			}
		}
		if loaded, lErr := pfMgr.Loaded(pf.PathBAnchorName); lErr != nil || loaded {
			return fmt.Errorf("RECOVERY_REQUIRED: verify PF anchor %s state failed (loaded=%t err=%v)", pf.PathBAnchorName, loaded, lErr)
		}
		if hasRoot, rErr := pfMgr.RootHasFlowWatchAnchor(); rErr != nil || hasRoot {
			return fmt.Errorf("RECOVERY_REQUIRED: verify B2 root anchor %s failed (present=%t err=%v)", pf.PathBAnchorName, hasRoot, rErr)
		}
		return nil
	}

	if st.SysctlSnapshotWritten && !snapExists && st.SysctlBefore != nil && st.SysctlBefore.ModifiedCount() > 0 {
		return fmt.Errorf("RECOVERY_REQUIRED: expected sysctl-snapshot.json is missing at %s", snapPath)
	}
	if snapExists && st.SysctlBefore != nil {
		if cErr := sysctlStateAndSnapshotContradict(st.SysctlBefore, *diskSnap); cErr != nil {
			return cErr
		}
	}
	if snapExists {
		st.SysctlBefore = chooseAuthoritativeSysctlSnapshot(p.activeSysctlSnap, st.SysctlBefore, diskSnap)
	}

	saveBoth := func(s *runtime.State) error {
		saved, saveErr := runtime.SaveAuthoritativeState(statePath, recoveryPath, *s, p.lastJournalSeq)
		if saved.JournalSeq > p.lastJournalSeq {
			p.lastJournalSeq = saved.JournalSeq
		}
		*s = saved
		return saveErr
	}

	bootFn := p.bootSessionID
	if bootFn == nil {
		bootFn = runtime.BootSessionID
	}
	currentBoot, err := bootFn()
	if err != nil {
		return err
	}
	if st.BootSessionID == "" || st.BootSessionID != currentBoot {
		// Across host reboot: fail closed on ANY PF query error before cleanup.
		refs, refErr := pfMgr.References()
		if refErr != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: verify PF references across boot session: %w", refErr)
		}
		if st.PFReferenceToken != "" && containsStringToken(refs.Tokens, st.PFReferenceToken) {
			return fmt.Errorf("RECOVERY_REQUIRED: stale PF token %s unexpectedly active across boot session", st.PFReferenceToken)
		}
		anchorToCheck := strings.TrimSpace(st.PFAnchorName)
		if anchorToCheck == "" {
			anchorToCheck = pf.PathBAnchorName
		}
		if loaded, loadErr := pfMgr.Loaded(anchorToCheck); loadErr != nil || loaded {
			return fmt.Errorf("RECOVERY_REQUIRED: verify PF anchor %s across boot session (loaded=%t err=%v)", anchorToCheck, loaded, loadErr)
		}
		if anchorToCheck != pf.PathBAnchorName {
			if loaded, loadErr := pfMgr.Loaded(pf.PathBAnchorName); loadErr != nil || loaded {
				return fmt.Errorf("RECOVERY_REQUIRED: verify PF anchor %s across boot session (loaded=%t err=%v)", pf.PathBAnchorName, loaded, loadErr)
			}
		}
		if hasRoot, rootErr := pfMgr.RootHasFlowWatchAnchor(); rootErr != nil || hasRoot {
			return fmt.Errorf("RECOVERY_REQUIRED: verify B2 root anchor %s across boot session (present=%t err=%v)", pf.PathBAnchorName, hasRoot, rootErr)
		}
		if err := runtime.RemoveState(statePath); err != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: remove stale state file across boot session: %w", err)
		}
		if err := runtime.RemoveState(recoveryPath); err != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: remove stale recovery file across boot session: %w", err)
		}
		if err := runtime.RemoveState(snapPath); err != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: remove stale sysctl snapshot across boot session: %w", err)
		}
		return nil
	}

	st.RecoveryStage = runtime.RecoveryStageRecovering
	if err := saveBoth(&st); err != nil {
		return err
	}

	// Reconcile interrupted PF acquiring window BEFORE unloading/releasing PF.
	if st.PFOwnershipState == runtime.PFOwnershipAcquiring {
		liveRefs, err := pfMgr.References()
		if err != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: reconcile acquiring read PF references: %w", err)
		}
		for _, beforeTok := range st.PFReferencesBefore {
			if normBefore, nErr := pf.NormalizeToken(beforeTok); nErr == nil && !containsStringToken(liveRefs.Tokens, normBefore) {
				st.RecoveryStage = runtime.RecoveryStageRecoveryRequired
				if sErr := saveBoth(&st); sErr != nil {
					return fmt.Errorf("RECOVERY_REQUIRED: baseline PF token %s missing AND persist error: %v", normBefore, sErr)
				}
				return fmt.Errorf("RECOVERY_REQUIRED: baseline PF token %s missing during acquiring reconciliation", normBefore)
			}
		}
		beforeSet := map[string]struct{}{}
		for _, beforeTok := range st.PFReferencesBefore {
			if normBefore, nErr := pf.NormalizeToken(beforeTok); nErr == nil {
				beforeSet[normBefore] = struct{}{}
			}
		}
		var added []string
		for _, liveTok := range liveRefs.Tokens {
			normLive, nErr := pf.NormalizeToken(liveTok)
			if nErr != nil {
				continue
			}
			if _, existed := beforeSet[normLive]; !existed {
				added = append(added, normLive)
			}
		}
		switch len(added) {
		case 0:
			st.PFOwnershipState = runtime.PFOwnershipNone
			st.PFReferenceToken = ""
			st.PFTokenProof = nil
			if err := saveBoth(&st); err != nil {
				return err
			}
		case 1:
			if vErr := verifyAcquiringTokenOwnership(st.PFTokenProof, added[0], liveRefs.Entries); vErr != nil {
				st.RecoveryStage = runtime.RecoveryStageRecoveryRequired
				if sErr := saveBoth(&st); sErr != nil {
					return fmt.Errorf("RECOVERY_REQUIRED: %v AND persist error: %v", vErr, sErr)
				}
				return fmt.Errorf("RECOVERY_REQUIRED: %v", vErr)
			}
			st.PFReferenceToken = added[0]
			st.PFOwnershipState = runtime.PFOwnershipOwned
			if err := saveBoth(&st); err != nil {
				return err
			}
		default:
			st.RecoveryStage = runtime.RecoveryStageRecoveryRequired
			if sErr := saveBoth(&st); sErr != nil {
				return fmt.Errorf("RECOVERY_REQUIRED: ambiguous PF acquiring state (%d new tokens %v) AND persist error: %v", len(added), added, sErr)
			}
			return fmt.Errorf("RECOVERY_REQUIRED: ambiguous PF acquiring state (%d new tokens %v)", len(added), added)
		}
	}

	_, l2Disabled := ops.l2.(l2takeover.DisabledController)
	if (st.L2TakeoverActive && ops.l2 != nil && !l2Disabled) || len(st.L2RecoveryPeers) > 0 {
		var restoreSent int
		if ops.l2 != nil && !l2Disabled {
			var before int
			if sp, ok := ops.l2.(interface{ LastStats() l2takeover.WorkerStats }); ok {
				before = sp.LastStats().ARPRestoreSent
			}
			if err := ops.l2.ReleaseAll(); err != nil {
				return err
			}
			if sp, ok := ops.l2.(interface{ LastStats() l2takeover.WorkerStats }); ok {
				after := sp.LastStats().ARPRestoreSent
				if after > before {
					restoreSent = after - before
				}
			}
		}
		if restoreSent == 0 && len(st.L2RecoveryPeers) > 0 {
			sendFn := resolveL2RestoreSender(ops.l2SendRestore, ops.l2)
			if err := sendRestoreFramesForPeers(st.L2RecoveryPeers, sendFn); err != nil {
				return fmt.Errorf("RECOVERY_REQUIRED: transmit L2 restore frames: %w", err)
			}
		}
		st.L2TakeoverActive = false
		st.L2RecoveryPeers = nil
		if err := saveBoth(&st); err != nil {
			return err
		}
	}

	if anchorName := strings.TrimSpace(st.PFAnchorName); anchorName != "" || st.PFAnchorLoaded {
		if anchorName == "" {
			anchorName = pf.PathBAnchorName
		}
		loaded, loadErr := pfMgr.Loaded(anchorName)
		if loadErr != nil {
			return fmt.Errorf("RECOVERY_REQUIRED: verify PF anchor %s state during recovery: %w", anchorName, loadErr)
		}
		if loaded {
			if ops.pfUnloadAnchor == nil {
				return fmt.Errorf("RECOVERY_REQUIRED: PF anchor %s loaded but unload backend unavailable", anchorName)
			}
			if err := pfMgr.UnloadAnchor(anchorName); err != nil {
				return fmt.Errorf("RECOVERY_REQUIRED: unload PF anchor %s: %w", anchorName, err)
			}
			stillLoaded, checkErr := pfMgr.Loaded(anchorName)
			if checkErr != nil || stillLoaded {
				return fmt.Errorf("RECOVERY_REQUIRED: PF anchor %s remains loaded after crash recovery (loaded=%t err=%v)", anchorName, stillLoaded, checkErr)
			}
		}
		st.PFAnchorLoaded = false
		if err := saveBoth(&st); err != nil {
			return err
		}
	}

	// Strictly fail-closed on RootHasFlowWatchAnchor regardless of B2RootHooksLoaded.
	hasRootHook, hookErr := pfMgr.RootHasFlowWatchAnchor()
	if hookErr != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: verify B2 root hooks during recovery: %w", hookErr)
	}
	if hasRootHook || st.B2RootHooksLoaded {
		if hasRootHook {
			if ops.pfB2RootRollback == nil {
				return fmt.Errorf("RECOVERY_REQUIRED: B2 root hooks active but rollback handler unavailable")
			}
			if _, rbErr := ops.pfB2RootRollback(ctx); rbErr != nil {
				return rbErr
			}
		}
		// Refresh authoritative state in case pfB2RootRollback updated/cleaned it.
		latest, latestMeta, lErr := runtime.LoadAuthoritativeState(statePath, recoveryPath)
		if lErr != nil {
			return lErr
		}
		if latestMeta.Exists {
			st = latest
			st.B2RootHooksLoaded = false
			if err := saveBoth(&st); err != nil {
				return err
			}
		}
	}

	if st.PFReferenceToken != "" {
		if ops.pfRelease == nil {
			return fmt.Errorf("RECOVERY_REQUIRED: PF token %s owned but release handler unavailable", st.PFReferenceToken)
		}
		if err := ops.pfRelease(ctx, st.PFReferenceToken); err != nil {
			return err
		}
		latest, latestMeta, lErr := runtime.LoadAuthoritativeState(statePath, recoveryPath)
		if lErr != nil {
			return lErr
		}
		if latestMeta.Exists {
			st = latest
			if st.JournalSeq > p.lastJournalSeq {
				p.lastJournalSeq = st.JournalSeq
			}
		} else {
			st.PFReferenceToken = ""
			st.PFOwnershipState = runtime.PFOwnershipNone
		}
	}

	if (st.SysctlBefore != nil && st.SysctlBefore.ModifiedCount() > 0) || snapExists {
		if ops.sysctlRestore == nil {
			return fmt.Errorf("RECOVERY_REQUIRED: sysctl restore handler unavailable")
		}
		if _, err := ops.sysctlRestore(ctx); err != nil {
			return err
		}
		st.SysctlBefore = nil
		st.SysctlSnapshotWritten = false
	}

	// Final fail-closed verification of recovered clean state before removing recovery markers.
	refs, refErr := pfMgr.References()
	if refErr != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: final PF reference verification failed: %w", refErr)
	}
	if st.PFReferenceToken != "" && containsStringToken(refs.Tokens, st.PFReferenceToken) {
		return fmt.Errorf("RECOVERY_REQUIRED: owned PF token %s still present after recovery", st.PFReferenceToken)
	}
	loaded, loadErr := pfMgr.Loaded(pf.PathBAnchorName)
	if loadErr != nil || loaded {
		return fmt.Errorf("RECOVERY_REQUIRED: final PF anchor %s check failed (loaded=%t err=%v)", pf.PathBAnchorName, loaded, loadErr)
	}
	rootHas, rootErr := pfMgr.RootHasFlowWatchAnchor()
	if rootErr != nil || rootHas {
		return fmt.Errorf("RECOVERY_REQUIRED: final B2 root anchor %s check failed (present=%t err=%v)", pf.PathBAnchorName, rootHas, rootErr)
	}

	if err := runtime.RemoveState(statePath); err != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: remove state file after recovery: %w", err)
	}
	if err := runtime.RemoveState(recoveryPath); err != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: remove recovery file after recovery: %w", err)
	}
	if err := runtime.RemoveState(snapPath); err != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: remove sysctl snapshot after recovery: %w", err)
	}
	return nil
}

func chooseAuthoritativeSysctlSnapshot(active, stateSnap, diskSnap *runtime.SysctlSnapshot) *runtime.SysctlSnapshot {
	if active != nil {
		return active
	}
	if stateSnap != nil && diskSnap == nil {
		return stateSnap
	}
	if stateSnap == nil && diskSnap != nil {
		return diskSnap
	}
	if stateSnap == nil && diskSnap == nil {
		return nil
	}
	// When both exist and are consistent, prefer whichever cleared IntentPending/Modified more recently.
	if diskSnap.ModifiedCount() < stateSnap.ModifiedCount() {
		return diskSnap
	}
	if sysctlPendingCount(diskSnap) < sysctlPendingCount(stateSnap) {
		return diskSnap
	}
	return stateSnap
}

func sysctlPendingCount(s *runtime.SysctlSnapshot) int {
	if s == nil {
		return 0
	}
	n := 0
	for _, k := range []*runtime.SysctlKeySnapshot{&s.IPv4Forwarding, s.IPv4Redirect, s.IPv6Forwarding, s.IPv6Redirect} {
		if k != nil && k.IntentPending {
			n++
		}
	}
	return n
}

func sysctlSnapshotHasOwnership(snap *runtime.SysctlSnapshot) bool {
	if snap == nil {
		return false
	}
	hasOwner := snap.Owner == sysctl.SysctlRestoreOwnerFlowWatch
	for _, k := range []*runtime.SysctlKeySnapshot{&snap.IPv4Forwarding, snap.IPv4Redirect, snap.IPv6Forwarding, snap.IPv6Redirect} {
		if k == nil {
			continue
		}
		if k.RestoreOwner == sysctl.SysctlRestoreOwnerFlowWatch {
			hasOwner = true
		}
		if k.Modified || k.IntentPending {
			if strings.TrimSpace(k.Key) == "" || strings.TrimSpace(k.Before) == "" {
				return false
			}
			if strings.TrimSpace(k.Target) == "" && strings.TrimSpace(k.Applied) == "" {
				return false
			}
		}
	}
	return hasOwner
}

func sysctlStateAndSnapshotContradict(stateSnap *runtime.SysctlSnapshot, diskSnap runtime.SysctlSnapshot) error {
	if stateSnap == nil {
		return nil
	}
	if stateSnap.Owner != "" && diskSnap.Owner != "" && stateSnap.Owner != diskSnap.Owner {
		return fmt.Errorf("RECOVERY_REQUIRED: state sysctl owner %q contradicts snapshot owner %q", stateSnap.Owner, diskSnap.Owner)
	}
	checkKey := func(label string, sk, dk *runtime.SysctlKeySnapshot) error {
		if (sk == nil) != (dk == nil) {
			if (sk != nil && (sk.Modified || sk.IntentPending)) || (dk != nil && (dk.Modified || dk.IntentPending)) {
				return fmt.Errorf("RECOVERY_REQUIRED: %s presence contradicts between state and snapshot", label)
			}
			return nil
		}
		if sk == nil {
			return nil
		}
		if sk.Key != "" && dk.Key != "" && sk.Key != dk.Key {
			return fmt.Errorf("RECOVERY_REQUIRED: %s key mismatch (%q vs %q)", label, sk.Key, dk.Key)
		}
		if sk.Before != "" && dk.Before != "" && strings.TrimSpace(sk.Before) != strings.TrimSpace(dk.Before) {
			return fmt.Errorf("RECOVERY_REQUIRED: %s before mismatch (%q vs %q)", label, sk.Before, dk.Before)
		}
		sTgt := strings.TrimSpace(sk.Target)
		if sTgt == "" {
			sTgt = strings.TrimSpace(sk.Applied)
		}
		dTgt := strings.TrimSpace(dk.Target)
		if dTgt == "" {
			dTgt = strings.TrimSpace(dk.Applied)
		}
		if sTgt != "" && dTgt != "" && sTgt != dTgt {
			return fmt.Errorf("RECOVERY_REQUIRED: %s target/applied mismatch (%q vs %q)", label, sTgt, dTgt)
		}
		return nil
	}
	if err := checkKey("ipv4_forwarding", &stateSnap.IPv4Forwarding, &diskSnap.IPv4Forwarding); err != nil {
		return err
	}
	if err := checkKey("ipv4_redirect", stateSnap.IPv4Redirect, diskSnap.IPv4Redirect); err != nil {
		return err
	}
	if err := checkKey("ipv6_forwarding", stateSnap.IPv6Forwarding, diskSnap.IPv6Forwarding); err != nil {
		return err
	}
	return checkKey("ipv6_redirect", stateSnap.IPv6Redirect, diskSnap.IPv6Redirect)
}

// ExecutePrimitive validates and dispatches a closed fixed helper primitive
// through the single ProductionOwner lifecycle boundary. In P1, L2 primitives
// deterministically report Disabled status without touching /dev/bpf*.
func (p *ProductionOwner) ExecutePrimitive(ctx context.Context, req HelperPrimitiveRequest) OwnerBoundaryResponse {
	response := OwnerBoundaryResponse{
		ContractVersion: OwnerBoundaryContractVersion,
		Operation:       OwnerOperationHelperPrimitive,
	}
	if req.ContractVersion != OwnerBoundaryContractVersion {
		return ownerFailure(response, OwnerErrorProtocol, "unsupported helper primitive contract version", nil)
	}
	if err := ValidateHelperPrimitiveRequest(req); err != nil {
		return ownerFailure(response, OwnerErrorInvalidOperation, err.Error(), nil)
	}
	releaseLock, lockErr := p.acquireLifecycleExclusion()
	if lockErr != nil {
		return ownerFailure(response, OwnerErrorOwnerConflict, lockErr.Error(), nil)
	}
	defer releaseLock()

	if p.mu == nil {
		p.mu = &sync.Mutex{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.recoverPaths != nil {
		if jState, jMeta, jErr := runtime.LoadAuthoritativeState(p.recoverPaths.StateFile, p.recoverPaths.RecoveryFile); jErr != nil {
			if isWideningOrUnsafeInRecoveryRequired(req) {
				return ownerFailure(response, OwnerErrorOwnerConflict, jErr.Error(), nil)
			}
		} else if jMeta.Exists && jState.RecoveryStage == runtime.RecoveryStageRecoveryRequired {
			if isWideningOrUnsafeInRecoveryRequired(req) {
				return ownerFailure(response, OwnerErrorOwnerConflict, "RECOVERY_REQUIRED: owner helper is locked against takeover expansion or unsafe release until recovery clears", nil)
			}
		}
	}

	ops := p.primitiveOps
	if ops == nil {
		ops = &ownerPrimitiveOps{}
	}

	disabledL2Response := func() OwnerBoundaryResponse {
		response.OK = false
		response.Result = "DISABLED"
		response.ErrorCode = OwnerErrorFeatureDisabled
		response.Message = l2takeover.ErrRealBPFTakeoverDisabled.Error()
		response.PrimitiveResult = &OwnerPrimitiveResult{
			Primitive: req.Primitive,
			Status:    "DISABLED",
			Detail:    l2takeover.ErrRealBPFTakeoverDisabled.Error(),
		}
		return response
	}

	uninitializedPrimitive := func(name HelperPrimitiveOp) OwnerBoundaryResponse {
		response.OK = false
		response.Result = "UNAVAILABLE"
		response.ErrorCode = OwnerErrorOwnerUnavailable
		response.Message = fmt.Sprintf("helper primitive %s backend is not wired for live host execution in P1", name)
		response.PrimitiveResult = &OwnerPrimitiveResult{
			Primitive: name,
			Status:    "UNAVAILABLE",
			Detail:    response.Message,
		}
		return response
	}

	switch req.Primitive {
	case HelperPrimitiveL2TakeoverPrepare, HelperPrimitiveL2TakeoverSync, HelperPrimitiveL2TakeoverReleaseAll:
		if ops.l2 == nil {
			return disabledL2Response()
		}
		if _, isDisabled := ops.l2.(l2takeover.DisabledController); isDisabled {
			return disabledL2Response()
		}
		var err error
		var detail string
		switch req.Primitive {
		case HelperPrimitiveL2TakeoverReleaseAll:
			var before int
			if sp, ok := ops.l2.(interface{ LastStats() l2takeover.WorkerStats }); ok {
				before = sp.LastStats().ARPRestoreSent
			}
			err = ops.l2.ReleaseAll()
			if err == nil {
				var restoreSent int
				if sp, ok := ops.l2.(interface{ LastStats() l2takeover.WorkerStats }); ok {
					after := sp.LastStats().ARPRestoreSent
					if after > before {
						restoreSent = after - before
					}
				}
				if restoreSent == 0 && ops.getL2Peers != nil {
					if peers, pErr := ops.getL2Peers(); pErr != nil {
						err = pErr
					} else if len(peers) > 0 {
						sendFn := resolveL2RestoreSender(ops.l2SendRestore, ops.l2)
						err = sendRestoreFramesForPeers(peers, sendFn)
					}
				}
			}
			if err == nil && ops.setL2State != nil {
				err = ops.setL2State(false, nil)
			}
			if statsProvider, ok := ops.l2.(interface{ LastStats() l2takeover.WorkerStats }); ok {
				st := statsProvider.LastStats()
				detail = fmt.Sprintf("arp_announce=%d arp_restore=%d ndp_announce=%d ndp_restore=%d lease_exp=%d",
					st.ARPAnnounceSent, st.ARPRestoreSent, st.NDPAnnounceSent, st.NDPRestoreSent, st.LeaseExpirations)
			}
		default:
			if req.Primitive == HelperPrimitiveL2TakeoverPrepare {
				spec := l2takeover.PrepareSpec{
					Interface:  req.Interface,
					GatewayIP:  req.GatewayIP,
					GatewayMAC: req.GatewayMAC,
					RouterIP:   req.RouterIP,
					RouterMAC:  req.RouterMAC,
				}
				err = ops.l2.Prepare(spec)
				if err == nil {
					copied := spec
					ops.l2PrepareSpec = &copied
				}
			} else {
				var targets []l2takeover.TakeoverTarget
				if req.ClientMAC != "" {
					parsed, parseErr := l2takeover.ParseTargetHost(req.ClientIPv4, req.ClientMAC)
					if parseErr != nil {
						response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: parseErr.Error()}
						return ownerFailure(response, OwnerErrorInvalidOperation, parseErr.Error(), nil)
					}
					targets = append(targets, l2takeover.TakeoverTarget{
						ID:       parsed.MAC.String(),
						ClientIP: parsed.IPv4,
						ClientV6: net.ParseIP(strings.TrimSpace(req.ClientIPv6)),
						MAC:      parsed.MAC,
					})
				}
				if len(targets) > 0 && ops.setL2State != nil {
					peers := buildL2RecoveryPeers(ops.l2PrepareSpec, req, targets)
					err = ops.setL2State(true, peers)
				}
				if err == nil {
					if ops.l2SyncTarget != nil {
						err = ops.l2SyncTarget(ctx, targets)
					} else {
						var hosts []l2takeover.TargetHost
						for _, t := range targets {
							hosts = append(hosts, l2takeover.TargetHost{IPv4: t.ClientIP, MAC: t.MAC})
						}
						err = ops.l2.SyncSelected(hosts)
					}
				}
				if err == nil && len(targets) == 0 && ops.setL2State != nil {
					err = ops.setL2State(false, nil)
				}
			}
		}
		if err != nil {
			if err == l2takeover.ErrRealBPFTakeoverDisabled {
				return disabledL2Response()
			}
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitiveSysctlSnapshotEnable:
		if ops.sysctlSnapshotEnable == nil && ops.sysctlSnapshotEnableChoice == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		var detail string
		var err error
		if req.DisableRedirect != nil && ops.sysctlSnapshotEnableChoice != nil {
			detail, err = ops.sysctlSnapshotEnableChoice(ctx, *req.DisableRedirect)
		} else if ops.sysctlSnapshotEnable != nil {
			detail, err = ops.sysctlSnapshotEnable(ctx)
		} else {
			detail, err = ops.sysctlSnapshotEnableChoice(ctx, true)
		}
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitiveSysctlRestore:
		if ops.sysctlRestore == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		detail, err := ops.sysctlRestore(ctx)
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitivePFOwnershipAcquire:
		if ops.pfAcquire == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		token, err := ops.pfAcquire(ctx)
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Token: token}
		return response

	case HelperPrimitivePFAnchorLoad:
		if ops.pfLoadAnchor == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		if err := ops.pfLoadAnchor(ctx, req.AnchorName); err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: req.AnchorName}
		return response

	case HelperPrimitivePathBAnchorLoad:
		if ops.pfLoadPathBAnchor == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		if err := ops.pfLoadPathBAnchor(ctx, pathBSpecFromRequest(req)); err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: req.AnchorName}
		return response

	case HelperPrimitiveB2PreflightCapture:
		if ops.pfB2PreflightCapture == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		detail, err := ops.pfB2PreflightCapture(ctx)
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitiveB2RootLoad:
		if ops.pfB2RootLoad == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		var childSpec *pf.PathBSpec
		if req.ClientIPv4 != "" || req.ClientIPv6 != "" || req.FullTraffic || len(req.SelectedIPv4) > 0 {
			s := pathBSpecFromRequest(req)
			childSpec = &s
		}
		detail, err := ops.pfB2RootLoad(ctx, childSpec)
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitiveB2RootRollback:
		if ops.pfB2RootRollback == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		detail, err := ops.pfB2RootRollback(ctx)
		if err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: detail}
		return response

	case HelperPrimitivePFTableSyncSelected:
		if ops.pfSyncSelected == nil && ops.pfSyncTable == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		var syncErr error
		if ops.pfSyncTable != nil && req.TableName != "" {
			syncErr = ops.pfSyncTable(ctx, req.AnchorName, req.TableName, append([]string(nil), req.SelectedIPv4...))
		} else {
			syncErr = ops.pfSyncSelected(ctx, req.AnchorName, append([]string(nil), req.SelectedIPv4...))
		}
		if syncErr != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: syncErr.Error()}
			return ownerFailure(response, OwnerErrorInternal, syncErr.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: fmt.Sprintf("count=%d", len(req.SelectedIPv4))}
		return response

	case HelperPrimitivePFAnchorUnload:
		if ops.pfUnloadAnchor == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		if err := ops.pfUnloadAnchor(ctx, req.AnchorName); err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Detail: req.AnchorName}
		return response

	case HelperPrimitivePFOwnershipRelease:
		if ops.pfRelease == nil {
			return uninitializedPrimitive(req.Primitive)
		}
		if err := ops.pfRelease(ctx, req.PFToken); err != nil {
			response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "FAILED", Detail: err.Error()}
			return ownerFailure(response, OwnerErrorInternal, err.Error(), nil)
		}
		response.OK = true
		response.Result = "EXECUTED"
		response.PrimitiveResult = &OwnerPrimitiveResult{Primitive: req.Primitive, Status: "EXECUTED", Token: req.PFToken}
		return response
	}

	return ownerFailure(response, OwnerErrorInvalidOperation, "helper primitive is outside the fixed allowlist", nil)
}

func verifyAcquiringTokenOwnership(proof *runtime.PFTokenProof, addedToken string, liveEntries []pf.ReferenceEntry) error {
	if proof == nil || strings.TrimSpace(proof.Token) == "" {
		return fmt.Errorf("unverified new PF token %s during acquiring window without pfctl -E proof (refusing pfctl -X on possible third-party token)", addedToken)
	}
	normProof, err := pf.NormalizeToken(proof.Token)
	if err != nil {
		return fmt.Errorf("invalid persisted PF token proof: %w", err)
	}
	if normProof != addedToken {
		return fmt.Errorf("live added PF token %s does not match persisted proof token %s (refusing pfctl -X)", addedToken, normProof)
	}
	if proof.Source != "pfctl_E_output" {
		return fmt.Errorf("untrusted PF token proof source %q for token %s", proof.Source, addedToken)
	}
	for _, entry := range liveEntries {
		if entry.Token != addedToken {
			continue
		}
		procLower := strings.ToLower(strings.TrimSpace(entry.ProcessName))
		switch procLower {
		case "pfd", "internetsharing", "socketfilterfw", "natd", "thirdparty", "external":
			return fmt.Errorf("PF token %s belongs to external process %q (PID %s); refusing pfctl -X", addedToken, entry.ProcessName, entry.PID)
		}
		if proof.ProcessName != "" && entry.ProcessName != "" && !strings.EqualFold(proof.ProcessName, entry.ProcessName) {
			return fmt.Errorf("PF token %s live process %q mismatches proof %q", addedToken, entry.ProcessName, proof.ProcessName)
		}
		if proof.PID != "" && entry.PID != "" && proof.PID != entry.PID {
			return fmt.Errorf("PF token %s live PID %s mismatches proof PID %s", addedToken, entry.PID, proof.PID)
		}
	}
	return nil
}

func sysctlSnapshotDisablesRedirect(snap runtime.SysctlSnapshot) bool {
	if snap.DisableRedirect != nil {
		return *snap.DisableRedirect
	}
	if snap.IPv4Redirect != nil {
		t := strings.TrimSpace(snap.IPv4Redirect.Target)
		if t == "" {
			t = strings.TrimSpace(snap.IPv4Redirect.Applied)
		}
		if t == "0" {
			return true
		}
	}
	return false
}

func verifyExistingSysctlTransaction(runner sysctl.Runner, snap runtime.SysctlSnapshot) error {
	mgr := sysctl.NewWithRunner(runner)
	checkSnap := snap
	if checkSnap.ModifiedCount() == 0 {
		cur, err := mgr.Current()
		if err != nil {
			return fmt.Errorf("verify active sysctl state: %w", err)
		}
		if strings.TrimSpace(cur) != strings.TrimSpace(snap.IPv4Forwarding.Before) {
			return fmt.Errorf("RECOVERY_REQUIRED: sysctl forwarding drifted externally (%q != %q)", cur, snap.IPv4Forwarding.Before)
		}
		return nil
	}
	if err := mgr.Check(); err != nil {
		return err
	}
	for _, entry := range []*runtime.SysctlKeySnapshot{&checkSnap.IPv4Forwarding, checkSnap.IPv4Redirect, checkSnap.IPv6Forwarding, checkSnap.IPv6Redirect} {
		if entry == nil || (!entry.Modified && !entry.IntentPending) {
			continue
		}
		if entry.IntentPending {
			return fmt.Errorf("RECOVERY_REQUIRED: incomplete sysctl transaction on %s; run StartupRecover first", entry.Key)
		}
		expected := strings.TrimSpace(entry.Applied)
		if expected == "" {
			expected = strings.TrimSpace(entry.Target)
		}
		curRaw, err := sysctlReadKey(runner, entry.Key)
		if err != nil {
			return fmt.Errorf("verify active sysctl %s: %w", entry.Key, err)
		}
		if strings.TrimSpace(curRaw) != expected {
			return fmt.Errorf("RECOVERY_REQUIRED: active sysctl %s drifted externally (got=%q expected=%q)", entry.Key, strings.TrimSpace(curRaw), expected)
		}
	}
	return nil
}

func sysctlReadKey(runner sysctl.Runner, key string) (string, error) {
	return sysctl.NewWithRunner(runner).Read(key)
}

func isWideningOrUnsafeInRecoveryRequired(req HelperPrimitiveRequest) bool {
	switch req.Primitive {
	case HelperPrimitiveSysctlSnapshotEnable,
		HelperPrimitivePFOwnershipAcquire,
		HelperPrimitivePFAnchorLoad,
		HelperPrimitivePathBAnchorLoad,
		HelperPrimitiveB2RootLoad,
		HelperPrimitiveL2TakeoverPrepare,
		HelperPrimitiveL2TakeoverSync:
		return true
	case HelperPrimitivePFTableSyncSelected:
		return len(req.SelectedIPv4) > 0
	default:
		return false
	}
}

func buildL2RecoveryPeers(prepared *l2takeover.PrepareSpec, req HelperPrimitiveRequest, targets []l2takeover.TakeoverTarget) []runtime.L2RecoveryPeer {
	spec := l2takeover.PrepareSpec{
		Interface:  req.Interface,
		GatewayIP:  req.GatewayIP,
		GatewayMAC: req.GatewayMAC,
		RouterIP:   req.RouterIP,
		RouterMAC:  req.RouterMAC,
	}
	if prepared != nil {
		if spec.Interface == "" {
			spec.Interface = prepared.Interface
		}
		if spec.GatewayIP == "" {
			spec.GatewayIP = prepared.GatewayIP
		}
		if spec.GatewayMAC == "" {
			spec.GatewayMAC = prepared.GatewayMAC
		}
		if spec.RouterIP == "" {
			spec.RouterIP = prepared.RouterIP
		}
		if spec.RouterMAC == "" {
			spec.RouterMAC = prepared.RouterMAC
		}
	}
	peers := make([]runtime.L2RecoveryPeer, 0, len(targets))
	for _, t := range targets {
		if t.ClientIP == nil || len(t.MAC) == 0 {
			continue
		}
		peers = append(peers, runtime.L2RecoveryPeer{
			Interface:  spec.Interface,
			GatewayIP:  spec.GatewayIP,
			GatewayMAC: spec.GatewayMAC,
			RouterIP:   spec.RouterIP,
			RouterMAC:  spec.RouterMAC,
			ClientIPv4: t.ClientIP.String(),
			ClientMAC:  t.MAC.String(),
		})
	}
	return peers
}

func resolveL2RestoreSender(
	override func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error,
	ctrl l2takeover.Controller,
) func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error {
	if override != nil {
		return override
	}
	if restorer, ok := ctrl.(interface {
		SendRestoreFrames(l2takeover.PrepareSpec, []l2takeover.TargetHost) error
	}); ok {
		return restorer.SendRestoreFrames
	}
	return func(spec l2takeover.PrepareSpec, targets []l2takeover.TargetHost) error {
		tmp := l2takeover.NewLiveController(l2takeover.LiveControllerOptions{
			EnableIPv4ARP: true,
		})
		return tmp.SendRestoreFrames(spec, targets)
	}
}

func sendRestoreFramesForPeers(
	peers []runtime.L2RecoveryPeer,
	sendFn func(l2takeover.PrepareSpec, []l2takeover.TargetHost) error,
) error {
	if len(peers) == 0 || sendFn == nil {
		return nil
	}
	type specKey struct {
		Interface  string
		GatewayIP  string
		GatewayMAC string
		RouterIP   string
		RouterMAC  string
	}
	var order []specKey
	grouped := map[specKey][]l2takeover.TargetHost{}
	for _, peer := range peers {
		parsed, err := l2takeover.ParseTargetHost(peer.ClientIPv4, peer.ClientMAC)
		if err != nil {
			return fmt.Errorf("invalid persisted L2 recovery peer (%s / %s): %w", peer.ClientIPv4, peer.ClientMAC, err)
		}
		k := specKey{
			Interface:  peer.Interface,
			GatewayIP:  peer.GatewayIP,
			GatewayMAC: peer.GatewayMAC,
			RouterIP:   peer.RouterIP,
			RouterMAC:  peer.RouterMAC,
		}
		if _, seen := grouped[k]; !seen {
			order = append(order, k)
		}
		grouped[k] = append(grouped[k], parsed)
	}
	for _, k := range order {
		spec := l2takeover.PrepareSpec{
			Interface:  k.Interface,
			GatewayIP:  k.GatewayIP,
			GatewayMAC: k.GatewayMAC,
			RouterIP:   k.RouterIP,
			RouterMAC:  k.RouterMAC,
		}
		if err := sendFn(spec, grouped[k]); err != nil {
			return err
		}
	}
	return nil
}
