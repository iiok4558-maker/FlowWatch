package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/device"
	"open-mihomo-gateway/internal/dhcp"
	"open-mihomo-gateway/internal/l2takeover"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/pf"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/sysctl"
	"open-mihomo-gateway/internal/veee"
	"sync"
	"syscall"
)

type Manager struct {
	cfg   config.Config
	paths runtime.Paths
	deps  gatewayDeps
}

func New(cfg config.Config) Manager {
	return Manager{cfg: cfg, paths: runtime.NewPaths(cfg), deps: defaultGatewayDeps()}
}

type dhcpService interface {
	Check() error
	WriteConfig() error
	Start() (int, error)
	Stop(int) error
	Running(int) bool
}

type mihomoService interface {
	Check() error
	WriteConfig() error
	ValidateWrittenConfig() error
	Start() (int, error)
	Stop(int) error
	Running(int) bool
}

type pfService interface {
	Check() error
	WriteAnchor() error
	AnchorDigest() (string, error)
	Enabled() (bool, error)
	References() (pf.ReferenceSnapshot, error)
	AcquireReference(pf.ReferenceSnapshot) (string, error)
	ReleaseReference(string) error
	ReferencePresent(string) (bool, error)
	LoadAnchor() error
	UnloadAnchor(string) error
	Loaded(string) (bool, error)
}

type sysctlService interface {
	Check() error
	Current() (string, error)
	Enable() error
	Restore(string) error
}

// sysctlSnapshotService is an optional capability implemented by sysctl.Manager
// to capture and selectively restore forwarding and ICMP redirect keys without
// disturbing un-owned baseline values or legacy unit-test doubles.
type sysctlSnapshotService interface {
	SnapshotState(captureRedirect bool, captureIPv6 bool) (runtime.SysctlSnapshot, error)
	ApplySelectiveSnapshot(snapshot runtime.SysctlSnapshot, disableRedirect bool) (runtime.SysctlSnapshot, error)
	RestoreSnapshot(snapshot *runtime.SysctlSnapshot) error
}

type localSystemProxyService interface {
	Prepare(context.Context, string, int) (runtime.SystemProxySnapshot, error)
	Enable(context.Context, runtime.SystemProxySnapshot, int) error
	Restore(context.Context, runtime.SystemProxySnapshot) error
}

type gatewayDeps struct {
	geteuid             func() int
	loadState           func(string) (runtime.State, bool, error)
	saveState           func(string, runtime.State) error
	removeState         func(string) error
	ensure              func(runtime.Paths) error
	newDHCP             func(config.Config, runtime.Paths) dhcpService
	newMihomo           func(config.Config, runtime.Paths) mihomoService
	newPF               func(config.Config, runtime.Paths) pfService
	newSysctl           func() sysctlService
	newL2Takeover       func() l2takeover.Controller
	newLocalSystemProxy func() localSystemProxyService
	acquireLock         func(string) (func(), error)
	interfaces          func() ([]net.Interface, error)
	interfaceByName     func(string) (*net.Interface, error)
	interfaceAddrs      func(*net.Interface) ([]net.Addr, error)
	probeReservationIP  func(ip string, expectedMAC string) error
	resolveVeee         func(context.Context) (config.RuntimeProxyEndpoint, error)
	bootSessionID       func() (string, error)
	now                 func() time.Time
}

func defaultGatewayDeps() gatewayDeps {
	return gatewayDeps{
		geteuid:     os.Geteuid,
		loadState:   runtime.LoadState,
		saveState:   runtime.SaveState,
		removeState: runtime.RemoveState,
		ensure:      runtime.Ensure,
		newDHCP: func(cfg config.Config, paths runtime.Paths) dhcpService {
			return dhcp.New(cfg, paths)
		},
		newMihomo: func(cfg config.Config, paths runtime.Paths) mihomoService {
			return mihomo.New(cfg, paths)
		},
		newPF: func(cfg config.Config, paths runtime.Paths) pfService {
			return pf.New(cfg, paths)
		},
		newSysctl: func() sysctlService {
			return sysctl.New()
		},
		newL2Takeover: func() l2takeover.Controller {
			return l2takeover.DisabledController{}
		},
		newLocalSystemProxy: func() localSystemProxyService {
			return macosnetwork.SystemProxy{}
		},
		acquireLock:     acquireGatewayRuntimeLock,
		interfaces:      net.Interfaces,
		interfaceByName: net.InterfaceByName,
		interfaceAddrs: func(iface *net.Interface) ([]net.Addr, error) {
			return iface.Addrs()
		},
		probeReservationIP: probeReservationIPConflict,
		resolveVeee: func(ctx context.Context) (config.RuntimeProxyEndpoint, error) {
			result, err := veee.DefaultDetector().Resolve(ctx)
			if err != nil {
				return config.RuntimeProxyEndpoint{}, err
			}
			return config.RuntimeProxyEndpoint{Server: result.Endpoint.Host, Port: result.Endpoint.Port}, nil
		},
		bootSessionID: runtime.BootSessionID,
		now:           time.Now,
	}
}

func (m Manager) gatewayDeps() gatewayDeps {
	if m.deps.geteuid == nil {
		return defaultGatewayDeps()
	}
	deps := m.deps
	if deps.bootSessionID == nil {
		// Existing unit fixtures predate the OS1B dependency. Their deterministic
		// fallback never runs in production, where New() supplies runtime.BootSessionID.
		deps.bootSessionID = func() (string, error) { return "test-boot-session", nil }
	}
	if deps.resolveVeee == nil {
		deps.resolveVeee = defaultGatewayDeps().resolveVeee
	}
	if deps.newL2Takeover == nil {
		deps.newL2Takeover = defaultGatewayDeps().newL2Takeover
	}
	if deps.acquireLock == nil {
		deps.acquireLock = acquireGatewayRuntimeLock
	}
	return deps
}

func (m Manager) l2Takeover(deps gatewayDeps) l2takeover.Controller {
	if deps.newL2Takeover != nil {
		return deps.newL2Takeover()
	}
	return l2takeover.DisabledController{}
}

func (m Manager) localSystemProxy(deps gatewayDeps) localSystemProxyService {
	if deps.newLocalSystemProxy != nil {
		return deps.newLocalSystemProxy()
	}
	return macosnetwork.SystemProxy{}
}

func (m Manager) resolveEffectiveConfig(ctx context.Context, deps gatewayDeps) (config.Config, error) {
	if !m.cfg.UpstreamProxy.VeeeGlobal() {
		return m.cfg, nil
	}
	resolver := deps.resolveVeee
	if resolver == nil {
		resolver = defaultGatewayDeps().resolveVeee
	}
	endpoint, err := resolver(ctx)
	if err != nil {
		return config.Config{}, fmt.Errorf("Veee upstream is not ready; gateway remains stopped")
	}
	if endpoint.Server != "127.0.0.1" && endpoint.Server != "localhost" || endpoint.Port < 1 || endpoint.Port > 65535 {
		return config.Config{}, fmt.Errorf("Veee upstream returned an invalid loopback endpoint")
	}
	effective := m.cfg
	effective.UpstreamProxy.RuntimeEndpoint = &config.RuntimeProxyEndpoint{Server: endpoint.Server, Port: endpoint.Port}
	return effective, nil
}

func (m Manager) Start(ctx context.Context) error {
	deps := m.gatewayDeps()
	if deps.geteuid() != 0 {
		return fmt.Errorf("start requires sudo/root privileges")
	}
	releaseLock, lockErr := deps.acquireLock(m.lockPath())
	if lockErr != nil {
		return lockErr
	}
	defer releaseLock()
	bootID, err := deps.bootSessionID()
	if err != nil {
		return err
	}
	if existing, exists, err := deps.loadState(m.paths.StateFile); err != nil {
		return err
	} else if exists {
		if err := m.reconcileExistingState(ctx, bootID, existing, deps); err != nil {
			return err
		}
	}
	effectiveCfg, err := m.resolveEffectiveConfig(ctx, deps)
	if err != nil {
		return err
	}
	m.cfg = effectiveCfg
	if err := config.PrepareDevicePolicy(&m.cfg); err != nil {
		return err
	}
	if err := config.Validate(m.cfg); err != nil {
		return err
	}
	if err := deps.ensure(m.paths); err != nil {
		return err
	}

	dhcpManager := deps.newDHCP(m.cfg, m.paths)
	mihomoManager := deps.newMihomo(m.cfg, m.paths)
	pfManager := deps.newPF(m.cfg, m.paths)
	sysctlManager := deps.newSysctl()
	systemProxyManager := m.localSystemProxy(deps)
	if err := m.preflight(dhcpManager, mihomoManager, pfManager, sysctlManager, deps); err != nil {
		return err
	}
	if err := m.checkReservationConflicts(deps); err != nil {
		return err
	}
	var systemProxySnapshot *runtime.SystemProxySnapshot
	if m.cfg.LocalSystemProxy.Enabled {
		snapshot, err := systemProxyManager.Prepare(ctx, m.cfg.Gateway.UpstreamInterface, m.cfg.Mihomo.MixedPort)
		if err != nil {
			return fmt.Errorf("prepare local system proxy coordination: %w", err)
		}
		systemProxySnapshot = &snapshot
	}
	if err := mihomoManager.WriteConfig(); err != nil {
		return err
	}
	if err := dhcpManager.WriteConfig(); err != nil {
		return err
	}
	if err := pfManager.WriteAnchor(); err != nil {
		return err
	}
	if err := mihomoManager.ValidateWrittenConfig(); err != nil {
		return err
	}
	var ipForwardingBefore string
	var sysctlSnapshot *runtime.SysctlSnapshot
	if snapSvc, ok := sysctlManager.(sysctlSnapshotService); ok {
		selective := m.cfg.Gateway.SelectiveL2()
		snap, snapErr := snapSvc.SnapshotState(selective, selective)
		if snapErr != nil {
			return snapErr
		}
		ipForwardingBefore = snap.IPv4Forwarding.Before
		sysctlSnapshot = &snap
	} else {
		var curErr error
		ipForwardingBefore, curErr = sysctlManager.Current()
		if curErr != nil {
			return curErr
		}
	}
	pfEnabledBefore, err := pfManager.Enabled()
	if err != nil {
		return err
	}
	pfReferences, err := pfManager.References()
	if err != nil {
		return err
	}
	if pfReferences.PFEnabled != pfEnabledBefore {
		return fmt.Errorf("PF baseline changed during preflight")
	}
	anchorDigest, err := pfManager.AnchorDigest()
	if err != nil {
		return err
	}
	profileDigest, err := config.MihomoProfileDigest(m.cfg)
	if err != nil {
		return fmt.Errorf("digest imported mihomo profile: %w", err)
	}
	if bundle := m.cfg.DevicePolicy.Bundle; bundle != nil {
		if err := dhcp.ReconcilePolicyLeases(m.paths.LeaseFile, bundle.Compiled.Reservations); err != nil {
			return err
		}
		if err := device.WritePolicyBundleSnapshot(m.paths.DevicePolicyApplied, *bundle); err != nil {
			return err
		}
	}

	dnsEnabled := m.cfg.DNS.IsEnabled()
	state := runtime.State{
		StartedAt:          deps.now(),
		BootSessionID:      bootID,
		GatewayMode:        m.cfg.Gateway.Mode,
		DNSEnabled:         &dnsEnabled,
		IPForwardingBefore: ipForwardingBefore,
		SysctlBefore:       sysctlSnapshot,
		PFEnabledBefore:    pfEnabledBefore,
		PFAnchorName:       m.cfg.PF.AnchorName,
		PFOwnershipState:   runtime.PFOwnershipNone,
		PFReferencesBefore: append([]string{}, pfReferences.Tokens...),
		PFAnchorDigest:     anchorDigest,
		ProfileDigest:      profileDigest,
		RecoveryStage:      runtime.RecoveryStageAcquiring,
		LocalSystemProxy:   systemProxySnapshot,
	}
	if bundle := m.cfg.DevicePolicy.Bundle; bundle != nil {
		state.DevicePolicyDigest = bundle.Digest
	}
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		_ = device.RemovePolicyBundleSnapshot(m.paths.DevicePolicyApplied)
		return err
	}
	if !pfEnabledBefore {
		state.PFOwnershipState = runtime.PFOwnershipAcquiring
		if err := deps.saveState(m.paths.StateFile, state); err != nil {
			return err
		}
		token, err := pfManager.AcquireReference(pfReferences)
		if err != nil {
			return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
		state.PFReferenceToken = token
		state.PFOwnershipState = runtime.PFOwnershipOwned
		if err := deps.saveState(m.paths.StateFile, state); err != nil {
			return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
	}
	if err := pfManager.LoadAnchor(); err != nil {
		// A pfctl load may have applied part of the child anchor before
		// returning an error. Keep cleanup project-scoped and conservative.
		state.PFAnchorLoaded = true
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}
	state.PFAnchorLoaded = true
	loaded, err := pfManager.Loaded(state.PFAnchorName)
	if err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}
	if !loaded {
		return m.rollback(ctx, fmt.Errorf("pf anchor %s did not become visible after load", state.PFAnchorName), state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}

	if snapSvc, ok := sysctlManager.(sysctlSnapshotService); ok && state.SysctlBefore != nil {
		appliedSnap, sysctlErr := snapSvc.ApplySelectiveSnapshot(*state.SysctlBefore, m.cfg.Gateway.SelectiveL2())
		state.SysctlBefore = &appliedSnap
		if sysctlErr != nil {
			return m.rollback(ctx, sysctlErr, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
		if err := deps.saveState(m.paths.StateFile, state); err != nil {
			return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
	} else {
		if err := sysctlManager.Enable(); err != nil {
			return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
	}

	mihomoPID, err := mihomoManager.Start()
	if err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}
	state.PIDMihomo = mihomoPID
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}

	pid, err := dhcpManager.Start()
	if err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}
	state.PIDDNSMasq = pid
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
	}

	if m.cfg.Gateway.SelectiveL2() && m.cfg.L2Takeover.Enabled {
		iface, ifaceErr := deps.interfaceByName(m.cfg.Gateway.Interface)
		if ifaceErr != nil {
			return m.rollback(ctx, fmt.Errorf("prepare l2 takeover interface: %w", ifaceErr), state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
		spec := l2takeover.PrepareSpec{
			Interface:  m.cfg.Gateway.Interface,
			GatewayIP:  m.cfg.Gateway.LANIP,
			GatewayMAC: iface.HardwareAddr.String(),
		}
		if err := l2takeover.ValidatePrepareSpec(spec); err != nil {
			return m.rollback(ctx, fmt.Errorf("prepare l2 takeover spec: %w", err), state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
		state.L2TakeoverActive = true
		if err := deps.saveState(m.paths.StateFile, state); err != nil {
			return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
		if err := m.l2Takeover(deps).Prepare(spec); err != nil {
			return m.rollback(ctx, fmt.Errorf("prepare l2 takeover: %w", err), state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, false)
		}
	}

	if state.LocalSystemProxy != nil {
		if err := systemProxyManager.Enable(ctx, *state.LocalSystemProxy, m.cfg.Mihomo.MixedPort); err != nil {
			return m.rollback(ctx, fmt.Errorf("enable local system proxy coordination: %w", err), state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, true)
		}
	}

	state.RecoveryStage = runtime.RecoveryStageActive
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		return m.rollback(ctx, err, state, dhcpManager, mihomoManager, pfManager, sysctlManager, systemProxyManager, state.LocalSystemProxy != nil)
	}

	fmt.Printf("Gateway runtime prepared in %s\n", m.paths.Dir)
	if mihomoPID > 0 {
		fmt.Printf("mihomo started with pid %d\n", mihomoPID)
	}
	if pid > 0 {
		fmt.Printf("dnsmasq started with pid %d\n", pid)
	}
	fmt.Printf("pf anchor %s loaded\n", m.cfg.PF.AnchorName)
	if state.LocalSystemProxy != nil {
		fmt.Printf("macOS HTTP/HTTPS system proxy enabled for network service %s\n", state.LocalSystemProxy.NetworkService)
	}
	return nil
}

// Reload validates a complete desired candidate before touching the running
// gateway, then performs the same audited stop/start lifecycle as the normal
// commands. The Manager owns an immutable Config value, so the configuration
// that passed validation is also the configuration applied after stop.
func (m Manager) Reload(ctx context.Context) error {
	deps := m.gatewayDeps()
	if deps.geteuid() != 0 {
		return fmt.Errorf("reload requires sudo/root privileges")
	}
	state, exists, err := deps.loadState(m.paths.StateFile)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("gateway is not running; run start instead")
	}
	dhcpRunning := m.cfg.Gateway.SelectiveL2() || (!m.cfg.DHCP.Enabled && !m.cfg.Gateway.SameLAN()) || deps.newDHCP(m.cfg, m.paths).Running(state.PIDDNSMasq)
	if !dhcpRunning || !deps.newMihomo(m.cfg, m.paths).Running(state.PIDMihomo) {
		return fmt.Errorf("gateway is degraded; reload requires both DHCP/DNS and mihomo to be running")
	}
	effectiveCfg, err := m.resolveEffectiveConfig(ctx, deps)
	if err != nil {
		return err
	}
	candidate := m
	candidate.cfg = effectiveCfg
	if err := candidate.validateReloadCandidate(); err != nil {
		return fmt.Errorf("reload candidate validation failed: %w", err)
	}
	if err := m.Stop(ctx); err != nil {
		return fmt.Errorf("reload stop failed: %w", err)
	}
	if err := candidate.Start(ctx); err != nil {
		return fmt.Errorf("reload start failed after gateway stop: %w", err)
	}
	return nil
}

// RestartMihomo rebuilds only the proxy engine process. It deliberately keeps
// dnsmasq, PF, IPv4 forwarding, and the host network configuration untouched,
// so an upstream link recovery does not turn into a full gateway takeover
// transition. The existing rendered configuration is validated before the
// live process is stopped, and the previous log is archived for diagnosis.
func (m Manager) RestartMihomo(ctx context.Context) error {
	deps := m.gatewayDeps()
	if deps.geteuid() != 0 {
		return fmt.Errorf("restart-mihomo requires sudo/root privileges")
	}
	state, exists, err := deps.loadState(m.paths.StateFile)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("gateway is not running; run start instead")
	}
	effectiveCfg, err := m.resolveEffectiveConfig(ctx, deps)
	if err != nil {
		return err
	}
	m.cfg = effectiveCfg
	desiredProfileDigest, err := config.MihomoProfileDigest(m.cfg)
	if err != nil {
		return fmt.Errorf("digest current imported mihomo profile: %w", err)
	}
	if desiredProfileDigest != state.ProfileDigest {
		return fmt.Errorf("desired imported mihomo profile differs from the applied runtime; run reload instead")
	}

	mihomoManager := deps.newMihomo(m.cfg, m.paths)
	systemProxyManager := m.localSystemProxy(deps)
	restoreSystemProxy := func() error {
		if state.LocalSystemProxy == nil {
			return nil
		}
		return systemProxyManager.Restore(ctx, *state.LocalSystemProxy)
	}
	if err := mihomoManager.WriteConfig(); err != nil {
		return fmt.Errorf("write refreshed mihomo config: %w", err)
	}
	if err := mihomoManager.ValidateWrittenConfig(); err != nil {
		return fmt.Errorf("prepared mihomo config validation failed: %w", err)
	}

	previousPID := state.PIDMihomo
	state.PIDMihomo = 0
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		return fmt.Errorf("mark mihomo restart in runtime state: %w", err)
	}
	if err := mihomoManager.Stop(previousPID); err != nil {
		if mihomoManager.Running(previousPID) {
			state.PIDMihomo = previousPID
			return errors.Join(fmt.Errorf("stop mihomo pid %d: %w", previousPID, err), deps.saveState(m.paths.StateFile, state))
		}
		return errors.Join(fmt.Errorf("stop mihomo pid %d: %w", previousPID, err), restoreSystemProxy(), deps.saveState(m.paths.StateFile, state))
	}

	archivedLog, err := archiveMihomoLog(m.paths.MihomoLog, deps.now())
	if err != nil {
		return errors.Join(fmt.Errorf("archive mihomo log before restart: %w", err), restoreSystemProxy())
	}
	newPID, err := mihomoManager.Start()
	if err != nil {
		return errors.Join(fmt.Errorf("start replacement mihomo process: %w", err), restoreSystemProxy())
	}
	state.PIDMihomo = newPID
	if err := deps.saveState(m.paths.StateFile, state); err != nil {
		restoreErr := restoreSystemProxy()
		stopErr := mihomoManager.Stop(newPID)
		return errors.Join(fmt.Errorf("save replacement mihomo pid: %w", err), restoreErr, stopErr)
	}

	fmt.Printf("mihomo restarted with pid %d\n", newPID)
	if archivedLog != "" {
		fmt.Printf("previous mihomo log archived at %s\n", archivedLog)
	}
	return nil
}

func archiveMihomoLog(path string, now time.Time) (string, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(filepath.Base(path), ext)
	archive := filepath.Join(filepath.Dir(path), fmt.Sprintf("%s-before-restart-%s%s", base, now.UTC().Format("20060102T150405.000000000Z"), ext))
	if err := os.Rename(path, archive); err != nil {
		return "", err
	}
	return archive, nil
}

// validateReloadCandidate renders every generated artifact into an isolated
// temporary runtime and runs the real mihomo validator. It deliberately does
// not write applied policy state or alter host networking.
func (m Manager) validateReloadCandidate() error {
	parent := filepath.Dir(m.paths.Dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(parent, ".opensurge-reload-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)

	candidateConfig := m.cfg
	candidateConfig.Runtime.Dir = temp
	candidateConfig.Mihomo.Config = filepath.Join(temp, "mihomo.yaml")
	if err := config.PrepareDevicePolicy(&candidateConfig); err != nil {
		return err
	}
	if err := config.Validate(candidateConfig); err != nil {
		return err
	}
	candidate := Manager{cfg: candidateConfig, paths: runtime.NewPaths(candidateConfig), deps: m.gatewayDeps()}
	deps := candidate.gatewayDeps()
	if err := deps.ensure(candidate.paths); err != nil {
		return err
	}
	dhcpManager := deps.newDHCP(candidate.cfg, candidate.paths)
	mihomoManager := deps.newMihomo(candidate.cfg, candidate.paths)
	pfManager := deps.newPF(candidate.cfg, candidate.paths)
	sysctlManager := deps.newSysctl()
	if err := candidate.preflight(dhcpManager, mihomoManager, pfManager, sysctlManager, deps); err != nil {
		return err
	}
	if err := candidate.checkReservationConflicts(deps); err != nil {
		return err
	}
	if err := mihomoManager.WriteConfig(); err != nil {
		return err
	}
	if err := dhcpManager.WriteConfig(); err != nil {
		return err
	}
	if err := pfManager.WriteAnchor(); err != nil {
		return err
	}
	return mihomoManager.ValidateWrittenConfig()
}

func (m Manager) Stop(ctx context.Context) error {
	deps := m.gatewayDeps()
	if deps.geteuid() != 0 {
		return fmt.Errorf("stop requires sudo/root privileges")
	}
	releaseLock, lockErr := deps.acquireLock(m.lockPath())
	if lockErr != nil {
		return lockErr
	}
	defer releaseLock()
	clearedMessage, err := m.stopOrRecoverLocked(ctx, deps)
	if err != nil {
		return err
	}
	if clearedMessage != "" {
		fmt.Println(clearedMessage)
	}
	return nil
}

// Recover resumes interrupted startup, clean shutdown, or host-reboot stale
// state reconciliation idempotently using the checkpointed pre-start snapshot.
func (m Manager) Recover(ctx context.Context) error {
	deps := m.gatewayDeps()
	if deps.geteuid() != 0 {
		return fmt.Errorf("recover requires sudo/root privileges")
	}
	releaseLock, lockErr := deps.acquireLock(m.lockPath())
	if lockErr != nil {
		return lockErr
	}
	defer releaseLock()
	_, err := m.stopOrRecoverLocked(ctx, deps)
	return err
}

func (m Manager) stopOrRecoverLocked(ctx context.Context, deps gatewayDeps) (string, error) {
	bootID, err := deps.bootSessionID()
	if err != nil {
		return "", err
	}
	state, exists, err := deps.loadState(m.paths.StateFile)
	if err != nil {
		return "", err
	}
	if !exists {
		return "Gateway stopped and runtime state cleared.", nil
	}
	if state.BootSessionID != "" && state.BootSessionID != bootID {
		if err := m.reconcileExistingState(ctx, bootID, state, deps); err != nil {
			return "", err
		}
		return "Stale gateway runtime state cleared without touching current-boot processes or PF.", nil
	}
	pfManager := deps.newPF(m.cfg, m.paths)
	sysctlManager := deps.newSysctl()
	if state.BootSessionID == "" {
		if err := m.reconcileLegacyState(state, pfManager, deps); err != nil {
			return "", err
		}
		return "Legacy gateway runtime state cleared without touching current-boot processes or PF.", nil
	}
	if state.RecoveryStage != runtime.RecoveryStageRecovering {
		state.RecoveryStage = runtime.RecoveryStageRecovering
		if deps.saveState != nil {
			if err := deps.saveState(m.paths.StateFile, state); err != nil {
				return "", err
			}
		}
	}
	if state.LocalSystemProxy != nil {
		if err := m.localSystemProxy(deps).Restore(ctx, *state.LocalSystemProxy); err != nil {
			return "", fmt.Errorf("restore local system proxy before stopping gateway services: %w", err)
		}
	}
	var cleanupErr error
	if err := m.releaseL2(&state, deps, true); err != nil {
		cleanupErr = errors.Join(cleanupErr, err)
	}
	dhcpManager := deps.newDHCP(m.cfg, m.paths)
	if state.PIDDNSMasq > 0 {
		if err := dhcpManager.Stop(state.PIDDNSMasq); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		} else {
			state.PIDDNSMasq = 0
		}
	} else {
		cleanupErr = errors.Join(cleanupErr, dhcpManager.Stop(state.PIDDNSMasq))
	}
	mihomoManager := deps.newMihomo(m.cfg, m.paths)
	if state.PIDMihomo > 0 {
		if err := mihomoManager.Stop(state.PIDMihomo); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		} else {
			state.PIDMihomo = 0
		}
	} else {
		cleanupErr = errors.Join(cleanupErr, mihomoManager.Stop(state.PIDMihomo))
	}
	cleanupErr = errors.Join(cleanupErr, m.restoreSysctl(&state, sysctlManager, deps, true))
	cleanupErr = errors.Join(cleanupErr, m.cleanupPF(&state, pfManager, deps))
	if cleanupErr != nil {
		return "", cleanupErr
	}
	cleanupErr = errors.Join(cleanupErr, deps.removeState(m.paths.StateFile))
	cleanupErr = errors.Join(cleanupErr, device.RemovePolicyBundleSnapshot(m.paths.DevicePolicyApplied))
	if cleanupErr != nil {
		return "", cleanupErr
	}

	return "Gateway stopped and runtime state cleared.", nil
}

func (m Manager) cleanupPF(state *runtime.State, pfManager pfService, deps gatewayDeps) error {
	if state.PFAnchorLoaded {
		if strings.TrimSpace(state.PFAnchorName) == "" {
			return fmt.Errorf("PF anchor ownership is missing its applied anchor name")
		}
		if err := pfManager.UnloadAnchor(state.PFAnchorName); err != nil {
			return err
		}
		loaded, err := pfManager.Loaded(state.PFAnchorName)
		if err != nil {
			return err
		}
		if loaded {
			return fmt.Errorf("PF project anchor remains loaded after cleanup")
		}
		state.PFAnchorLoaded = false
		if err := deps.saveState(m.paths.StateFile, *state); err != nil {
			return err
		}
	}

	if state.PFOwnershipState == "" {
		state.PFOwnershipState = runtime.PFOwnershipNone
	}
	if state.PFOwnershipState == runtime.PFOwnershipAcquiring && state.PFReferenceToken == "" {
		if err := m.reconcileAcquiring(state, pfManager, deps); err != nil {
			return err
		}
	}
	if state.PFOwnershipState == runtime.PFOwnershipOwned || state.PFOwnershipState == runtime.PFOwnershipReleasing {
		if state.PFReferenceToken == "" {
			return fmt.Errorf("PF owned state has no project token")
		}
		state.PFOwnershipState = runtime.PFOwnershipReleasing
		if err := deps.saveState(m.paths.StateFile, *state); err != nil {
			return err
		}
		present, err := pfManager.ReferencePresent(state.PFReferenceToken)
		if err != nil {
			return err
		}
		if present {
			if err := pfManager.ReleaseReference(state.PFReferenceToken); err != nil {
				return err
			}
		}
		present, err = pfManager.ReferencePresent(state.PFReferenceToken)
		if err != nil {
			return err
		}
		if present {
			return fmt.Errorf("project PF reference remains after release")
		}
		state.PFOwnershipState = runtime.PFOwnershipNone
		state.PFReferenceToken = ""
		if err := deps.saveState(m.paths.StateFile, *state); err != nil {
			return err
		}
	}
	finalReferences, err := pfManager.References()
	if err != nil {
		return err
	}
	if state.PFEnabledBefore && !finalReferences.PFEnabled {
		return fmt.Errorf("PF baseline was enabled but is disabled after project cleanup")
	}
	return nil
}

func (m Manager) reconcileAcquiring(state *runtime.State, pfManager pfService, deps gatewayDeps) error {
	current, err := pfManager.References()
	if err != nil {
		return err
	}
	before := make(map[string]struct{}, len(state.PFReferencesBefore))
	for _, token := range state.PFReferencesBefore {
		before[token] = struct{}{}
	}
	var added []string
	for _, token := range current.Tokens {
		if _, exists := before[token]; !exists {
			added = append(added, token)
		}
	}
	if len(added) == 1 {
		state.PFReferenceToken = added[0]
		state.PFOwnershipState = runtime.PFOwnershipOwned
		return deps.saveState(m.paths.StateFile, *state)
	}
	if len(added) == 0 && !current.PFEnabled {
		state.PFOwnershipState = runtime.PFOwnershipNone
		state.PFReferenceToken = ""
		return deps.saveState(m.paths.StateFile, *state)
	}
	return fmt.Errorf("PF_REFERENCE_OWNERSHIP_AMBIGUOUS")
}

func containsToken(tokens []string, target string) bool {
	for _, token := range tokens {
		if token == target {
			return true
		}
	}
	return false
}

func (m Manager) reconcileExistingState(_ context.Context, bootID string, state runtime.State, deps gatewayDeps) error {
	if state.BootSessionID != "" && state.BootSessionID == bootID {
		return fmt.Errorf("gateway state already exists; run stop first")
	}
	p := deps.newPF(m.cfg, m.paths)
	if state.BootSessionID == "" {
		return m.reconcileLegacyState(state, p, deps)
	}
	if state.LocalSystemProxy != nil {
		return fmt.Errorf("STALE_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	refs, err := p.References()
	if err != nil {
		return fmt.Errorf("STALE_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	if state.PFAnchorName != "" {
		loaded, loadErr := p.Loaded(state.PFAnchorName)
		if loadErr != nil || loaded {
			return fmt.Errorf("STALE_STATE_MANUAL_RECOVERY_REQUIRED")
		}
	} else if state.PFAnchorLoaded {
		return fmt.Errorf("STALE_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	if state.PFReferenceToken != "" && containsToken(refs.Tokens, state.PFReferenceToken) {
		return fmt.Errorf("STALE_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	if err := deps.removeState(m.paths.StateFile); err != nil {
		return err
	}
	return device.RemovePolicyBundleSnapshot(m.paths.DevicePolicyApplied)
}

func (m Manager) reconcileLegacyState(state runtime.State, p pfService, deps gatewayDeps) error {
	if state.LocalSystemProxy != nil {
		return fmt.Errorf("LEGACY_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	refs, err := p.References()
	if err != nil {
		return fmt.Errorf("LEGACY_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	anchor := state.PFAnchorName
	if anchor == "" {
		anchor = m.cfg.PF.AnchorName
	}
	loaded, err := p.Loaded(anchor)
	if err != nil || loaded || refs.PFEnabled {
		return fmt.Errorf("LEGACY_STATE_MANUAL_RECOVERY_REQUIRED")
	}
	if err := deps.removeState(m.paths.StateFile); err != nil {
		return err
	}
	return device.RemovePolicyBundleSnapshot(m.paths.DevicePolicyApplied)
}

func (m Manager) preflight(dhcpManager dhcpService, mihomoManager mihomoService, pfManager pfService, sysctlManager sysctlService, deps gatewayDeps) error {
	if err := dhcpManager.Check(); err != nil {
		return err
	}
	if err := mihomoManager.Check(); err != nil {
		return err
	}
	if err := pfManager.Check(); err != nil {
		return err
	}
	if err := sysctlManager.Check(); err != nil {
		return err
	}
	if m.cfg.Gateway.SelectiveL2() && m.cfg.L2Takeover.Enabled {
		if err := m.l2Takeover(deps).Check(); err != nil {
			return err
		}
	}
	sameInterface := strings.TrimSpace(m.cfg.Gateway.Interface) == strings.TrimSpace(m.cfg.Gateway.UpstreamInterface)
	if m.cfg.Gateway.UsesSingleLANInterface() {
		if !sameInterface {
			return fmt.Errorf("gateway.mode %s requires gateway and upstream interfaces to match", m.cfg.Gateway.Mode)
		}
	} else if sameInterface {
		return fmt.Errorf("gateway and upstream interfaces must differ")
	}
	if _, err := deps.interfaceByName(m.cfg.Gateway.Interface); err != nil {
		return fmt.Errorf("interface %s: %w", m.cfg.Gateway.Interface, err)
	}
	if _, err := deps.interfaceByName(m.cfg.Gateway.UpstreamInterface); err != nil {
		return fmt.Errorf("upstream interface %s: %w", m.cfg.Gateway.UpstreamInterface, err)
	}
	return m.checkLANIP(deps)
}

func (m Manager) checkLANIP(deps gatewayDeps) error {
	target := net.ParseIP(m.cfg.Gateway.LANIP).To4()
	if target == nil {
		return fmt.Errorf("gateway LAN IP %s is not IPv4", m.cfg.Gateway.LANIP)
	}
	iface, err := deps.interfaceByName(m.cfg.Gateway.Interface)
	if err != nil {
		return err
	}
	addrs, err := deps.interfaceAddrs(iface)
	if err != nil {
		return err
	}
	found := false
	for _, addr := range addrs {
		if addrHasIPv4(addr, target) {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("LAN IP %s is not configured on interface %s", m.cfg.Gateway.LANIP, m.cfg.Gateway.Interface)
	}
	return m.checkLANIPConflicts(target, iface.Name, deps)
}

func (m Manager) checkLANIPConflicts(target net.IP, gatewayInterface string, deps gatewayDeps) error {
	interfaces := deps.interfaces
	if interfaces == nil {
		interfaces = net.Interfaces
	}
	ifaces, err := interfaces()
	if err != nil {
		return err
	}
	for _, candidate := range ifaces {
		if candidate.Name == gatewayInterface {
			continue
		}
		addrs, err := deps.interfaceAddrs(&candidate)
		if err != nil {
			return fmt.Errorf("interface %s addresses: %w", candidate.Name, err)
		}
		for _, addr := range addrs {
			if addrHasIPv4(addr, target) {
				return fmt.Errorf("LAN IP %s is also configured on interface %s; remove the duplicate address before starting the gateway", m.cfg.Gateway.LANIP, candidate.Name)
			}
		}
	}
	return nil
}

func addrHasIPv4(addr net.Addr, target net.IP) bool {
	switch value := addr.(type) {
	case *net.IPNet:
		return value.IP.To4() != nil && value.IP.Equal(target)
	case *net.IPAddr:
		return value.IP.To4() != nil && value.IP.Equal(target)
	default:
		return false
	}
}

func (m Manager) rollback(ctx context.Context, cause error, state runtime.State, dhcpManager dhcpService, mihomoManager mihomoService, pfManager pfService, sysctlManager sysctlService, systemProxyManager localSystemProxyService, restoreSystemProxy bool) error {
	deps := m.gatewayDeps()
	var cleanupErr error
	if restoreSystemProxy && state.LocalSystemProxy != nil {
		if err := systemProxyManager.Restore(ctx, *state.LocalSystemProxy); err != nil {
			return fmt.Errorf("%w; rollback could not restore the local system proxy, so gateway services were left running for recovery: %v", cause, err)
		}
	}
	cleanupErr = errors.Join(cleanupErr, m.releaseL2(&state, deps, false))
	cleanupErr = errors.Join(cleanupErr, dhcpManager.Stop(state.PIDDNSMasq))
	cleanupErr = errors.Join(cleanupErr, mihomoManager.Stop(state.PIDMihomo))
	cleanupErr = errors.Join(cleanupErr, m.restoreSysctl(&state, sysctlManager, deps, false))
	cleanupErr = errors.Join(cleanupErr, m.cleanupPF(&state, pfManager, deps))
	if cleanupErr != nil {
		return fmt.Errorf("%w; rollback failed and runtime state was retained for recovery: %v", cause, cleanupErr)
	}
	cleanupErr = errors.Join(cleanupErr, deps.removeState(m.paths.StateFile))
	cleanupErr = errors.Join(cleanupErr, device.RemovePolicyBundleSnapshot(m.paths.DevicePolicyApplied))
	if cleanupErr != nil {
		return fmt.Errorf("%w; rollback cleanup failed: %v", cause, cleanupErr)
	}
	return cause
}

func (m Manager) releaseL2(state *runtime.State, deps gatewayDeps, checkpoint bool) error {
	if !state.L2TakeoverActive {
		return nil
	}
	if err := m.l2Takeover(deps).ReleaseAll(); err != nil {
		return err
	}
	state.L2TakeoverActive = false
	if checkpoint && deps.saveState != nil {
		if err := deps.saveState(m.paths.StateFile, *state); err != nil {
			return err
		}
	}
	return nil
}

func (m Manager) restoreSysctl(state *runtime.State, sysctlManager sysctlService, deps gatewayDeps, checkpoint bool) error {
	if snapSvc, ok := sysctlManager.(sysctlSnapshotService); ok && state.SysctlBefore != nil {
		beforeModified := state.SysctlBefore.ModifiedCount()
		restoreErr := snapSvc.RestoreSnapshot(state.SysctlBefore)
		afterModified := state.SysctlBefore.ModifiedCount()
		if checkpoint && afterModified != beforeModified && deps.saveState != nil {
			if saveErr := deps.saveState(m.paths.StateFile, *state); saveErr != nil {
				restoreErr = errors.Join(restoreErr, saveErr)
			}
		}
		return restoreErr
	}
	if strings.TrimSpace(state.IPForwardingBefore) == "" {
		return nil
	}
	if err := sysctlManager.Restore(state.IPForwardingBefore); err != nil {
		return err
	}
	state.IPForwardingBefore = ""
	if checkpoint && deps.saveState != nil {
		if err := deps.saveState(m.paths.StateFile, *state); err != nil {
			return err
		}
	}
	return nil
}

func (m Manager) lockPath() string {
	if strings.TrimSpace(m.paths.LockFile) != "" {
		return m.paths.LockFile
	}
	if strings.TrimSpace(m.paths.StateFile) != "" {
		return m.paths.StateFile + ".lock"
	}
	return filepath.Join(os.TempDir(), "veeegateway-runtime.lock")
}

var (
	gatewayProcessLocksMu sync.Mutex
	gatewayProcessLocks   = map[string]*sync.Mutex{}
)

func acquireGatewayRuntimeLock(lockPath string) (func(), error) {
	if strings.TrimSpace(lockPath) == "" {
		return func() {}, nil
	}
	cleaned := filepath.Clean(lockPath)
	gatewayProcessLocksMu.Lock()
	procMu, exists := gatewayProcessLocks[cleaned]
	if !exists {
		procMu = &sync.Mutex{}
		gatewayProcessLocks[cleaned] = procMu
	}
	gatewayProcessLocksMu.Unlock()

	if !procMu.TryLock() {
		return nil, fmt.Errorf("gateway lifecycle operation is already in progress")
	}

	var lockFile *os.File
	if info, err := os.Stat(filepath.Dir(cleaned)); err == nil && info.IsDir() {
		f, openErr := os.OpenFile(cleaned, os.O_CREATE|os.O_RDWR, 0o600)
		if openErr == nil {
			if flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); flockErr != nil {
				_ = f.Close()
				procMu.Unlock()
				return nil, fmt.Errorf("gateway runtime lock is held by another process")
			}
			lockFile = f
		}
	}
	return func() {
		if lockFile != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}
		procMu.Unlock()
	}, nil
}
