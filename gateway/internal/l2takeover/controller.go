package l2takeover

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// LiveController manages a real non-promiscuous BPF takeover worker behind the
// existing Controller privilege boundary. Unlike DisabledController, it opens
// /dev/bpf* via BPFBackend, enforces local lease watchdogs, and guarantees >= 3
// unicast restorative frames before closing.
type LiveController struct {
	mu            sync.Mutex
	backend       BPFBackend
	leaseDuration time.Duration
	enableIPv4ARP bool
	enableIPv6NDP bool
	routerIPv6LL  net.IP
	worker        *BpfTakeoverWorker
	active        map[string]TakeoverTarget
	lastStats     WorkerStats
}

// LiveControllerOptions configures bounded P2 L2 takeover behavior.
type LiveControllerOptions struct {
	Backend       BPFBackend
	LeaseDuration time.Duration
	EnableIPv4ARP bool
	EnableIPv6NDP bool
	RouterIPv6LL  net.IP
}

func NewLiveController(opts LiveControllerOptions) *LiveController {
	backend := opts.Backend
	if backend == nil {
		backend = newPlatformBPFBackend()
	}
	lease := opts.LeaseDuration
	if lease <= 0 || lease > DefaultLeaseDuration {
		lease = DefaultLeaseDuration
	}
	enableARP := opts.EnableIPv4ARP
	if !enableARP && !opts.EnableIPv6NDP {
		enableARP = true
	}
	return &LiveController{
		backend:       backend,
		leaseDuration: lease,
		enableIPv4ARP: enableARP,
		enableIPv6NDP: opts.EnableIPv6NDP,
		routerIPv6LL:  append(net.IP(nil), opts.RouterIPv6LL...),
		active:        make(map[string]TakeoverTarget),
	}
}

func (c *LiveController) Check() error {
	if c.backend == nil {
		return fmt.Errorf("live L2 backend is nil")
	}
	return nil
}

func (c *LiveController) Prepare(spec PrepareSpec) error {
	if err := ValidatePrepareSpec(spec); err != nil {
		return err
	}
	if spec.RouterIP == "" || spec.RouterMAC == "" {
		return fmt.Errorf("router identity (RouterIP and RouterMAC) is required before live BPF preparation")
	}
	m6MAC, err := net.ParseMAC(spec.GatewayMAC)
	if err != nil {
		return err
	}
	routerMAC, err := net.ParseMAC(spec.RouterMAC)
	if err != nil {
		return err
	}
	routerIPv4 := net.ParseIP(spec.RouterIP).To4()
	if routerIPv4 == nil {
		return fmt.Errorf("invalid RouterIP %q", spec.RouterIP)
	}

	handle, err := OpenConfiguredBPFTXHandle(c.backend, spec.Interface)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.worker != nil {
		_ = c.worker.Close()
		c.worker = nil
		c.active = make(map[string]TakeoverTarget)
	}

	worker, err := NewBpfTakeoverWorker(WorkerConfig{
		Interface:     spec.Interface,
		M6MAC:         m6MAC,
		RouterIPv4:    routerIPv4,
		RouterMAC:     routerMAC,
		RouterIPv6LL:  c.routerIPv6LL,
		LeaseDuration: c.leaseDuration,
		RestoreRounds: DefaultRestoreRounds,
		EnableIPv4ARP: c.enableIPv4ARP,
		EnableIPv6NDP: c.enableIPv6NDP,
	}, handle)
	if err != nil {
		_ = handle.Close()
		return err
	}
	c.worker = worker
	c.active = make(map[string]TakeoverTarget)
	return nil
}

func (c *LiveController) SyncSelected(targets []TargetHost) error {
	converted := make([]TakeoverTarget, 0, len(targets))
	for _, t := range targets {
		converted = append(converted, TakeoverTarget{
			ID:       t.MAC.String(),
			ClientIP: t.IPv4,
			MAC:      t.MAC,
		})
	}
	return c.SyncTargets(context.Background(), converted)
}

// SyncTargets reconciles selected IPv4/IPv6 targets on the active BPF worker,
// restoring deselected targets cleanly without disturbing remaining leases.
func (c *LiveController) SyncTargets(ctx context.Context, targets []TakeoverTarget) error {
	c.mu.Lock()
	worker := c.worker
	if worker == nil {
		c.mu.Unlock()
		return fmt.Errorf("live L2 worker is not prepared")
	}
	desired := make(map[string]TakeoverTarget, len(targets))
	for _, t := range targets {
		if !isUnicastMAC(t.MAC) {
			c.mu.Unlock()
			return fmt.Errorf("target MAC %s is not strict unicast", t.MAC)
		}
		desired[t.MAC.String()] = t
	}
	var toStop []net.HardwareAddr
	for key, existing := range c.active {
		if _, keep := desired[key]; !keep {
			toStop = append(toStop, existing.MAC)
			delete(c.active, key)
		}
	}
	var toStart []TakeoverTarget
	for key, t := range desired {
		if _, already := c.active[key]; !already {
			toStart = append(toStart, t)
		}
	}
	c.mu.Unlock()

	for _, mac := range toStop {
		worker.StopTarget(mac)
	}
	for _, t := range toStart {
		if err := worker.StartTarget(ctx, t); err != nil {
			return err
		}
		c.mu.Lock()
		c.active[t.MAC.String()] = t
		c.mu.Unlock()
	}
	return nil
}

func (c *LiveController) ReleaseAll() error {
	c.mu.Lock()
	worker := c.worker
	c.worker = nil
	c.active = make(map[string]TakeoverTarget)
	c.mu.Unlock()
	if worker == nil {
		return nil
	}
	err := worker.Close()
	c.mu.Lock()
	c.lastStats = worker.Stats()
	c.mu.Unlock()
	return err
}

func (c *LiveController) Stats() WorkerStats {
	c.mu.Lock()
	worker := c.worker
	c.mu.Unlock()
	if worker == nil {
		return WorkerStats{}
	}
	return worker.Stats()
}

// SendRestoreFrames opens a temporary BPF TX handle to emit DefaultRestoreRounds
// unicast ARP restore frames directly from persisted crash-recovery peer records.
func (c *LiveController) SendRestoreFrames(spec PrepareSpec, targets []TargetHost) error {
	if len(targets) == 0 {
		return nil
	}
	if err := c.Prepare(spec); err != nil {
		return err
	}
	defer func() { _ = c.ReleaseAll() }()
	c.mu.Lock()
	worker := c.worker
	c.mu.Unlock()
	if worker == nil {
		return fmt.Errorf("failed to prepare L2 restore worker")
	}
	var firstErr error
	for _, t := range targets {
		if err := worker.SendRestoreNow(TakeoverTarget{
			ID:       t.MAC.String(),
			ClientIP: t.IPv4,
			MAC:      t.MAC,
		}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *LiveController) LastStats() WorkerStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.worker != nil {
		return c.worker.Stats()
	}
	return c.lastStats
}
