package l2takeover

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

const (
	// MaxNICFramesPerSecond enforces the frozen NIC-wide BPF TX budget.
	MaxNICFramesPerSecond = 120

	// MinSteadyInterval / MaxSteadyInterval bound steady keepalive intervals (ms).
	DefaultSteadyInterval = 1500 * time.Millisecond
	DefaultLeaseDuration  = 120 * time.Second
	DefaultRestoreRounds  = 3
)

// BPFTXHandle extends BPFHandle with outbound raw Ethernet frame transmission.
type BPFTXHandle interface {
	BPFHandle
	WriteFrame(frame []byte) (int, error)
}

// WorkerConfig configures one single-NIC BPF takeover worker with hard lease
// watchdog guarantees so a disconnected management plane never strands targets.
type WorkerConfig struct {
	Interface        string
	M6MAC            net.HardwareAddr
	RouterIPv4       net.IP
	RouterMAC        net.HardwareAddr
	RouterIPv6LL     net.IP
	MaxPPS           int
	BurstFrames      int
	SteadyInterval   time.Duration
	LeaseDuration    time.Duration
	RestoreRounds    int
	EnableIPv4ARP    bool
	EnableIPv6NDP    bool
}

// TakeoverTarget describes an authorized single client for ARP and/or NDP.
type TakeoverTarget struct {
	ID       string
	ClientIP net.IP
	ClientV6 net.IP
	MAC      net.HardwareAddr
}

// WorkerStats exposes deterministic frame & watchdog counters for audit.
type WorkerStats struct {
	ARPAnnounceSent  int `json:"arp_announce_sent"`
	ARPRestoreSent   int `json:"arp_restore_sent"`
	NDPAnnounceSent  int `json:"ndp_announce_sent"`
	NDPRestoreSent   int `json:"ndp_restore_sent"`
	RateLimitDelays  int `json:"rate_limit_delays"`
	LeaseExpirations int `json:"lease_expirations"`
}

type targetEntry struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// BpfTakeoverWorker manages per-target unicast BPF takeover loops, NIC-wide
// rate limiting, and local watchdog auto-restoration.
type BpfTakeoverWorker struct {
	cfg      WorkerConfig
	handle   BPFTXHandle
	mu       sync.Mutex
	targets  map[string]targetEntry
	wg       sync.WaitGroup
	stats    WorkerStats
	lastTX   time.Time
	txTokens float64
}

// NewBpfTakeoverWorker binds a pre-configured non-promiscuous BPFTXHandle.
func NewBpfTakeoverWorker(cfg WorkerConfig, handle BPFTXHandle) (*BpfTakeoverWorker, error) {
	if handle == nil {
		return nil, fmt.Errorf("BPFTXHandle is required")
	}
	if !isUnicastMAC(cfg.M6MAC) || !isUnicastMAC(cfg.RouterMAC) {
		return nil, fmt.Errorf("Gateway and router MAC addresses must be strict 6-byte unicast")
	}
	if cfg.MaxPPS <= 0 || cfg.MaxPPS > MaxNICFramesPerSecond {
		cfg.MaxPPS = MaxNICFramesPerSecond
	}
	if cfg.BurstFrames <= 0 {
		cfg.BurstFrames = 3
	}
	if cfg.SteadyInterval < 1200*time.Millisecond || cfg.SteadyInterval > 2000*time.Millisecond {
		cfg.SteadyInterval = DefaultSteadyInterval
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = DefaultLeaseDuration
	}
	if cfg.RestoreRounds < DefaultRestoreRounds {
		cfg.RestoreRounds = DefaultRestoreRounds
	}
	return &BpfTakeoverWorker{
		cfg:      cfg,
		handle:   handle,
		targets:  make(map[string]targetEntry),
		lastTX:   time.Now(),
		txTokens: float64(cfg.MaxPPS),
	}, nil
}

// Stats returns a snapshot of transmitted frame counts.
func (w *BpfTakeoverWorker) Stats() WorkerStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stats
}

// StartTarget launches an independent per-device takeover loop with a hard
// lease timeout. Closing ctx or calling StopTarget/Close triggers >= 3
// unicast restorative frames pointing back to RouterMAC.
func (w *BpfTakeoverWorker) StartTarget(parentCtx context.Context, target TakeoverTarget) error {
	if !isUnicastMAC(target.MAC) {
		return fmt.Errorf("target MAC %s is not unicast", target.MAC)
	}
	key := target.MAC.String()

	w.mu.Lock()
	prevEntry, existed := w.targets[key]
	if existed {
		delete(w.targets, key)
	}
	w.mu.Unlock()
	if existed {
		prevEntry.cancel()
		<-prevEntry.done
	}

	if err := w.sendTargetBurst(target); err != nil {
		return err
	}

	tCtx, cancel := context.WithTimeout(parentCtx, w.cfg.LeaseDuration)
	done := make(chan struct{})
	w.mu.Lock()
	w.targets[key] = targetEntry{cancel: cancel, done: done}
	w.mu.Unlock()

	w.wg.Add(1)
	go func() {
		defer close(done)
		defer w.wg.Done()
		defer func() {
			w.sendRestoreRounds(target)
		}()

		for {
			jitterFactor := 0.85 + rand.Float64()*0.30 // ±15%
			delay := time.Duration(float64(w.cfg.SteadyInterval) * jitterFactor)
			timer := time.NewTimer(delay)
			select {
			case <-tCtx.Done():
				timer.Stop()
				if tCtx.Err() == context.DeadlineExceeded {
					w.mu.Lock()
					w.stats.LeaseExpirations++
					w.mu.Unlock()
				}
				return
			case <-timer.C:
				_ = w.sendTargetAnnounceOnce(target)
			}
		}
	}()
	return nil
}

// StopTarget stops one target cleanly without disturbing other targets,
// waiting for its restorative frames to finish.
func (w *BpfTakeoverWorker) StopTarget(mac net.HardwareAddr) {
	key := mac.String()
	w.mu.Lock()
	entry, exists := w.targets[key]
	if exists {
		delete(w.targets, key)
	}
	w.mu.Unlock()
	if exists {
		entry.cancel()
		<-entry.done
	}
}

// Close cancels all active target leases, waits for >=3 restore rounds per
// target, and releases the BPF FD.
func (w *BpfTakeoverWorker) Close() error {
	w.mu.Lock()
	entries := make([]targetEntry, 0, len(w.targets))
	for k, e := range w.targets {
		entries = append(entries, e)
		delete(w.targets, k)
	}
	w.mu.Unlock()
	for _, e := range entries {
		e.cancel()
	}
	w.wg.Wait()
	return w.handle.Close()
}

func (w *BpfTakeoverWorker) sendTargetBurst(target TakeoverTarget) error {
	for i := 0; i < w.cfg.BurstFrames; i++ {
		if err := w.sendTargetAnnounceOnce(target); err != nil {
			return err
		}
		if i+1 < w.cfg.BurstFrames {
			time.Sleep(35 * time.Millisecond)
		}
	}
	return nil
}

func (w *BpfTakeoverWorker) sendTargetAnnounceOnce(target TakeoverTarget) error {
	if w.cfg.EnableIPv4ARP && target.ClientIP.To4() != nil && w.cfg.RouterIPv4.To4() != nil {
		frame, err := BuildARPUnicastReply(w.cfg.M6MAC, target.MAC, w.cfg.M6MAC, w.cfg.RouterIPv4, target.MAC, target.ClientIP)
		if err != nil {
			return err
		}
		if err := w.writeValidatedFrame(frame, target.MAC); err != nil {
			return err
		}
		w.mu.Lock()
		w.stats.ARPAnnounceSent++
		w.mu.Unlock()
	}
	if w.cfg.EnableIPv6NDP && target.ClientV6.To16() != nil && w.cfg.RouterIPv6LL.To16() != nil {
		frame, err := BuildNDPNeighborAdvertisement(
			w.cfg.M6MAC, target.MAC, w.cfg.RouterIPv6LL, target.ClientV6, w.cfg.M6MAC,
			NDPFlagRouter|NDPFlagSolicited|NDPFlagOverride,
		)
		if err != nil {
			return err
		}
		if err := w.writeValidatedFrame(frame, target.MAC); err != nil {
			return err
		}
		w.mu.Lock()
		w.stats.NDPAnnounceSent++
		w.mu.Unlock()
	}
	return nil
}

func (w *BpfTakeoverWorker) sendRestoreRounds(target TakeoverTarget) {
	_ = w.SendRestoreNow(target)
}

// SendRestoreNow transmits RestoreRounds unicast restorative ARP/NDP frames
// and fails if any write or validation fails.
func (w *BpfTakeoverWorker) SendRestoreNow(target TakeoverTarget) error {
	for i := 0; i < w.cfg.RestoreRounds; i++ {
		if w.cfg.EnableIPv4ARP && target.ClientIP.To4() != nil && w.cfg.RouterIPv4.To4() != nil {
			frame, err := BuildARPUnicastReply(w.cfg.M6MAC, target.MAC, w.cfg.RouterMAC, w.cfg.RouterIPv4, target.MAC, target.ClientIP)
			if err != nil {
				return err
			}
			if writeErr := w.writeValidatedFrame(frame, target.MAC); writeErr != nil {
				return writeErr
			}
			w.mu.Lock()
			w.stats.ARPRestoreSent++
			w.mu.Unlock()
		}
		if w.cfg.EnableIPv6NDP && target.ClientV6.To16() != nil && w.cfg.RouterIPv6LL.To16() != nil {
			frame, err := BuildNDPNeighborAdvertisement(
				w.cfg.M6MAC, target.MAC, w.cfg.RouterIPv6LL, target.ClientV6, w.cfg.RouterMAC,
				NDPFlagRouter|NDPFlagSolicited|NDPFlagOverride,
			)
			if err != nil {
				return err
			}
			if writeErr := w.writeValidatedFrame(frame, target.MAC); writeErr != nil {
				return writeErr
			}
			w.mu.Lock()
			w.stats.NDPRestoreSent++
			w.mu.Unlock()
		}
		if i+1 < w.cfg.RestoreRounds {
			time.Sleep(40 * time.Millisecond)
		}
	}
	return nil
}

func (w *BpfTakeoverWorker) writeValidatedFrame(frame []byte, dstMAC net.HardwareAddr) error {
	if err := ValidateOutboundFrame(frame, w.cfg.M6MAC, dstMAC, w.cfg.RouterIPv4, w.cfg.RouterIPv6LL); err != nil {
		return err
	}
	w.waitRateBudget()
	_, err := w.handle.WriteFrame(frame)
	return err
}

func (w *BpfTakeoverWorker) waitRateBudget() {
	for {
		w.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(w.lastTX).Seconds()
		w.lastTX = now
		w.txTokens += elapsed * float64(w.cfg.MaxPPS)
		if w.txTokens > float64(w.cfg.MaxPPS) {
			w.txTokens = float64(w.cfg.MaxPPS)
		}
		if w.txTokens >= 1.0 {
			w.txTokens -= 1.0
			w.mu.Unlock()
			return
		}
		w.stats.RateLimitDelays++
		w.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
}
