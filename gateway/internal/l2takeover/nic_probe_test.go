package l2takeover

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeBPFHandle struct {
	mu           sync.Mutex
	path         string
	boundIface   string
	hdrComplete  uint32
	seeSent      uint32
	immediate    uint32
	filterInsns  []BPFInsn
	closed       bool
	readTimeout  time.Duration
	passiveBytes []byte
}

func (f *fakeBPFHandle) DevicePath() string { return f.path }
func (f *fakeBPFHandle) Version() (uint16, uint16, error) {
	return 1, 1, nil
}
func (f *fakeBPFHandle) BufferLen() (uint32, error) { return 4096, nil }
func (f *fakeBPFHandle) SetInterface(iface string) error {
	f.mu.Lock()
	f.boundIface = iface
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) SetHeaderComplete(v uint32) error {
	f.mu.Lock()
	f.hdrComplete = v
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) GetHeaderComplete() (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hdrComplete, nil
}
func (f *fakeBPFHandle) SetSeeSent(v uint32) error {
	f.mu.Lock()
	f.seeSent = v
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) GetSeeSent() (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seeSent, nil
}
func (f *fakeBPFHandle) SetImmediate(v uint32) error {
	f.mu.Lock()
	f.immediate = v
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) SetFilter(insns []BPFInsn) error {
	f.mu.Lock()
	f.filterInsns = append([]BPFInsn(nil), insns...)
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) SetReadTimeout(d time.Duration) error {
	f.mu.Lock()
	f.readTimeout = d
	f.mu.Unlock()
	return nil
}
func (f *fakeBPFHandle) ReadNonBlocking(buf []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return copy(buf, f.passiveBytes), nil
}
func (f *fakeBPFHandle) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

type fakeBPFBackend struct {
	mu          sync.Mutex
	handles     []*fakeBPFHandle
	openIdx     int
	busyCount   int
	deniedCount int
	openErr     error
	linkSeq     []InterfaceLinkState
	linkIdx     int
}

func (b *fakeBPFBackend) OpenFirstAvailable() (BPFHandle, int, int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openErr != nil {
		return nil, b.busyCount, b.deniedCount, b.openErr
	}
	if b.openIdx >= len(b.handles) {
		return nil, b.busyCount, b.deniedCount, ErrNoAvailableBPF
	}
	h := b.handles[b.openIdx]
	b.openIdx++
	return h, b.busyCount, b.deniedCount, nil
}

func (b *fakeBPFBackend) QueryInterfaceLink(iface string) (InterfaceLinkState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.linkSeq) == 0 {
		return InterfaceLinkState{
			Interface:  iface,
			MAC:        "02:42:10:20:30:14",
			MTU:        1500,
			Up:         true,
			Running:    true,
			MediaValid: true,
			LinkActive: true,
		}, nil
	}
	idx := b.linkIdx
	if idx >= len(b.linkSeq) {
		idx = len(b.linkSeq) - 1
	} else {
		b.linkIdx++
	}
	st := b.linkSeq[idx]
	st.Interface = iface
	return st, nil
}

func TestNICCapabilityProbeConfiguresIoctlsWithoutPromiscuousAndRebindsCleanly(t *testing.T) {
	h1 := &fakeBPFHandle{path: "/dev/bpf2", passiveBytes: []byte("arp-frame")}
	h2 := &fakeBPFHandle{path: "/dev/bpf3"}
	backend := &fakeBPFBackend{
		handles:   []*fakeBPFHandle{h1, h2},
		busyCount: 2, // simulated /dev/bpf0 and /dev/bpf1 busy
	}
	probe := NICCapabilityProbe{Backend: backend}

	report, err := probe.Probe("en9", 50*time.Millisecond)
	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if report.BPFDevice != "/dev/bpf2" || report.RebindBPFDevice != "/dev/bpf3" || report.ScannedBPFBusyCount != 2 {
		t.Fatalf("unexpected BPF device discovery: %#v", report)
	}
	if report.HeaderCompleteSet != 1 || report.SeeSentSet != 0 {
		t.Fatalf("unexpected ioctl flags: hdr=%d seesent=%d", report.HeaderCompleteSet, report.SeeSentSet)
	}
	if report.BIOCPROMISCInvoked || report.PromiscuousBefore || report.PromiscuousAfterBind {
		t.Fatalf("promiscuous mode must never be invoked or active: %#v", report)
	}
	if !report.FDReleasedAndRebound || !h1.closed || !h2.closed {
		t.Fatalf("BPF handles were not cleanly closed & rebound: h1=%v h2=%v report=%#v", h1.closed, h2.closed, report)
	}
	if h1.boundIface != "en9" || h2.boundIface != "en9" || report.PassiveReadBytes != len("arp-frame") {
		t.Fatalf("unexpected bind/read state: iface1=%q iface2=%q read=%d", h1.boundIface, h2.boundIface, report.PassiveReadBytes)
	}
}

func TestNICCapabilityProbeFailsClosedOnPromiscuousAndPermissionDenied(t *testing.T) {
	h1 := &fakeBPFHandle{path: "/dev/bpf0"}
	backend := &fakeBPFBackend{
		handles: []*fakeBPFHandle{h1},
		linkSeq: []InterfaceLinkState{
			{MAC: "02:42:10:20:30:14", Up: true, Running: true, Promiscuous: false, MediaValid: true, LinkActive: true},
			{MAC: "02:42:10:20:30:14", Up: true, Running: true, Promiscuous: true, MediaValid: true, LinkActive: true},
		},
	}
	if _, err := (NICCapabilityProbe{Backend: backend}).Probe("en0", 0); !errors.Is(err, ErrPromiscuousModeDetected) || !h1.closed {
		t.Fatalf("expected ErrPromiscuousModeDetected and closed handle, got err=%v closed=%v", err, h1.closed)
	}

	deniedBackend := &fakeBPFBackend{deniedCount: 1, openErr: ErrBPFPermissionDenied}
	if _, err := (NICCapabilityProbe{Backend: deniedBackend}).Probe("en0", 0); !errors.Is(err, ErrBPFPermissionDenied) {
		t.Fatalf("expected ErrBPFPermissionDenied, got %v", err)
	}
}

func TestNarrowARPNDPFilterValidation(t *testing.T) {
	if err := ValidateNarrowFilter(NarrowARPNDPFilter()); err != nil {
		t.Fatalf("ValidateNarrowFilter(default) failed: %v", err)
	}
	catchAll := []BPFInsn{{Code: 0x06, K: 0xffffffff}}
	if err := ValidateNarrowFilter(catchAll); !errors.Is(err, ErrNarrowFilterRejected) {
		t.Fatalf("catch-all filter should be rejected, got %v", err)
	}
}

func TestMonitorInterfaceChangesTracksLinkDownAndRecovery(t *testing.T) {
	backend := &fakeBPFBackend{
		linkSeq: []InterfaceLinkState{
			{MAC: "02:42:10:20:30:14", Up: true, Running: true, MediaValid: true, LinkActive: true},
			{MAC: "02:42:10:20:30:14", Up: true, Running: true, MediaValid: true, LinkActive: false},
			{MAC: "02:42:10:20:30:14", Up: true, Running: true, MediaValid: true, LinkActive: true},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	events, err := MonitorInterfaceChanges(ctx, backend, "en0", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("MonitorInterfaceChanges() error = %v", err)
	}
	if len(events) != 2 || events[0].Current.LinkActive || !events[1].Current.LinkActive {
		t.Fatalf("expected link down -> link active transitions, got %#v", events)
	}
}

func TestDarwinQueryInterfaceLinkRealReadOnly(t *testing.T) {
	// Read-only kernel socket ioctl check on host loopback lo0 (zero privileges, zero packets, zero mutations).
	backend := newPlatformBPFBackend()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var activeNonLoopback string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback == 0 && ifc.Flags&net.FlagUp != 0 && len(ifc.HardwareAddr) == 6 {
			activeNonLoopback = ifc.Name
			break
		}
	}
	if activeNonLoopback == "" {
		t.Skip("no active ethernet interface found")
	}
	st, err := backend.QueryInterfaceLink(activeNonLoopback)
	if err != nil {
		t.Fatalf("QueryInterfaceLink(%s) error = %v", activeNonLoopback, err)
	}
	if !st.Up || st.Promiscuous {
		t.Fatalf("unexpected real link flags on %s: %#v", activeNonLoopback, st)
	}
}
