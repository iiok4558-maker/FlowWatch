package l2takeover

import (
	"net"
	"testing"
	"time"
)

type controllableBackend struct {
	txHandle *fakeBPFTXHandle
	link     InterfaceLinkState
}

func (b *controllableBackend) OpenFirstAvailable() (BPFHandle, int, int, error) {
	return b.txHandle, 0, 0, nil
}

func (b *controllableBackend) QueryInterfaceLink(string) (InterfaceLinkState, error) {
	return b.link, nil
}

func TestLiveControllerPrepareSyncSelectiveRestoreAndReleaseAll(t *testing.T) {
	m6MAC := net.HardwareAddr{0xc8, 0x80, 0x6d, 0x5f, 0x1b, 0xa1}
	routerMAC := net.HardwareAddr{0x04, 0xf9, 0xf8, 0xb4, 0xe6, 0xc0}
	macbookMAC := net.HardwareAddr{0xb6, 0x3a, 0x6a, 0x13, 0x1c, 0x47}
	otherMAC := net.HardwareAddr{0x22, 0x33, 0x44, 0x55, 0x66, 0x77}

	txHandle := &fakeBPFTXHandle{fakeBPFHandle: fakeBPFHandle{path: "/dev/bpf0"}}
	backend := &controllableBackend{
		txHandle: txHandle,
		link: InterfaceLinkState{
			Interface:  "en0",
			MAC:        m6MAC.String(),
			MTU:        1500,
			Up:         true,
			Running:    true,
			MediaValid: true,
			LinkActive: true,
		},
	}

	ctrl := NewLiveController(LiveControllerOptions{
		Backend:       backend,
		LeaseDuration: 15 * time.Second,
		EnableIPv4ARP: true,
		EnableIPv6NDP: true,
		RouterIPv6LL:  net.ParseIP("fe80::42:10ff:fe20:3001"),
	})

	if err := ctrl.Prepare(PrepareSpec{
		Interface:  "en0",
		GatewayIP:  "172.27.41.108",
		GatewayMAC: m6MAC.String(),
		RouterIP:   "172.27.41.1",
		RouterMAC:  routerMAC.String(),
	}); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if err := ctrl.SyncTargets(t.Context(), []TakeoverTarget{
		{
			ID:       "macbook",
			ClientIP: net.ParseIP("172.27.41.117"),
			ClientV6: net.ParseIP("fe80::a:b:c:d"),
			MAC:      macbookMAC,
		},
		{
			ID:       "control",
			ClientIP: net.ParseIP("172.27.41.120"),
			ClientV6: net.ParseIP("fe80::1234"),
			MAC:      otherMAC,
		},
	}); err != nil {
		t.Fatalf("SyncTargets() error = %v", err)
	}

	// Remove "control" selectively; "macbook" stays active until ReleaseAll.
	if err := ctrl.SyncTargets(t.Context(), []TakeoverTarget{
		{
			ID:       "macbook",
			ClientIP: net.ParseIP("172.27.41.117"),
			ClientV6: net.ParseIP("fe80::a:b:c:d"),
			MAC:      macbookMAC,
		},
	}); err != nil {
		t.Fatalf("SyncTargets(deselect) error = %v", err)
	}

	statsMid := ctrl.Stats()
	if statsMid.ARPRestoreSent < 3 || statsMid.NDPRestoreSent < 3 {
		t.Fatalf("expected >= 3 ARP and >= 3 NDP restore frames after StopTarget, got %#v", statsMid)
	}

	if err := ctrl.ReleaseAll(); err != nil {
		t.Fatalf("ReleaseAll() error = %v", err)
	}
	// ReleaseAll closes BPF handle and restores the remaining target too.
	statsEnd := ctrl.Stats()
	if statsEnd.ARPRestoreSent != 0 {
		t.Fatalf("expected stats cleared after ReleaseAll, got %#v", statsEnd)
	}
	if !txHandle.closed {
		t.Fatalf("expected BPF handle closed after ReleaseAll")
	}
	txHandle.txMu.Lock()
	totalFrames := len(txHandle.frames)
	txHandle.txMu.Unlock()
	if totalFrames < 24 {
		t.Fatalf("expected >= 24 total dual-stack frames (2 targets * (3 announce + 3 restore) * 2 protocols), got %d", totalFrames)
	}
}
