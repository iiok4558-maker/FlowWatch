package l2takeover

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeBPFTXHandle struct {
	fakeBPFHandle
	txMu   sync.Mutex
	frames [][]byte
}

func (f *fakeBPFTXHandle) WriteFrame(frame []byte) (int, error) {
	f.txMu.Lock()
	f.frames = append(f.frames, append([]byte(nil), frame...))
	f.txMu.Unlock()
	return len(frame), nil
}

func TestBpfTakeoverWorkerLeaseWatchdogAndRestore(t *testing.T) {
	m6MAC := net.HardwareAddr{0xc8, 0x80, 0x6d, 0x5f, 0x1b, 0xa1}
	routerMAC := net.HardwareAddr{0x04, 0xf9, 0xf8, 0xb4, 0xe6, 0xc0}
	clientMAC := net.HardwareAddr{0xb6, 0x3a, 0x6a, 0x13, 0x1c, 0x47}

	h := &fakeBPFTXHandle{fakeBPFHandle: fakeBPFHandle{path: "/dev/bpf0"}}
	worker, err := NewBpfTakeoverWorker(WorkerConfig{
		Interface:     "en0",
		M6MAC:         m6MAC,
		RouterIPv4:    net.ParseIP("172.27.41.1"),
		RouterMAC:     routerMAC,
		BurstFrames:   3,
		LeaseDuration: 150 * time.Millisecond,
		RestoreRounds: 3,
		EnableIPv4ARP: true,
	}, h)
	if err != nil {
		t.Fatalf("NewBpfTakeoverWorker() error = %v", err)
	}

	target := TakeoverTarget{
		ID:       "macbook",
		ClientIP: net.ParseIP("172.27.41.117"),
		MAC:      clientMAC,
	}
	if err := worker.StartTarget(context.Background(), target); err != nil {
		t.Fatalf("StartTarget() error = %v", err)
	}

	// Wait past 150ms lease expiry so local watchdog auto-restores without any remote disconnect signal.
	time.Sleep(350 * time.Millisecond)
	if err := worker.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	stats := worker.Stats()
	if stats.ARPAnnounceSent != 3 || stats.ARPRestoreSent != 3 || stats.LeaseExpirations != 1 {
		t.Fatalf("unexpected stats after lease watchdog expiry: %#v", stats)
	}
	// Verify last 3 frames carry RouterMAC in ARP Sender Hardware Address [22:28].
	h.txMu.Lock()
	defer h.txMu.Unlock()
	if len(h.frames) != 6 {
		t.Fatalf("total frames = %d, want 6", len(h.frames))
	}
	for i := 3; i < 6; i++ {
		if string(h.frames[i][22:28]) != string(routerMAC) {
			t.Fatalf("restore frame %d sender MAC = %s, want routerMAC %s", i, net.HardwareAddr(h.frames[i][22:28]), routerMAC)
		}
	}
}
