package controlapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/vpnprovider"
)

func percentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	return cp[idx]
}

// TestR9SyntheticPerformanceBench compares R8-style uncached operations scan
// against R9 bounded scan and measures hot-cache endpoint P50/P95, heap, and
// goroutines on a synthetic 35-device / 127-operation workload.
func TestR9SyntheticPerformanceBench(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	// Seed 127 synthetic operations matching the live audit count.
	base := time.Now().UTC().Add(-24 * time.Hour)
	for i := 0; i < 127; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		_ = s.store.SaveOperation(Operation{
			SchemaVersion: 1, ID: fmt.Sprintf("bench-op-%03d", i),
			Kind: "设备策略切换", State: "succeeded", CreatedAt: ts, UpdatedAt: ts,
		})
	}
	// Seed 35 neighbors (30 clients + 5 infra/host).
	neighbors := make([]macosnetwork.Neighbor, 0, 35)
	for i := 1; i <= 35; i++ {
		neighbors = append(neighbors, macosnetwork.Neighbor{
			IP: fmt.Sprintf("172.27.41.%d", i+10), MAC: fmt.Sprintf("aa:bb:cc:dd:01:%02x", i), Interface: "en0",
		})
	}
	s.discoverNeighbors = func(context.Context, string) ([]macosnetwork.Neighbor, error) { return neighbors, nil }
	h.status.Providers = []vpnprovider.Descriptor{
		{ID: "veee/socks5/127.0.0.1:15235", Name: "Veee", ServiceKey: "veee", ProtocolLabel: "SOCKS5", Kind: vpnprovider.ProviderKindSOCKS5, Source: "veee", State: vpnprovider.ProviderStateReady, Available: true},
	}
	logPath := filepath.Join(t.TempDir(), "control.log")
	_ = os.WriteFile(logPath, []byte("2026-12-26T12:00:00Z control ready\n"), 0600)
	s.controlLogPath = logPath

	// Measure R8-style full-dir scan vs R9 OperationsBounded(20, 64).
	const iters = 30
	var r8Ops, r9Ops []time.Duration
	for i := 0; i < iters; i++ {
		start := time.Now()
		_, _ = s.store.OperationsBounded(20, 0) // full scan
		r8Ops = append(r8Ops, time.Since(start))

		start = time.Now()
		_, _ = s.store.OperationsBounded(20, 64) // R9 bounded scan
		r9Ops = append(r9Ops, time.Since(start))
	}

	// Measure endpoint P50/P95 under warm cache.
	measure := func(name string, fn func(w *httptest.ResponseRecorder)) (p50, p95 time.Duration) {
		// warm up
		w := httptest.NewRecorder()
		fn(w)
		var samples []time.Duration
		for i := 0; i < 40; i++ {
			rec := httptest.NewRecorder()
			st := time.Now()
			fn(rec)
			samples = append(samples, time.Since(st))
		}
		return percentile(samples, 0.50), percentile(samples, 0.95)
	}
	ovP50, ovP95 := measure("overview", func(w *httptest.ResponseRecorder) {
		s.handleV2Overview(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/overview", nil))
	})
	devP50, devP95 := measure("devices", func(w *httptest.ResponseRecorder) {
		s.handleV2Devices(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/devices", nil))
	})
	logP50, logP95 := measure("logs", func(w *httptest.ResponseRecorder) {
		s.handleV2Logs(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/logs", nil))
	})
	setP50, setP95 := measure("settings", func(w *httptest.ResponseRecorder) {
		s.handleV2Settings(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/settings", nil))
	})
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("PERF_OPS_FULL_SCAN_P50=%v P95=%v | BOUNDED_P50=%v P95=%v",
		percentile(r8Ops, 0.50), percentile(r8Ops, 0.95), percentile(r9Ops, 0.50), percentile(r9Ops, 0.95))
	t.Logf("PERF_OVERVIEW_P50=%v P95=%v", ovP50, ovP95)
	t.Logf("PERF_DEVICES_P50=%v P95=%v", devP50, devP95)
	t.Logf("PERF_LOGS_P50=%v P95=%v", logP50, logP95)
	t.Logf("PERF_SETTINGS_P50=%v P95=%v", setP50, setP95)
	t.Logf("PERF_HEAP_ALLOC_BYTES=%d GOROUTINES=%d", ms.HeapAlloc, runtime.NumGoroutine())
	if ovP95 > 500*time.Millisecond || devP95 > 500*time.Millisecond || logP95 > 500*time.Millisecond || setP95 > 500*time.Millisecond {
		t.Fatalf("endpoint P95 exceeded 500ms budget: ov=%v dev=%v log=%v set=%v", ovP95, devP95, logP95, setP95)
	}
}
