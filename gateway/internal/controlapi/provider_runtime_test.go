package controlapi

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/vpnprovider"
)

func findLocalMihomoBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{filepath.Join("../../../runtime-assets", "bin/mihomo")}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			abs, err := filepath.Abs(c)
			if err != nil {
				t.Fatal(err)
			}
			return abs
		}
	}
	t.Skip("local mihomo binary not found")
	return ""
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitTCPReady(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}

func startMockSOCKS5(t *testing.T, hits *atomic.Int64) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0}) // no auth
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					ip := make([]byte, 4)
					if _, err := io.ReadFull(conn, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					name := make([]byte, l[0])
					if _, err := io.ReadFull(conn, name); err != nil {
						return
					}
					host = string(name)
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, portBuf); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf)
				up, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				hits.Add(1)
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(up, conn)
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func startMockHTTPProxy(t *testing.T, wantUser, wantPass string, hits *atomic.Int64) (string, int) {
	t.Helper()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if wantUser != "" || wantPass != "" {
				if r.Header.Get("Proxy-Authorization") != wantAuth {
					w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
					http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
					return
				}
			}
			hits.Add(1)
			if r.Method == http.MethodConnect {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "hijack failed", http.StatusInternalServerError)
					return
				}
				up, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				cc, _, err := hj.Hijack()
				if err != nil {
					_ = up.Close()
					return
				}
				_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() { defer up.Close(); _, _ = io.Copy(up, cc) }()
				go func() { defer cc.Close(); _, _ = io.Copy(cc, up) }()
				return
			}
			// Forward plain HTTP request.
			target := r.URL.String()
			upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			upReq.Header = r.Header.Clone()
			upReq.Header.Del("Proxy-Authorization")
			resp, err := http.DefaultTransport.RoundTrip(upReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	go func() { _ = srv.Serve(ln) }()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
}

func proxyGET(mixedPort int, targetURL string) (string, error) {
	pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get(targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return string(body), fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return string(body), nil
}

func TestR4_1_1_IsolatedMihomoHotSwitchRollbackAndFailClosed(t *testing.T) {
	bin := findLocalMihomoBinary(t)
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "config.yaml")
	mixedPort := freeTCPPort(t)
	apiPort := freeTCPPort(t)
	apiAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)
	apiSecret := "fw-test-secret"

	// Local loopback origin server.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)

	var s5Hits, httpHits atomic.Int64
	s5Host, s5Port := startMockSOCKS5(t, &s5Hits)
	httpHost, httpPort := startMockHTTPProxy(t, "alice", "good-pass", &httpHits)

	opts := mihomo.CustomOutboundOptions{
		MixedPort: mixedPort,
		APIAddr:   apiAddr,
		APISecret: apiSecret,
		AllowLAN:  false,
		IPv6:      false,
		LogLevel:  "warning",
		DirectLAN: false, // force loopback origin traffic through selected proxy outbound
	}

	// Start real isolated mihomo in RejectOnly mode first (zero TUN, zero root, zero prod ports).
	fcOpts := opts
	fcOpts.RejectOnly = true
	initYAML, err := mihomo.BuildConfigWithCustomOutbound(fcOpts, vpnprovider.ProviderConfig{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(initYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-d", workDir, "-f", cfgPath)
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := waitTCPReady(apiAddr, 8*time.Second); err != nil {
		t.Fatalf("mihomo controller failed to start: %v", err)
	}
	if err := waitTCPReady(fmt.Sprintf("127.0.0.1:%d", mixedPort), 8*time.Second); err != nil {
		t.Fatalf("mihomo mixed port failed to start: %v", err)
	}

	s, _, _ := newTestV2Server(t)
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()

	hs := NewProviderHotSwitcher(bin, workDir, cfgPath, apiAddr, apiSecret, opts)
	hs.ProbeFn = func(ctx context.Context, p vpnprovider.ProviderConfig) error {
		body, err := proxyGET(mixedPort, origin.URL)
		if err != nil || body != "origin-ok" {
			return fmt.Errorf("probe failed: body=%q err=%v", body, err)
		}
		return nil
	}
	s.SetProviderHotSwitcher(hs)

	// 1. Add SOCKS5 + HTTP CONNECT + bad-credential HTTP CONNECT via real HTTP API.
	postProvider := func(payload string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleR4CustomProviders(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(payload)))
		if w.Code != http.StatusOK {
			t.Fatalf("create provider failed: %d %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "good-pass") || strings.Contains(w.Body.String(), "wrong-pass") {
			t.Fatalf("secret leaked in response: %s", w.Body.String())
		}
	}
	postProvider(fmt.Sprintf(`{"id":"loop-s5","name":"Loopback SOCKS5","kind":"socks5","server":%q,"port":%d,"enabled":true}`, s5Host, s5Port))
	postProvider(fmt.Sprintf(`{"id":"loop-http","name":"Loopback HTTP","kind":"http","server":%q,"port":%d,"username":"alice","secret":"good-pass","enabled":true}`, httpHost, httpPort))
	postProvider(fmt.Sprintf(`{"id":"loop-bad","name":"Loopback BadHTTP","kind":"http","server":%q,"port":%d,"username":"alice","secret":"wrong-pass","enabled":true}`, httpHost, httpPort))

	// 2. Hot-switch to SOCKS5 -> real traffic flows through SOCKS5 -> EFFECTIVE.
	w := httptest.NewRecorder()
	s.handleR4ProviderSelection(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/selection", strings.NewReader(`{"ipv4_provider_id":"loop-s5"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("switch to SOCKS5 failed: %d %s", w.Code, w.Body.String())
	}
	if s5Hits.Load() < 1 || !strings.Contains(w.Body.String(), `"readback_outbound":"Loopback SOCKS5"`) || !strings.Contains(w.Body.String(), `"effective_state":"effective"`) {
		t.Fatalf("expected live SOCKS5 effective, hits=%d body=%s", s5Hits.Load(), w.Body.String())
	}

	// 3. Hot-switch to HTTP CONNECT (with auth) -> real traffic flows through HTTP proxy -> EFFECTIVE.
	w = httptest.NewRecorder()
	s.handleR4ProviderSelection(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/selection", strings.NewReader(`{"ipv4_provider_id":"loop-http"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("switch to HTTP CONNECT failed: %d %s", w.Code, w.Body.String())
	}
	if httpHits.Load() < 1 || !strings.Contains(w.Body.String(), `"readback_outbound":"Loopback HTTP"`) {
		t.Fatalf("expected live HTTP CONNECT effective, hits=%d body=%s", httpHits.Load(), w.Body.String())
	}

	// 4. Switch to wrong-credential HTTP CONNECT -> probe fails -> AUTOMATIC ROLLBACK to Loopback HTTP!
	beforeHits := httpHits.Load()
	w = httptest.NewRecorder()
	s.handleR4ProviderSelection(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/selection", strings.NewReader(`{"ipv4_provider_id":"loop-bad"}`)))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on bad creds switch, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"rolled_back":true`) || !strings.Contains(w.Body.String(), `"active_provider_id":"loop-http"`) {
		t.Fatalf("expected rollback to loop-http, got %s", w.Body.String())
	}
	// Verify live traffic STILL works through rolled-back Loopback HTTP!
	body, err := proxyGET(mixedPort, origin.URL)
	if err != nil || body != "origin-ok" || httpHits.Load() <= beforeHits {
		t.Fatalf("post-rollback traffic failed: body=%q err=%v hits=%d (before=%d)", body, err, httpHits.Load(), beforeHits)
	}

	// 5. Delete active provider -> fail-closed REJECT (ZERO silent DIRECT leak!).
	w = httptest.NewRecorder()
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/v2/providers/custom/loop-http", nil)
	delReq.SetPathValue("id", "loop-http")
	s.handleR4CustomProviderDelete(w, delReq)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"fail_closed_applied":true`) || !strings.Contains(w.Body.String(), `"readback_outbound":"REJECT"`) {
		t.Fatalf("expected fail-closed REJECT on deleting active provider: %d %s", w.Code, w.Body.String())
	}
	if body, err := proxyGET(mixedPort, origin.URL); err == nil {
		t.Fatalf("fail-closed violation: request succeeded (%q) after active provider deletion!", body)
	}
}

func TestR4_1_1_NativeProtocolsMihomoSyntaxValidation(t *testing.T) {
	bin := findLocalMihomoBinary(t)
	workDir := t.TempDir()
	// Valid 32-byte base64 dummy keys (RFC 5737 TEST-NET addresses, zero real egress).
	dummyKey1 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	dummyKey2 := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	opts := mihomo.CustomOutboundOptions{
		MixedPort: freeTCPPort(t),
		APIAddr:   fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		DirectLAN: true,
	}

	cases := []vpnprovider.ProviderConfig{
		{
			ID: "wg-t", Name: "WG Test", Kind: vpnprovider.ProviderKindWireGuard,
			Server: "192.0.2.10", Port: 51820, Secret: dummyKey1, Enabled: true,
			Native: &vpnprovider.NativeOutboundFields{
				PublicKey: dummyKey2, ClientIPv4: "10.200.0.2", ClientIPv6: "2001:db8::2",
				AllowedIPs: []string{"0.0.0.0/0", "::/0"}, UDP: true, IPVersion: "dual",
			},
		},
		{
			ID: "vl-t", Name: "VLESS Test", Kind: vpnprovider.ProviderKindVLESS,
			Server: "192.0.2.11", Port: 443, Secret: "00000000-0000-4000-8000-000000000001", Enabled: true,
			Native: &vpnprovider.NativeOutboundFields{
				SNI: "example.com", Flow: "xtls-rprx-vision", PacketEncoding: "xudp",
				TLS: true, UDP: true, IPVersion: "dual",
			},
		},
		{
			ID: "hy-t", Name: "HY2 Test", Kind: vpnprovider.ProviderKindHysteria2,
			Server: "192.0.2.12", Port: 443, Secret: "hy2-test-pass", Enabled: true,
			Native: &vpnprovider.NativeOutboundFields{
				SNI: "example.com", Obfs: "salamander", ObfsPassword: "hy2-obfs-test-pass", UDP: true, IPVersion: "dual",
			},
		},
	}
	for _, p := range cases {
		t.Run(string(p.Kind), func(t *testing.T) {
			y, err := mihomo.BuildConfigWithCustomOutbound(opts, p, p.Secret)
			if err != nil {
				t.Fatalf("build yaml failed: %v", err)
			}
			if err := mihomo.ValidateConfigWithBinary(context.Background(), bin, workDir, y); err != nil {
				t.Fatalf("mihomo -t failed for %s: %v\nYAML:\n%s", p.Kind, err, y)
			}
		})
	}
}

func TestR4_1_1_HotSwitcherFailureCases(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	hs := NewProviderHotSwitcher("", "", cfgPath, "127.0.0.1:19090", "", mihomo.CustomOutboundOptions{})
	hs.ValidateFn = func(ctx context.Context, yamlContent string) error { return nil }
	hs.ReloadFn = func(ctx context.Context, path string) error { return nil }
	hs.ReadbackFn = func(ctx context.Context, group string) (string, error) { return "S1", nil }

	p1 := vpnprovider.ProviderConfig{ID: "p1", Name: "S1", Kind: vpnprovider.ProviderKindSOCKS5, Server: "127.0.0.1", Port: 1080, Enabled: true}
	if _, err := hs.Switch(context.Background(), p1, ""); err != nil {
		t.Fatal(err)
	}
	// Reload error on candidate only -> rollback reload succeeds -> RolledBack=true.
	reloadCalls := 0
	hs.ReloadFn = func(ctx context.Context, path string) error {
		reloadCalls++
		if reloadCalls == 1 {
			return errors.New("boom")
		}
		return nil
	}
	p2 := vpnprovider.ProviderConfig{ID: "p2", Name: "S2", Kind: vpnprovider.ProviderKindSOCKS5, Server: "127.0.0.1", Port: 1081, Enabled: true}
	st, err := hs.Switch(context.Background(), p2, "")
	if err == nil || !st.RolledBack || st.ActiveProviderID != "p1" {
		t.Fatalf("expected rollback on reload failure, got st=%+v err=%v", st, err)
	}
	// Persistent reload error (rollback reload ALSO fails) -> MUST report RolledBack=false + RECOVERY_REQUIRED!
	hs.ReloadFn = func(ctx context.Context, path string) error { return errors.New("persistent-boom") }
	st, err = hs.Switch(context.Background(), p2, "")
	if err == nil || st.RolledBack || !strings.Contains(st.LastError, "RECOVERY_REQUIRED") {
		t.Fatalf("expected RECOVERY_REQUIRED when rollback reload fails, got st=%+v err=%v", st, err)
	}
	// Readback mismatch rolls back to p1.
	hs.ReloadFn = func(ctx context.Context, path string) error { return nil }
	hs.ReadbackFn = func(ctx context.Context, group string) (string, error) {
		if group == "open-surge-egress" {
			return "WRONG", nil
		}
		return "S1", nil
	}
	st, err = hs.Switch(context.Background(), p2, "")
	if err == nil || st.RolledBack || !strings.Contains(st.LastError, "RECOVERY_REQUIRED") {
		t.Fatalf("expected honest RECOVERY_REQUIRED when post-rollback readback mismatches, got st=%+v err=%v", st, err)
	}
}

func TestR4_1_1_LedgerDecoupledFromIPv6AndSchemaNotReady(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. Un-migrated V2-only DB MUST NOT be auto-migrated and MUST report SCHEMA_NOT_READY.
	v2DB := filepath.Join(dir, "device-traffic.sqlite")
	if err := runDeviceLedgerSQLite(ctx, v2DB, deviceLedgerSchema); err != nil {
		t.Fatal(err)
	}
	rt := &V2HelperRuntime{
		ledger:  &DeviceTrafficLedger{dbPath: v2DB},
		devices: []V2EnrolledDevice{{ID: "dev-1", IP: "10.0.1.5", MAC: "aa:bb:cc:00:00:01", ProxyEnabled: true}},
	}
	cfg := config.Default()
	cfg.IPv6.Enabled = false
	cfg.IPv6.AccountingEnabled = false
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{}, true, time.Now().UTC())
	if rt.ledgerV3LastState != MeasurementStateSchemaNotReady {
		t.Fatalf("expected SCHEMA_NOT_READY on V2-only DB, got %q", rt.ledgerV3LastState)
	}
	ready, err := HasLedgerV3EventsTable(ctx, v2DB)
	if err != nil || ready {
		t.Fatalf("V2-only DB must NOT be auto-migrated: ready=%v err=%v", ready, err)
	}

	// API also returns SCHEMA_NOT_READY (never fakes ACTIVE/IDLE).
	s, _, _ := newTestV2Server(t)
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()
	w := httptest.NewRecorder()
	s.handleR4DualStackTraffic(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/traffic/dual-stack?family=ipv4", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"measurement_state":"SCHEMA_NOT_READY"`) || !strings.Contains(w.Body.String(), `"accounting_enabled":true`) {
		t.Fatalf("expected SCHEMA_NOT_READY + accounting_enabled:true, got %d %s", w.Code, w.Body.String())
	}

	// 2. Backup -> Migrate -> Verify -> Restart continuity -> Idempotent replay -> Restore rollback.
	bakPath := filepath.Join(dir, "backup.sqlite")
	if err := BackupSQLiteDB(v2DB, bakPath); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateLedgerV2ToV3(ctx, v2DB); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{{ID: "c1", Start: "s1", Upload: 10, Download: 20, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "114.114.114.114", "network": "tcp"}}},
	}, true, now)
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{{ID: "c1", Start: "s1", Upload: 110, Download: 220, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "114.114.114.114", "network": "tcp"}}},
	}, true, now.Add(2*time.Second))

	// Simulated restart: fresh runtime reads same DB without losing prior traffic.
	rt2 := &V2HelperRuntime{
		ledger:  &DeviceTrafficLedger{dbPath: v2DB},
		devices: rt.devices,
	}
	rt2.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{{ID: "c2", Start: "s2", Upload: 0, Download: 0, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "114.114.114.114", "network": "tcp"}}},
	}, true, now.Add(10*time.Second))
	rt2.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{{ID: "c2", Start: "s2", Upload: 50, Download: 50, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "114.114.114.114", "network": "tcp"}}},
	}, true, now.Add(12*time.Second))

	// First empty sample initialized baseline, so c1's initial (10,20) + delta (100,200)
	// = (110,220) plus post-restart c2 (50,50) = (160,270) = 430 bytes with zero loss.
	rows, err := queryLedgerV3Filtered(ctx, v2DB, "ipv4", now.Add(-time.Hour))
	if err != nil || len(rows) != 1 || rows[0].UploadBytes != 160 || rows[0].DownloadBytes != 270 {
		t.Fatalf("restart continuity failed: rows=%+v err=%v", rows, err)
	}
	// Verify deterministic idempotent replay causes ZERO double counting.
	dupEv := TrafficEventV3{
		EventID:  BuildDeterministicEventID("replay-test", "c1", 1, 4, RouteTypeDIRECT),
		DeviceID: "dev-1", IPVersion: 4, Protocol: "tcp", TrafficDirection: "bidirectional",
		UploadBytes: 12, DownloadBytes: 34, RouteType: RouteTypeDIRECT, ConnectionID: "c1",
		ObservedAt: now, IdentityConfidence: ConfidenceHigh, AccountingSource: AttrSourceDHCPLease,
	}
	if err := InsertTrafficEventsV3(ctx, v2DB, []TrafficEventV3{dupEv, dupEv}); err != nil {
		t.Fatal(err)
	}
	rowsAfterDup, err := queryLedgerV3Filtered(ctx, v2DB, "ipv4", now.Add(-time.Hour))
	if err != nil || len(rowsAfterDup) != 1 || rowsAfterDup[0].UploadBytes != 172 || rowsAfterDup[0].DownloadBytes != 304 {
		t.Fatalf("idempotent replay double-counted: rows=%+v err=%v", rowsAfterDup, err)
	}

	// Verify config loader supports explicit traffic_accounting.enabled: false (and true).
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("traffic_accounting:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedDisabled, err := config.LoadRuntime(cfgFile)
	if err != nil {
		t.Fatalf("load config with traffic_accounting.enabled=false failed: %v", err)
	}
	if loadedDisabled.TrafficAccounting.IsEnabled() {
		t.Fatal("explicit traffic_accounting.enabled: false must disable persistence")
	}
	if err := os.WriteFile(cfgFile, []byte("ipv6:\n  enabled: false\n  accounting_enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedDefault, err := config.LoadRuntime(cfgFile)
	if err != nil {
		t.Fatalf("load config without traffic_accounting failed: %v", err)
	}
	if !loadedDefault.TrafficAccounting.IsEnabled() {
		t.Fatal("omitted traffic_accounting.enabled must default to true even when ipv6 is disabled")
	}

	// Restore backup reverts DB cleanly to V2-only state.
	if err := RestoreSQLiteDB(bakPath, v2DB); err != nil {
		t.Fatal(err)
	}
	readyAfterRestore, err := HasLedgerV3EventsTable(ctx, v2DB)
	if err != nil || readyAfterRestore {
		t.Fatalf("restore did not revert to V2-only DB: ready=%v err=%v", readyAfterRestore, err)
	}
}
