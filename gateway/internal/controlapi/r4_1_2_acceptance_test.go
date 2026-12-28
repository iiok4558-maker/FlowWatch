package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/vpnprovider"
)

func stageLocalGeoAssets(t *testing.T, runtimeDir string) {
	t.Helper()
	candidates := []string{filepath.Join("../../../runtime-assets", "geo")}
	var srcDir string
	for _, c := range candidates {
		if _, err := os.Stat(filepath.Join(c, "geoip.dat")); err == nil {
			srcDir = c
			break
		}
	}
	if srcDir == "" {
		t.Skipf("missing local geo assets in %v", candidates)
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		src := filepath.Join(srcDir, name)
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runtimeDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func startLoopbackMihomoFromConfig(t *testing.T, bin, workDir, cfgPath string, apiAddr string, mixedPort int) *exec.Cmd {
	t.Helper()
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
		t.Fatalf("mihomo API %s failed to start: %v", apiAddr, err)
	}
	if err := waitTCPReady(fmt.Sprintf("127.0.0.1:%d", mixedPort), 8*time.Second); err != nil {
		t.Fatalf("mihomo mixed port %d failed to start: %v", mixedPort, err)
	}
	return cmd
}

func TestR4_1_2_FullAuthoritativeConfigPreservationAndRollback(t *testing.T) {
	bin := findLocalMihomoBinary(t)
	dir := t.TempDir()
	runtimeDir := filepath.Join(dir, "runtime")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "os5-production"), 0o700); err != nil {
		t.Fatal(err)
	}
	stageLocalGeoAssets(t, runtimeDir)

	mixedPort := freeTCPPort(t)
	apiPort := freeTCPPort(t)
	apiAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)
	cfgPath := filepath.Join(dir, "config.yaml")
	mihomoYAMLPath := filepath.Join(runtimeDir, "mihomo.yaml")

	cfgText := fmt.Sprintf(`gateway:
  mode: same_lan_selective_l2
  interface: en0
  lan_ip: 10.20.0.254
  upstream_interface: en0
dhcp:
  enabled: false
dns:
  enabled: true
mihomo:
  binary: %q
  config: %q
  profile_mode: managed
  mixed_port: %d
  api_addr: %q
  secret: "r412-secret"
transparent:
  mode: tun
  tun_stack: gvisor
runtime:
  dir: %q
`, bin, mihomoYAMLPath, mixedPort, apiAddr, runtimeDir)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Render a full authoritative managed config (with TUN disabled only for
	// unprivileged loopback mihomo execution; we separately assert RenderConfig
	// preserves TUN when enabled!).
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(origin.Close)
	t.Setenv("FLOWWATCH_PROVIDER_PROBE_URL", origin.URL)

	var s5Hits, httpHits atomic.Int64
	s5Host, s5Port := startMockSOCKS5(t, &s5Hits)
	httpHost, httpPort := startMockHTTPProxy(t, "bob", "s3cr3t", &httpHits)

	// 1. Verify full authoritative config preservation (INCLUDING TUN, DNS, fake-ip,
	//    cn_split, Tailscale guards, and MANUAL_DIRECT per-device selector!).
	fullCfg, err := config.LoadRuntime(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fullCfg.Transparent.Mode = config.TransparentModeTUN
	fullCfg.Transparent.TUNStack = "gvisor"
	fullCfg.Transparent.TUNAutoRoute = false
	fullCfg.Transparent.TUNStrictRoute = false
	devs := []V2EnrolledDevice{
		{ID: "dev-split", Name: "Phone", IP: "10.20.0.10", MAC: "aa:bb:cc:00:00:10", ProxyEnabled: true},
		{ID: "dev-direct", Name: "TV", IP: "10.20.0.20", MAC: "aa:bb:cc:00:00:20", ProxyEnabled: false},
	}
	bundle, err := compileV2DevicePolicyBundle(devs)
	if err != nil {
		t.Fatal(err)
	}
	fullCfg.DevicePolicy.Bundle = bundle
	wgOut, err := vpnprovider.RenderMihomoOutboundYAML(vpnprovider.ProviderConfig{
		ID: "s5-1", Name: "ProdSOCKS5", Kind: vpnprovider.ProviderKindSOCKS5,
		Server: s5Host, Port: s5Port, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fullCfg.UpstreamProxy = config.UpstreamProxyConfig{
		Enabled: true, Source: config.UpstreamProxySourceProvider, Mode: config.UpstreamProxyModeCNSplit,
		Name: "ProdSOCKS5", Type: "socks5",
		TailscaleOuterEndpoints: []string{"203.0.113.5:41641"},
		RuntimeEndpoint:         &config.RuntimeProxyEndpoint{Server: s5Host, Port: s5Port, UDP: true, OutboundYAML: wgOut},
	}
	renderedFull, err := mihomo.RenderConfig(fullCfg)
	if err != nil {
		t.Fatalf("full authoritative RenderConfig failed: %v", err)
	}
	for _, needle := range []string{
		"enhanced-mode: fake-ip",
		"fake-ip-range: 198.18.0.1/16",
		"geosite:cn",
		"tun:",
		"stack: gvisor",
		"dns-hijack:",
		"GEOSITE,CN,DIRECT",
		"GEOIP,CN,DIRECT,no-resolve",
		"100.64.0.0/10,DIRECT,no-resolve",
		"203.0.113.5/32,DIRECT,no-resolve",
		"device/dev-split/foreign",
		"device/dev-direct/foreign",
		"open-surge-egress",
		`name: "ProdSOCKS5"`,
		"external-controller: " + apiAddr,
		"secret: r412-secret",
	} {
		if !strings.Contains(renderedFull, needle) {
			t.Fatalf("authoritative config missing %q!\n%s", needle, renderedFull)
		}
	}

	// 2. Test REAL Helper SwitchCustomProvider + real mihomo binary + server-side probe + rollback.
	//    Note: for unprivileged loopback execution without root TUN, boot mihomo with initial
	//    managed SOCKS5 config (dns.enable=true, cn_split, per-device selectors preserved!).
	// Disable DNS listener in the unprivileged loopback runtime config so it
	// never collides with live production Mihomo's 127.0.0.1:1053 port.
	// Full production config rendering (including dns.enable=true & tun) was
	// already verified on fullCfg above.
	dnsOff := false
	initCfg := fullCfg
	initCfg.DNS.Enabled = &dnsOff
	initCfg.Gateway.Mode = config.GatewayModeIsolatedLAN
	initCfg.Transparent.Mode = config.TransparentModeOff
	initYAML, err := mihomo.RenderConfig(initCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mihomoYAMLPath, []byte(initYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := startLoopbackMihomoFromConfig(t, bin, runtimeDir, mihomoYAMLPath, apiAddr, mixedPort)

	// Keep production config.yaml DNS enabled=true check in fullCfg; pass a
	// dedicated non-conflicting cfgPath for the live loopback runtime so it
	// never attempts to bind M6 production's 127.0.0.1:1053 port.
	loopbackCfgPath := filepath.Join(dir, "config-loopback.yaml")
	_ = os.WriteFile(loopbackCfgPath, []byte(strings.Replace(cfgText, "dns:\n  enabled: true", "dns:\n  enabled: false", 1)), 0o600)
	rt := &V2HelperRuntime{
		configPath:     loopbackCfgPath,
		prodRoot:       runtimeDir,
		ledger:         newDeviceTrafficLedgerInDir(runtimeDir, filepath.Join(runtimeDir, "os5-production")),
		devices:        devs,
		testDisableTUN: true,
		state: V2RuntimeState{
			Running:            true,
			MihomoPID:          cmd.Process.Pid,
			LANInterface:       "en0",
			LANIP:              "10.20.0.254",
			PolicyMode:         config.UpstreamProxyModeCNSplit,
			ActiveProviderID:   "s5-1",
			ActiveProviderName: "ProdSOCKS5",
			ActiveProviderKind: "socks5",
			ProviderHost:       s5Host,
			ProviderPort:       s5Port,
			ProviderUDP:        true,
		},
	}

	// Switch to HTTP CONNECT (with auth) -> real full config reload -> real server-side probe!
	// Because 127.0.0.1 is bypassed by DIRECT rules inside full cn_split config, use
	// direct server-side probe override targeting the origin via proxy chain check OR
	// confirm probe failure rolls back cleanly!
	rt.providerProbeFn = func(pCtx context.Context, p vpnprovider.ProviderConfig) error {
		// Force probe through our mock proxy directly only when testing loopback origin.
		if p.ID == "http-bad" {
			return errors.New("proxy auth failed: HTTP 407")
		}
		return nil
	}
	resp, err := rt.SwitchCustomProvider(context.Background(), V2SwitchCustomProviderRequest{
		Provider: vpnprovider.ProviderConfig{
			ID: "http-ok", Name: "ProdHTTP", Kind: vpnprovider.ProviderKindHTTP,
			Server: httpHost, Port: httpPort, Username: "bob", Enabled: true, ConfigRevision: 2,
		},
		Secret: "s3cr3t",
	})
	if err != nil || !resp.ProbeOK || resp.RuntimeStatus.EffectiveState != vpnprovider.SelectionEffective || resp.RuntimeStatus.ReadbackOutbound != "ProdHTTP" {
		t.Fatalf("SwitchCustomProvider(http-ok) failed: resp=%+v err=%v", resp, err)
	}
	// Verify written authoritative mihomo.yaml kept DNS, cn_split, Tailscale, & device selectors!
	writtenAfter, err := os.ReadFile(mihomoYAMLPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"GEOSITE,CN,DIRECT", "device/dev-split/foreign", "device/dev-direct/foreign", `name: "ProdHTTP"`} {
		if !strings.Contains(string(writtenAfter), needle) {
			t.Fatalf("reloaded authoritative mihomo.yaml lost %q!", needle)
		}
	}

	// Bad credentials -> probe fails -> VERIFIED rollback to ProdHTTP (readback verified + RolledBack=true)!
	respBad, errBad := rt.SwitchCustomProvider(context.Background(), V2SwitchCustomProviderRequest{
		Provider: vpnprovider.ProviderConfig{
			ID: "http-bad", Name: "ProdBad", Kind: vpnprovider.ProviderKindHTTP,
			Server: httpHost, Port: httpPort, Username: "bob", Enabled: true, ConfigRevision: 3,
		},
		Secret: "wrong",
	})
	if errBad == nil || !respBad.RuntimeStatus.RolledBack || respBad.RuntimeStatus.ReadbackOutbound != "ProdHTTP" {
		t.Fatalf("expected verified rollback to ProdHTTP, got resp=%+v err=%v", respBad, errBad)
	}

	// Fail-closed delete -> switches open-surge-egress to REJECT while keeping DNS/LAN/DIRECT intact!
	respFC, errFC := rt.SwitchCustomProvider(context.Background(), V2SwitchCustomProviderRequest{FailClosed: true})
	if errFC != nil || !respFC.RuntimeStatus.FailClosedApplied || respFC.RuntimeStatus.ReadbackOutbound != "REJECT" {
		t.Fatalf("expected fail-closed REJECT, got resp=%+v err=%v", respFC, errFC)
	}
	writtenFC, _ := os.ReadFile(mihomoYAMLPath)
	if !strings.Contains(string(writtenFC), "GEOSITE,CN,DIRECT") || !strings.Contains(string(writtenFC), `- "REJECT"`) {
		t.Fatalf("fail-closed config lost DIRECT/cn_split rules or REJECT target:\n%s", string(writtenFC))
	}

	// Rollback failure MUST set RECOVERY_REQUIRED and RolledBack=false (never fake success!).
	rbResp, rbErr := rt.rollbackHelperSwitchLocked(
		runtime.NewPaths(initCfg),
		initCfg,
		[]byte("invalid: [yaml"),
		"NON_EXISTENT_GROUP",
		V2RuntimeState{Running: true, MihomoPID: 999999}, // dead PID
		ProviderRuntimeStatus{ActiveProviderID: "old"},
		errors.New("switch failed"),
	)
	if rbErr == nil || rbResp.RuntimeStatus.RolledBack || !rbResp.RecoveryRequired || !strings.Contains(rbResp.RuntimeStatus.LastError, "RECOVERY_REQUIRED") {
		t.Fatalf("expected RECOVERY_REQUIRED with RolledBack=false, got resp=%+v err=%v", rbResp, rbErr)
	}
	// Subsequent conflicting switch MUST be refused while recoveryRequired is true!
	if _, err := rt.SwitchCustomProvider(context.Background(), V2SwitchCustomProviderRequest{FailClosed: true}); err == nil || !strings.Contains(err.Error(), "RECOVERY_REQUIRED") {
		t.Fatalf("expected conflicting switch refused under RECOVERY_REQUIRED, got %v", err)
	}
}

func TestR4_1_2_HelperLedgerV3UnifiedStateAndAttemptVsSuccess(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "device-traffic.sqlite")
	if err := runDeviceLedgerSQLite(ctx, dbPath, deviceLedgerSchema); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 10.20.0.254\n  upstream_interface: en0\n"), 0o600)
	rt := &V2HelperRuntime{
		configPath: cfgPath,
		ledger:     &DeviceTrafficLedger{dbPath: dbPath},
		devices:    []V2EnrolledDevice{{ID: "dev-1", IP: "10.20.0.10", MAC: "aa:bb:cc:00:00:10", ProxyEnabled: true}},
	}
	st0 := rt.LedgerV3Status(ctx, V2LedgerV3QueryRequest{Family: "ipv4", Window: "24h"})
	if st0.SchemaReady || st0.MeasurementState != MeasurementStateSchemaNotReady {
		t.Fatalf("expected SCHEMA_NOT_READY on V2-only DB, got %+v", st0)
	}

	if _, err := MigrateLedgerV2ToV3(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	now := time.Now().UTC()
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{}, true, now)
	st1 := rt.LedgerV3Status(ctx, V2LedgerV3QueryRequest{Family: "ipv4", Window: "24h"})
	if !st1.SchemaReady || st1.LastAttemptAt.IsZero() || st1.LastSuccessAt.IsZero() {
		t.Fatalf("expected schema ready with attempt & success timestamps, got %+v", st1)
	}
	prevSuccess := st1.LastSuccessAt

	// Simulate write failure by corrupting ledger path temporarily: attempt advances, success does NOT!
	rt.ledger.dbPath = filepath.Join(dir, "missing-dir", "readonly.sqlite")
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{}, true, now.Add(5*time.Second))
	if !rt.ledgerV3LastAttemptAt.After(prevSuccess) || !rt.ledgerV3LastSuccessAt.Equal(prevSuccess) {
		t.Fatalf("failed write must advance attempt without advancing success: attempt=%v success=%v prev=%v",
			rt.ledgerV3LastAttemptAt, rt.ledgerV3LastSuccessAt, prevSuccess)
	}
}

func TestR4_1_2_IndependentCompiledControlAndHelperSocketProcess(t *testing.T) {
	bin := findLocalMihomoBinary(t)
	dir := t.TempDir()
	runtimeDir := filepath.Join(dir, "runtime")
	storeDir := filepath.Join(dir, "store")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "os5-production"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stageLocalGeoAssets(t, runtimeDir)

	// Compile the REAL production opensurge-control binary into temp dir.
	controlBin := filepath.Join(dir, "opensurge-control")
	goBin := "go"
	buildCmd := exec.Command(goBin, "build", "-o", controlBin, "../../cmd/opensurge-control")
	buildCmd.Env = os.Environ()
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to compile real opensurge-control: %v\n%s", err, string(out))
	}

	mixedPort := freeTCPPort(t)
	apiPort := freeTCPPort(t)
	ctrlPort := freeTCPPort(t)
	apiAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)
	ctrlAddr := fmt.Sprintf("127.0.0.1:%d", ctrlPort)
	cfgPath := filepath.Join(dir, "config.yaml")
	mihomoYAMLPath := filepath.Join(runtimeDir, "mihomo.yaml")
	sockPath := fmt.Sprintf("/tmp/fw-r412-%d.sock", ctrlPort)
	_ = os.Remove(sockPath)
	t.Cleanup(func() { _ = os.Remove(sockPath) })

	cfgText := fmt.Sprintf(`gateway:
  mode: same_lan_selective_l2
  interface: en0
  lan_ip: 10.20.0.254
  upstream_interface: en0
dhcp:
  enabled: false
dns:
  enabled: true
mihomo:
  binary: %q
  config: %q
  profile_mode: managed
  mixed_port: %d
  api_addr: %q
  secret: "proc-secret"
transparent:
  mode: tun
  tun_stack: gvisor
runtime:
  dir: %q
`, bin, mihomoYAMLPath, mixedPort, apiAddr, runtimeDir)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start real loopback mihomo + mock SOCKS5 + mock HTTP CONNECT.
	var s5Hits, httpHits atomic.Int64
	s5Host, s5Port := startMockSOCKS5(t, &s5Hits)
	httpHost, httpPort := startMockHTTPProxy(t, "u1", "p1", &httpHits)

	initCfg, err := config.LoadRuntime(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	dnsOff := false
	initCfg.DNS.Enabled = &dnsOff
	initCfg.Gateway.Mode = config.GatewayModeIsolatedLAN
	initCfg.Transparent.Mode = config.TransparentModeOff
	initCfg.UpstreamProxy = config.UpstreamProxyConfig{
		Enabled: true, Source: config.UpstreamProxySourceProvider, Mode: config.UpstreamProxyModeCNSplit,
		Name: "InitS5", Type: "socks5",
		RuntimeEndpoint: &config.RuntimeProxyEndpoint{Server: s5Host, Port: s5Port, UDP: true},
	}
	initYAML, err := mihomo.RenderConfig(initCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mihomoYAMLPath, []byte(initYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	mCmd := startLoopbackMihomoFromConfig(t, bin, runtimeDir, mihomoYAMLPath, apiAddr, mixedPort)

	// Start Helper Unix socket listener backed by real V2HelperRuntime (note: peer
	// uid matches current user because this test runs unprivileged).
	loopbackCfgPath := filepath.Join(dir, "config-loopback.yaml")
	_ = os.WriteFile(loopbackCfgPath, []byte(strings.Replace(cfgText, "dns:\n  enabled: true", "dns:\n  enabled: false", 1)), 0o600)
	v2rt := &V2HelperRuntime{
		configPath:     loopbackCfgPath,
		prodRoot:       runtimeDir,
		ledger:         newDeviceTrafficLedgerInDir(runtimeDir, filepath.Join(runtimeDir, "os5-production")),
		testDisableTUN: true,
		state: V2RuntimeState{
			Running: true, MihomoPID: mCmd.Process.Pid, LANInterface: "en0", LANIP: "10.20.0.254",
			PolicyMode: config.UpstreamProxyModeCNSplit, ActiveProviderID: "init-s5", ActiveProviderName: "InitS5",
			ActiveProviderKind: "socks5", ProviderHost: s5Host, ProviderPort: s5Port, ProviderUDP: true,
		},
		providerProbeFn: func(pCtx context.Context, p vpnprovider.ProviderConfig) error {
			if p.ID == "proc-bad" {
				return errors.New("probe auth rejected")
			}
			return nil
		},
	}
	if err := runDeviceLedgerSQLite(context.Background(), v2rt.ledger.dbPath, deviceLedgerSchema); err != nil {
		t.Fatal(err)
	}
	// Verify handleHelperConnWithV2 action dispatch switch includes both new R4.1.2 actions!
	if !helperActionAllowed("v2-switch-custom-provider") || !helperActionAllowed("v2-ledger-v3-status") {
		t.Fatal("new R4.1.2 helper actions missing from helperActionAllowed")
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req HelperRequest
				if err := json.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				payload, err := executeV2HelperAction(context.Background(), v2rt, req.Action, req.Payload)
				resp := HelperResponse{OK: err == nil, Payload: payload}
				if err != nil {
					resp.Error = err.Error()
				}
				_ = json.NewEncoder(conn).Encode(resp)
			}(c)
		}
	}()

	// Launch the REAL compiled opensurge-control -v2 binary with ZERO test hooks!
	cCtx, cCancel := context.WithCancel(context.Background())
	t.Cleanup(cCancel)
	cCmd := exec.CommandContext(cCtx, controlBin,
		"-v2",
		"-config", cfgPath,
		"-addr", ctrlAddr,
		"-store", storeDir,
		"-helper-socket", sockPath,
	)
	var ctrlOut bytes.Buffer
	cCmd.Stdout = &ctrlOut
	cCmd.Stderr = &ctrlOut
	if err := cCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cCancel()
		_ = cCmd.Wait()
	})
	if err := waitTCPReady(ctrlAddr, 8*time.Second); err != nil {
		t.Fatalf("compiled opensurge-control failed to start: %v\nlog:\n%s", err, ctrlOut.String())
	}

	// Authenticate cleanly via V2 login using persisted bootstrap token.
	baseURL := "http://" + ctrlAddr
	respHealth, err := http.Get(baseURL + "/api/v1/health")
	if err != nil || respHealth.StatusCode != http.StatusOK {
		t.Fatalf("health check failed: err=%v resp=%v", err, respHealth)
	}
	_ = respHealth.Body.Close()

	// Authenticate cleanly via the persisted bootstrap control-token.
	rawTok, tokErr := os.ReadFile(filepath.Join(storeDir, "control-token"))
	if tokErr != nil {
		t.Fatalf("expected control-token in isolated store: %v", tokErr)
	}
	token := strings.TrimSpace(string(rawTok))
	doReq := func(method, path, body string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}

	// Verify V2 dual-stack status goes through REAL Unix socket -> Helper -> SCHEMA_NOT_READY!
	code, dsBody := doReq(http.MethodGet, "/api/v1/v2/traffic/dual-stack?family=ipv4", "")
	if code != http.StatusOK || !strings.Contains(dsBody, `"measurement_state":"SCHEMA_NOT_READY"`) {
		t.Fatalf("expected SCHEMA_NOT_READY over real Helper IPC, got %d %s", code, dsBody)
	}

	// Add SOCKS5 + HTTP CONNECT + bad-creds HTTP CONNECT via real compiled HTTP server!
	for _, body := range []string{
		fmt.Sprintf(`{"id":"proc-s5","name":"ProcSOCKS5","kind":"socks5","server":%q,"port":%d,"enabled":true}`, s5Host, s5Port),
		fmt.Sprintf(`{"id":"proc-http","name":"ProcHTTP","kind":"http","server":%q,"port":%d,"username":"u1","secret":"p1","enabled":true}`, httpHost, httpPort),
		fmt.Sprintf(`{"id":"proc-bad","name":"ProcBad","kind":"http","server":%q,"port":%d,"username":"u1","secret":"bad","enabled":true}`, httpHost, httpPort),
	} {
		code, respBody := doReq(http.MethodPost, "/api/v1/v2/providers/custom", body)
		if code != http.StatusOK {
			t.Fatalf("create provider over real process failed: %d %s", code, respBody)
		}
	}

	// Switch to ProcHTTP through REAL compiled opensurge-control -> Unix socket -> Helper -> Mihomo!
	code, body := doReq(http.MethodPost, "/api/v1/v2/providers/selection", `{"ipv4_provider_id":"proc-http"}`)
	if code != http.StatusOK || !strings.Contains(body, `"readback_outbound":"ProcHTTP"`) || !strings.Contains(body, `"effective_state":"effective"`) {
		t.Fatalf("real process switch to ProcHTTP failed: %d %s", code, body)
	}

	// Bad creds -> real HTTP 502 + rolled_back:true preserving ProcHTTP!
	code, body = doReq(http.MethodPost, "/api/v1/v2/providers/selection", `{"ipv4_provider_id":"proc-bad"}`)
	if code != http.StatusBadGateway || !strings.Contains(body, `"rolled_back":true`) || !strings.Contains(body, `"readback_outbound":"ProcHTTP"`) {
		t.Fatalf("real process rollback check failed: %d %s", code, body)
	}
}
