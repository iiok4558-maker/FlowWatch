package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/routeradapter"
	"open-mihomo-gateway/internal/vpnprovider"
)

func setupR9DeployFixture(t *testing.T, routerSnap routeradapter.Snapshot) (*Server, *fakeV2Helper, *deploymentRouter, map[string]string) {
	t.Helper()
	s, h, _ := newTestV2Server(t)
	t.Cleanup(func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
	})
	h.status.GatewayState = "running"
	h.status.LANInterface = "en0"
	h.status.RouterIP = routerSnap.Router
	h.status.LANIP = "172.27.41.254"
	h.status.Forwarding = "ipv4=enabled"
	h.status.RecentSources = map[string]time.Time{}
	m := s.deployMgr()
	d := &deploymentRouter{snapshot: routerSnap}
	m.adapter = d
	m.drainInterval = 30 * time.Millisecond
	m.drainMaxAttempts = 10
	modes := map[string]string{"Ethernet": "Manual"}
	ips := map[string]string{"Ethernet": "172.27.41.254"}
	dnsServers := map[string]string{"Ethernet": "There aren't any DNS Servers"}
	m.network.Run = func(_ context.Context, _ string, a ...string) (string, error) {
		switch a[0] {
		case "-listnetworkserviceorder":
			return "(1) Ethernet\n(Hardware Port: Ethernet, Device: en0)", nil
		case "-getinfo":
			return modes[a[1]] + " Configuration\nIP address: " + ips[a[1]] + "\nSubnet mask: 255.255.255.0\nRouter: " + routerSnap.Router + "\nIPv6: Automatic", nil
		case "getifaddr":
			return ips["Ethernet"], nil
		case "-getdnsservers":
			return dnsServers[a[1]], nil
		case "-setmanual":
			modes[a[1]], ips[a[1]] = "Manual", a[2]
		case "-setdhcp":
			modes[a[1]] = "DHCP"
			ips[a[1]] = "172.27.41.14"
		case "-setdnsservers":
			if len(a) >= 3 && a[2] == "Empty" {
				dnsServers[a[1]] = "There aren't any DNS Servers"
			} else if len(a) >= 3 {
				dnsServers[a[1]] = strings.Join(a[2:], "\n")
			}
		case "-an", "getoption":
		default:
			t.Fatalf("unexpected command: %v", a)
		}
		return "", nil
	}
	m.network.Probe = func(context.Context, string, string) (bool, error) { return false, nil }
	return s, h, d, modes
}

func deployPost(t *testing.T, s *Server, body string, key string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/v2/deployment", strings.NewReader(body))
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	s.deployment(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestR9AutoDrainWorkerAndCancelDrain(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "172.27.41.254", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
		Clients: []routeradapter.ClientEntry{
			{IP: "172.27.41.50", Online: true, Source: "dhcp_clients"},
		},
	}
	s, h, d, modes := setupR9DeployFixture(t, routerSnap)
	snap := deploymentSnapshot{
		At:           time.Now().UTC().Format(time.RFC3339),
		Phase:        "deployed",
		DesiredState: DesiredDeployed,
		Generation:   1,
		OperationID:  "deploy-initial",
		Gateway:      "172.27.41.254",
		PoolShrunk:   true,
		ReservedIPs:  []string{"172.27.41.254"},
		Mac:          macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router:       routeradapter.Snapshot{Router: "172.27.41.1", DHCP: routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"}},
	}
	if err := saveDeployment(s.snapshotPath(), snap); err != nil {
		t.Fatal(err)
	}
	if err := saveDeployment(s.recordPath(), deploymentRecord{At: snap.At, Router: "172.27.41.1", Gateway: "172.27.41.254", Phase: "deployed"}); err != nil {
		t.Fatal(err)
	}

	// Single-click restore with idempotency key enters draining (202) and starts auto worker.
	code, out := deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "idem-restore-1")
	if code != 202 || out["deployment_state"] != DeployStateDraining || out["auto_drain_active"] != true {
		t.Fatalf("expected 202 draining with auto worker, got %d %v", code, out)
	}
	// Duplicate idempotency key replays cached response without re-running.
	code2, out2 := deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "idem-restore-1")
	if code2 != 202 || out2["operation_id"] != out["operation_id"] {
		t.Fatalf("idempotency replay failed: %d %v", code2, out2)
	}
	// Cancel drain must safely restore gateway IP on router and transition back to deployed.
	code3, out3 := deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "idem-cancel-1")
	if code3 != 200 || out3["deployment_state"] != DeployStateDeployed || d.dhcp().Gateway != "172.27.41.254" || modes["Ethernet"] != "Manual" {
		t.Fatalf("cancel_drain failed: %d %v dhcp=%+v modes=%v", code3, out3, d.dhcp(), modes)
	}
	// Trigger restore again, wait for auto-worker AFTER releasing client leases on router.
	code4, _ := deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "idem-restore-2")
	if code4 != 202 {
		t.Fatalf("expected 202 draining, got %d", code4)
	}
	d.setClients(nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state, _, _, _, _ := s.DeploymentStateSnapshot()
		if state == DeployStateUndeployed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if state, _, _, _, _ := s.DeploymentStateSnapshot(); state != DeployStateUndeployed {
		t.Fatalf("auto drain worker did not complete, state=%s", state)
	}
	if got := d.dhcp(); got.End != "172.27.41.254" || got.Gateway != "0.0.0.0" || modes["Ethernet"] != "DHCP" || h.stopCalls != 1 {
		t.Fatalf("unexpected finalized state: dhcp=%+v modes=%v stopCalls=%d", got, modes, h.stopCalls)
	}
}

func TestR9StaleDrainingReconcileAndConfirmRestored(t *testing.T) {
	// Simulates the live 10-day draining state with router already restored & gateway stopped.
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
	}
	s, h, d, modes := setupR9DeployFixture(t, routerSnap)
	h.status.GatewayState = "stopped"
	modes["Ethernet"] = "Manual"
	snap := deploymentSnapshot{
		At:           "2026-12-15T16:19:03Z",
		DrainStarted: time.Date(2026, 12, 15, 16, 26, 31, 0, time.UTC),
		Phase:        "draining",
		DesiredState: DesiredDraining,
		OperationID:  "restore-stale-r8",
		Gateway:      "172.27.41.254",
		ReservedIPs:  []string{"172.27.41.254"},
		Mac:          macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router:       routerSnap,
	}
	_ = saveDeployment(s.snapshotPath(), snap)
	_ = saveDeployment(s.recordPath(), deploymentRecord{At: snap.At, Phase: "draining", OperationID: snap.OperationID})

	// Confirm restored before reconciliation MUST fail closed.
	code, _ := deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("expected 409 before reconcile, got %d", code)
	}
	// Reconcile while Mac is still Manual -> diff detected, cannot confirm restored!
	code, out := deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 || out["can_confirm_restore"] == true || out["deployment_state"] != DeployStatePendingVerification {
		t.Fatalf("expected pending_verification diff, got %d %v", code, out)
	}
	// Now simulate Mac restored to DHCP and gateway stopped -> reconcile passes, confirm_restored archives snapshot!
	modes["Ethernet"] = "DHCP"
	_ = d
	code, out = deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 || out["can_confirm_restore"] != true {
		t.Fatalf("expected can_confirm_restore=true, got %d %v", code, out)
	}
	code, out = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 200 || out["deployment_state"] != DeployStateUndeployed {
		t.Fatalf("confirm_restored failed: %d %v", code, out)
	}
	// Audit archive MUST live under store/audits/, NOT store/operations/, and preserve full snapshot + reconciliation JSON.
	auditEntries, err := os.ReadDir(filepath.Join(s.store.Dir(), "audits"))
	if err != nil || len(auditEntries) == 0 {
		t.Fatalf("expected archived reconciliation snapshot in store/audits/: err=%v entries=%v", err, auditEntries)
	}
	var auditFound bool
	for _, entry := range auditEntries {
		if !strings.HasPrefix(entry.Name(), "reconcile-close-") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(s.store.Dir(), "audits", entry.Name()))
		if rErr != nil {
			t.Fatalf("read audit archive: %v", rErr)
		}
		var doc map[string]any
		if uErr := json.Unmarshal(raw, &doc); uErr != nil {
			t.Fatalf("invalid audit JSON: %v", uErr)
		}
		snapDoc, _ := doc["snapshot"].(map[string]any)
		recDoc, _ := doc["reconciliation"].(map[string]any)
		if doc["snapshot_op_id"] != "restore-stale-r8" || snapDoc == nil || snapDoc["operation_id"] != "restore-stale-r8" || snapDoc["Gateway"] != "172.27.41.254" || recDoc == nil || recDoc["can_confirm_restore"] != true {
			t.Fatalf("audit archive missing snapshot/reconciliation fields: %s", string(raw))
		}
		auditFound = true
	}
	if !auditFound {
		t.Fatalf("no reconcile-close-* archive found in store/audits/: %v", auditEntries)
	}
	opEntries, _ := os.ReadDir(filepath.Join(s.store.Dir(), "operations"))
	var opCloseFound bool
	for _, entry := range opEntries {
		if strings.HasPrefix(entry.Name(), "reconcile-") {
			t.Fatalf("audit archive leaked into store/operations/: %s", entry.Name())
		}
		if strings.HasPrefix(entry.Name(), "op-close-") {
			opCloseFound = true
		}
	}
	if !opCloseFound {
		t.Fatalf("expected op-close-* operation summary in store/operations/, got %v", opEntries)
	}
}

func TestR9SettingsGuardAndDrainingPolicyIsolation(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0"},
	}
	s, h, _, _ := setupR9DeployFixture(t, routerSnap)
	snap := deploymentSnapshot{
		At: "2026-12-15T16:19:03Z", Phase: "draining", DesiredState: DesiredDraining, Gateway: "172.27.41.254",
		Mac:    macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", Router: "172.27.41.1"}},
		Router: routerSnap,
	}
	_ = saveDeployment(s.snapshotPath(), snap)

	// Start/stop/reload via HTTP handler MUST be rejected while draining.
	for _, act := range []string{"start", "stop", "reload"} {
		w := httptest.NewRecorder()
		s.handleGatewayAction(w, httptest.NewRequest(http.MethodPost, "/api/v1/gateway/"+act, nil))
		if w.Code != http.StatusConflict {
			t.Fatalf("expected 409 for gateway/%s while draining, got %d %s", act, w.Code, w.Body.String())
		}
	}
	// Device proxy / batch / enroll MUST be rejected while draining.
	proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":true}`, 409)
	proxyRequest(t, s, "", `{"enabled":true,"all":true}`, 409)
	w := httptest.NewRecorder()
	s.handleV2DeviceEnroll(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/devices/enroll", strings.NewReader(`{"ip":"172.27.41.50","mac":"aa:bb:cc:dd:ee:50"}`)))
	if w.Code != 409 {
		t.Fatalf("expected 409 enroll during draining, got %d", w.Code)
	}
	// GET devices must NOT resurrect policy bindings during draining.
	ph := &proxyHelper{fakeV2Helper: h}
	s.v2Helper = ph
	_ = s.store.SaveV2Devices([]V2EnrolledDevice{{ID: "dev_aabbccddee15", IP: "172.27.41.50", MAC: "aa:bb:cc:dd:ee:15", ProxyEnabled: true}})
	_, err := s.refreshV2DeviceViews(context.Background(), []macosnetwork.Neighbor{{IP: "172.27.41.60", MAC: "aa:bb:cc:dd:ee:15"}}, mihomo.ConnectionsSnapshot{}, nil, h.status)
	if err != nil || ph.syncCalls != 0 {
		t.Fatalf("GET resurrected policy during draining: syncCalls=%d err=%v", ph.syncCalls, err)
	}
	// Startup reconciliation during draining MUST NOT start data plane.
	h.status.GatewayState = "stopped"
	h.startCalls = 0
	s.ReconcileOnStartup(context.Background())
	time.Sleep(50 * time.Millisecond)
	if h.startCalls != 0 {
		t.Fatalf("startup reconciliation started gateway during draining!")
	}
}

type failingReloadHelper struct {
	*fakeV2Helper
	failReload bool
	failVerify bool
}

func (f *failingReloadHelper) V2Reload(ctx context.Context, cfg string, req V2StartRequest) (V2RuntimeStatus, error) {
	if f.failReload {
		return V2RuntimeStatus{}, errors.New("reload failed")
	}
	st, err := f.fakeV2Helper.V2Reload(ctx, cfg, req)
	if f.failVerify {
		f.status.TUNVerified = false
	}
	return st, err
}

func TestR9TransactionalProviderSwitchAndGrouping(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	fh := &failingReloadHelper{fakeV2Helper: h, failReload: true}
	s.v2Helper = fh
	h.status.Providers = []vpnprovider.Descriptor{
		{ID: "veee/socks5/127.0.0.1:15235", Name: "Veee", ServiceKey: "veee", ProtocolLabel: "SOCKS5", Kind: vpnprovider.ProviderKindSOCKS5, Source: "veee", State: vpnprovider.ProviderStateReady, Available: true},
		{ID: "veee/http/127.0.0.1:15234", Name: "Veee", ServiceKey: "veee", ProtocolLabel: "HTTP", Kind: vpnprovider.ProviderKindHTTP, Source: "veee", State: vpnprovider.ProviderStateReady, Available: true},
	}
	origProvider := h.status.Providers[0]
	h.status.GatewayState = "running"
	h.status.ActiveProvider = &origProvider
	_ = s.store.SaveV2Settings(V2SettingsState{ActiveProviderID: "veee/socks5/127.0.0.1:15235", PolicyMode: "cn_split"})

	// Grouped services endpoint keeps Veee as 1 logical service with 2 protocols.
	gw := httptest.NewRecorder()
	s.handleV2Providers(gw, httptest.NewRequest(http.MethodGet, "/api/v1/v2/providers", nil))
	var out struct {
		Services             []V2ProviderServiceGroup `json:"services"`
		ConfiguredProviderID string                   `json:"configured_provider_id"`
		EffectiveProviderID  string                   `json:"effective_provider_id"`
	}
	if err := json.Unmarshal(gw.Body.Bytes(), &out); err != nil || len(out.Services) != 1 || len(out.Services[0].Protocols) != 2 {
		t.Fatalf("unexpected provider grouping: %s err=%v", gw.Body.String(), err)
	}
	if out.ConfiguredProviderID != "veee/socks5/127.0.0.1:15235" || out.EffectiveProviderID != "veee/socks5/127.0.0.1:15235" {
		t.Fatalf("unexpected provider ids: %+v", out)
	}

	// Failed reload MUST NOT overwrite persisted ActiveProviderID!
	sw := httptest.NewRecorder()
	s.handleV2ProvidersSelect(sw, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/select", bytes.NewBufferString(`{"provider_id":"veee/http/127.0.0.1:15234"}`)))
	if sw.Code != 502 {
		t.Fatalf("expected 502 on failed reload, got %d %s", sw.Code, sw.Body.String())
	}
	st, _ := s.store.V2Settings()
	if st.ActiveProviderID != "veee/socks5/127.0.0.1:15235" {
		t.Fatalf("failed switch corrupted persisted provider: %s", st.ActiveProviderID)
	}
}

func TestR9LogsRedactionOperationsBoundsAndDiagnosticsExport(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	h.status.GatewayState = "stopped"
	h.logs.ActiveConnectionsState = "gateway_stopped"
	h.logs.ActiveConnectionsReason = "Mihomo 未运行"
	h.logs.HelperErr = []string{"ERROR stok=secretTok123 password=pwval failed"}
	logFile := filepath.Join(t.TempDir(), "control.log")
	errFile := strings.TrimSuffix(logFile, ".log") + "-error.log"
	_ = os.WriteFile(logFile, []byte("2026-12-26T10:00:00Z control started\n"), 0600)
	_ = os.WriteFile(errFile, []byte("2026-12-26T10:05:00Z auth passcode=myPass123 error\n"), 0600)
	s.controlLogPath = logFile

	// Create 130 synthetic operations + 1 protected reconcile archive.
	base := time.Now().UTC().Add(-40 * 24 * time.Hour)
	for i := 0; i < 130; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		_ = s.store.SaveOperation(Operation{SchemaVersion: 1, ID: fmt.Sprintf("op-%03d", i), Kind: "test", State: "succeeded", CreatedAt: ts, UpdatedAt: ts})
	}
	_, _ = s.store.ArchiveSnapshot("reconcile-keep", map[string]string{"k": "v"})
	_ = s.store.SaveOperation(Operation{SchemaVersion: 1, ID: "running-keep", Kind: "deploy", State: "running", CreatedAt: base, UpdatedAt: base})
	ops, err := s.store.OperationsBounded(10, 20)
	if err != nil || len(ops) != 10 {
		t.Fatalf("OperationsBounded: len=%d err=%v", len(ops), err)
	}
	removed, err := s.store.PruneOperations(50, 30*24*time.Hour, nil)
	if err != nil || removed < 50 {
		t.Fatalf("PruneOperations: removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(s.store.Dir(), "audits", "reconcile-keep.json")); err != nil {
		t.Fatalf("protected reconcile archive missing in store/audits/: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.store.Dir(), "operations", "reconcile-keep.json")); err == nil {
		t.Fatalf("audit archive should not reside in store/operations/")
	}
	if _, err := os.Stat(filepath.Join(s.store.Dir(), "operations", "running-keep.json")); err != nil {
		t.Fatalf("protected running operation deleted!")
	}

	lw := httptest.NewRecorder()
	s.handleV2Logs(lw, httptest.NewRequest(http.MethodGet, "/api/v1/v2/logs", nil))
	body := lw.Body.String()
	if lw.Code != 200 || strings.Contains(body, "secretTok123") || strings.Contains(body, "pwval") || strings.Contains(body, "myPass123") {
		t.Fatalf("secret leaked or bad logs code=%d body=%s", lw.Code, body)
	}
	if !strings.Contains(body, `"active_connections_state":"gateway_stopped"`) {
		t.Fatalf("missing stopped connection state: %s", body)
	}

	dw := httptest.NewRecorder()
	s.handleV2DiagnosticsExport(dw, httptest.NewRequest(http.MethodGet, "/api/v1/v2/diagnostics/export", nil))
	if dw.Code != 200 || strings.Contains(dw.Body.String(), "secretTok123") || strings.Contains(dw.Body.String(), "myPass123") {
		t.Fatalf("diagnostics export failed or leaked secret: %d %s", dw.Code, dw.Body.String())
	}
	// Verify redactSecretLine handles config secrets too.
	cfg := config.Config{}
	cfg.Mihomo.Secret = "mihomo-sec"
	if out := redactSecretLine("Authorization: Bearer abc token=xyz mihomo-sec", cfg); strings.Contains(out, "mihomo-sec") || strings.Contains(out, "xyz") {
		t.Fatalf("redaction incomplete: %s", out)
	}
}

func TestR9SameNameDevicesAndTimezoneSafeHistory(t *testing.T) {
	ns := []macosnetwork.Neighbor{
		{IP: "172.27.41.51", MAC: "aa:bb:cc:dd:ee:21", Hostname: "iPhone"},
		{IP: "172.27.41.52", MAC: "aa:bb:cc:dd:ee:22", Hostname: "iPhone"},
	}
	x := indexV2Neighbors(ns, "172.27.41.254", "172.27.41.1")
	views, _ := buildV2DeviceViews(nil, x, mihomo.ConnectionsSnapshot{}, nil, "172.27.41.254", "172.27.41.1", nil, true)
	sameCount := 0
	for _, v := range views {
		if v.Name == "iPhone" {
			sameCount++
			if v.SameNameCount != 2 {
				t.Fatalf("expected SameNameCount=2, got %+v", v)
			}
		}
	}
	if sameCount != 2 {
		t.Fatalf("same-name devices were wrongly merged! count=%d", sameCount)
	}

	// Verify dashboardHistory does not double-count buckets across timezone interpretations.
	dir := t.TempDir()
	ledger := newDeviceTrafficLedgerInDir(dir, dir)
	if err := ledger.ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	utcNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	bucketTS := utcNow.Add(-30 * time.Minute).Truncate(time.Minute).Unix()
	ledger.pending = []deviceLedgerPending{{
		EventID: "ev-tz-1", BucketTimestamp: bucketTS,
		SubjectType: SubjectTypeClient, SubjectID: "mac:aa:bb:cc:dd:ee:21",
		EgressType: EgressTypeDirect, Download: 1000, Upload: 500,
	}}
	if err := ledger.flushPending(utcNow); err != nil {
		t.Fatal(err)
	}
	shLoc, _ := time.LoadLocation("Asia/Shanghai")
	nyLoc, _ := time.LoadLocation("America/New_York")
	utcToday, _ := ledger.dashboardHistory(context.Background(), utcNow)
	shToday, _ := ledger.dashboardHistory(context.Background(), utcNow.In(shLoc))
	nyToday, _ := ledger.dashboardHistory(context.Background(), utcNow.In(nyLoc))
	if utcToday == nil || shToday == nil || nyToday == nil || *utcToday != 1500 || *shToday != 1500 || *nyToday != 1500 {
		t.Fatalf("timezone double count or mismatch: utc=%v sh=%v ny=%v", utcToday, shToday, nyToday)
	}
}

func TestR9ConfirmRestoredRejectsLingeringLeaseAndLiveDrift(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
		Clients: []routeradapter.ClientEntry{
			{IP: "172.27.41.50", Online: true, Source: "dhcp_clients"},
		},
	}
	s, h, d, _ := setupR9DeployFixture(t, routerSnap)
	h.status.GatewayState = "stopped"
	_, _ = s.deployMgr().network.Run(context.Background(), "networksetup", "-setdhcp", "Ethernet")
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	s.deployMgr().nowFn = func() time.Time { return now }
	snap := deploymentSnapshot{
		At:           "2026-12-15T16:19:03Z",
		DrainStarted: now.Add(-10 * 24 * time.Hour),
		Phase:        "draining",
		DesiredState: DesiredDraining,
		Generation:   2,
		OperationID:  "restore-lease-gate",
		Gateway:      "172.27.41.254",
		ReservedIPs:  []string{"172.27.41.254"},
		Mac:          macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router:       routeradapter.Snapshot{Router: "172.27.41.1", DHCP: routerSnap.DHCP},
	}
	_ = saveDeployment(s.snapshotPath(), snap)

	// Case A: DHCP matches, Mac DHCP, gateway stopped, BUT lingering DHCP client exists -> MUST block!
	code, out := deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 || out["can_confirm_restore"] == true {
		t.Fatalf("expected can_confirm_restore=false with lingering DHCP lease, got %d %v", code, out)
	}
	code, _ = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("confirm_restored bypassed lingering lease gate: %d", code)
	}
	if _, err := os.Stat(s.snapshotPath()); err != nil {
		t.Fatalf("snapshot deleted while lingering lease remained: %v", err)
	}

	// Case B: Clear leases, reconcile passes, then live lease reappears before confirm_restored -> MUST fail 409 and keep snapshot!
	d.setClients(nil)
	code, out = deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 || out["can_confirm_restore"] != true {
		t.Fatalf("expected can_confirm_restore=true after lease release, got %d %v", code, out)
	}
	d.setClients([]routeradapter.ClientEntry{{IP: "172.27.41.61", Online: true, Source: "dhcp_clients"}})
	code, out = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("confirm_restored ignored live drift after reconcile: %d %v", code, out)
	}
	if _, err := os.Stat(s.snapshotPath()); err != nil {
		t.Fatalf("snapshot deleted after live drift: %v", err)
	}
	reloaded, exists, _ := s.loadSnapshot()
	if !exists || reloaded.Reconciliation == nil || reloaded.Reconciliation.CanConfirmRestore {
		t.Fatalf("expected invalidated reconciliation after drift, got %+v", reloaded.Reconciliation)
	}

	// Case C: Reconcile passes again, then report expires (>3m) -> MUST fail 409!
	d.setClients(nil)
	code, out = deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 || out["can_confirm_restore"] != true {
		t.Fatalf("expected can_confirm_restore=true, got %d %v", code, out)
	}
	now = now.Add(4 * time.Minute)
	code, out = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("expired reconciliation report allowed confirm_restored: %d %v", code, out)
	}
	// Case D: Fresh reconcile, then generation changes -> MUST fail 409!
	code, _ = deployPost(t, s, `{"action":"reconcile","router_password":"pw"}`, "")
	if code != 200 {
		t.Fatalf("reconcile failed: %d", code)
	}
	cur, _, _ := s.loadSnapshot()
	cur.Generation++
	_ = saveDeployment(s.snapshotPath(), cur)
	code, _ = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("mismatched generation allowed confirm_restored: %d", code)
	}

	// Case E (P0-R9-02): Set Phase="draining" so leaseExemptionValid exercises the
	// OpID and Generation checks directly (positive control + independent negative controls),
	// then prove confirm_restored live re-read rejects lingering leases even when a fresh valid
	// reconciliation report + matching DrainLeaseVerified=true exist on disk!
	leaseClients := []routeradapter.ClientEntry{{IP: "172.27.41.62", Online: true, Source: "dhcp_clients"}}
	d.setClients(leaseClients)
	cur.Phase = "draining"
	cur.DrainLeaseVerified = true
	cur.DrainLeaseVerifiedOpID = cur.OperationID
	cur.DrainLeaseVerifiedGen = cur.Generation
	if pendingLeases(V2RuntimeStatus{GatewayState: "running", TUNVerified: true}, routeradapter.Snapshot{Clients: leaseClients}, cur) {
		t.Fatalf("positive control failed: matching draining OpID+Generation exemption should pass pendingLeases")
	}
	cur.DrainLeaseVerifiedOpID = "old-op"
	cur.DrainLeaseVerifiedGen = cur.Generation
	_ = saveDeployment(s.snapshotPath(), cur)
	if !pendingLeases(V2RuntimeStatus{GatewayState: "running", TUNVerified: true}, routeradapter.Snapshot{Clients: leaseClients}, cur) {
		t.Fatalf("pendingLeases accepted mismatched OperationID")
	}
	cur.DrainLeaseVerifiedOpID = cur.OperationID
	cur.DrainLeaseVerifiedGen = cur.Generation - 1
	if !pendingLeases(V2RuntimeStatus{GatewayState: "running", TUNVerified: true}, routeradapter.Snapshot{Clients: leaseClients}, cur) {
		t.Fatalf("pendingLeases accepted mismatched Generation")
	}
	cur.DrainLeaseVerifiedGen = cur.Generation
	cur.Phase = "pending_verification"
	cur.Reconciliation = &ReconciliationReport{
		OperationID:         "reconcile-fresh",
		SnapshotOperationID: cur.OperationID,
		SnapshotGeneration:  cur.Generation,
		CheckedAt:           now,
		CanConfirmRestore:   true,
	}
	_ = saveDeployment(s.snapshotPath(), cur)
	code, _ = deployPost(t, s, `{"action":"confirm_restored"}`, "")
	if code != 409 {
		t.Fatalf("confirm_restored live re-read bypassed lingering lease despite DrainLeaseVerified+CanConfirmRestore: %d", code)
	}
	afterE, _, _ := s.loadSnapshot()
	if afterE.Reconciliation == nil || afterE.Reconciliation.CanConfirmRestore {
		t.Fatalf("confirm_restored did not invalidate report after live lease check: %+v", afterE.Reconciliation)
	}

	// Case F (P0-R9-02-A): Non-prepared restore MUST unconditionally clear even same-ID, same-gen exemption.
	cur.Phase = "draining"
	cur.DrainLeaseVerified = true
	cur.DrainLeaseVerifiedOpID = cur.OperationID
	cur.DrainLeaseVerifiedGen = cur.Generation
	_ = saveDeployment(s.snapshotPath(), cur)
	code, _ = deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "")
	if code != 202 {
		t.Fatalf("expected 202 draining on non-prepared restore, got %d", code)
	}
	afterF, _, _ := s.loadSnapshot()
	if afterF.DrainLeaseVerified || afterF.DrainLeaseVerifiedOpID != "" || afterF.DrainLeaseVerifiedGen != 0 {
		t.Fatalf("non-prepared restore retained DrainLeaseVerified exemption: %+v", afterF)
	}
}

type r9FaultyRouter struct {
	*deploymentRouter
	failApply   bool
	failRestore bool
}

func (r *r9FaultyRouter) ApplyGateway(ctx context.Context, p routeradapter.ApplyPlan) error {
	if r.failApply {
		r.mu.Lock()
		r.snapshot.DHCP.Gateway = p.Gateway
		r.mu.Unlock()
		return errors.New("router apply rejected after write")
	}
	return r.deploymentRouter.ApplyGateway(ctx, p)
}

func (r *r9FaultyRouter) RestoreSnapshot(ctx context.Context, s routeradapter.Snapshot) error {
	if r.failRestore {
		return errors.New("router restore failed")
	}
	return r.deploymentRouter.RestoreSnapshot(ctx, s)
}

func TestR9CancelDrainCompensationRollback(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
	}
	s, h, baseRouter, modes := setupR9DeployFixture(t, routerSnap)
	fr := &r9FaultyRouter{deploymentRouter: baseRouter, failApply: true}
	s.deployMgr().adapter = fr
	h.status.GatewayState = "stopped"
	_, _ = s.deployMgr().network.Run(context.Background(), "networksetup", "-setdhcp", "Ethernet")
	snap := deploymentSnapshot{
		At:           time.Now().UTC().Format(time.RFC3339),
		Phase:        "draining",
		DesiredState: DesiredDraining,
		Generation:   1,
		OperationID:  "restore-comp-test",
		Gateway:      "172.27.41.254",
		Mac:          macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, IPv6Mode: "Automatic", Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", IPv4: "172.27.41.14", Router: "172.27.41.1", SubnetMask: "255.255.255.0"}},
		Router:       routeradapter.Snapshot{Router: "172.27.41.1", DHCP: routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0", DNS: "0.0.0.0", DNS2: "0.0.0.0"}},
	}
	_ = saveDeployment(s.snapshotPath(), snap)

	// Subcase A: ApplyGateway fails after Mac switch + GW start -> rolls back Mac to DHCP, stops GW, stays draining.
	code, out := deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "")
	if code != 409 {
		t.Fatalf("expected 409 on cancel_drain ApplyGateway failure, got %d %v", code, out)
	}
	if modes["Ethernet"] != "DHCP" || h.stopCalls != 1 {
		t.Fatalf("compensation did not roll back Mac/GW: modes=%v stopCalls=%d", modes, h.stopCalls)
	}
	afterA, _, _ := s.loadSnapshot()
	if afterA.Phase != "draining" || afterA.BlockerCode != "cancel_drain_failed" {
		t.Fatalf("expected draining+cancel_drain_failed after clean rollback, got %+v", afterA)
	}

	// Subcase B (P0-R9-01): ApplyGateway actually wrote gateway then errored, AND RestoreSnapshot fails ->
	// MUST preserve gateway forwarding & local IP (stopCalls unchanged, mode stays Manual) and set recovery_required!
	fr.failRestore = true
	h.status.GatewayState = "stopped"
	h.stopCalls = 0
	code, out = deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "")
	if code != 409 {
		t.Fatalf("expected 409, got %d %v", code, out)
	}
	if h.stopCalls != 0 || modes["Ethernet"] != "Manual" {
		t.Fatalf("router rollback failure tore down forwarding! stopCalls=%d mode=%s", h.stopCalls, modes["Ethernet"])
	}
	afterB, _, _ := s.loadSnapshot()
	if afterB.Phase != "recovery_required" || afterB.BlockerCode != "cancel_drain_router_rollback_failed" {
		t.Fatalf("expected recovery_required+cancel_drain_router_rollback_failed after router rollback failure, got %+v", afterB)
	}

	// Subcase C (P1-R9-02): network.Apply mutates IPv4 then returns error (partial success) ->
	// compensation MUST detect live drift and restore origMac (DHCP)!
	fr.failApply = false
	fr.failRestore = false
	baseRouter.mu.Lock()
	baseRouter.snapshot.DHCP.Gateway = "0.0.0.0"
	baseRouter.mu.Unlock()
	_, _ = s.deployMgr().network.Run(context.Background(), "networksetup", "-setdhcp", "Ethernet")
	origRun := s.deployMgr().network.Run
	appliedThenFailed := false
	s.deployMgr().network.Run = func(ctx context.Context, name string, a ...string) (string, error) {
		if a[0] == "-setmanual" && !appliedThenFailed {
			appliedThenFailed = true
			_, _ = origRun(ctx, name, a...)
			return "", errors.New("dns step failed after ip changed")
		}
		return origRun(ctx, name, a...)
	}
	snap.DrainLeaseVerified = true
	snap.DrainLeaseVerifiedOpID = snap.OperationID
	snap.DrainLeaseVerifiedGen = snap.Generation
	_ = saveDeployment(s.snapshotPath(), snap)
	code, _ = deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "")
	if code != 409 || !appliedThenFailed || modes["Ethernet"] != "DHCP" {
		t.Fatalf("partial network.Apply failure was not compensated: code=%d applied=%v mode=%s", code, appliedThenFailed, modes["Ethernet"])
	}

	// Subcase D (P0-R9-02): Successful cancel_drain MUST clear DrainLeaseVerified fields.
	s.deployMgr().network.Run = origRun
	h.status.GatewayState = "stopped"
	h.status.LANIP = "172.27.41.254"
	h.status.RouterIP = "172.27.41.1"
	code, out = deployPost(t, s, `{"action":"cancel_drain","router_password":"pw"}`, "")
	if code != 200 {
		t.Fatalf("expected cancel_drain success, got %d %v", code, out)
	}
	afterD, _, _ := s.loadSnapshot()
	if afterD.Phase != "deployed" || afterD.DrainLeaseVerified || afterD.DrainLeaseVerifiedOpID != "" || afterD.DrainLeaseVerifiedGen != 0 {
		t.Fatalf("cancel_drain did not clear DrainLeaseVerified: %+v", afterD)
	}

	// Subcase E (P0-R9-01-A): Router ALREADY points to snap.Gateway (routerAttempted==false),
	// Mac switch + GW start succeed, then record save fails -> MUST NOT stop GW or remove IP!
	sE, hE, dE, modesE := setupR9DeployFixture(t, routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "172.27.41.254", DNS: "0.0.0.0", DNS2: "0.0.0.0"},
	})
	_ = dE
	hE.status.GatewayState = "stopped"
	hE.stopCalls = 0
	_, _ = sE.deployMgr().network.Run(context.Background(), "networksetup", "-setdhcp", "Ethernet")
	snapE := snap
	snapE.Phase = "draining"
	snapE.DesiredState = DesiredDraining
	snapE.OperationID = "restore-prepoint-test"
	_ = saveDeployment(sE.snapshotPath(), snapE)
	// Replace recordPath() with a directory on V2Start entry (after initial readJSON already succeeded)
	// so the fake V2Start still completes while the final record save fails after Mac switch + gateway start.
	sE.v2Helper = &r9ConcurrentHelper{
		inner: hE,
		onStartHook: func() {
			_ = os.Remove(sE.recordPath())
			if err := os.MkdirAll(sE.recordPath(), 0o700); err != nil {
				t.Errorf("mkdir recordPath: %v", err)
			}
		},
	}
	code, out = deployPost(t, sE, `{"action":"cancel_drain","router_password":"pw"}`, "")
	if code != 409 {
		t.Fatalf("expected 409 when record save fails in cancel_drain, got %d %v", code, out)
	}
	if hE.stopCalls != 0 || modesE["Ethernet"] != "Manual" {
		t.Fatalf("pre-pointed router path tore down forwarding! stopCalls=%d mode=%s out=%v", hE.stopCalls, modesE["Ethernet"], out)
	}
	afterE, _, _ := sE.loadSnapshot()
	if afterE.Phase != "recovery_required" || afterE.BlockerCode != "cancel_drain_router_points_to_gateway" {
		t.Fatalf("expected recovery_required+cancel_drain_router_points_to_gateway, got %+v", afterE)
	}
}

type r9ConcurrentHelper struct {
	mu          sync.Mutex
	inner       *fakeV2Helper
	startCalls  atomic.Int32
	onStartHook func()
}

func (c *r9ConcurrentHelper) V2Status(ctx context.Context, cfg string) (V2RuntimeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Status(ctx, cfg)
}
func (c *r9ConcurrentHelper) V2Start(ctx context.Context, cfg string, req V2StartRequest) (V2RuntimeStatus, error) {
	c.startCalls.Add(1)
	if c.onStartHook != nil {
		c.onStartHook()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Start(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2Stop(ctx context.Context, cfg string) (V2RuntimeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Stop(ctx, cfg)
}
func (c *r9ConcurrentHelper) V2Reload(ctx context.Context, cfg string, req V2StartRequest) (V2RuntimeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Reload(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2SetDeviceProxy(ctx context.Context, cfg string, req V2SetDeviceProxyRequest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2SetDeviceProxy(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2SyncDevices(ctx context.Context, cfg string, req V2SyncDevicesRequest) (V2RuntimeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2SyncDevices(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2Logs(ctx context.Context, cfg string) (V2LogsPayload, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Logs(ctx, cfg)
}
func (c *r9ConcurrentHelper) V2Traffic(ctx context.Context, cfg string, req V2TrafficWindowRequest) (V2LedgerSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2Traffic(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2SwitchCustomProvider(ctx context.Context, cfg string, req V2SwitchCustomProviderRequest) (V2SwitchCustomProviderResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2SwitchCustomProvider(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2LedgerV3Status(ctx context.Context, cfg string, req V2LedgerV3QueryRequest) (V2LedgerV3StatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2LedgerV3Status(ctx, cfg, req)
}
func (c *r9ConcurrentHelper) V2SetIPv6Mode(ctx context.Context, cfg string, req V2SetIPv6ModeRequest) (V2IPv6ModeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.V2SetIPv6Mode(ctx, cfg, req)
}

func TestR9WorkerConcurrencyAndShutdown(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.253", Gateway: "172.27.41.254"},
		Clients: []routeradapter.ClientEntry{
			{IP: "172.27.41.50", Online: true, Source: "dhcp_clients"},
		},
	}
	s, h, d, _ := setupR9DeployFixture(t, routerSnap)
	ch := &r9ConcurrentHelper{inner: h}
	s.v2Helper = ch
	h.status.GatewayState = "stopped"
	snap := deploymentSnapshot{
		At: time.Now().UTC().Format(time.RFC3339), Phase: "deployed", DesiredState: DesiredDeployed,
		Generation: 1, OperationID: "deploy-race-1", Gateway: "172.27.41.254",
		Mac:    macosnetwork.MacNetworkSnapshot{Mode: macosnetwork.IPv4ModeDHCP, Snapshot: macosnetwork.Snapshot{NetworkService: "Ethernet", Interface: "en0", Router: "172.27.41.1"}},
		Router: routerSnap,
	}
	_ = saveDeployment(s.snapshotPath(), snap)

	// Subcase 1: Recovery worker launched for old generation 1 while snapshot is replaced by draining gen 2 -> zero start calls!
	sRace, hRace, _, _ := setupR9DeployFixture(t, routerSnap)
	chRace := &r9ConcurrentHelper{inner: hRace}
	sRace.v2Helper = chRace
	hRace.status.GatewayState = "stopped"
	newer := snap
	newer.Generation = 2
	newer.Phase = "draining"
	newer.DesiredState = DesiredDraining
	_ = saveDeployment(sRace.snapshotPath(), newer)
	mRace := sRace.deployMgr()
	mRace.startRecoveryWorker(sRace, context.Background(), 1)
	sRace.StopBackgroundWorkers()
	if chRace.startCalls.Load() != 0 {
		t.Fatalf("stale recovery worker started gateway for superseded generation: %d", chRace.startCalls.Load())
	}
	cur, _, _ := sRace.loadSnapshot()
	if cur.Phase != "draining" || cur.Generation != 2 {
		t.Fatalf("recovery worker clobbered newer snapshot: %+v", cur)
	}

	// Subcase 2: Drain worker ignores TryLock contention without burning attempts, then completes when clients clear.
	m := s.deployMgr()
	_ = saveDeployment(s.snapshotPath(), snap)
	m.drainInterval = 15 * time.Millisecond
	m.drainMaxAttempts = 2
	code, _ := deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "")
	if code != 202 {
		t.Fatalf("expected 202 draining, got %d", code)
	}
	m.Lock()
	time.Sleep(80 * time.Millisecond) // >5 intervals while locked!
	d.setClients(nil)
	m.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _, _, _, _ := s.DeploymentStateSnapshot(); st == DeployStateUndeployed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st, _, _, _, _ := s.DeploymentStateSnapshot(); st != DeployStateUndeployed {
		t.Fatalf("drain worker exhausted attempts during TryLock contention: state=%s", st)
	}

	// Subcase 3: Shutdown cancels drain worker cleanly and workerWG returns promptly.
	d.setClients([]routeradapter.ClientEntry{{IP: "172.27.41.50", Online: true, Source: "dhcp_clients"}})
	_ = saveDeployment(s.snapshotPath(), snap)
	m.drainInterval = 5 * time.Second
	m.drainMaxAttempts = 10
	code, _ = deployPost(t, s, `{"action":"restore","router_password":"pw"}`, "")
	if code != 202 {
		t.Fatalf("expected 202 draining, got %d", code)
	}
	done := make(chan struct{})
	go func() {
		s.StopBackgroundWorkers()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("StopBackgroundWorkers hung waiting for drain worker")
	}
	if m.drainWorkerRunning.Load() {
		t.Fatalf("drain worker still marked running after StopBackgroundWorkers")
	}

	// Subcase 4 (P1-R9-01 & P1-R9-05): closed flag blocks new worker registration and
	// StartReconcileOnStartup respects StopBackgroundWorkers without clobbering state.
	_ = saveDeployment(sRace.snapshotPath(), newer)
	mRace.startRecoveryWorker(sRace, context.Background(), 2)
	sRace.StartReconcileOnStartup(context.Background())
	if chRace.startCalls.Load() != 0 {
		t.Fatalf("closed manager allowed new recovery worker start: %d", chRace.startCalls.Load())
	}
	// Verify shutdown on fresh server waits for StartReconcileOnStartup goroutine cleanly.
	s2, _, _, _ := setupR9DeployFixture(t, routerSnap)
	_ = saveDeployment(s2.snapshotPath(), newer)
	ctx2, cancel2 := context.WithCancel(context.Background())
	s2.StartReconcileOnStartup(ctx2)
	cancel2()
	s2.StopBackgroundWorkers()
	afterS2, _, _ := s2.loadSnapshot()
	if afterS2.Generation != 2 || afterS2.Phase != "draining" {
		t.Fatalf("unexpected state after startup/shutdown: %+v", afterS2)
	}

	// Subcase 5 (P1-R9-05-A): StopBackgroundWorkers BEFORE manager was ever initialized
	// MUST still set closed=true and block subsequent StartReconcileOnStartup!
	sPre, hPre, _ := newTestV2Server(t)
	t.Cleanup(func() { deploymentManagers.Delete(sPre) })
	hPre.status.GatewayState = "stopped"
	_ = saveDeployment(sPre.snapshotPath(), snap)
	sPre.StopBackgroundWorkers()
	sPre.StartReconcileOnStartup(context.Background())
	time.Sleep(30 * time.Millisecond)
	if !sPre.deployMgr().closed || hPre.startCalls != 0 {
		t.Fatalf("StopBackgroundWorkers before init failed to seal manager: closed=%v startCalls=%d", sPre.deployMgr().closed, hPre.startCalls)
	}
}

type r9ProviderHelper struct {
	*fakeV2Helper
	nilActiveAfterReload bool
	failRollbackReload   bool
	onFirstReload        func()
	reloadTargets        []string
}

func (p *r9ProviderHelper) V2Reload(_ context.Context, _ string, req V2StartRequest) (V2RuntimeStatus, error) {
	p.reloadTargets = append(p.reloadTargets, req.ProviderID)
	if len(p.reloadTargets) == 1 && p.onFirstReload != nil {
		p.onFirstReload()
	}
	if p.failRollbackReload && len(p.reloadTargets) >= 2 {
		return V2RuntimeStatus{}, errors.New("rollback reload boom")
	}
	p.status.GatewayState = "running"
	p.status.TUNVerified = true
	if p.nilActiveAfterReload && len(p.reloadTargets) == 1 {
		p.status.ActiveProvider = nil
		return p.status, nil
	}
	for _, pr := range p.status.Providers {
		if pr.ID == req.ProviderID {
			cp := pr
			p.status.ActiveProvider = &cp
			break
		}
	}
	return p.status, nil
}

func TestR9ProviderSelectNilAndRollbackFailures(t *testing.T) {
	providers := []vpnprovider.Descriptor{
		{ID: "veee/socks5/127.0.0.1:15235", Name: "Veee", ServiceKey: "veee", ProtocolLabel: "SOCKS5", Kind: vpnprovider.ProviderKindSOCKS5, Source: "veee", State: vpnprovider.ProviderStateReady, Available: true},
		{ID: "veee/http/127.0.0.1:15234", Name: "Veee", ServiceKey: "veee", ProtocolLabel: "HTTP", Kind: vpnprovider.ProviderKindHTTP, Source: "veee", State: vpnprovider.ProviderStateReady, Available: true},
	}

	// Case 1: ActiveProvider == nil after reload -> 502 + rollback to prevRuntimeID + persisted ID unchanged.
	s, h, _ := newTestV2Server(t)
	h.status.GatewayState = "running"
	h.status.TUNVerified = true
	h.status.Providers = providers
	orig := providers[0]
	h.status.ActiveProvider = &orig
	ph := &r9ProviderHelper{fakeV2Helper: h, nilActiveAfterReload: true}
	s.v2Helper = ph
	_ = s.store.SaveV2Settings(V2SettingsState{ActiveProviderID: orig.ID, PolicyMode: "cn_split"})
	w := httptest.NewRecorder()
	s.handleV2ProvidersSelect(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/select", bytes.NewBufferString(`{"provider_id":"veee/http/127.0.0.1:15234"}`)))
	if w.Code != 502 || len(ph.reloadTargets) != 2 || ph.reloadTargets[1] != orig.ID || h.status.ActiveProvider == nil || h.status.ActiveProvider.ID != orig.ID {
		t.Fatalf("nil ActiveProvider not rejected/rolled back: code=%d body=%s targets=%v active=%+v", w.Code, w.Body.String(), ph.reloadTargets, h.status.ActiveProvider)
	}
	st, _ := s.store.V2Settings()
	if st.ActiveProviderID != orig.ID {
		t.Fatalf("persisted provider changed on failed verify: %s", st.ActiveProviderID)
	}

	// Case 2: Rollback reload itself fails -> error explicitly reports rollback failure.
	ph.reloadTargets = nil
	ph.failRollbackReload = true
	w = httptest.NewRecorder()
	s.handleV2ProvidersSelect(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/select", bytes.NewBufferString(`{"provider_id":"veee/http/127.0.0.1:15234"}`)))
	if w.Code != 502 || !strings.Contains(w.Body.String(), "回滚旧出口失败") {
		t.Fatalf("expected explicit rollback failure message: code=%d body=%s", w.Code, w.Body.String())
	}

	// Case 3: SaveV2Settings fails after successful reload -> rolls back runtime to orig.ID!
	s2, h2, _ := newTestV2Server(t)
	h2.status.GatewayState = "running"
	h2.status.TUNVerified = true
	h2.status.Providers = providers
	h2.status.ActiveProvider = &orig
	_ = s2.store.SaveV2Settings(V2SettingsState{ActiveProviderID: orig.ID, PolicyMode: "cn_split"})
	storeDir := s2.store.Dir()
	t.Cleanup(func() { _ = os.Chmod(storeDir, 0o700) })
	ph2 := &r9ProviderHelper{
		fakeV2Helper: h2,
		onFirstReload: func() {
			if err := os.Chmod(storeDir, 0o500); err != nil {
				t.Errorf("chmod store dir: %v", err)
			}
		},
	}
	s2.v2Helper = ph2
	w = httptest.NewRecorder()
	s2.handleV2ProvidersSelect(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/select", bytes.NewBufferString(`{"provider_id":"veee/http/127.0.0.1:15234"}`)))
	if w.Code != 500 || len(ph2.reloadTargets) != 2 || ph2.reloadTargets[1] != orig.ID || h2.status.ActiveProvider == nil || h2.status.ActiveProvider.ID != orig.ID {
		t.Fatalf("SaveV2Settings failure did not roll back runtime: code=%d body=%s targets=%v active=%+v", w.Code, w.Body.String(), ph2.reloadTargets, h2.status.ActiveProvider)
	}

	// Case 4 (P1-R9-04): Running gateway with unknown ActiveProvider (nil OR empty ID) -> 409 BEFORE reload!
	for _, ap := range []*vpnprovider.Descriptor{nil, {ID: ""}} {
		s3, h3, _ := newTestV2Server(t)
		h3.status.GatewayState = "running"
		h3.status.TUNVerified = true
		h3.status.Providers = providers
		h3.status.ActiveProvider = ap
		ph3 := &r9ProviderHelper{fakeV2Helper: h3}
		s3.v2Helper = ph3
		_ = s3.store.SaveV2Settings(V2SettingsState{ActiveProviderID: orig.ID, PolicyMode: "cn_split"})
		w = httptest.NewRecorder()
		s3.handleV2ProvidersSelect(w, httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/select", bytes.NewBufferString(`{"provider_id":"veee/http/127.0.0.1:15234"}`)))
		if w.Code != 409 || len(ph3.reloadTargets) != 0 || !strings.Contains(w.Body.String(), "provider_rollback_unavailable") {
			t.Fatalf("expected 409 provider_rollback_unavailable before reload (ap=%+v): code=%d targets=%v body=%s", ap, w.Code, ph3.reloadTargets, w.Body.String())
		}
	}
}

func TestR9InvalidOperationIDAndAuditIsolation(t *testing.T) {
	routerSnap := routeradapter.Snapshot{
		Router: "172.27.41.1",
		DHCP:   routeradapter.DHCPConfig{Start: "172.27.41.2", End: "172.27.41.254", Gateway: "0.0.0.0"},
	}
	s, _, _, _ := setupR9DeployFixture(t, routerSnap)
	badIDs := []string{"../escape", "/abs/path", "sub/dir", ".hidden", "a..b", strings.Repeat("x", 81)}
	for _, id := range badIDs {
		code, out := deployPost(t, s, `{"action":"preview"}`, id)
		errObj, _ := out["error"].(map[string]any)
		if code != 400 || errObj["code"] != "invalid_operation_id" {
			t.Fatalf("expected 400 invalid_operation_id for %q, got %d %v", id, code, out)
		}
		if err := s.store.SaveOperation(Operation{ID: id, Kind: "bad"}); err == nil {
			t.Fatalf("SaveOperation accepted bad id %q", id)
		}
		if _, err := s.store.Operation(id); err == nil {
			t.Fatalf("Operation accepted bad id %q", id)
		}
		if _, err := s.store.ArchiveSnapshot(id, map[string]string{"a": "b"}); err == nil {
			t.Fatalf("ArchiveSnapshot accepted bad id %q", id)
		}
	}

	// Verify 500 operations stay bounded under OperationsBounded(10, 20) and PruneOperations preserves store/audits/.
	if _, err := s.store.ArchiveSnapshot("audit-keep-500", map[string]any{"snapshot": "ok"}); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-60 * 24 * time.Hour)
	for i := 0; i < 500; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		if err := s.store.SaveOperation(Operation{SchemaVersion: 1, ID: fmt.Sprintf("bulk-%04d", i), Kind: "test", State: "succeeded", CreatedAt: ts, UpdatedAt: ts}); err != nil {
			t.Fatal(err)
		}
	}
	ops, err := s.store.OperationsBounded(10, 20)
	if err != nil || len(ops) != 10 {
		t.Fatalf("OperationsBounded(10,20) on 500 ops: len=%d err=%v", len(ops), err)
	}
	removed, err := s.store.PruneOperations(50, 30*24*time.Hour, nil)
	if err != nil || removed < 400 {
		t.Fatalf("PruneOperations on 500 ops: removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(s.store.Dir(), "audits", "audit-keep-500.json")); err != nil {
		t.Fatalf("audit archive missing after prune: %v", err)
	}
}

func TestR9RedactionHeadersAndDiagnosticsExport(t *testing.T) {
	cfg := config.Config{}
	cfg.Mihomo.Secret = "mihomo-sec-99"
	cases := []struct {
		in     string
		forbid []string
	}{
		{"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret", []string{"eyJhbGciOiJIUzI1NiJ9", "secret"}},
		{"Cookie: opensurge_session=sessA; other=valB", []string{"sessA", "valB"}},
		{"Set-Cookie: sid=cookieVal; HttpOnly", []string{"cookieVal"}},
		{"X-CSRF-Token: csrfVal123", []string{"csrfVal123"}},
		{"password=firstPw&password=secondPw&token=tok1&token=tok2", []string{"firstPw", "secondPw", "tok1", "tok2"}},
		{`{"cookie":"jsonCookie=999","authorization":"Basic dXNlcjpwYXNz"}`, []string{"jsonCookie", "999", "dXNlcjpwYXNz"}},
		{"http://admin:urlPass@172.27.41.1/stok=stokA/ds/stok=stokB", []string{"urlPass", "stokA", "stokB"}},
		{"password=alpha/beta token=abc/def== secret=x/y/z", []string{"alpha", "beta", "abc", "def==", "x/y/z"}},
		{"secret=mihomo-sec-99", []string{"mihomo-sec-99"}},
	}
	for _, tc := range cases {
		out := redactSecretLine(tc.in, cfg)
		for _, f := range tc.forbid {
			if strings.Contains(out, f) {
				t.Fatalf("redactSecretLine leaked %q from %q -> %q", f, tc.in, out)
			}
		}
	}

	s, h, _ := newTestV2Server(t)
	h.status.Warnings = []string{"Authorization: Bearer warnTok999"}
	h.logs.FileErrors = []string{"Cookie: errSess=errVal888"}
	h.status.LANInterface = "en0 password=ifPw/Suffix"
	h.status.TUNDevice = "utun9 token=tunTok/Suffix"
	h.status.Forwarding = "ipv4=enabled secret=fwdSec/Suffix"
	s.serviceStatus = func(context.Context) V2BackgroundServices {
		return V2BackgroundServices{Helper: "running password=hlpPw/Suffix", Control: "running"}
	}
	// Inject a polluted operation JSON directly to verify nested OperationID and Result redaction (P1-R9-03-A).
	opsDir := filepath.Join(s.store.Dir(), "operations")
	_ = os.MkdirAll(opsDir, 0o700)
	pollutedOp := `{"schema_version":1,"id":"op-password=nestedPw/Suffix","kind":"test","state":"failed token=nestedTok/Suffix","updated_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(opsDir, "polluted-op.json"), []byte(pollutedOp), 0o600); err != nil {
		t.Fatal(err)
	}
	dw := httptest.NewRecorder()
	s.handleV2DiagnosticsExport(dw, httptest.NewRequest(http.MethodGet, "/api/v1/v2/diagnostics/export", nil))
	body := dw.Body.String()
	if dw.Code != 200 || !strings.Contains(body, "op-password=[REDACTED]") || !strings.Contains(body, "failed token=[REDACTED]") {
		t.Fatalf("expected polluted operation entry redacted in diagnostics export, got code=%d body=%s", dw.Code, body)
	}
	for _, leaked := range []string{"warnTok999", "errVal888", "ifPw", "tunTok", "fwdSec", "hlpPw", "nestedPw", "nestedTok", "Suffix"} {
		if dw.Code != 200 || strings.Contains(body, leaked) {
			t.Fatalf("diagnostics export leaked %q: code=%d body=%s", leaked, dw.Code, body)
		}
	}
}
