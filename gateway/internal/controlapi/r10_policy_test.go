package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/routeradapter"
)

func checkR10(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func policyFiles(t *testing.T, s *Server) func() {
	t.Helper()
	saved := map[string]os.FileInfo{}
	for _, name := range []string{"v2-devices.json", "v2-settings.json"} {
		path := filepath.Join(s.store.dir, name)
		info, err := os.Stat(path)
		checkR10(t, err)
		saved[path] = info
	}
	return func() {
		t.Helper()
		for path, info := range saved {
			after, err := os.Stat(path)
			checkR10(t, err)
			if !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
				t.Fatalf("unexpected rewrite %s", path)
			}
		}
	}
}

func TestR10PolicyMigration(t *testing.T) {
	s, _ := proxyFixture(t)
	now := time.Now().UTC()
	var ds []V2EnrolledDevice
	for i := 14; i <= 19; i++ {
		mac := fmt.Sprintf("aa:bb:cc:dd:ee:%d", i)
		ds = append(ds, V2EnrolledDevice{ID: normalizeV2DeviceID(mac, ""), MAC: mac, Name: "same", Alias: "alias", IP: fmt.Sprintf("172.27.41.%d", i), BindingSince: now, LastConfirmedAt: &now, EnrolledAt: now})
	}
	ds = ds[:5]
	st, err := s.store.V2Settings()
	checkR10(t, err)
	st.override(ds[0].ID, PolicySourceManualSmartSplit)
	st.override(ds[4].ID, PolicySourceManualSmartSplit)
	checkR10(t, s.store.SaveV2Settings(st))
	checkR10(t, s.store.SaveV2Devices(ds))
	for i, id := range []int{1, 2, 2} {
		op := Operation{ID: fmt.Sprintf("op%d", i), Kind: "设备策略 " + ds[id].ID + " · 智能分流 false", State: "succeeded", UpdatedAt: now.Add(time.Duration(i) * time.Second)}
		if i == 2 {
			op.State = "failed"
		}
		checkR10(t, s.store.SaveOperation(op))
	}
	s.v2DevicesMu.Lock()
	defer s.v2DevicesMu.Unlock()
	checkR10(t, s.migrateR10PoliciesLocked())
	got, err := s.store.V2Devices()
	checkR10(t, err)
	st, err = s.store.V2Settings()
	checkR10(t, err)
	if st.PolicySchemaVersion != 2 || st.DefaultPolicy != PolicySourceDefaultSmartSplit || st.ManualPolicyOverrides[ds[1].ID] != PolicySourceManualDirect {
		t.Fatal(st)
	}
	for i, want := range []string{PolicySourceProtected, PolicySourceManualDirect, PolicySourceManualDirect, PolicySourceDefaultSmartSplit, PolicySourceManualSmartSplit} {
		d := got[i]
		if d.PolicySource != want || d.ProxyEnabled != (i >= 3) || d.PolicyUpdatedAt == nil || d.Alias != "alias" || d.IP != ds[i].IP || !d.LastConfirmedAt.Equal(now) || !d.BindingSince.Equal(now) {
			t.Fatal(d)
		}
	}
	unchanged := policyFiles(t, s)
	checkR10(t, s.migrateR10PoliciesLocked())
	unchanged()
	paths, err := filepath.Glob(filepath.Join(s.store.dir, "backups", "r10-migration-*"))
	checkR10(t, err)
	if len(paths) != 1 {
		t.Fatal(paths)
	}
	for name, mode := range map[string]os.FileMode{"": 0700, "v2-devices.json": 0600, "v2-settings.json": 0600} {
		info, err := os.Stat(filepath.Join(paths[0], name))
		checkR10(t, err)
		if info.Mode().Perm() != mode {
			t.Fatal(info.Mode())
		}
	}
	var old []V2EnrolledDevice
	checkR10(t, readJSON(filepath.Join(paths[0], "v2-devices.json"), &old))
	if old[1].PolicySource != "" || old[2].ProxyEnabled {
		t.Fatal(old)
	}
}

func r10State(t *testing.T, s *Server, phase string) {
	t.Helper()
	snap := deploymentSnapshot{Phase: phase, Gateway: "172.27.41.108"}
	snap.Router.Router = "172.27.41.1"
	snap.Mac.Router = snap.Router.Router
	snap.Mac.Mode = macosnetwork.IPv4ModeDHCP
	checkR10(t, saveDeployment(s.snapshotPath(), snap))
}

func TestR10Coordinator(t *testing.T) {
	s, h := proxyFixture(t)
	cycle := func() { t.Helper(); checkR10(t, s.policyCycle(context.Background())) }
	cycle()
	proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":true}`, 409)
	for _, phase := range []string{"draining", "recovery_required"} {
		r10State(t, s, phase)
		cycle()
	}
	r10State(t, s, "deployed")
	h.status.TUNVerified = false
	cycle()
	h.status.TUNVerified = true
	if h.syncCalls != 0 || h.startCalls != 0 {
		t.Fatal("unsafe activation")
	}
	cycle()
	if h.syncCalls != 1 || len(h.syncedDevices) != 2 {
		t.Fatal(h.syncedDevices)
	}
	unchanged := policyFiles(t, s)
	cycle()
	unchanged()
	if h.syncCalls != 1 {
		t.Fatal(h.syncCalls)
	}
	id := "dev_aabbccddee15"
	proxyRequest(t, s, id, `{"enabled":false}`, 200)
	cycle()
	if h.syncCalls != 1 || len(h.proxyToggles) != 1 {
		t.Fatal("toggle reloaded bindings")
	}
	proxyRequest(t, s, "dev_aabbccddee14", `{"enabled":true}`, 409)
	original := s.discoverNeighbors
	moved := false
	s.discoverNeighbors = func(ctx context.Context, iface string) ([]macosnetwork.Neighbor, error) {
		ns, e := original(ctx, iface)
		for i := range ns {
			if ns[i].IP == "172.27.41.91" {
				if moved {
					ns[i].IP = "172.27.41.98"
				} else {
					ns[i].MAC = "aa:bb:cc:dd:ee:20"
				}
			}
		}
		return ns, e
	}
	cycle()
	moved = true
	cycle()
	ds, err := s.store.V2Devices()
	checkR10(t, err)
	found := 0
	for _, d := range ds {
		if d.ID == id {
			found++
			if d.IP != "172.27.41.98" || d.Suspended || d.ProxyEnabled || d.PolicySource != PolicySourceManualDirect || d.Alias != "Router Switch" {
				t.Fatal(d)
			}
		}
	}
	if found != 1 || h.reloadCalls != 0 || h.startCalls != 0 {
		t.Fatal(ds)
	}
	unchanged = policyFiles(t, s)
	n := h.syncCalls
	cycle()
	unchanged()
	if h.syncCalls != n {
		t.Fatal(h.syncCalls)
	}
}

func TestR10BatchExceptions(t *testing.T) {
	s, h := proxyFixture(t)
	r10State(t, s, "deployed")
	checkR10(t, s.policyCycle(context.Background()))
	id := "dev_aabbccddee15"
	proxyRequest(t, s, id, `{"enabled":false}`, 200)
	before := policyDigest(h.syncedDevices)
	for _, reset := range []bool{false, true} {
		proxyRequest(t, s, "", fmt.Sprintf(`{"enabled":true,"all":true,"reset_exceptions":%t}`, reset), 200)
		st, err := s.store.V2Settings()
		checkR10(t, err)
		if (st.ManualPolicyOverrides[id] == PolicySourceManualDirect) == reset {
			t.Fatal(st)
		}
		ds, err := s.store.V2Devices()
		checkR10(t, err)
		for _, d := range ds {
			if d.ID == id && (d.ProxyEnabled != reset || (reset && d.PolicySource != PolicySourceDefaultSmartSplit)) {
				t.Fatal(d)
			}
		}
		if !sameBindings(before, policyDigest(ds)) || h.syncCalls != 1 {
			t.Fatal("selector change required reload")
		}
	}
}

type r10Keychain struct {
	pw   string
	gets int
}

func (k *r10Keychain) Get(context.Context, string) (string, error)      { k.gets++; return k.pw, nil }
func (k *r10Keychain) Set(_ context.Context, _ string, pw string) error { k.pw = pw; return nil }
func (k *r10Keychain) Delete(context.Context, string) error             { k.pw = ""; return nil }

type r10Router struct{ *deploymentRouter }

func (r r10Router) Login(_ context.Context, pw string) error {
	if pw != "private-test-value" {
		return errors.New("invalid " + pw)
	}
	return nil
}

func TestR10RouterAuthAndDeploy(t *testing.T) {
	s, h, d, modes := setupR9DeployFixture(t, routeradapter.Snapshot{Router: "172.27.41.1", Model: "model", Firmware: "fw", DHCP: routeradapter.DHCPConfig{Start: "172.27.41.20", End: "172.27.41.200", Gateway: "172.27.41.1"}})
	modes["Ethernet"] = "DHCP"
	h.status.GatewayState = "stopped"
	h.status.LANIP = "172.27.41.253"
	m := s.deployMgr()
	k := &r10Keychain{}
	m.keychain = k
	m.adapter = r10Router{d}
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	auth := func(method, suffix, body string, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/v2/deployment/auth"+suffix, strings.NewReader(body))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Authorization", "Bearer "+s.token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != status || strings.Contains(w.Body.String(), "private-test") {
			t.Fatalf("unexpected auth response %d", w.Code)
		}
		var out map[string]any
		checkR10(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out
	}
	code, out := deployPost(t, s, `{"action":"deploy"}`, "resume")
	if code != 409 || out["blocker_code"] != "router_auth_required" || out["auth_required"] != true {
		t.Fatal(code, out)
	}
	bad := auth("POST", "", `{"router_password":"private-test-bad"}`, 401)
	if bad["error"].(map[string]any)["code"] != "router_auth_failed" {
		t.Fatal(bad)
	}
	a := auth("POST", "", `{"router_password":"private-test-value"}`, 200)
	if a["authenticated"] != true || a["auth_mode"] != "session" || k.pw != "" {
		t.Fatal(a)
	}
	auth("POST", "", `{"router_password":"private-test-value","save_to_keychain":true}`, 200)
	auth("POST", "/clear", "", 200)
	n := k.gets
	if a = auth("GET", "", "", 200); a["authenticated"] != false || a["keychain_saved"] != true || k.gets != n || m.pw != "" {
		t.Fatal(a)
	}
	code, out = deployPost(t, s, `{"action":"deploy","auto_preview":true}`, "resume")
	if code != 200 || out["deployment_state"] != "deployed" || out["router_auth_mode"] != "keychain" || k.gets != n+1 {
		t.Fatal(code, out)
	}
	auth("DELETE", "", "", 200)
	if m.pw != "" || m.sessionIP != "" || k.pw != "" || strings.Contains(logs.String(), "private-test") {
		t.Fatal("authorization was retained or logged")
	}
	checkR10(t, filepath.WalkDir(s.store.dir, func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if bytes.Contains(b, []byte("private-test")) {
			t.Fatal("password persisted")
		}
		return err
	}))
}

func TestR10HeadlessLifecycle(t *testing.T) {
	s, h := proxyFixture(t)
	r10State(t, s, "deployed")
	m := s.deployMgr()
	m.cache.snap = routeradapter.Snapshot{Router: h.status.RouterIP, Clients: []routeradapter.ClientEntry{
		{MAC: "aa:bb:cc:dd:ee:31", IP: "172.27.41.131", Hostname: "cached"},
		{MAC: "aa:bb:cc:dd:ee:32", IP: "172.27.41.132", IsMeshNode: true},
	}}
	original := s.discoverNeighbors
	discovered := make(chan struct{}, 1)
	s.discoverNeighbors = func(ctx context.Context, iface string) ([]macosnetwork.Neighbor, error) {
		select {
		case discovered <- struct{}{}:
		default:
		}
		return original(ctx, iface)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer s.StopBackgroundWorkers()
	s.StartReconcileOnStartup(ctx)
	s.StartReconcileOnStartup(ctx)
	select {
	case <-discovered:
	case <-time.After(3 * time.Second):
		t.Fatal("no headless discovery")
	}
	s.v2DevicesMu.Lock()
	ds, err := s.store.V2Devices()
	s.v2DevicesMu.Unlock()
	checkR10(t, err)
	cancel()
	done := make(chan struct{})
	go func() { m.workerWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker survived cancellation")
	}
	if h.syncCalls != 1 || len(h.syncedDevices) != 2 || len(ds) != 3 || h.startCalls != 0 || h.reloadCalls != 0 {
		t.Fatalf("unexpected sync: %+v", ds)
	}
	for _, d := range ds {
		if d.Name == "cached" && (!d.Suspended || !d.OfflinePreference || !d.ProxyEnabled) {
			t.Fatal(d)
		}
	}
}

func TestR10BindingDigest(t *testing.T) {
	a := V2EnrolledDevice{ID: "dev_aabbccddee15", MAC: "aa:bb:cc:dd:ee:15", IP: "172.27.41.91"}
	b := V2EnrolledDevice{ID: "dev_aabbccddee16", MAC: "aa:bb:cc:dd:ee:16", IP: "172.27.41.92"}
	old := policyDigest([]V2EnrolledDevice{a, b})
	a.ProxyEnabled = true
	a.Name = "renamed"
	changed := policyDigest([]V2EnrolledDevice{b, a})
	if old[0] == changed[0] || !sameBindings(old, changed) {
		t.Fatal("toggle must change PF only")
	}
	a.IP = "172.27.41.99"
	if sameBindings(old, policyDigest([]V2EnrolledDevice{b, a})) || sameBindings(old, policyDigest([]V2EnrolledDevice{b})) {
		t.Fatal("binding changes must refresh config")
	}
}
