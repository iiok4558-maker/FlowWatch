package controlapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
)

type proxyHelper struct {
	*fakeV2Helper
	syncCalls           int
	syncError, setError error
	failAfter           int
}

func (h *proxyHelper) V2SyncDevices(ctx context.Context, path string, req V2SyncDevicesRequest) (V2RuntimeStatus, error) {
	h.syncCalls++
	st, err := h.fakeV2Helper.V2SyncDevices(ctx, path, req)
	if h.syncError != nil {
		err = h.syncError
		h.syncError = nil
	}
	return st, err
}
func (h *proxyHelper) V2SetDeviceProxy(ctx context.Context, path string, req V2SetDeviceProxyRequest) error {
	if h.setError != nil && len(h.proxyToggles) >= h.failAfter {
		return h.setError
	}
	return h.fakeV2Helper.V2SetDeviceProxy(ctx, path, req)
}

func proxyFixture(t *testing.T) (*Server, *proxyHelper) {
	t.Helper()
	s, f, _ := newTestV2Server(t)
	h := &proxyHelper{fakeV2Helper: f}
	s.v2Helper = h
	s.discoverHostIdentity = func(context.Context) (macosnetwork.HostIdentity, error) {
		return macosnetwork.HostIdentity{Name: "Lab", ProtectedIPs: map[string]bool{"172.27.41.87": true}, Interfaces: []macosnetwork.HostInterface{
			{Interface: "en0", Label: "Ethernet", IPv4: "172.27.41.107", MAC: "aa:bb:cc:dd:ee:10", IPv6: []string{"fd00::2"}},
			{Interface: "en1", Label: "Wi-Fi", IPv4: f.status.LANIP, MAC: "aa:bb:cc:dd:ee:11", IPv6: []string{"fd00::2", "fd00::3"}},
		}}, nil
	}
	s.discoverNeighbors = func(context.Context, string) ([]macosnetwork.Neighbor, error) {
		return []macosnetwork.Neighbor{
			{IP: "172.27.41.107", MAC: "aa:bb:cc:dd:ee:10"},
			{IP: f.status.LANIP, MAC: "aa:bb:cc:dd:ee:11"},
			{IP: "172.27.41.87", MAC: "aa:bb:cc:dd:ee:12"},
			{IP: f.status.RouterIP, MAC: "aa:bb:cc:dd:ee:13"},
			{IP: "172.27.41.90", MAC: "aa:bb:cc:dd:ee:14"},
			{IP: "172.27.41.91", MAC: "aa:bb:cc:dd:ee:15", Hostname: "Nintendo Switch", Vendor: "TP-Link"},
			{IP: "172.27.41.92", MAC: "aa:bb:cc:dd:ee:16", Hostname: "TP-Link"},
			{IP: "172.27.41.93", MAC: "aa:bb:cc:dd:ee:17"},
			{IP: "172.27.41.93", MAC: "aa:bb:cc:dd:ee:18"},
			{IP: "172.27.41.94", MAC: "aa:bb:cc:dd:ee:19"},
		}, nil
	}
	if err := s.store.SaveV2Settings(V2SettingsState{Aliases: map[string]string{"host_gateway": "Server", "dev_aabbccddee15": "Router Switch"}, ConfirmedInfrastructure: map[string]string{"aa:bb:cc:dd:ee:14": "mesh_node", "aa:bb:cc:dd:ee:19": "infrastructure"}}); err != nil {
		t.Fatal(err)
	}
	return s, h
}

func proxyRequest(t *testing.T, s *Server, id, body string, want int) string {
	t.Helper()
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	if id == "" {
		s.handleV2BatchProxy(w, r)
	} else {
		s.handleV2DeviceProxy(w, r)
	}
	if w.Code != want {
		t.Fatalf("%s: %d %s", id, w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestV2HostRolesAndDeployment(t *testing.T) {
	s, h := proxyFixture(t)
	if err := os.WriteFile(s.deploymentRecordPath, []byte(`{"At":"today","Router":"`+h.status.RouterIP+`","Gateway":"`+h.status.LANIP+`","DNS":"9.9.9.9"}`), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleV2Devices(w, httptest.NewRequest("GET", "/", nil))
	var resp struct {
		Devices      []V2DeviceView
		Unified      bool
		Mode         string `json:"deployment_mode"`
		Verification string `json:"verification_state"`
		DNS          string `json:"recommended_dns"`
	}
	if json.Unmarshal(w.Body.Bytes(), &resp) != nil || !resp.Unified || resp.Mode != "unified_dhcp" || resp.Verification != "verified" || resp.DNS != "9.9.9.9" {
		t.Fatal(w.Body.String())
	}
	roles := map[string]int{}
	for _, v := range resp.Devices {
		roles[v.Role]++
		if v.Protected != (v.Role != "client") {
			t.Fatal(v)
		}
		if v.Role == "gateway_host" && (v.ID != "host_gateway" || v.IP != h.status.LANIP || v.MAC != "aa:bb:cc:dd:ee:11" || v.Name != "Lab" || v.Alias != "Server" || len(v.Interfaces) != 2 || len(v.IPv6) != 2 || v.Presence != "online" || v.DeviceType != "computer") {
			t.Fatal(v)
		}
		if v.Role == "identity_conflict" && v.EnrollmentState != V2StateUnknown {
			t.Fatal(v)
		}
	}
	if len(resp.Devices) != 8 || roles["gateway_host"] != 1 || roles["client"] != 2 || roles["main_router"] != 1 || roles["mesh_node"] != 1 || roles["infrastructure"] != 1 || roles["identity_conflict"] != 2 {
		t.Fatal(roles)
	}
	w = httptest.NewRecorder()
	s.handleV2Overview(w, httptest.NewRequest("GET", "/", nil))
	var overview V2OverviewResponse
	if json.Unmarshal(w.Body.Bytes(), &overview) != nil || overview.Devices.Discovered != 2 {
		t.Fatal(w.Body.String())
	}
	st := h.status
	st.RouterIP = "172.27.41.99"
	if s.resolveDeploymentMode(context.Background(), &st).Unified {
		t.Fatal("conflicting deployment")
	}
	for _, id := range []string{"host_gateway", "dev_aabbccddee10", "dev_aabbccddee11", "dev_aabbccddee12", "dev_aabbccddee13", "dev_aabbccddee14", "dev_aabbccddee17", "dev_aabbccddee19"} {
		proxyRequest(t, s, id, `{"enabled":true}`, 409)
	}
	if h.syncCalls != 0 || len(h.proxyToggles) != 0 {
		t.Fatal("protected device changed policy")
	}
}

func TestV2OneClickAndBatch(t *testing.T) {
	s, h := proxyFixture(t)
	body := proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":true,"ip":"172.27.41.91","mac":"aa:bb:cc:dd:ee:15","name":"Switch"}`, 200)
	if !strings.Contains(body, `"result_state":"pending"`) || h.syncCalls != 1 || len(h.syncedDevices) != 1 || h.syncedDevices[0].Alias != "Router Switch" || !h.syncedDevices[0].ProxyEnabled {
		t.Fatal(body, h.syncedDevices)
	}
	now := time.Now()
	h.syncedDevices[0].LastConfirmedAt = &now
	if err := s.store.SaveV2Devices(h.syncedDevices); err != nil {
		t.Fatal(err)
	}
	body = proxyRequest(t, s, "", `{"enabled":false,"all":true}`, 200)
	if !strings.Contains(body, `"target_count":2`) || !strings.Contains(body, `"effective":1`) || !strings.Contains(body, `"pending":1`) || h.syncCalls != 2 || len(h.syncedDevices) != 2 {
		t.Fatal(body, h.syncCalls)
	}
	body = proxyRequest(t, s, "", `{"enabled":true,"all":false,"reset_exceptions":true,"device_ids":["host_gateway","dev_aabbccddee10","dev_aabbccddee13","dev_aabbccddee14","dev_aabbccddee15","dev_aabbccddee15","dev_aabbccddee17","dev_aabbccddee19","dev_aabbccddee88"]}`, 200)
	if !strings.Contains(body, `"target_count":2`) || !strings.Contains(body, `"failed":1`) || !strings.Contains(body, `"effective":1`) || h.syncCalls != 2 || len(h.proxyToggles) != 1 {
		t.Fatal(body)
	}
	h.setError = errors.New("missing selector")
	proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":false}`, 200)
	if h.syncCalls != 3 {
		t.Fatal("missing fallback")
	}
}

func TestV2BatchRollbackAndRecovery(t *testing.T) {
	s, h := proxyFixture(t)
	h.syncError = errors.New("failed reload")
	body := proxyRequest(t, s, "", `{"enabled":true,"all":true}`, 200)
	ds, err := s.store.V2Devices()
	if err != nil || len(ds) != 0 || len(h.syncedDevices) != 0 || h.syncCalls != 2 || !strings.Contains(body, `"failed":2`) {
		t.Fatal(body, ds, err)
	}
	proxyRequest(t, s, "", `{"enabled":true,"all":true}`, 200)
	h.setError = errors.New("RECOVERY_REQUIRED")
	body = proxyRequest(t, s, "", `{"enabled":false,"all":true}`, 200)
	ds, err = s.store.V2Devices()
	if err != nil || len(ds) != 2 || !ds[0].ProxyEnabled || !ds[1].ProxyEnabled || h.syncCalls != 3 || !strings.Contains(body, `"aborted":true`) || !strings.Contains(body, `"failed":1`) || !strings.Contains(body, `"not_executed":1`) {
		t.Fatal(body, ds, err)
	}
}

func TestV2BatchRecoveryAfterSuccess(t *testing.T) {
	s, h := proxyFixture(t)
	proxyRequest(t, s, "", `{"enabled":true,"all":true}`, 200)
	h.failAfter = 1
	h.setError = errors.New("RECOVERY_REQUIRED")
	body := proxyRequest(t, s, "", `{"enabled":false,"all":true}`, 200)
	ds, err := s.store.V2Devices()
	if err != nil || len(ds) != 2 || ds[0].ProxyEnabled || !ds[1].ProxyEnabled || h.syncCalls != 1 || !strings.Contains(body, `"pending":1`) || !strings.Contains(body, `"failed":1`) || !strings.Contains(body, `"not_executed":0`) {
		t.Fatal(body, ds, err)
	}
}

func TestV2BatchTwentySingleSync(t *testing.T) {
	s, h := proxyFixture(t)
	s.discoverNeighbors = func(context.Context, string) ([]macosnetwork.Neighbor, error) {
		var ns []macosnetwork.Neighbor
		for i := 1; i <= 20; i++ {
			ns = append(ns, macosnetwork.Neighbor{IP: fmt.Sprintf("172.27.41.%d", i+20), MAC: fmt.Sprintf("aa:bb:cc:dd:ff:%02x", i)})
		}
		return ns, nil
	}
	body := proxyRequest(t, s, "", `{"enabled":true,"all":true}`, 200)
	if h.syncCalls != 1 || len(h.syncedDevices) != 20 || !strings.Contains(body, `"pending":20`) {
		t.Fatal(body, h.syncCalls)
	}
}

func TestV2PendingDeployment(t *testing.T) {
	rec := deploymentRecord{At: "today", Router: "10.1.2.3", Gateway: "10.1.2.4"}
	d := classifyDeployment(V2RuntimeStatus{RouterIP: rec.Router}, rec)
	if !d.Unified || d.Verification != "pending_verification" {
		t.Fatal(d)
	}
	rec.Router = rec.Gateway
	if classifyDeployment(V2RuntimeStatus{}, rec).Unified {
		t.Fatal("self-referential deployment")
	}
}

func TestV2BaseOnlyProxySafety(t *testing.T) {
	s, h := proxyFixture(t)
	h.status.TUNVerified = false
	body := proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":true,"ip":"172.27.41.91","mac":"aa:bb:cc:dd:ee:15"}`, 409)
	if !strings.Contains(body, "VPN 分流通道未就绪") || h.syncCalls != 0 {
		t.Fatal(body, h.syncCalls)
	}
	body = proxyRequest(t, s, "dev_aabbccddee15", `{"enabled":false,"ip":"172.27.41.91","mac":"aa:bb:cc:dd:ee:15"}`, 200)
	if !strings.Contains(body, `"result_state":"pending"`) || strings.Contains(body, `"result_state":"effective"`) || h.syncCalls != 1 {
		t.Fatal(body, h.syncCalls)
	}
}

func TestV2UnifiedIdleAndOfflinePreference(t *testing.T) {
	s, h := proxyFixture(t)
	if err := os.WriteFile(s.deploymentRecordPath, []byte(`{"At":"today","Router":"`+h.status.RouterIP+`","Gateway":"`+h.status.LANIP+`","Phase":"deployed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	snapJSON := `{"Phase":"deployed","DesiredState":"deployed","Gateway":"` + h.status.LANIP + `","Router":{"Router":"` + h.status.RouterIP + `"},"Mac":{"interface":"en0","network_service":"Ethernet","router":"` + h.status.RouterIP + `","Mode":"dhcp"}}`
	if err := os.WriteFile(s.snapshotPath(), []byte(snapJSON), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	d := V2EnrolledDevice{ID: "dev_aabbccddee15", MAC: "aa:bb:cc:dd:ee:15", IP: "172.27.41.91", LastConfirmedAt: &at, BindingSince: at, EnrolledAt: at}
	if confirmedV2(d, time.Now(), false) || !confirmedV2(d, time.Now(), true) {
		t.Fatal("idle confirmation")
	}
	moved := d
	moved.BindingSince = at.Add(time.Second)
	if confirmedV2(moved, time.Now(), true) {
		t.Fatal("confirmation crossed a binding change")
	}
	offline := V2EnrolledDevice{ID: "dev_aabbccddee20", MAC: "aa:bb:cc:dd:ee:20", IP: "172.27.41.95", EnrolledAt: at, BindingSince: at, LastConfirmedAt: &at}
	if err := s.store.SaveV2Devices([]V2EnrolledDevice{d, offline}); err != nil {
		t.Fatal(err)
	}
	summary, err := s.EnableAllEligibleDevices(context.Background())
	if err != nil || summary.Effective != 1 || summary.Pending != 2 || len(h.syncedDevices) != 2 {
		t.Fatal(summary, err, h.syncedDevices)
	}
	ds, err := s.store.V2Devices()
	if err != nil || !ds[1].Suspended || !ds[1].ProxyEnabled {
		t.Fatal(ds, err)
	}
	if body := proxyRequest(t, s, offline.ID, `{"enabled":false}`, 200); !strings.Contains(body, `"result_state":"pending"`) {
		t.Fatal(body)
	}
	if summary, err = s.EnableAllEligibleDevices(context.Background()); err != nil || summary.TargetCount != 3 || summary.Pending != 2 {
		t.Fatal(summary, err)
	}
	discover := s.discoverNeighbors
	s.discoverNeighbors = func(ctx context.Context, iface string) ([]macosnetwork.Neighbor, error) {
		ns, err := discover(ctx, iface)
		return append(ns, macosnetwork.Neighbor{MAC: offline.MAC, IP: "172.27.41.96"}), err
	}
	w := httptest.NewRecorder()
	s.handleV2Devices(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || len(h.syncedDevices) != 3 || h.syncedDevices[1].IP != "172.27.41.96" || !h.syncedDevices[1].ProxyEnabled {
		t.Fatal(w.Body.String(), h.syncedDevices)
	}
}

func TestV2DirectIPv6Observation(t *testing.T) {
	d := V2EnrolledDevice{ID: "dev_aabbccddee15", MAC: "aa:bb:cc:dd:ee:15", IP: "172.27.41.91"}
	ns := []macosnetwork.Neighbor{{IP: d.IP, MAC: d.MAC}, {IP: "fd00::1", MAC: d.MAC}, {IP: "fe80::2", MAC: d.MAC}, {IP: "fd00::3", MAC: d.MAC}, {IP: "fd00::3", MAC: "aa:bb:cc:dd:ee:55"}}
	r := V2HelperRuntime{devices: []V2EnrolledDevice{d}, ipv6ByMAC: uniqueLANIPv6(indexV2Neighbors(ns, "172.27.41.2", "172.27.41.1"))}
	now := time.Now()
	c := mihomo.Connection{ID: "dns", Metadata: map[string]any{"sourceIP": "fd00::1", "destinationPort": "53"}}
	r.observeSourcesLocked(mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{c}}, now)
	if !r.recentSources[sourceKey(d)].Equal(now) || len(enrolledIPv6List(r.devices, r.ipv6ByMAC)) != 0 {
		t.Fatal(r.recentSources)
	}
	r.devices[0].ProxyEnabled = true
	if got := enrolledIPv6List(r.devices, r.ipv6ByMAC); len(got) != 1 || got[0] != "fd00::1" {
		t.Fatal(got)
	}
}
