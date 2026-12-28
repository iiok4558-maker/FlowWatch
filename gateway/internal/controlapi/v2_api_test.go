package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

type fakeV2Helper struct {
	status        V2RuntimeStatus
	syncedDevices []V2EnrolledDevice
	proxyToggles  []V2SetDeviceProxyRequest
	logs          V2LogsPayload
	trafficLive   V2LedgerSnapshot
	traffic24h    V2LedgerSnapshot
	startCalls    int
	stopCalls     int
	reloadCalls   int
	switchProbeOK bool
}

func (f *fakeV2Helper) V2Start(_ context.Context, _ string, req V2StartRequest) (V2RuntimeStatus, error) {
	f.startCalls++
	f.syncedDevices = append([]V2EnrolledDevice(nil), req.Devices...)
	f.status.GatewayState = "running"
	return f.status, nil
}

func (f *fakeV2Helper) V2Stop(_ context.Context, _ string) (V2RuntimeStatus, error) {
	f.stopCalls++
	f.status.GatewayState = "stopped"
	return f.status, nil
}

func (f *fakeV2Helper) V2Reload(_ context.Context, _ string, req V2StartRequest) (V2RuntimeStatus, error) {
	f.reloadCalls++
	f.syncedDevices = append([]V2EnrolledDevice(nil), req.Devices...)
	f.status.GatewayState = "running"
	return f.status, nil
}

func (f *fakeV2Helper) V2Status(_ context.Context, _ string) (V2RuntimeStatus, error) {
	st := f.status
	st.Selectors = map[string]string{}
	for _, d := range f.syncedDevices {
		val := "DIRECT"
		if d.ProxyEnabled {
			val = "open-surge-egress"
		}
		st.Selectors["device/"+d.ID+"/foreign"] = val
	}
	return st, nil
}

func (f *fakeV2Helper) V2SyncDevices(_ context.Context, _ string, req V2SyncDevicesRequest) (V2RuntimeStatus, error) {
	f.syncedDevices = append([]V2EnrolledDevice(nil), req.Devices...)
	return f.status, nil
}

func (f *fakeV2Helper) V2SetDeviceProxy(_ context.Context, _ string, req V2SetDeviceProxyRequest) error {
	f.proxyToggles = append(f.proxyToggles, req)
	for i, d := range f.syncedDevices {
		if d.ID == req.DeviceID {
			f.syncedDevices[i].ProxyEnabled = req.Enabled
		}
	}
	return nil
}

func (f *fakeV2Helper) V2Traffic(_ context.Context, _ string, req V2TrafficWindowRequest) (V2LedgerSnapshot, error) {
	if req.Window == "live" {
		return f.trafficLive, nil
	}
	return f.traffic24h, nil
}

func (f *fakeV2Helper) V2Logs(_ context.Context, _ string) (V2LogsPayload, error) {
	return f.logs, nil
}

func (f *fakeV2Helper) V2SwitchCustomProvider(_ context.Context, _ string, req V2SwitchCustomProviderRequest) (V2SwitchCustomProviderResponse, error) {
	if req.FailClosed {
		return V2SwitchCustomProviderResponse{
			RuntimeStatus: ProviderRuntimeStatus{EffectiveState: vpnprovider.SelectionUnavailable, ReadbackOutbound: "REJECT", FailClosedApplied: true},
		}, nil
	}
	// Default fake helper does NOT claim live egress verification unless a test opts in.
	state := vpnprovider.SelectionSelected
	if f.switchProbeOK {
		state = vpnprovider.SelectionEffective
	}
	return V2SwitchCustomProviderResponse{
		RuntimeStatus: ProviderRuntimeStatus{
			ActiveProviderID: req.Provider.ID,
			ActiveName:       req.Provider.Name,
			ActiveKind:       req.Provider.Kind,
			ActiveRevision:   req.Provider.ConfigRevision,
			EffectiveState:   state,
			ReadbackOutbound: req.Provider.Name,
		},
		ProbeOK: f.switchProbeOK,
	}, nil
}

func (f *fakeV2Helper) V2LedgerV3Status(_ context.Context, _ string, req V2LedgerV3QueryRequest) (V2LedgerV3StatusResponse, error) {
	return V2LedgerV3StatusResponse{
		Family:            firstNonEmpty(req.Family, "all"),
		Window:            firstNonEmpty(req.Window, "24h"),
		SchemaVersion:     "v3",
		SchemaReady:       false,
		AccountingEnabled: true,
		MeasurementState:  MeasurementStateSchemaNotReady,
		Totals:            map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0},
		IPv4:              map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0},
		IPv6:              map[string]int64{"direct": 0, "vpn": 0, "unknown": 0, "upload": 0, "download": 0, "total": 0},
		Devices:           []map[string]any{},
		CoverageNote:      "仅统计经过 FlowWatch 的连接；未接管或缺少采样的 IPv6 流量不计为 DIRECT 或零。",
	}, nil
}

func (f *fakeV2Helper) V2SetIPv6Mode(_ context.Context, _ string, req V2SetIPv6ModeRequest) (V2IPv6ModeStatus, error) {
	if !isValidIPv6Mode(req.Mode) {
		return V2IPv6ModeStatus{}, errors.New("invalid mode")
	}
	providerIPv6 := f.status.ActiveProvider != nil && f.status.ActiveProvider.Capabilities.IPv6
	effective := (config.IPv6Config{Mode: req.Mode}).EffectiveMode(providerIPv6)
	dnsV6 := effective == config.IPv6ModeDualStack
	now := time.Now().UTC()
	st := buildIPv6ModeStatus(req.Mode, effective, effective, providerIPv6, &dnsV6, nil, "", now, now, "", true)
	f.status.IPv6ModeStatus = &st
	return st, nil
}

func newTestV2Server(t *testing.T) (*Server, *fakeV2Helper, string) {
	t.Helper()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 172.27.41.108\n  upstream_interface: en0\ndhcp:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(tmp, "store")
	seedStore := NewStore(storeDir)
	if err := seedStore.Ensure(); err != nil {
		t.Fatal(err)
	}
	passcode, err := seedStore.AdminPasscode()
	if err != nil {
		t.Fatal(err)
	}
	helper := &fakeV2Helper{
		status: V2RuntimeStatus{
			GatewayState:  "running",
			LANInterface:  "en0",
			LANIP:         "172.27.41.108",
			RouterIP:      "172.27.41.1",
			TUNDevice:     "utun6",
			TUNVerified:   true,
			DNSState:      "running (mihomo dns-hijack)",
			DNSUpstream:   "223.5.5.5",
			DNSHijack:     true,
			MihomoVersion: "Meta v1.19.27",
			ActiveProvider: &vpnprovider.Descriptor{
				ID:               "veee/socks5/127.0.0.1:15235",
				Name:             "Veee",
				Kind:             vpnprovider.ProviderKindSOCKS5,
				Source:           "veee",
				State:            vpnprovider.ProviderStateReady,
				Available:        true,
				ActiveConnection: true,
			},
			Providers: []vpnprovider.Descriptor{
				{
					ID:               "veee/socks5/127.0.0.1:15235",
					Name:             "Veee",
					Kind:             vpnprovider.ProviderKindSOCKS5,
					Source:           "veee",
					State:            vpnprovider.ProviderStateReady,
					Available:        true,
					ActiveConnection: true,
				},
				{
					ID:        "system_tun",
					Name:      "System VPN TUN",
					Kind:      vpnprovider.ProviderKindTUN,
					Source:    "system_tun",
					State:     vpnprovider.ProviderStateUnavailable,
					Available: false,
					TUN:       &vpnprovider.TUNInfo{VerificationStatus: vpnprovider.VerificationStatusNoExternalVPNTUN},
				},
			},
		},
		trafficLive: V2LedgerSnapshot{
			GatewayState: "running",
			Totals:       V2TrafficTotals{Download: 1200, Upload: 300, Total: 1500},
		},
		traffic24h: V2LedgerSnapshot{
			GatewayState: "running",
			Totals:       V2TrafficTotals{Download: 102400, Upload: 20480, Total: 122880},
		},
		logs: V2LogsPayload{
			Mihomo: []string{"[TCP] 172.27.41.117 -> google.com:443 match MATCH using open-surge-egress"},
			Connections: []V2ConnectionView{
				{ID: "c1", SourceIP: "172.27.41.117", Destination: "google.com:443", Rule: "MATCH", Chains: []string{"veee-socks5"}},
			},
		},
	}

	srv, err := New(Options{
		ConfigPath:           cfgPath,
		Addr:                 "127.0.0.1:8080",
		ExtraAddrs:           []string{"100.64.0.7:8080"},
		StoreDir:             storeDir,
		V2Mode:               true,
		Version:              "2.0.0-test",
		Commit:               "abc1234",
		V2Helper:             helper,
		DeploymentRecordPath: filepath.Join(tmp, "deployment.json"),
		DiscoverHostIdentity: func(context.Context) (macosnetwork.HostIdentity, error) { return macosnetwork.HostIdentity{}, nil },
		DiscoverNeighbors: func(_ context.Context, _ string) ([]macosnetwork.Neighbor, error) {
			return []macosnetwork.Neighbor{
				{IP: "172.27.41.117", MAC: "02:42:10:20:30:13", Interface: "en0"},
				{IP: "172.27.41.150", MAC: "aa:bb:cc:dd:ee:01", Interface: "en0"},
			}, nil
		},
		HostMetrics: func(_ context.Context) V2HostMetrics {
			return V2HostMetrics{CPUPercent: 12.5, MemoryUsedBytes: 4 << 30, MemoryTotalBytes: 16 << 30}
		},
		ServiceStatus: func(_ context.Context) V2BackgroundServices {
			return V2BackgroundServices{Helper: "running", Control: "running (launchd)"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, helper, passcode
}

func TestV2AuthSessionLoginCSRFAndHostValidation(t *testing.T) {
	srv, _, passcode := newTestV2Server(t)
	h := srv.Handler()

	// Unauthenticated V2 request must fail with 401.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/v2/overview", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Disallowed Host must fail with 403.
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example:8080/api/v1/auth/session", nil)
	badHostReq.Host = "evil.example:8080"
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted host, got %d", badHostRec.Code)
	}

	// Tailscale host & origin must be accepted when explicitly configured in ExtraAddrs.
	loginBody, _ := json.Marshal(map[string]string{"passcode": passcode})
	loginReq := httptest.NewRequest(http.MethodPost, "http://100.64.0.7:8080/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Host = "100.64.0.7:8080"
	loginReq.Header.Set("Origin", "http://100.64.0.7:8080")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var sess WebSessionStatus
	if err := json.Unmarshal(loginRec.Body.Bytes(), &sess); err != nil || !sess.Authenticated || sess.CSRFToken == "" {
		t.Fatalf("unexpected login response: %s", loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	// Mutation without X-CSRF-Token must be rejected (403).
	enrollBody := []byte(`{"ip":"172.27.41.117","mac":"02:42:10:20:30:13","name":"Studio Laptop","mode":"manual_default_gateway"}`)
	noCSRFReq := httptest.NewRequest(http.MethodPost, "http://100.64.0.7:8080/api/v1/v2/devices/enroll", bytes.NewReader(enrollBody))
	noCSRFReq.Host = "100.64.0.7:8080"
	noCSRFReq.Header.Set("Origin", "http://100.64.0.7:8080")
	noCSRFReq.AddCookie(cookies[0])
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}

	// Mutation with valid Origin + CSRF token succeeds.
	csrfReq := httptest.NewRequest(http.MethodPost, "http://100.64.0.7:8080/api/v1/v2/devices/enroll", bytes.NewReader(enrollBody))
	csrfReq.Host = "100.64.0.7:8080"
	csrfReq.Header.Set("Origin", "http://100.64.0.7:8080")
	csrfReq.Header.Set("X-CSRF-Token", sess.CSRFToken)
	csrfReq.AddCookie(cookies[0])
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF token, got %d: %s", csrfRec.Code, csrfRec.Body.String())
	}
}

func TestV2DevicesEnrollmentSeparationAndProxyToggle(t *testing.T) {
	srv, helper, passcode := newTestV2Server(t)
	h := srv.Handler()

	loginBody, _ := json.Marshal(map[string]string{"passcode": passcode})
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Host = "127.0.0.1:8080"
	loginReq.Header.Set("Origin", "http://127.0.0.1:8080")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	var sess WebSessionStatus
	_ = json.Unmarshal(loginRec.Body.Bytes(), &sess)
	cookie := loginRec.Result().Cookies()[0]

	doReq := func(method, path string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, bytes.NewReader(body))
		r.Host = "127.0.0.1:8080"
		if method != http.MethodGet {
			r.Header.Set("Origin", "http://127.0.0.1:8080")
			r.Header.Set("X-CSRF-Token", sess.CSRFToken)
		}
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Initially, ARP neighbors are discovered as not_enrolled (never marked enrolled).
	devRec := doReq(http.MethodGet, "/api/v1/v2/devices", nil)
	if devRec.Code != http.StatusOK {
		t.Fatalf("GET /devices = %d: %s", devRec.Code, devRec.Body.String())
	}
	var devResp struct {
		Devices []V2DeviceView `json:"devices"`
	}
	if err := json.Unmarshal(devRec.Body.Bytes(), &devResp); err != nil {
		t.Fatal(err)
	}
	if len(devResp.Devices) != 3 {
		t.Fatalf("expected host and 2 discovered neighbors, got %d", len(devResp.Devices))
	}
	for _, d := range devResp.Devices {
		if d.EnrollmentState != V2StateNotEnrolled {
			t.Fatalf("discovered neighbor %s falsely marked %s", d.IP, d.EnrollmentState)
		}
	}

	label := doReq(http.MethodPost, "/api/v1/v2/devices/dev_024210203013/alias", []byte(`{"alias":"Office"}`))
	if label.Code != 200 || len(helper.syncedDevices) != 0 {
		t.Fatal("alias must not enroll")
	}
	// Enroll 172.27.41.117 -> helper receives sync, and active connection promotes state to enrolled_smart_split.
	enRec := doReq(http.MethodPost, "/api/v1/v2/devices/enroll", []byte(`{"ip":"172.27.41.117","mac":"02:42:10:20:30:13","name":"Studio Laptop","mode":"manual_default_gateway"}`))
	if enRec.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", enRec.Code, enRec.Body.String())
	}
	var enOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(enRec.Body.Bytes(), &enOut)
	if len(helper.syncedDevices) != 1 || helper.syncedDevices[0].IP != "172.27.41.117" {
		t.Fatalf("expected helper sync for 172.27.41.117, got %+v", helper.syncedDevices)
	}

	devRec2 := doReq(http.MethodGet, "/api/v1/v2/devices", nil)
	_ = json.Unmarshal(devRec2.Body.Bytes(), &devResp)
	if devResp.Devices[0].Alias != "Office" {
		t.Fatal("alias lost")
	}
	if devResp.Devices[0].EnrollmentState != V2StateEnrolledSmartSplit {
		t.Fatalf("expected enrolled_smart_split, got %s", devResp.Devices[0].EnrollmentState)
	}

	// Toggle proxy OFF -> helper receives instant SetDeviceProxy(false) without gateway reload, state becomes enrolled_direct_only.
	togRec := doReq(http.MethodPost, "/api/v1/v2/devices/"+enOut.ID+"/proxy", []byte(`{"enabled":false}`))
	if togRec.Code != http.StatusOK {
		t.Fatalf("proxy toggle failed: %d %s", togRec.Code, togRec.Body.String())
	}
	if len(helper.proxyToggles) != 1 || helper.proxyToggles[0].Enabled {
		t.Fatalf("unexpected proxy toggles: %+v", helper.proxyToggles)
	}
	if helper.reloadCalls != 0 {
		t.Fatalf("expected 0 gateway reloads on device proxy toggle, got %d", helper.reloadCalls)
	}

	devRec3 := doReq(http.MethodGet, "/api/v1/v2/devices", nil)
	_ = json.Unmarshal(devRec3.Body.Bytes(), &devResp)
	if devResp.Devices[0].EnrollmentState != V2StateEnrolledDirectOnly {
		t.Fatalf("expected enrolled_direct_only, got %s", devResp.Devices[0].EnrollmentState)
	}

	// Unenroll -> removed from syncedDevices.
	unRec := doReq(http.MethodPost, "/api/v1/v2/devices/"+enOut.ID+"/unenroll", nil)
	if unRec.Code != http.StatusOK {
		t.Fatalf("unenroll failed: %d %s", unRec.Code, unRec.Body.String())
	}
	if len(helper.syncedDevices) != 0 {
		t.Fatalf("expected 0 enrolled devices after unenroll, got %+v", helper.syncedDevices)
	}

	// Selecting unverified external TUN provider must fail closed.
	selRec := doReq(http.MethodPost, "/api/v1/v2/providers/select", []byte(`{"provider_id":"system_tun"}`))
	if selRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 selecting unverified TUN provider, got %d: %s", selRec.Code, selRec.Body.String())
	}
	if !strings.Contains(selRec.Body.String(), "not available") {
		t.Fatalf("unexpected provider error: %s", selRec.Body.String())
	}
}

func TestV2BundleNeverOffersForeignDirectEvenWhenBypassed(t *testing.T) {
	bundleOn, err := compileV2DevicePolicyBundle([]V2EnrolledDevice{{
		ID:           "dev_test",
		Name:         "MacBook",
		IP:           "172.27.41.100",
		MAC:          "02:42:10:20:30:05",
		ProxyEnabled: true,
	}})
	if err != nil {
		t.Fatalf("compile enabled bundle: %v", err)
	}
	cfg := config.Default()
	cfg.Gateway.Mode = config.GatewayModeSameLANSelectiveL2
	cfg.UpstreamProxy = config.UpstreamProxyConfig{
		Enabled: true,
		Source:  config.UpstreamProxySourceProvider,
		Mode:    config.UpstreamProxyModeCNSplit,
		Name:    "veee-socks5",
		Type:    "socks5",
		RuntimeEndpoint: &config.RuntimeProxyEndpoint{
			Server: "127.0.0.1",
			Port:   15235,
		},
	}
	cfg.DevicePolicy.Bundle = bundleOn
	yamlOn, err := mihomo.RenderConfig(cfg)
	if err != nil {
		t.Fatalf("render enabled mihomo yaml: %v", err)
	}
	wantOn := "- name: device/dev_test/foreign\n    type: select\n    proxies:\n      - \"open-surge-egress\""
	if !strings.Contains(yamlOn, wantOn) || strings.Contains(yamlOn, wantOn+"\n      - ") {
		t.Fatal(yamlOn)
	}
	bundleOff, err := compileV2DevicePolicyBundle([]V2EnrolledDevice{{
		ID:           "dev_test",
		Name:         "MacBook",
		IP:           "172.27.41.100",
		MAC:          "02:42:10:20:30:05",
		ProxyEnabled: false,
	}})
	if err != nil {
		t.Fatalf("compile disabled bundle: %v", err)
	}
	cfg.DevicePolicy.Bundle = bundleOff
	yamlOff, err := mihomo.RenderConfig(cfg)
	if err != nil {
		t.Fatalf("render disabled mihomo yaml: %v", err)
	}
	if yamlOn != yamlOff {
		t.Fatal("a PF-only toggle must leave the TUN config unchanged")
	}
}

func TestV2IdentityAndRuntimeEvidence(t *testing.T) {
	const ip = "172.27.41.20"
	const mac = "aa:bb:cc:dd:ee:01"
	ns := []macosnetwork.Neighbor{{IP: ip, MAC: mac}, {IP: "fe80::1", MAC: mac}, {IP: "172.27.41.1", MAC: "aa:bb:cc:dd:ee:03"}}
	st := V2RuntimeStatus{GatewayState: "running", LANIP: "172.27.41.108", RouterIP: "172.27.41.1"}
	devices := []V2EnrolledDevice{{ID: "one", IP: ip, MAC: mac, ProxyEnabled: true}}
	build := func() V2DeviceView {
		views, _ := buildV2DeviceViews(devices, indexV2Neighbors(ns, st.LANIP, st.RouterIP), mihomo.ConnectionsSnapshot{}, nil, st.LANIP, st.RouterIP, nil)
		if len(views) != 3 || len(views[0].IPv6) != 1 {
			t.Fatalf("duplicate or missing association: %+v", views)
		}
		applySelectors(views, st)
		return views[0]
	}
	if build().EnrollmentState != V2StatePending {
		t.Fatal("ARP alone promoted enrollment")
	}
	now := time.Now()
	devices[0].LastConfirmedAt = &now
	if build().EnrollmentState != V2StateUnknown {
		t.Fatal("missing selector must not claim policy")
	}
	st.Selectors = map[string]string{"device/one/foreign": "DIRECT"}
	if d := build(); d.EnrollmentState != V2StateEnrolledDirectOnly || *d.ProxyEnabled {
		t.Fatal("stored intent overrode current selector")
	}
	stale := now.Add(-time.Hour)
	devices[0].LastConfirmedAt = &stale
	if build().EnrollmentState != V2StatePending {
		t.Fatal("historical confirmation must expire even if the selector remains")
	}
	devices[0].LastConfirmedAt = &now
	ns[0].MAC = "aa:bb:cc:dd:ee:02"
	views, _ := buildV2DeviceViews(devices, indexV2Neighbors(ns, st.LANIP, st.RouterIP), mihomo.ConnectionsSnapshot{}, nil, st.LANIP, st.RouterIP, nil)
	applySelectors(views, st)
	if len(views) != 4 || views[0].EnrollmentState != V2StateUnknown || !views[0].Protected || views[2].MAC != ns[0].MAC || views[2].EnrollmentState != V2StateNotEnrolled {
		t.Fatal("MAC drift did not block control")
	}
}

func TestV2IdleConfirmation(t *testing.T) {
	const ip, mac = "172.27.41.20", "aa:bb:cc:dd:ee:01"
	at := time.Now().UTC().Add(-time.Minute)
	d := V2EnrolledDevice{ProxyEnabled: true, ID: "one", IP: ip, MAC: mac, EnrolledAt: at.Add(-time.Minute)}
	r := V2HelperRuntime{devices: []V2EnrolledDevice{d}}
	r.observeSourcesLocked(mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{Metadata: map[string]any{"sourceIP": ip}}}}, at)
	r.observeSourcesLocked(mihomo.ConnectionsSnapshot{}, time.Now())
	ns := []macosnetwork.Neighbor{{IP: ip, MAC: mac, Interface: "en0"}, {IP: ip, MAC: mac, Interface: "en1"}}
	build := func(neighbors []macosnetwork.Neighbor) V2DeviceView {
		ds := []V2EnrolledDevice{d}
		views, _ := buildV2DeviceViews(ds, indexV2Neighbors(neighbors, "172.27.41.108", "172.27.41.1"), mihomo.ConnectionsSnapshot{}, nil, "172.27.41.108", "172.27.41.1", r.recentSources)
		applySelectors(views, V2RuntimeStatus{GatewayState: "running", LANIP: "172.27.41.108", Selectors: map[string]string{"device/one/foreign": "open-surge-egress"}})
		return views[0]
	}
	if v := build(ns); v.EnrollmentState != V2StateEnrolledSmartSplit || v.Presence == "online" || v.LastSeen == nil || !v.LastSeen.Equal(at) {
		t.Fatalf("idle evidence: %+v", v)
	}
	if build(nil).EnrollmentState != V2StatePending {
		t.Fatal("missing neighbor")
	}
	d.EnrolledAt = at.Add(time.Second)
	if build(ns).EnrollmentState != V2StatePending {
		t.Fatal("pre-enrollment observation")
	}
	d.EnrolledAt = at.Add(-time.Hour)
	r.recentSources[sourceKey(d)] = at.Add(-5 * time.Minute)
	if build(ns).EnrollmentState != V2StatePending {
		t.Fatal("expired observation")
	}
}

func TestV2HelperNeighborIdentity(t *testing.T) {
	s := Server{discoverNeighbors: func(context.Context, string) ([]macosnetwork.Neighbor, error) {
		return []macosnetwork.Neighbor{{IP: "192.0.2.3", MAC: "02:00:00:00:00:00"}}, nil
	}}
	st := V2RuntimeStatus{LANInterface: "lan", LANNeighbors: []macosnetwork.Neighbor{{Interface: "lan", IP: "192.0.2.3", MAC: "02:00:00:00:00:03"}}}
	ns, e := s.v2Neighbors(context.Background(), st)
	if e != nil || len(ns) != 1 || ns[0] != st.LANNeighbors[0] {
		t.Fatal(ns, e)
	}
	st.LANInterface = "other"
	if ns, _ := s.v2Neighbors(context.Background(), st); len(ns) != 0 {
		t.Fatal(ns)
	}
}

func TestV2StaleSocketDoesNotRenewEnrollment(t *testing.T) {
	d := V2EnrolledDevice{ProxyEnabled: true, ID: "one", IP: "192.0.2.3", MAC: "02:00:00:00:00:03"}
	r := V2HelperRuntime{devices: []V2EnrolledDevice{d}}
	c := mihomo.ConnectionsSnapshot{Connections: []mihomo.Connection{{ID: "a", Metadata: map[string]any{"sourceIP": d.IP}}}}
	now := time.Now()
	r.observeSourcesLocked(c, now.Add(-6*time.Minute))
	c.Connections[0].Download++
	r.observeSourcesLocked(c, now)
	if len(r.recentSources) != 0 {
		t.Fatal("stale connection renewed enrollment")
	}
	c.Connections[0].Upload++
	r.observeSourcesLocked(c, now)
	if !r.recentSources[sourceKey(d)].Equal(now) {
		t.Fatal("client activity ignored")
	}
	r.devices[0].ProxyEnabled = false
	c.Connections[0].Upload++
	r.observeSourcesLocked(c, now.Add(6*time.Minute))
	if len(r.recentSources) != 0 {
		t.Fatal("stale TUN activity renewed a kernel-direct device")
	}
}

func TestV2MoveReuseAndConflict(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	const old = "172.27.41.117"
	const next = "172.27.41.121"
	const mac = "02:42:10:20:30:13"
	const other = "aa:bb:cc:dd:ee:04"
	at := time.Now().Add(-time.Minute)
	d := V2EnrolledDevice{ID: normalizeV2DeviceID(mac, old), MAC: mac, IP: old, Alias: "工作机", EnrolledAt: at, LastConfirmedAt: &at, EnrollmentMode: V2EnrollmentManualGateway}
	if err := s.store.SaveV2Devices([]V2EnrolledDevice{d}); err != nil {
		t.Fatal(err)
	}
	history := &DeviceTrafficLogicalSnapshot{Devices: []DeviceTrafficLogicalRow{{SubjectType: SubjectTypeClient, IP: old, MAC: mac, Download24h: 19}}}
	read := func(ns ...macosnetwork.Neighbor) []V2DeviceView {
		t.Helper()
		vs, err := s.refreshV2DeviceViews(context.Background(), ns, mihomo.ConnectionsSnapshot{}, history, h.status)
		if err != nil {
			t.Fatal(err)
		}
		return vs
	}
	a := macosnetwork.Neighbor{IP: next, MAC: mac, Hostname: "Office-MacBook", NameSource: "mdns", DeviceType: "computer", Vendor: "Apple"}
	b := macosnetwork.Neighbor{IP: old, MAC: other}
	vs := read(a, b)
	if len(vs) != 3 || vs[0].ID != d.ID || vs[0].IP != next || vs[0].Alias != d.Alias || vs[0].Name != a.Hostname || vs[0].DeviceType != "computer" || vs[0].EnrollmentState != V2StatePending || vs[0].Traffic == nil || *vs[0].Traffic.Total != 19 || vs[1].Traffic != nil || vs[1].Alias != "" {
		t.Fatalf("move: %+v", vs)
	}
	if len(h.syncedDevices) != 1 || h.syncedDevices[0].IP != next || h.syncedDevices[0].ProxyEnabled || h.syncedDevices[0].LastConfirmedAt != nil {
		t.Fatal(h.syncedDevices)
	}
	b.IP = next
	vs = read(b)
	if len(h.syncedDevices) != 0 || len(vs) != 3 || !vs[0].Protected || vs[0].IP != "" || vs[1].MAC != other || vs[1].ProxyEnabled != nil {
		t.Fatal(vs, h.syncedDevices)
	}
	vs = read(a, b)
	if len(h.syncedDevices) != 0 || len(vs) != 3 || !vs[0].Protected || !vs[1].Protected {
		t.Fatal(vs)
	}
	vs = read(a)
	if len(h.syncedDevices) != 1 || vs[0].EnrollmentState != V2StatePending || vs[0].Alias != d.Alias {
		t.Fatal(vs)
	}
	a.IP = old
	vs = read(a, macosnetwork.Neighbor{IP: next, MAC: mac})
	if len(vs) != 2 || !vs[0].Protected || len(h.syncedDevices) != 0 {
		t.Fatal(vs)
	}
}

func TestV2AliasPersistenceAndClear(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	const id = "dev_024210203013"
	const mac = "02:42:10:20:30:13"
	const ip = "172.27.41.117"
	edit := func(key, alias string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/", strings.NewReader(`{"alias":"`+alias+`"}`))
		req.SetPathValue("id", key)
		rec := httptest.NewRecorder()
		s.handleAlias(rec, req)
		if rec.Code != want {
			t.Fatal(rec.Code, rec.Body.String())
		}
	}
	for _, bad := range []string{"dev_000000000000", "dev_ffffffffffff", "dev_020000000000", "dev_010000000001", "dev_ip_abc"} {
		edit(bad, "bad", 422)
	}
	edit(id, "书房", 200)
	s.store = NewStore(s.store.dir)
	ms, ips := s.deviceLabels(context.Background(), h)
	if ms[mac].Alias != "书房" || ips[ip].Alias != "书房" || len(h.syncedDevices) != 0 {
		t.Fatal(ms, ips)
	}
	if err := s.store.SaveV2Devices([]V2EnrolledDevice{{ID: id, IP: ip, MAC: mac, Alias: "书房"}}); err != nil {
		t.Fatal(err)
	}
	edit(id, "新名称", 200)
	edit(id, "  ", 200)
	ds, _ := s.store.V2Devices()
	st, _ := s.store.V2Settings()
	if ds[0].Alias != "" || len(st.Aliases) != 0 {
		t.Fatal(ds, st)
	}
}

func TestV2InvalidOrSuspendedBindingsNeverCompile(t *testing.T) {
	ds := []V2EnrolledDevice{{IP: "172.27.41.23", MAC: "02:00:00:00:00:00"}, {IP: "172.27.41.24", MAC: "aa:bb:cc:dd:ee:02", Suspended: true}}
	if bundle, err := compileV2DevicePolicyBundle(ds); err != nil || bundle != nil || len(enrolledIPv4List(ds)) != 0 {
		t.Fatal(bundle, err, enrolledIPv4List(ds))
	}
}

func TestV2ReuseEnrollmentAndNeighborMetadata(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	const ip = "172.27.41.117"
	const mac = "02:42:10:20:30:13"
	const old = "aa:bb:cc:dd:ee:04"
	prior := V2EnrolledDevice{ID: normalizeV2DeviceID(old, ip), MAC: old, IP: ip, Alias: "old alias"}
	if err := s.store.SaveV2Devices([]V2EnrolledDevice{prior}); err != nil {
		t.Fatal(err)
	}
	h.status.LANNeighbors = []macosnetwork.Neighbor{{Interface: "en0", IP: ip, MAC: mac, Vendor: "Apple"}}
	s.discoverNeighbors = func(context.Context, string) ([]macosnetwork.Neighbor, error) {
		return []macosnetwork.Neighbor{
			{Interface: "en0", IP: ip, MAC: old, Hostname: "stale"},
			{Interface: "en1", IP: ip, MAC: mac, Hostname: "wrong interface"},
			{Interface: "en0", IP: ip, MAC: mac, Hostname: "Studio", NameSource: "mdns", DeviceType: "computer", Vendor: "other"},
		}, nil
	}
	w := httptest.NewRecorder()
	s.handleV2DeviceEnroll(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"ip":"172.27.41.117","mac":"02:42:10:20:30:13","mode":"manual_default_gateway"}`)))
	if w.Code != 200 || len(h.syncedDevices) != 1 || h.syncedDevices[0].MAC != mac || h.syncedDevices[0].Alias != "" {
		t.Fatal(w.Body.String(), h.syncedDevices)
	}
	ds, err := s.store.V2Devices()
	if err != nil || len(ds) != 2 || !ds[0].Suspended || ds[0].Alias != prior.Alias {
		t.Fatal(ds, err)
	}
	h.traffic24h.Devices = []V2TrafficSubject{{IP: ip, MAC: old, Download24h: 19}, {IP: ip, MAC: mac}}
	w = httptest.NewRecorder()
	s.handleV2Traffic(w, httptest.NewRequest("GET", "/", nil))
	var snap V2LedgerSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil || len(snap.Devices) != 2 {
		t.Fatal(w.Body.String(), err)
	}
	a, b := snap.Devices[0], snap.Devices[1]
	if a.DisplayName != prior.Alias || a.Download24h != 19 || a.Vendor != "" || b.DisplayName != "Studio" || b.Vendor != "Apple" || b.DeviceType != "computer" || b.NameSource != "mdns" || b.Download24h != 0 {
		t.Fatal(snap.Devices)
	}
	w = httptest.NewRecorder()
	s.handleV2Logs(w, httptest.NewRequest("GET", "/", nil))
	var logs V2LogsPayload
	if err := json.Unmarshal(w.Body.Bytes(), &logs); err != nil || len(logs.Connections) != 1 {
		t.Fatal(w.Body.String(), err)
	}
	c := logs.Connections[0]
	if c.DeviceName != "Studio" || c.Vendor != "Apple" || c.DeviceType != "computer" || c.NameSource != "mdns" || c.DeviceID != ds[1].ID {
		t.Fatal(c)
	}
}

func TestInfrastructureRestartAndReuse(t *testing.T) {
	dir := t.TempDir()
	h := &fakeV2Helper{}
	s := &Server{store: NewStore(dir), v2Helper: h}
	const mesh = "02:42:10:20:30:12"
	const phone = "aa:bb:cc:dd:ee:11"
	const router = "aa:bb:cc:dd:ee:12"
	const ip = "172.27.41.106"
	snapshot := routeradapter.Snapshot{MAC: router, Router: "172.27.41.1"}
	if err := s.store.SaveV2Devices([]V2EnrolledDevice{{MAC: mesh, IP: ip, ProxyEnabled: true}, {MAC: phone, IP: "172.27.41.50", ProxyEnabled: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.syncConfirmedInfrastructure([]routeradapter.ClientEntry{{MAC: mesh, IP: ip, IsMeshNode: true}}, snapshot); err != nil {
		t.Fatal(err)
	}
	if len(h.syncedDevices) != 1 || h.syncedDevices[0].MAC != phone {
		t.Fatal(h.syncedDevices)
	}
	restarted := NewStore(dir)
	ds, err := restarted.V2Devices()
	if err != nil || ds[0].ProxyEnabled || !ds[0].Suspended {
		t.Fatal(ds, err)
	}
	st, err := restarted.V2Settings()
	if err != nil || st.ConfirmedInfrastructure[router] != "main_router" || st.ConfirmedInfrastructureIPs[mesh] != ip {
		t.Fatal(st, err)
	}
	index := func(ns ...macosnetwork.Neighbor) v2IdentityIndex {
		x := indexV2Neighbors(ns, "172.27.41.108", "172.27.41.1")
		x.protect(macosnetwork.HostIdentity{}, st.ConfirmedInfrastructure, st.ConfirmedInfrastructureIPs)
		return x
	}
	if x := index(macosnetwork.Neighbor{IP: ip, MAC: mesh}); x.roles[mesh] != "mesh_node" || !x.protected[mesh] {
		t.Fatal(x)
	}
	if x := index(macosnetwork.Neighbor{IP: ip, MAC: phone}, macosnetwork.Neighbor{IP: "172.27.41.107", MAC: mesh}); x.protected[phone] || x.roles[mesh] != "" || !x.protected[mesh] {
		t.Fatal(x)
	}
}

func TestInfrastructureSaveFailure(t *testing.T) {
	dir := t.TempDir()
	s := &Server{store: NewStore(dir)}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	err := s.syncConfirmedInfrastructure([]routeradapter.ClientEntry{{MAC: "02:42:10:20:30:12", IsMeshNode: true}})
	if err == nil || !strings.Contains(err.Error(), "save v2-settings.json") {
		t.Fatalf("save failure: %v", err)
	}
}

func TestUnifiedPendingReasonsAndIdle(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:15"
	const ip = "172.27.41.106"
	d := V2EnrolledDevice{ID: normalizeV2DeviceID(mac, ip), MAC: mac, IP: ip}
	view := func(ns ...macosnetwork.Neighbor) V2DeviceView {
		x := indexV2Neighbors(ns, "172.27.41.108", "172.27.41.1")
		vs, changed := buildV2DeviceViews([]V2EnrolledDevice{d}, x, mihomo.ConnectionsSnapshot{}, nil, "172.27.41.108", "172.27.41.1", nil, true)
		if changed {
			t.Fatal("read mutated confirmation")
		}
		return vs[0]
	}
	if view().PendingReason != "offline" || view(macosnetwork.Neighbor{IP: ip, MAC: mac}).PendingReason != "awaiting_first_gateway_traffic" {
		t.Fatal("pending reason")
	}
	d.Suspended, d.OfflinePreference = true, true
	if view().PendingReason != "awaiting_dhcp_lease" {
		t.Fatal(view())
	}
	d.Suspended = false
	at := time.Now().Add(-time.Hour)
	d.LastConfirmedAt = &at
	if v := view(); v.EnrollmentState != V2StateEnrolledDirectOnly || v.PendingReason != "" || v.Presence != "offline" {
		t.Fatal(v)
	}
	if v := view(macosnetwork.Neighbor{IP: ip, MAC: "aa:bb:cc:dd:ee:16"}); v.PendingReason != "identity_conflict" {
		t.Fatal(v)
	}
}

type countedLedgerHelper struct {
	fakeV2Helper
	calls atomic.Int32
}

func (h *countedLedgerHelper) V2Traffic(context.Context, string, V2TrafficWindowRequest) (V2LedgerSnapshot, error) {
	h.calls.Add(1)
	return V2LedgerSnapshot{Devices: []V2TrafficSubject{{Name: "original"}}}, nil
}
func TestCoalescedLedgerIsolatesLabels(t *testing.T) {
	s, h := &Server{}, &countedLedgerHelper{}
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			snap, err := s.readLedger(t.Context(), h, "24h")
			if err != nil || snap.Devices[0].Name != "original" {
				t.Error("shared mutable label")
			}
			snap.Devices[0].Name = "alias"
		})
	}
	group.Wait()
	if h.calls.Load() != 1 {
		t.Fatal(h.calls.Load())
	}
}

func TestHeartbeatBatchWindow(t *testing.T) {
	at := time.Now().UTC().Truncate(2 * time.Minute)
	d := V2EnrolledDevice{}
	if !recordV2Observation(&d, at, at) {
		t.Fatal("first confirmation lost")
	}
	next := at.Add(30 * time.Second)
	if recordV2Observation(&d, next, next) || !d.LastConfirmedAt.Equal(at) {
		t.Fatal("wrote heartbeat inside batch")
	}
	next = at.Add(2 * time.Minute)
	if !recordV2Observation(&d, next, next) || recordV2Observation(&d, at, next) {
		t.Fatal("batch did not advance monotonically")
	}
}
