package controlapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"open-mihomo-gateway/internal/routeradapter"
)

func TestEnableAllHookWired(t *testing.T) {
	if enableAllHook == nil {
		t.Fatal("expected enableAllHook to be wired during package init")
	}
}

func TestDeviceIPv6Status(t *testing.T) {
	yes, no := true, false
	views := []V2DeviceView{
		{ID: "host_gateway", Role: "gateway_host", IP: "172.27.41.254", IPv6: []string{"fd00::1"}, Protected: true},
		{ID: "dev_a", IP: "172.27.41.10", MAC: "aa:bb:cc:dd:ee:01", IPv6: []string{"2001:db8:21::10"}, ProxyEnabled: &yes, EnrollmentState: V2StateEnrolledSmartSplit},
		{ID: "dev_b", IP: "172.27.41.11", MAC: "aa:bb:cc:dd:ee:02", IPv6: []string{"2001:db8:21::11"}, ProxyEnabled: &no, EnrollmentState: V2StateEnrolledDirectOnly},
		{ID: "dev_c", IP: "172.27.41.12", MAC: "aa:bb:cc:dd:ee:03", IPv6: []string{"fe80::12"}, ProxyEnabled: &yes},
		{ID: "dev_d", IP: "172.27.41.13", MAC: "aa:bb:cc:dd:ee:04", ProxyEnabled: &no},
	}
	applySelectors(views, V2RuntimeStatus{
		GatewayState: "running",
		LANIP:        "172.27.41.254",
		RouterIP:     "172.27.41.1",
		IPv6Mode:     "full_proxy",
		Selectors: map[string]string{
			"device/dev_a/foreign": "open-surge-egress",
			"device/dev_b/foreign": "DIRECT",
			"device/dev_c/foreign": "open-surge-egress",
			"device/dev_d/foreign": "DIRECT",
		},
	})
	want := []string{"双栈接入", "规则就绪（受限于路由器 RA）", "正常直连", "仅链路本地", "未观测到地址"}
	for i, w := range want {
		if views[i].IPv6Status != w {
			t.Fatalf("views[%d].IPv6Status = %q, want %q", i, views[i].IPv6Status, w)
		}
	}
}

func TestQualityHTTPParsesIPv4AndIPv6(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			_, _ = w.Write([]byte("1.2.3.4\n"))
		case "/v6":
			_, _ = w.Write([]byte("2606:4700:4700::1111\n"))
		}
	}))
	defer srv.Close()

	if ms, ip := qualityHTTP(context.Background(), srv.URL+"/v4", nil, true, false); ms == nil || ip != "1.2.3.4" {
		t.Fatalf("v4 parse got (%v, %q), want non-nil ms and 1.2.3.4", ms, ip)
	}
	if _, ip := qualityHTTP(context.Background(), srv.URL+"/v4", nil, true, true); ip != "" {
		t.Fatalf("wantV6 should reject v4 address, got %q", ip)
	}
	if ms, ip := qualityHTTP(context.Background(), srv.URL+"/v6", nil, true, true); ms == nil || ip != "2606:4700:4700::1111" {
		t.Fatalf("v6 parse got (%v, %q), want non-nil ms and 2606:4700:4700::1111", ms, ip)
	}
	if _, ip := qualityHTTP(context.Background(), srv.URL+"/v6", nil, true, false); ip != "" {
		t.Fatalf("wantV4 should reject v6 address, got %q", ip)
	}
}

func TestSyncConfirmedInfrastructurePersistsMeshNodes(t *testing.T) {
	store := NewStore(t.TempDir())
	s := &Server{store: store}
	s.syncConfirmedInfrastructure([]routeradapter.ClientEntry{
		{MAC: "02:42:10:20:30:12", IsMeshNode: true, Hostname: "TL-WDR5620"},
		{MAC: "AA:BB:CC:DD:EE:11", IsMeshNode: false, Hostname: "Phone"},
	})
	settings, err := store.V2Settings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.ConfirmedInfrastructure["02:42:10:20:30:12"] != "mesh_node" {
		t.Fatalf("expected mesh_node persisted, got %#v", settings.ConfirmedInfrastructure)
	}
	if _, ok := settings.ConfirmedInfrastructure["aa:bb:cc:dd:ee:11"]; ok {
		t.Fatalf("did not expect ordinary client persisted as infrastructure")
	}
}
