package controlapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/vpnprovider"
)

func TestR4_1_ProviderTrustSecretsAndNativeValidation(t *testing.T) {
	s, _, _ := newTestV2Server(t)
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()

	// Forged client capabilities MUST be rejected (strict DTO disallows unknown fields).
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(`{
		"id":"forged-s5","name":"Forged SOCKS5","kind":"socks5","server":"127.0.0.1","port":10808,"secret":"my-secret-pw","enabled":true,
		"capabilities":{"tcp_ipv4":"egress_verified","tcp_ipv6":"egress_verified"}
	}`))
	s.handleR4CustomProviders(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting forged capabilities, got %d %s", w.Code, w.Body.String())
	}

	// Clean create with write-only secret succeeds, never echoes secret, and stays untested.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(`{
		"id":"forged-s5","name":"Clean SOCKS5","kind":"socks5","server":"127.0.0.1","port":10808,"secret":"my-secret-pw","enabled":true
	}`))
	s.handleR4CustomProviders(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("socks5 create failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "my-secret-pw") {
		t.Fatalf("plaintext secret leaked in API response: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "egress_verified") {
		t.Fatalf("unverified provider must not contain egress_verified: %s", w.Body.String())
	}

	// Native WireGuard without credential MUST be rejected.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(`{
		"id":"wg-nocred","name":"WG NoCred","kind":"wireguard","server":"192.0.2.9","port":51820,"enabled":true,
		"native":{"public_key":"PUB==","client_ipv4":"10.2.0.2","udp":true}
	}`))
	s.handleR4CustomProviders(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing WG private key, got %d %s", w.Code, w.Body.String())
	}

	// Native WireGuard, VLESS, and Hysteria2 WITH credentials succeed and stage YAML.
	for _, body := range []string{
		`{"id":"wg-ok","name":"WG OK","kind":"wireguard","server":"192.0.2.9","port":51820,"secret":"PRIV==","enabled":true,"native":{"public_key":"PUB==","client_ipv4":"10.2.0.2","client_ipv6":"2001:db8::2","allowed_ips":["0.0.0.0/0","::/0"],"udp":true,"ip_version":"dual"}}`,
		`{"id":"vl-ok","name":"VLESS OK","kind":"vless","server":"192.0.2.10","port":443,"secret":"00000000-0000-4000-8000-000000000001","enabled":true,"native":{"sni":"example.com","flow":"xtls-rprx-vision","packet_encoding":"xudp","tls":true,"udp":true,"ip_version":"dual"}}`,
		`{"id":"hy-ok","name":"HY2 OK","kind":"hysteria2","server":"192.0.2.11","port":443,"secret":"hy2-pass","obfs_password":"hy2-obfs-pass","enabled":true,"native":{"sni":"example.com","obfs":"salamander","udp":true,"ip_version":"dual"}}`,
	} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(body))
		s.handleR4CustomProviders(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"outbound_staged":true`) {
			t.Fatalf("native create/stage failed: %d %s", w.Code, w.Body.String())
		}
	}

	// Verify selection honors stale TTL and does NOT claim effective without server verification.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/selection", strings.NewReader(`{"ipv4_provider_id":"forged-s5","ipv6_provider_id":"wg-ok"}`))
	s.handleR4ProviderSelection(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("selection failed: %d %s", w.Code, w.Body.String())
	}
	var sel vpnprovider.DualStackEgressSelection
	if err := json.Unmarshal(w.Body.Bytes(), &sel); err != nil {
		t.Fatal(err)
	}
	if sel.IPv4State == vpnprovider.SelectionEffective || sel.IPv6State == vpnprovider.SelectionEffective {
		t.Fatalf("unverified providers MUST NOT report effective: %+v", sel)
	}

	// Stale ConfigRevision verification MUST be rejected.
	st := s.r4State()
	if err := st.providers.RecordServerVerification("forged-s5", 999, vpnprovider.DefaultCapabilityMatrix(), vpnprovider.ProviderStateReady); err == nil {
		t.Fatal("expected stale revision rejection")
	}

	// Corrupted registry file MUST return error instead of silently creating empty registry.
	corruptPath := filepath.Join(t.TempDir(), "providers.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vpnprovider.LoadProviderRegistry(corruptPath); err == nil {
		t.Fatal("expected error loading corrupted provider registry")
	}
}

func TestR4_1_Non24SubnetsAndExactBroadcast(t *testing.T) {
	cases := []struct {
		name, ip, gw, mask string
		want               bool
	}{
		{"slash16 cross third octet", "10.0.55.20", "10.0.0.1", "255.255.0.0", true},
		{"slash16 dot0 host valid", "10.0.1.0", "10.0.0.1", "255.255.0.0", true},
		{"slash16 dot255 host valid", "10.0.1.255", "10.0.0.1", "255.255.0.0", true},
		{"slash16 exact bcast rejected", "10.0.255.255", "10.0.0.1", "255.255.0.0", false},
		{"slash22 inside", "10.20.3.200", "10.20.0.1", "255.255.252.0", true},
		{"slash22 outside", "10.20.4.10", "10.20.0.1", "255.255.252.0", false},
		{"slash23 inside", "172.16.9.50", "172.16.8.1", "255.255.254.0", true},
		{"slash23 outside", "172.16.10.50", "172.16.8.1", "255.255.254.0", false},
		{"slash24 inside", "192.168.1.44", "192.168.1.254", "255.255.255.0", true},
		{"slash25 inside upper half", "192.168.1.200", "192.168.1.129", "255.255.255.128", true},
		{"slash25 reject lower half", "192.168.1.50", "192.168.1.129", "255.255.255.128", false},
		{"slash25 reject exact bcast", "192.168.1.255", "192.168.1.129", "255.255.255.128", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameLANSourceIPv4WithMask(tc.ip, tc.gw, tc.mask); got != tc.want {
				t.Fatalf("sameLANSourceIPv4WithMask(%s,%s,%s) = %v, want %v", tc.ip, tc.gw, tc.mask, got, tc.want)
			}
		})
	}
}

func TestR4_1_BackgroundLedgerV3AndFamilyFilter(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "device-traffic.sqlite")
	if _, err := MigrateLedgerV2ToV3(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	rt := &V2HelperRuntime{
		ledger:    &DeviceTrafficLedger{dbPath: dbPath},
		ipv6ByMAC: map[string][]string{"aa:bb:cc:00:00:01": {"2001:db8::cafe"}},
		devices:   []V2EnrolledDevice{{ID: "dev-1", IP: "10.0.1.5", MAC: "aa:bb:cc:00:00:01", ProxyEnabled: true}},
		state:     V2RuntimeState{ActiveProviderID: "wg-ok", ProviderIPv6: true, IPv6Prefix: "2001:db8::/64"},
	}
	cfg := config.Default()
	// Explicitly verify IPv6 & legacy IPv6.AccountingEnabled are OFF while
	// independent TrafficAccounting defaults to enabled.
	cfg.IPv6.Enabled = false
	cfg.IPv6.AccountingEnabled = false
	if !cfg.TrafficAccounting.IsEnabled() {
		t.Fatal("TrafficAccounting must default to enabled independently of IPv6")
	}
	now := time.Now().UTC()
	// Baseline + delta via real background helper collector method!
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c4", Start: "t1", Upload: 10, Download: 20, Chains: []string{"wg-ok"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "8.8.8.8", "network": "tcp"}},
			{ID: "c6", Start: "t1", Upload: 30, Download: 40, Chains: []string{"wg-ok"}, Metadata: map[string]any{"sourceIP": "2001:db8::cafe", "destinationIP": "2001:4860::1", "network": "udp"}},
		},
	}, true, now)
	rt.recordLedgerV3SampleLocked(ctx, cfg, mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c4", Start: "t1", Upload: 110, Download: 220, Chains: []string{"wg-ok"}, Metadata: map[string]any{"sourceIP": "10.0.1.5", "destinationIP": "8.8.8.8", "network": "tcp"}},
			{ID: "c6", Start: "t1", Upload: 330, Download: 540, Chains: []string{"wg-ok"}, Metadata: map[string]any{"sourceIP": "2001:db8::cafe", "destinationIP": "2001:4860::1", "network": "udp"}},
		},
	}, true, now.Add(2*time.Second))

	rowsV4, err := queryLedgerV3Filtered(ctx, dbPath, "ipv4", now.Add(-time.Hour))
	if err != nil || len(rowsV4) != 1 || rowsV4[0].UploadBytes+rowsV4[0].DownloadBytes != 300 {
		t.Fatalf("unexpected ipv4 filter rows: %+v err=%v", rowsV4, err)
	}
	rowsV6, err := queryLedgerV3Filtered(ctx, dbPath, "ipv6", now.Add(-time.Hour))
	if err != nil || len(rowsV6) != 1 || rowsV6[0].UploadBytes+rowsV6[0].DownloadBytes != 800 {
		t.Fatalf("unexpected ipv6 filter rows: %+v err=%v", rowsV6, err)
	}
}

func TestR4_1_IPv6LifecycleGETIsReadOnlyAndDeploymentStateHonest(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()

	// Pre-seed ACTIVE state and confirm 3 consecutive GETs NEVER mutate it.
	st := s.r4State()
	st.ipv6Life.mu.Lock()
	st.ipv6Life.snapshot.State = IPv6StateActive
	st.ipv6Life.mu.Unlock()

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		s.handleR4IPv6Lifecycle(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/ipv6/lifecycle", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET lifecycle failed: %d", w.Code)
		}
		if st.ipv6Life.Snapshot().State != IPv6StateActive {
			t.Fatalf("GET mutated IPv6 lifecycle state to %s", st.ipv6Life.Snapshot().State)
		}
	}

	// Gateway running with NO router verification MUST NOT claim already_configured.
	h.status.GatewayState = "running"
	h.status.RouterIP = "10.0.0.1"
	h.status.LANIP = "10.0.0.250"
	w := httptest.NewRecorder()
	s.handleR4RouterCompatibility(w, httptest.NewRequest(http.MethodGet, "/api/v1/v2/router/compatibility", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("router compat failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"deployment_mode":"already_configured"`) {
		t.Fatalf("running gateway without verified router DHCP must NOT claim already_configured: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"verification_state":"service_running_router_unverified"`) {
		t.Fatalf("expected service_running_router_unverified, got: %s", w.Body.String())
	}
}
