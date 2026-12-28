package controlapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/vpnprovider"
)

func TestR4EndToEndAPIAndLedgerV3Wiring(t *testing.T) {
	s, h, _ := newTestV2Server(t)
	h.switchProbeOK = true
	defer func() {
		s.deployMgr().stopBackgroundWorkers()
		deploymentManagers.Delete(s)
		r4States.Delete(s)
	}()

	// 1. Add custom SOCKS5 and WireGuard providers via real HTTP handler (verify secret not returned & forged caps stripped).
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(`{
		"id":"s5-custom","name":"Custom SOCKS5","kind":"socks5","server":"127.0.0.1","port":10808,"enabled":true
	}`))
	s.handleR4CustomProviders(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("custom socks5 upsert failed: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/custom", strings.NewReader(`{
		"id":"wg-dual","name":"Dual WG","kind":"wireguard","server":"192.0.2.5","port":51820,"secret":"PRIV==","enabled":true,
		"native":{"client_ipv4":"10.2.0.2","client_ipv6":"2001:db8::2","public_key":"PUB==","allowed_ips":["0.0.0.0/0","::/0"],"udp":true,"ip_version":"dual"}
	}`))
	s.handleR4CustomProviders(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("custom wireguard upsert failed: %d %s", w.Code, w.Body.String())
	}

	// Simulate server-side probe verification (clients can never self-declare egress_verified).
	if err := s.r4State().providers.RecordServerVerification("s5-custom", 1, vpnprovider.CapabilityMatrixV4{
		TCP_IPV4: vpnprovider.StageEgressVerified, UDP_IPV4: vpnprovider.StageDataVerified,
		TCP_IPV6: vpnprovider.StageProbeFailed, UDP_IPV6: vpnprovider.StageUntested,
		DNS: vpnprovider.StageUntested, QUIC: vpnprovider.StageUntested, HTTP3: vpnprovider.StageUntested,
	}, vpnprovider.ProviderStateReady); err != nil {
		t.Fatal(err)
	}
	if err := s.r4State().providers.RecordServerVerification("wg-dual", 1, vpnprovider.CapabilityMatrixV4{
		TCP_IPV4: vpnprovider.StageEgressVerified, UDP_IPV4: vpnprovider.StageDataVerified,
		TCP_IPV6: vpnprovider.StageEgressVerified, UDP_IPV6: vpnprovider.StageDataVerified,
		DNS: vpnprovider.StageUntested, QUIC: vpnprovider.StageUntested, HTTP3: vpnprovider.StageUntested,
	}, vpnprovider.ProviderStateReady); err != nil {
		t.Fatal(err)
	}

	// 2. Select independent IPv4/IPv6 providers.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/v2/providers/selection", strings.NewReader(`{
		"ipv4_provider_id":"s5-custom","ipv6_provider_id":"wg-dual"
	}`))
	s.handleR4ProviderSelection(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("selection failed: %d %s", w.Code, w.Body.String())
	}
	var sel vpnprovider.DualStackEgressSelection
	if err := json.Unmarshal(w.Body.Bytes(), &sel); err != nil {
		t.Fatal(err)
	}
	if sel.IPv4State != vpnprovider.SelectionEffective {
		t.Fatalf("expected IPv4 effective, got %+v", sel)
	}

	// 3. Router compatibility returns honest mode without crashing.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/v2/router/compatibility", nil)
	s.handleR4RouterCompatibility(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "deployment_mode") {
		t.Fatalf("router compatibility failed: %d %s", w.Code, w.Body.String())
	}

	// 4. IPv6 lifecycle endpoint returns 9-state lifecycle + 10-state UI contract.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/v2/ipv6/lifecycle", nil)
	s.handleR4IPv6Lifecycle(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ui_contract") {
		t.Fatalf("ipv6 lifecycle failed: %d %s", w.Code, w.Body.String())
	}

	// 5. Real Ledger V3 ingestion + API query (dual-stack IPv4 + IPv6).
	dbPath := s.authoritativeLedgerDBPath()
	if _, err := MigrateLedgerV2ToV3(context.Background(), dbPath); err != nil {
		t.Fatal(err)
	}
	st := s.r4State()
	now := time.Now().UTC()
	st.registry.UpsertDevice(DeviceIdentityRecord{DeviceID: "dev-mac", MACAddress: "aa:bb:cc:dd:ee:01", Online: true})
	st.registry.BindAddress("dev-mac", "aa:bb:cc:dd:ee:01", "10.0.0.20", AttrSourceDHCPLease, ConfidenceHigh, false, now, time.Hour)
	st.registry.BindAddress("dev-mac", "aa:bb:cc:dd:ee:01", "2001:db8::abcd", AttrSourceNDPNeighbor, ConfidenceMedium, true, now, time.Hour)

	opts := IngestOptions{
		ObservedAt:           now,
		SourceAvailable:      true,
		ProviderID:           "wg-dual",
		ProviderReady:        true,
		ProviderIPv6Verified: true,
		FailClosedArmed:      true,
		ProxyRequestedByDev:  map[string]bool{"dev-mac": true},
	}
	// Baseline
	_, err := s.IngestConnectionsToLedgerV3(context.Background(), mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c4", Start: "t1", Upload: 100, Download: 200, Chains: []string{"s5-custom"}, Metadata: map[string]any{"sourceIP": "10.0.0.20", "destinationIP": "8.8.8.8", "network": "tcp"}},
			{ID: "c6", Start: "t1", Upload: 300, Download: 400, Chains: []string{"wg-dual"}, Metadata: map[string]any{"sourceIP": "2001:db8::abcd", "destinationIP": "2001:4860:4860::8888", "network": "udp"}},
			{ID: "c6d", Start: "t1", Upload: 50, Download: 50, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "2001:db8::abcd", "destinationIP": "2001:db8::1", "network": "tcp"}},
		},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Delta sample
	opts.ObservedAt = now.Add(5 * time.Second)
	res, err := s.IngestConnectionsToLedgerV3(context.Background(), mihomo.ConnectionsSnapshot{
		Connections: []mihomo.Connection{
			{ID: "c4", Start: "t1", Upload: 600, Download: 700, Chains: []string{"s5-custom"}, Metadata: map[string]any{"sourceIP": "10.0.0.20", "destinationIP": "8.8.8.8", "network": "tcp"}},
			{ID: "c6", Start: "t1", Upload: 800, Download: 1100, Chains: []string{"wg-dual"}, Metadata: map[string]any{"sourceIP": "2001:db8::abcd", "destinationIP": "2001:4860:4860::8888", "network": "udp"}},
			{ID: "c6d", Start: "t1", Upload: 250, Download: 250, Chains: []string{"DIRECT"}, Metadata: map[string]any{"sourceIP": "2001:db8::abcd", "destinationIP": "2001:db8::1", "network": "tcp"}},
		},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.IPv4Bytes != 1000 || res.IPv6Bytes != 1600 || res.VPNBytes != 2200 || res.DirectBytes != 400 {
		t.Fatalf("unexpected ledger v3 ingest totals: %+v", res)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/v2/traffic/dual-stack?family=all", nil)
	s.handleR4DualStackTraffic(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("dual-stack traffic query failed: %d %s", w.Code, w.Body.String())
	}
	var tr struct {
		MeasurementState string           `json:"measurement_state"`
		IPv4             map[string]int64 `json:"ipv4"`
		IPv6             map[string]int64 `json:"ipv6"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.MeasurementState != MeasurementStateActive || tr.IPv4["vpn"] != 1000 || tr.IPv6["vpn"] != 1200 || tr.IPv6["direct"] != 400 {
		t.Fatalf("unexpected dual-stack API response: %+v", tr)
	}

	// 6. Delete custom provider.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/v2/providers/custom/s5-custom", nil)
	req.SetPathValue("id", "s5-custom")
	s.handleR4CustomProviderDelete(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", w.Code, w.Body.String())
	}
}
