package controlapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"open-mihomo-gateway/internal/config"
	"open-mihomo-gateway/internal/macosnetwork"
	"open-mihomo-gateway/internal/mihomo"
	"open-mihomo-gateway/internal/runtime"
	"open-mihomo-gateway/internal/vpnprovider"
)

func TestV3_3_IPv6ModeEndToEndHelperWiringAndRollback(t *testing.T) {
	tmp := t.TempDir()
	mihomoYAML := filepath.Join(tmp, "mihomo.yaml")
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfgText := fmt.Sprintf(`gateway:
  mode: same_lan_selective_l2
  interface: en0
  upstream_interface: en0
  lan_ip: 192.168.50.254
dhcp:
  enabled: false
transparent:
  mode: tun
mihomo:
  binary: /usr/bin/true
  config: %s
  profile_mode: managed
  mixed_port: 17890
  api_addr: PLACEHOLDER
runtime:
  dir: %s
`, mihomoYAML, tmp)

	var (
		mu          sync.Mutex
		reloads     int
		forceBadV6  bool
		lastDNSIPv6 = true // Simulate pre-V3.3.0 legacy dns.ipv6: true
		lastWritten string
		failReload  bool
	)
	fakeMihomo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/configs"):
			if failReload {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"forced reload error"}`))
				return
			}
			raw, _ := os.ReadFile(mihomoYAML)
			lastWritten = string(raw)
			if !forceBadV6 {
				if strings.Contains(lastWritten, "dns:\n  enable: true\n  listen: 127.0.0.1:1053\n  ipv6: false") || strings.Contains(lastWritten, "ipv6: false") {
					lastDNSIPv6 = false
				} else {
					lastDNSIPv6 = true
				}
			}
			reloads++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ipv6": true,
				"mode": "rule",
				"tun":  map[string]any{"enable": true, "device": "utun9"},
				"dns":  map[string]any{"enable": true, "ipv6": lastDNSIPv6, "enhanced-mode": "fake-ip"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeMihomo.Close()

	apiAddr := strings.TrimPrefix(fakeMihomo.URL, "http://")
	cfgText = strings.Replace(cfgText, "PLACEHOLDER", apiAddr, 1)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mihomoYAML, []byte("dns:\n  enable: true\n  ipv6: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := &V2HelperRuntime{
		configPath:     cfgPath,
		testDisableTUN: true,
		state: V2RuntimeState{
			Running:      true,
			MihomoPID:    os.Getpid(),
			LANInterface: "en0",
			LANIP:        "192.168.50.254",
			LANMask:      "255.255.252.0", // non-/24 subnet!
			LanCIDR:      "192.168.48.0/22",
			RouterIP:     "192.168.48.1",
			ProviderHost: "127.0.0.1",
			ProviderPort: 15235,
			ProviderIPv6: false,
			PolicyMode:   config.UpstreamProxyModeCNSplit,
		},
	}

	// 1) Readback detects legacy mismatch (desired auto -> ipv4_compat wants dns.ipv6=false, actual=true).
	cfg, _, err := rt.loadEffectiveConfig()
	if err != nil {
		t.Fatal(err)
	}
	paths := runtime.NewPaths(cfg)
	initial := rt.readIPv6ModeStatusLocked(context.Background(), cfg, paths, true)
	if initial.RuntimeVerified {
		t.Fatalf("expected RuntimeVerified=false when live dns.ipv6=true in auto/ipv4_compat mode: %+v", initial)
	}

	// 2) Apply auto (no native IPv6 VPN) -> ipv4_compat, dns.ipv6=false, non-/24 CIDR preserved!
	st, err := rt.SetIPv6Mode(context.Background(), V2SetIPv6ModeRequest{Mode: config.IPv6ModeAuto})
	if err != nil {
		t.Fatalf("SetIPv6Mode(auto) failed: %v", err)
	}
	if !st.RuntimeVerified || st.EffectiveMode != config.IPv6ModeIPv4Compat || st.VerifiedMode != config.IPv6ModeIPv4Compat {
		t.Fatalf("unexpected verified status: %+v", st)
	}
	if st.DNSIPv6Enabled == nil || *st.DNSIPv6Enabled {
		t.Fatalf("expected readback dns.ipv6=false, got %v", st.DNSIPv6Enabled)
	}
	mu.Lock()
	if reloads == 0 || !strings.Contains(lastWritten, "ipv6: false") {
		t.Fatalf("expected hot-reload with dns.ipv6: false in mihomo.yaml; reloads=%d yaml=%s", reloads, lastWritten)
	}
	mu.Unlock()

	// 3) Requesting dual_stack without native IPv6 VPN persists desired=dual_stack, keeps effective=ipv4_compat & dns.ipv6=false.
	st2, err := rt.SetIPv6Mode(context.Background(), V2SetIPv6ModeRequest{Mode: config.IPv6ModeDualStack})
	if err != nil {
		t.Fatalf("SetIPv6Mode(dual_stack) failed: %v", err)
	}
	if st2.DesiredMode != config.IPv6ModeDualStack || st2.EffectiveMode != config.IPv6ModeIPv4Compat || st2.VerifiedMode != config.IPv6ModeIPv4Compat {
		t.Fatalf("dual_stack without native IPv6 must stay ipv4_compat: %+v", st2)
	}
	if loadPersistedIPv6Mode(tmp) != config.IPv6ModeDualStack {
		t.Fatalf("expected persisted ipv6-mode.json to store dual_stack, got %q", loadPersistedIPv6Mode(tmp))
	}

	// 4) Reload failure rolls back cleanly and keeps previous verified state.
	mu.Lock()
	failReload = true
	mu.Unlock()
	prevSt, rErr := rt.SetIPv6Mode(context.Background(), V2SetIPv6ModeRequest{Mode: config.IPv6ModeIPv4Compat})
	if rErr == nil {
		t.Fatal("expected error when Mihomo hot-reload fails")
	}
	if prevSt.FailureReason == "" || prevSt.DesiredMode != config.IPv6ModeDualStack {
		t.Fatalf("expected rollback to preserve dual_stack and expose failure_reason: %+v", prevSt)
	}

	// 5) Readback mismatch (Mihomo reports dns.ipv6=true unexpectedly) fails & rolls back.
	mu.Lock()
	failReload = false
	forceBadV6 = true
	lastDNSIPv6 = true
	mu.Unlock()
	_, mErr := rt.SetIPv6Mode(context.Background(), V2SetIPv6ModeRequest{Mode: config.IPv6ModeIPv4Compat})
	if mErr == nil || !strings.Contains(mErr.Error(), "dns.ipv6") {
		t.Fatalf("expected dns.ipv6 readback mismatch error, got %v", mErr)
	}
}

func TestV3_3_Non24LANPrefixInMihomoConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.LANIP = "10.20.30.254"
	cfg.Gateway.LANSubnetMask = "255.255.252.0"
	cfg.Transparent.Mode = config.TransparentModeTUN
	cfg.IPv6.Mode = config.IPv6ModeIPv4Compat
	rendered, err := mihomo.RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered, "- 10.20.28.0/22") {
		t.Fatalf("expected real /22 CIDR in route-exclude-address:\n%s", rendered)
	}
	if !strings.Contains(rendered, "ipv6: false") {
		t.Fatalf("expected dns.ipv6: false in ipv4_compat:\n%s", rendered)
	}
}

func TestV3_3_OfflineVsPendingDHCPClassification(t *testing.T) {
	now := time.Now().UTC()
	staleAt := now.Add(-48 * time.Hour)
	recentAt := now.Add(-30 * time.Minute)
	enrolled := []V2EnrolledDevice{
		{
			ID:                "dev_021122334455",
			MAC:               "02:11:22:33:44:55",
			IP:                "172.27.41.50",
			Name:              "OldOfflineDevice",
			ProxyEnabled:      true,
			Suspended:         true,
			OfflinePreference: true,
			LastConfirmedAt:   &staleAt,
			EnrolledAt:        staleAt,
		},
		{
			ID:                "dev_021122334466",
			MAC:               "02:11:22:33:44:66",
			IP:                "172.27.41.51",
			Name:              "RecentAwaitingDHCP",
			ProxyEnabled:      true,
			Suspended:         true,
			OfflinePreference: true,
			LastConfirmedAt:   &recentAt,
			EnrolledAt:        recentAt,
		},
	}
	x := indexV2Neighbors([]macosnetwork.Neighbor{
		{IP: "172.27.41.1", MAC: "02:42:10:20:30:01"},
	}, "172.27.41.254", "172.27.41.1")
	views, _ := buildV2DeviceViews(enrolled, x, mihomo.ConnectionsSnapshot{}, nil, "172.27.41.254", "172.27.41.1", nil, true)
	byID := map[string]V2DeviceView{}
	for _, v := range views {
		byID[v.ID] = v
	}
	if got := byID["dev_021122334455"]; got.PendingReason != "offline" || got.EffectiveState != "offline" {
		t.Fatalf("stale offline device should be offline/offline, got reason=%q eff=%q", got.PendingReason, got.EffectiveState)
	}
	if got := byID["dev_021122334466"]; got.PendingReason != "awaiting_dhcp_lease" || got.EffectiveState != "pending_dhcp" {
		t.Fatalf("recently active suspended device should be awaiting_dhcp_lease/pending_dhcp, got reason=%q eff=%q", got.PendingReason, got.EffectiveState)
	}
}

func TestV3_3_CustomProviderStatusSurfaced(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 172.27.41.254\ndhcp:\n  enabled: false\nruntime:\n  dir: "+tmp+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeMihomo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v1.19.27", "meta": true})
		case "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ipv6": true,
				"tun":  map[string]any{"enable": true, "device": "utun5"},
				"dns":  map[string]any{"enable": true, "ipv6": false},
			})
		case "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeMihomo.Close()
	apiAddr := strings.TrimPrefix(fakeMihomo.URL, "http://")
	if err := os.WriteFile(cfgPath, []byte("gateway:\n  mode: same_lan_selective_l2\n  interface: en0\n  lan_ip: 172.27.41.254\ndhcp:\n  enabled: false\ntransparent:\n  mode: tun\nmihomo:\n  api_addr: "+apiAddr+"\n  config: "+filepath.Join(tmp, "mihomo.yaml")+"\nruntime:\n  dir: "+tmp+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := &V2HelperRuntime{
		configPath:     cfgPath,
		testDisableTUN: false,
		state: V2RuntimeState{
			Running:            true,
			MihomoPID:          os.Getpid(),
			TUNDevice:          "utun5",
			LANInterface:       "en0",
			LANIP:              "172.27.41.254",
			RouterIP:           "172.27.41.1",
			ActiveProviderID:   "custom-wg-1",
			ActiveProviderName: "My WireGuard",
			ActiveProviderKind: string(vpnprovider.ProviderKindWireGuard),
			ProviderSource:     "custom",
			ProviderHost:       "203.0.113.10",
			ProviderPort:       51820,
			ProviderUDP:        true,
		},
		providerRuntimeStatus: ProviderRuntimeStatus{
			ActiveProviderID: "custom-wg-1",
			EffectiveState:   vpnprovider.SelectionEffective,
			LastSwitchedAt:   time.Now().UTC(),
		},
	}
	st := rt.statusLocked(context.Background(), true)
	if st.ActiveProvider == nil || st.ActiveProvider.ID != "custom-wg-1" || !st.ActiveProvider.Available {
		t.Fatalf("expected active custom provider custom-wg-1 to be surfaced, got %+v", st.ActiveProvider)
	}
	if st.IPv6ModeStatus == nil || st.IPv6ModeStatus.EffectiveMode != config.IPv6ModeIPv4Compat {
		t.Fatalf("expected IPv6ModeStatus to be populated with ipv4_compat, got %+v", st.IPv6ModeStatus)
	}
	// Verify readIPv6ModeStatusLocked directly against live fake /configs endpoint.
	cfg, _, cErr := rt.runtimeMihomoConfigLocked()
	if cErr != nil {
		t.Fatal(cErr)
	}
	verifiedStatus := rt.readIPv6ModeStatusLocked(context.Background(), cfg, runtime.NewPaths(cfg), true)
	if !verifiedStatus.RuntimeVerified || verifiedStatus.DNSIPv6Enabled == nil || *verifiedStatus.DNSIPv6Enabled {
		t.Fatalf("expected readIPv6ModeStatusLocked to verify dns.ipv6=false against live /configs, got %+v", verifiedStatus)
	}
}
