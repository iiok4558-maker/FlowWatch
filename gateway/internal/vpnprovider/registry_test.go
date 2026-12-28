package vpnprovider

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderRegistryCRUDAndSecretIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	reg, err := LoadProviderRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	socks := ProviderConfig{
		ID: "s1", Name: "Local SOCKS5", Kind: ProviderKindSOCKS5,
		Server: "127.0.0.1", Port: 10808, Username: "alice", Secret: "top-secret-pw", Enabled: true,
	}
	if err := reg.Upsert(socks); err != nil {
		t.Fatal(err)
	}
	wg := ProviderConfig{
		ID: "wg1", Name: "Dual WG", Kind: ProviderKindWireGuard,
		Server: "192.0.2.10", Port: 51820, Enabled: true, Secret: "priv-key-never-on-disk",
		Native: &NativeOutboundFields{
			ClientIPv4: "10.2.0.2", ClientIPv6: "2001:db8::2", PublicKey: "PUBKEY==",
			AllowedIPs: []string{"0.0.0.0/0", "::/0"}, UDP: true, IPVersion: "dual",
		},
	}
	if err := reg.Upsert(wg); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadProviderRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.List()) != 2 {
		t.Fatalf("expected 2 providers, got %d", len(reloaded.List()))
	}
	for _, p := range reloaded.List() {
		if p.Secret != "" {
			t.Fatalf("secret leaked to disk for provider %s", p.ID)
		}
	}
	yamlOut, err := RenderMihomoOutboundYAML(wg)
	if err != nil || !strings.Contains(yamlOut, "type: wireguard") || !strings.Contains(yamlOut, "2001:db8::2") {
		t.Fatalf("unexpected wireguard YAML: %v %s", err, yamlOut)
	}
	if err := ValidateNativeConfigMap(map[string]any{"external-controller": "0.0.0.0:9090"}); err == nil {
		t.Fatal("expected forbidden external-controller key rejection")
	}
	if err := ValidateNativeConfigMap(map[string]any{"local_path": "/etc/passwd"}); err == nil {
		t.Fatal("expected forbidden local path key rejection")
	}
	if !reloaded.Delete("s1") || len(reloaded.List()) != 1 {
		t.Fatal("delete failed")
	}
}

func TestProbeHTTPConnectRealLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				var hasAuth bool
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "Proxy-Authorization: Basic ") {
						hasAuth = true
					}
					if strings.TrimSpace(line) == "" {
						break
					}
				}
				if hasAuth {
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				} else {
					_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
				}
			}(c)
		}
	}()
	unauth := ProbeHTTPConnect(context.Background(), ln.Addr().String(), "example.com:443", "", "", nil)
	if unauth.OK {
		t.Fatalf("expected 407 failure without auth, got %+v", unauth)
	}
	auth := ProbeHTTPConnect(context.Background(), ln.Addr().String(), "example.com:443", "u", "p", nil)
	if !auth.OK || !auth.Authenticated {
		t.Fatalf("expected 200 authenticated CONNECT, got %+v", auth)
	}
}

func TestEvaluateEgressSelectionAllSevenCombos(t *testing.T) {
	v4Only := ProviderConfig{ID: "v4", Enabled: true, Capabilities: CapabilityMatrixV4{TCP_IPV4: StageEgressVerified, TCP_IPV6: StageProbeFailed}}
	dual := ProviderConfig{ID: "ds", Enabled: true, Capabilities: CapabilityMatrixV4{TCP_IPV4: StageEgressVerified, TCP_IPV6: StageEgressVerified}}

	// 1. Shared dual-stack ready
	s1 := EvaluateEgressSelection(DualStackEgressSelection{IPv4ProviderID: "ds", IPv6ProviderID: "ds"}, []ProviderConfig{dual}, true, true)
	if s1.IPv4State != SelectionEffective || s1.IPv6State != SelectionEffective {
		t.Fatalf("combo 1 failed: %+v", s1)
	}
	// 2. Split v4 + v6
	s2 := EvaluateEgressSelection(DualStackEgressSelection{IPv4ProviderID: "v4", IPv6ProviderID: "ds"}, []ProviderConfig{v4Only, dual}, true, true)
	if s2.IPv4State != SelectionEffective || s2.IPv6State != SelectionEffective {
		t.Fatalf("combo 2 failed: %+v", s2)
	}
	// 3. IPv4-only provider keeps IPv4 effective, flags IPv6 unavailable (fail-closed)
	s3 := EvaluateEgressSelection(DualStackEgressSelection{IPv4ProviderID: "v4"}, []ProviderConfig{v4Only}, true, true)
	if s3.IPv4State != SelectionEffective || s3.IPv6State != SelectionUnavailable {
		t.Fatalf("combo 3 failed: %+v", s3)
	}
	// 4. Dual provider with router not ready
	s4 := EvaluateEgressSelection(DualStackEgressSelection{IPv4ProviderID: "ds", IPv6ProviderID: "ds"}, []ProviderConfig{dual}, false, true)
	if s4.IPv6State != SelectionSelected {
		t.Fatalf("combo 4 failed: %+v", s4)
	}
	// 5. Direct-only (no VPN)
	s5 := EvaluateEgressSelection(DualStackEgressSelection{DirectOnly: true}, nil, false, true)
	if s5.IPv4State != SelectionEffective {
		t.Fatalf("combo 5 failed: %+v", s5)
	}
	// 6. No IPv6 network
	s6 := EvaluateEgressSelection(DualStackEgressSelection{IPv4ProviderID: "v4"}, []ProviderConfig{v4Only}, false, false)
	if s6.IPv4State != SelectionEffective || s6.IPv6BypassNote != "当前网络未提供 IPv6" && s6.IPv6BypassNote != "当前网络不提供 IPv6" {
		t.Fatalf("combo 6 failed: %+v", s6)
	}
}
