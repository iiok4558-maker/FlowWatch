package vpnprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func localProxy(t *testing.T, reply []byte) Endpoint {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if reply != nil {
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if len(reply) >= 5 && string(reply[:5]) == "HTTP/" {
					buf := make([]byte, 256)
					if n, err := conn.Read(buf); err == nil && n > 0 {
						_, _ = conn.Write(reply)
					}
				} else {
					var greeting [3]byte
					if _, err := io.ReadFull(conn, greeting[:]); err == nil && greeting == [3]byte{5, 1, 0} {
						_, _ = conn.Write(reply)
					}
				}
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return Endpoint{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}
}

func TestSOCKS5Greeting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		state ProviderState
	}{
		{"no auth", []byte{5, 0}, ProviderStateReady},
		{"requires password", []byte{5, 2}, ProviderStateDegraded},
		{"no matching method", []byte{5, 255}, ProviderStateDegraded},
		{"incorrect version", []byte{4, 0}, ProviderStateDegraded},
		{"truncated response", []byte{5}, ProviderStateDegraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := SOCKS5Provider{Endpoint: localProxy(t, tc.reply), UDP: true}
			d, err := p.Resolve(t.Context())
			ready := tc.state == ProviderStateReady
			if d.State != tc.state || d.Available != ready || (err == nil) != ready ||
				d.Capabilities.TCP != ready || d.Capabilities.UDP != ready ||
				d.Capabilities.IPv4 != ready || d.VerifiedAt.IsZero() == ready {
				t.Fatalf("descriptor = %+v, err = %v", d, err)
			}
		})
	}
}

func TestSOCKS5CancellationAndTimeout(t *testing.T) {
	for _, cancelParent := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancel_parent_%t", cancelParent), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server := net.Pipe()
			defer server.Close()
			timeout := 50 * time.Millisecond
			if cancelParent {
				timeout = 2 * time.Second
			}
			p := SOCKS5Provider{
				Endpoint: Endpoint{Host: "localhost", Port: 1234},
				Timeout:  timeout,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return client, nil
				},
			}
			greetingRead := make(chan struct{})
			go func() {
				var greeting [3]byte
				_, _ = io.ReadFull(server, greeting[:])
				if cancelParent {
					cancel()
				}
				close(greetingRead)
			}()
			d, err := p.Describe(ctx)
			_ = server.Close()
			<-greetingRead
			if d.Available || d.State != ProviderStateDegraded ||
				errors.Is(err, context.Canceled) != cancelParent {
				t.Fatalf("descriptor = %+v, err = %v", d, err)
			}
		})
	}
}

func TestHTTPProxyEndpoints(t *testing.T) {
	ep := localProxy(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	ctx := t.Context()
	disabled := HTTPProvider{RunCommand: proxySettings("HTTPEnable : 0\nHTTPSEnable : 0")}
	if d, err := disabled.Describe(ctx); d.State != ProviderStateDisabled || err != nil {
		t.Fatalf("disabled descriptor = %+v, err = %v", d, err)
	}
	for _, p := range []HTTPProvider{
		{Endpoint: ep, RunCommand: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("explicit endpoint must take precedence over scutil")
			return nil, nil
		}},
		{RunCommand: proxySettings(fmt.Sprintf("HTTPEnable : 1\nHTTPProxy : %s\nHTTPPort : %d", ep.Host, ep.Port))},
		{RunCommand: proxySettings(fmt.Sprintf("HTTPSEnable : 1\nHTTPSProxy : %s\nHTTPSPort : %d", ep.Host, ep.Port))},
	} {
		d, err := p.Resolve(ctx)
		if err != nil || !d.Available || d.Kind != ProviderKindHTTP || d.Endpoint != ep ||
			!d.Capabilities.TCP || d.Capabilities.UDP || d.Source != "manual_http" {
			t.Fatalf("descriptor = %+v, err = %v", d, err)
		}
	}
	failed := HTTPProvider{Endpoint: ep, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connect refused")
	}}
	if d, err := failed.Resolve(ctx); d.State != ProviderStateUnavailable || err == nil {
		t.Fatalf("unreachable descriptor = %+v, err = %v", d, err)
	}
	nonHTTP := HTTPProvider{Endpoint: localProxy(t, nil)}
	if d, err := nonHTTP.Resolve(ctx); d.State != ProviderStateDegraded || d.Available || err == nil {
		t.Fatalf("bare TCP listener should degrade HTTP readiness: %+v, err = %v", d, err)
	}
}

func TestSystemProxySettingsScopesAndConflicts(t *testing.T) {
	run := proxySettings(`HTTPEnable : 1
HTTPProxy : 127.0.0.1
HTTPPort : 32101
HTTPPort : 32102
HTTPSProxy : ::1
HTTPSEnable : 1
HTTPSPort : 32103
__SCOPED__ : <dictionary> {
en0 : <dictionary> {
HTTPSPort : 32104
}
}`)
	got, err := readSystemProxies(t.Context(), run)
	want := []Endpoint{{Host: "::1", Port: 32103}}
	if err == nil || !reflect.DeepEqual(got.http, want) {
		t.Fatalf("endpoints = %+v, err = %v", got, err)
	}
}

func proxySettings(body string) CommandRunner {
	return func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd != "/usr/sbin/scutil" || !reflect.DeepEqual(args, []string{"--proxy"}) {
			return nil, fmt.Errorf("unexpected command %s %v", cmd, args)
		}
		return []byte("<dictionary> {\n" + body + "\n}"), nil
	}
}

func TestVeeeAdapter(t *testing.T) {
	socks, http := localProxy(t, []byte{5, 0}), localProxy(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	settings := proxySettings(fmt.Sprintf(`SOCKSEnable : 1
SOCKSProxy : %s
SOCKSPort : %d
HTTPEnable : 1
HTTPProxy : %s
HTTPPort : %d`, socks.Host, socks.Port, http.Host, http.Port))
	for _, tc := range []struct {
		name, pids, command string
		wantCount           int
	}{
		{"owned listeners", "p98\np98\n", "/Applications/Veee Plus.app/Contents/MacOS/Veee+", 2},
		{"foreign listener", "p98\n", "/usr/local/bin/unrelated", 0},
		{"ambiguous listeners", "p98\np99\n", "Veee", 0},
		{"absent listener", "", "Veee", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := VeeeAdapter{RunCommand: func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
				switch cmd {
				case "/usr/sbin/lsof":
					if len(args) != 5 || (args[3] != "-iTCP@"+socks.address() && args[3] != "-iTCP@"+http.address()) {
						t.Errorf("unexpected lsof args %v", args)
					}
					return []byte(tc.pids), nil
				case "/bin/ps":
					if !reflect.DeepEqual(args, []string{"-p", "98", "-o", "comm="}) {
						t.Errorf("unexpected ps args %v", args)
					}
					return []byte(tc.command), nil
				default:
					return settings(ctx, cmd, args...)
				}
			}}
			ds, err := p.DescribeAll(t.Context())
			if err != nil || len(ds) != tc.wantCount {
				t.Fatalf("descriptors = %+v, err = %v", ds, err)
			}
			for i, kind := range []ProviderKind{ProviderKindSOCKS5, ProviderKindHTTP} {
				if i >= len(ds) {
					break
				}
				if d := ds[i]; !d.Available || d.Kind != kind || d.Name != "Veee" || d.Source != "veee" {
					t.Fatalf("descriptor = %+v", d)
				}
			}
		})
	}
}

const routeHeader = "Destination        Gateway            Flags        Netif Expire\n"

func routeRunner(v4, v6 string) CommandRunner {
	return func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd == "/usr/sbin/netstat" && len(args) == 3 && args[0] == "-rn" && args[1] == "-f" {
			switch args[2] {
			case "inet":
				return []byte(routeHeader + v4), nil
			case "inet6":
				return []byte(routeHeader + v6), nil
			}
		}
		return nil, fmt.Errorf("unexpected command %s %v", cmd, args)
	}
}

func interfaces(ifaces ...NetworkInterface) InterfaceLister {
	return func(context.Context) ([]NetworkInterface, error) { return ifaces, nil }
}

func tun(name string, addrs ...string) NetworkInterface {
	return NetworkInterface{Name: name, Flags: net.FlagUp | net.FlagPointToPoint, Addresses: addrs}
}

func TestTUNExcludedInterfaces(t *testing.T) {
	p := TUNProvider{
		OwnInterfaces: []string{"utun11"},
		ListInterfaces: interfaces(
			tun("utun0", "10.0.0.1/32"), tun("utun1", "fe80::1%utun1/64"),
			tun("utun8", "198.18.0.1/30"), tun("utun11", "10.0.0.2/32"),
			tun("utun20", "100.126.0.2/32"), tun("utun21", "fd7a:115c:a1e0::1/128"),
			tun("utun22", "fe80::1%utun22/64"), tun("vmenet0"), tun("bridge100"), tun("vmnet2"),
		),
		RunCommand: routeRunner(`default 192.168.1.1 UG en0
default link#1 U utun0
0/1 link#8 U utun8
128/1 link#8 U utun8
10.44/16 link#11 U utun11
default link#20 U utun20
100.100.100.100 link#22 UH utun22
default link#2 U bridge100`, `default fe80::1%utun1 UGcIg utun1
fe80::%utun1/64 fe80::1%utun1 UcI utun1
default link#21 U utun21`),
		VerifyEgress: func(context.Context, TUNInfo) (ProtocolCapabilities, error) {
			t.Fatal("excluded interfaces must never reach the verifier")
			return ProtocolCapabilities{}, nil
		},
	}
	d, err := p.Describe(t.Context())
	want := []string{"bridge100", "utun0", "utun1", "utun11", "utun20", "utun21", "utun22", "utun8", "vmenet0", "vmnet2"}
	if err != nil || d.Available || d.State != ProviderStateUnavailable ||
		d.TUN.VerificationStatus != VerificationStatusNoExternalVPNTUN ||
		!reflect.DeepEqual(d.TUN.ExcludedInterfaces, want) {
		t.Fatalf("descriptor = %+v, tun = %+v, err = %v", d, d.TUN, err)
	}
}

func TestTUNRoutedButUnverified(t *testing.T) {
	p := TUNProvider{
		ListInterfaces: interfaces(tun("utun19", "10.2.0.3/32")),
		RunCommand: routeRunner(`default 192.168.1.1 UG en0
0/1 link#19 U utun19
128/1 link#19 U utun19
10.2.0.3 link#19 UH utun19
10.44/16 link#19 UB utun19
10.45/16 link#19 UR utun19`, ""),
	}
	d, err := p.Resolve(t.Context())
	if err == nil || d.Available || d.State != ProviderStateUnavailable ||
		d.TUN.VerificationStatus != VerificationStatusUnverifiedExternalTUN ||
		!d.TUN.DefaultRoute || !reflect.DeepEqual(d.TUN.MatchedRoutes, []string{"0/1", "128/1"}) ||
		!d.VerifiedAt.IsZero() {
		t.Fatalf("descriptor = %+v, tun = %+v, err = %v", d, d.TUN, err)
	}
}

func TestTUNVerificationAndRecursion(t *testing.T) {
	caps := ProtocolCapabilities{TCP: true, IPv6: true}
	for _, tc := range []struct {
		name, routes string
		wantRisk     bool
		verifyErr    error
	}{
		{"peer bypasses VPN", "2001:db8:1::1 fe80::abcd%en0 UGH en0", false, nil},
		{"peer uses candidate", "", true, nil},
		{"peer uses FlowWatch", "2001:db8:1::1 link#15 UH utun15", true, nil},
		{"egress check fails", "2001:db8:1::1 fe80::abcd%en0 UGH en0", false, errors.New("unexpected egress")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			p := TUNProvider{
				OwnInterfaces:  []string{"utun15"},
				ListInterfaces: interfaces(tun("utun42", "fe80::1%utun42/64"), tun("utun15")),
				RunCommand: routeRunner("", `2001:db8:1::/48 fe80::2%utun42 UG utun42
fe80::%utun42/64 fe80::1%utun42 UcI utun42
`+tc.routes),
				PeerAddresses: []netip.Addr{netip.MustParseAddr("2001:db8:1::1")},
				VerifyEgress: func(_ context.Context, info TUNInfo) (ProtocolCapabilities, error) {
					called = true
					if info.Interface != "utun42" || info.DefaultRoute || len(info.MatchedRoutes) != 1 {
						t.Errorf("unexpected verification candidate %+v", info)
					}
					return caps, tc.verifyErr
				},
			}
			d, err := p.Describe(t.Context())
			ready := !tc.wantRisk && tc.verifyErr == nil
			if err != nil || d.Available != ready || d.TUN.IsLoopRisk != tc.wantRisk ||
				called == tc.wantRisk || d.VerifiedAt.IsZero() == ready ||
				(d.TUN.VerificationStatus == VerificationStatusVerifiedEgress) != ready {
				t.Fatalf("descriptor = %+v, tun = %+v, err = %v", d, d.TUN, err)
			}
			if ready && (d.Capabilities != caps || d.Endpoint.Interface != "utun42" || d.State != ProviderStateReady) {
				t.Fatalf("verified descriptor = %+v", d)
			}
		})
	}
}

func TestDiscoverAllPartialResultAndPrimary(t *testing.T) {
	socks, http := localProxy(t, []byte{5, 0}), localProxy(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	run := proxySettings(fmt.Sprintf("HTTPEnable : 1\nHTTPProxy : %s\nHTTPPort : %d", http.Host, http.Port))
	ds, err := DiscoverAll(t.Context(), DiscoveryOptions{
		SOCKS5:     []SOCKS5Provider{{Endpoint: socks}},
		RunCommand: run,
		TUN: TUNProvider{
			ListInterfaces: interfaces(tun("utun25")),
			RunCommand: func(context.Context, string, ...string) ([]byte, error) {
				return nil, errors.New("netstat failed")
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "netstat failed") || len(ds) != 3 {
		t.Fatalf("descriptors = %+v, err = %v", ds, err)
	}
	if !ds[0].ActiveConnection || ds[0].Kind != ProviderKindSOCKS5 ||
		!ds[1].Available || ds[1].ActiveConnection || ds[1].Endpoint != http ||
		ds[2].ActiveConnection || ds[2].TUN.VerificationStatus != VerificationStatusUnverifiedExternalTUN {
		t.Fatalf("descriptors = %+v, tun = %+v", ds, ds[2].TUN)
	}
}

func TestDiscoverAllPrefersVeeeAndReportsHTTPOnce(t *testing.T) {
	socks, http := localProxy(t, []byte{5, 0}), localProxy(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	manual := localProxy(t, []byte{5, 0})
	settings := proxySettings(fmt.Sprintf(`SOCKSEnable : 1
SOCKSProxy : %s
SOCKSPort : %d
HTTPEnable : 1
HTTPProxy : %s
HTTPPort : %d
HTTPSEnable : 1
HTTPSProxy : %s
HTTPSPort : %d`, socks.Host, socks.Port, http.Host, http.Port, http.Host, http.Port))
	settingsReads := 0
	run := func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
		switch cmd {
		case "/usr/sbin/lsof":
			return []byte("p98\n"), nil
		case "/bin/ps":
			return []byte("Veee"), nil
		case "/usr/sbin/scutil":
			settingsReads++
			return settings(ctx, cmd, args...)
		default:
			return routeRunner("", "")(ctx, cmd, args...)
		}
	}
	ds, err := DiscoverAll(t.Context(), DiscoveryOptions{
		SOCKS5:     []SOCKS5Provider{{Endpoint: manual}},
		RunCommand: run,
		TUN:        TUNProvider{ListInterfaces: interfaces()},
	})
	if err != nil || settingsReads != 1 || len(ds) != 4 {
		t.Fatalf("descriptors = %+v, settings reads = %d, err = %v", ds, settingsReads, err)
	}
	if ds[0].Endpoint != socks || ds[0].Source != "veee" ||
		ds[1].Endpoint != manual || ds[2].Kind != ProviderKindHTTP || ds[2].Source != "veee" {
		t.Fatalf("descriptors = %+v", ds)
	}
	for i, d := range ds {
		if d.ActiveConnection != (i == 0) {
			t.Fatalf("unexpected primary marker on descriptor %+v", d)
		}
	}
}

func TestTUNRankingPrefersVerifiedSplitRoute(t *testing.T) {
	opts := DiscoveryOptions{
		RunCommand: proxySettings("SOCKSEnable : 0"),
		TUN: TUNProvider{
			ListInterfaces: interfaces(tun("utun23"), tun("utun56")),
			RunCommand: routeRunner(`default link#23 U utun23
10.55/16 link#56 U utun56`, ""),
			VerifyEgress: func(_ context.Context, info TUNInfo) (ProtocolCapabilities, error) {
				if info.Interface == "utun56" {
					return ProtocolCapabilities{TCP: true, IPv4: true}, nil
				}
				return ProtocolCapabilities{}, nil
			},
		},
	}
	ds, err := DiscoverAll(t.Context(), opts)
	if err != nil || len(ds) != 2 || ds[0].Endpoint.Interface != "utun56" || !ds[0].ActiveConnection ||
		ds[1].Endpoint.Interface != "utun23" || ds[1].Available || ds[1].ActiveConnection {
		t.Fatalf("descriptors = %+v, err = %v", ds, err)
	}
}
