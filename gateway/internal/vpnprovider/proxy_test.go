package vpnprovider

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSOCKSIPv6TargetCapability(t *testing.T) {
	for _, code := range []byte{0, 8} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var msg [22]byte
			if _, err := io.ReadFull(server, msg[:3]); err != nil {
				return
			}
			server.Write([]byte{5, 0})
			if _, err := io.ReadFull(server, msg[:]); err != nil || msg[0] != 5 || msg[1] != 1 || msg[3] != 4 || net.IP(msg[4:20]).To4() != nil {
				return
			}
			server.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		}()
		p := SOCKS5Provider{Endpoint: Endpoint{Host: "127.0.0.1", Port: 15235}, Timeout: time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
		d, err := p.Describe(context.Background())
		if err != nil || !d.Available || d.Capabilities.IPv6 || !strings.Contains(d.Detail, map[byte]string{0: "tls_handshake", 8: "socks_connect"}[code]) {
			t.Fatal(code, d, err)
		}
		wantState := map[byte]string{0: CapabilityStateProbeFailed, 8: CapabilityStateUnsupported}[code]
		if d.Capabilities.IPv6State != wantState {
			t.Fatalf("code=%d IPv6State=%q want %q", code, d.Capabilities.IPv6State, wantState)
		}
	}
}

func makeTraceTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "one.one.one.one"},
		DNSNames:     []string{"one.one.one.one"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}}
}

func runTraceSOCKSServer(t *testing.T, traceBody string) (Endpoint, func(), *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "one.one.one.one"},
		DNSNames:              []string{"one.one.one.one"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(cert)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var greet [3]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{5, 0})
		var req [22]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		sconn := tls.Server(conn, tlsCfg)
		if err := sconn.Handshake(); err != nil {
			return
		}
		defer sconn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(sconn))
		_, _ = io.WriteString(sconn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"+traceBody)
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	return Endpoint{Host: ap.Addr().String(), Port: int(ap.Port())}, func() { _ = ln.Close() }, pool
}

func TestVerifyIPv6EgressRejectsIPv4TranslatedAndLocalISP(t *testing.T) {
	// Direct unit check on parseCloudflareTrace & sameIPv6Prefix64.
	tr := parseCloudflareTrace("ip=203.0.113.17\nloc=US\ncolo=LAX\n")
	if tr["ip"] != "203.0.113.17" || tr["loc"] != "US" {
		t.Fatalf("unexpected trace parse: %#v", tr)
	}
	if !sameIPv6Prefix64("2001:db8:31:20:42:10ff:fe20:3011", "2001:db8:31:20:1111::2") {
		t.Fatal("expected same /64 prefix match")
	}
	if sameIPv6Prefix64("2606:4700:100::5", "2001:db8:31:20:42:10ff:fe20:3011") {
		t.Fatal("unexpected /64 prefix match")
	}
	// Full verifyIPv6Egress tests using local mock SOCKS5 + TLS with RootCAs temporarily overridden via custom check helper.
	for _, tc := range []struct {
		name      string
		trace     string
		directV6  string
		wantOK    bool
		wantState string
		wantLeak  bool
	}{
		{
			name:      "ipv4_translated_rejected",
			trace:     "ip=203.0.113.17\nloc=US\n",
			directV6:  "2001:db8:31:20::1",
			wantOK:    false,
			wantState: CapabilityStateUnsupported,
		},
		{
			name:      "local_isp_ipv6_leak_rejected",
			trace:     "ip=2001:db8:31:20:abcd::9\nloc=CN\n",
			directV6:  "2001:db8:31:20:42:10ff:fe20:3011",
			wantOK:    false,
			wantState: CapabilityStateUnsupported,
			wantLeak:  true,
		},
		{
			name:      "distinct_global_ipv6_verified",
			trace:     "ip=2606:4700:100::5\nloc=US\n",
			directV6:  "2001:db8:31:20:42:10ff:fe20:3011",
			wantOK:    true,
			wantState: CapabilityStateVerified,
		},
		{
			name:      "missing_ip_stays_probe_failed",
			trace:     "loc=US\n",
			directV6:  "2001:db8:31:20::1",
			wantOK:    false,
			wantState: CapabilityStateProbeFailed,
		},
		{
			name:      "ipv4_mapped_ipv6_rejected",
			trace:     "ip=::ffff:203.0.113.17\nloc=US\n",
			directV6:  "2001:db8:31:20::1",
			wantOK:    false,
			wantState: CapabilityStateUnsupported,
		},
		{
			name:      "invalid_direct_baseline_rejected",
			trace:     "ip=2606:4700:100::5\nloc=US\n",
			directV6:  "not-an-ip",
			wantOK:    false,
			wantState: CapabilityStateProbeFailed,
		},
		{
			name:      "cn_without_direct_baseline_stays_probe_failed",
			trace:     "ip=2001:db8:31:20::9\nloc=CN\n",
			directV6:  "",
			wantOK:    false,
			wantState: CapabilityStateProbeFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep, closeFn, pool := runTraceSOCKSServer(t, tc.trace)
			defer closeFn()
			conn, err := net.Dial("tcp", ep.address())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := socksGreeting(conn); err != nil {
				t.Fatal(err)
			}
			orig := ipv6ProbeRootCAs
			ipv6ProbeRootCAs = pool
			defer func() { ipv6ProbeRootCAs = orig }()
			got := verifyIPv6Egress(context.Background(), conn, probeConfig{
				directIPv6: tc.directV6,
				lookupIPv6ASN: func(context.Context, string) (string, string, error) {
					return "AS13335", "Cloudflare", nil
				},
			})
			if got.verified != tc.wantOK || got.state != tc.wantState || got.localISPLeak != tc.wantLeak {
				t.Fatalf("got %+v, want verified=%v state=%s leak=%v", got, tc.wantOK, tc.wantState, tc.wantLeak)
			}
		})
	}
	t.Run("asn_lookup_error_stays_probe_failed", func(t *testing.T) {
		ep, closeFn, pool := runTraceSOCKSServer(t, "ip=2606:4700:100::5\nloc=US\n")
		defer closeFn()
		conn, err := net.Dial("tcp", ep.address())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := socksGreeting(conn); err != nil {
			t.Fatal(err)
		}
		orig := ipv6ProbeRootCAs
		ipv6ProbeRootCAs = pool
		defer func() { ipv6ProbeRootCAs = orig }()
		got := verifyIPv6Egress(context.Background(), conn, probeConfig{
			directIPv6: "2001:db8:31:20::1",
			lookupIPv6ASN: func(context.Context, string) (string, string, error) {
				return "UNKNOWN", "", context.DeadlineExceeded
			},
		})
		if got.verified || got.state != CapabilityStateProbeFailed {
			t.Fatalf("expected probe_failed on ASN timeout, got %+v", got)
		}
	})
}

func TestProbeSOCKS5UDPRelay(t *testing.T) {
	// Subtest 1: Handshake succeeds (rep=0) but UDP relay sends no reply -> MUST NOT verify UDP.
	t.Run("handshake_only_fails", func(t *testing.T) {
		udpSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer udpSock.Close()
		relayPort := udpSock.LocalAddr().(*net.UDPAddr).Port

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var buf [10]byte
			_, _ = io.ReadFull(c, buf[:3])
			_, _ = c.Write([]byte{5, 0})
			_, _ = io.ReadFull(c, buf[:10])
			rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
			_, _ = c.Write(rep)
			time.Sleep(time.Second)
		}()

		ap := netip.MustParseAddrPort(ln.Addr().String())
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		res := probeSOCKS5UDP(ctx, Endpoint{Host: "127.0.0.1", Port: int(ap.Port())}, nil, probeConfig{
			udpDNSAddr:   "127.0.0.1:5353",
			udpSTUNAddr:  "127.0.0.1:3478",
			expectedIPv4: "203.0.113.17",
		})
		if res.verified || res.state != CapabilityStateProbeFailed {
			t.Fatalf("expected unverified probe_failed, got %+v", res)
		}
	})

	// Subtest 2: Truncated 12-byte DNS reply with ANCOUNT=1 MUST fail.
	t.Run("truncated_dns_rejected", func(t *testing.T) {
		var tx [2]byte
		tx = [2]byte{0x12, 0x34}
		trunc := make([]byte, 12)
		trunc[0], trunc[1] = tx[0], tx[1]
		binary.BigEndian.PutUint16(trunc[2:4], 0x8180)
		binary.BigEndian.PutUint16(trunc[6:8], 1)
		if err := validateDNSAReply(trunc, tx, []string{"one", "one", "one", "one"}); err == nil {
			t.Fatal("expected truncated 12-byte DNS reply to be rejected")
		}
		// Reject invalid ASN edge cases.
		for _, badASN := range []string{"AS0", "AS-1", "AS+1", "AS4294967296", "UNKNOWN", ""} {
			if validASNString(badASN) {
				t.Fatalf("expected invalid ASN %q rejected", badASN)
			}
		}
		if !validASNString("AS13335") {
			t.Fatal("expected AS13335 valid")
		}
		// Reject DNS reply whose Answer owner name does not match the question.
		wrongOwner := []byte{
			tx[0], tx[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
			3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 0, 0, 1, 0, 1,
			3, 'e', 'v', 'l', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 1, 1,
		}
		if err := validateDNSAReply(wrongOwner, tx, []string{"one", "one", "one", "one"}); err == nil {
			t.Fatal("expected mismatched DNS owner name to be rejected")
		}
	})

	// Subtest 3: Full DNS + STUN UDP relay replies -> verified=true with mapped IP.
	t.Run("dns_and_stun_verified", func(t *testing.T) {
		udpSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer udpSock.Close()
		relayPort := udpSock.LocalAddr().(*net.UDPAddr).Port
		go func() {
			var buf [1500]byte
			for {
				n, addr, err := udpSock.ReadFromUDP(buf[:])
				if err != nil {
					return
				}
				src, body, err := decodeSOCKS5UDPDatagram(buf[:n])
				if err != nil {
					continue
				}
				var reply []byte
				if src.Port() == 5353 {
					// Full wire-format DNS reply: header + question + compressed A record (1.1.1.1).
					qname := []byte{3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 0}
					reply = make([]byte, 12)
					reply[0], reply[1] = body[0], body[1]
					binary.BigEndian.PutUint16(reply[2:4], 0x8180)
					binary.BigEndian.PutUint16(reply[4:6], 1)
					binary.BigEndian.PutUint16(reply[6:8], 1)
					reply = append(reply, qname...)
					reply = append(reply, 0, 1, 0, 1)                                       // QTYPE=A, QCLASS=IN
					reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 1, 1) // A 1.1.1.1
				} else if src.Port() == 3478 {
					// STUN Binding Success with XOR-MAPPED-ADDRESS 203.0.113.17:43640.
					reply = make([]byte, 32)
					binary.BigEndian.PutUint16(reply[0:2], 0x0101)
					binary.BigEndian.PutUint16(reply[2:4], 12)
					binary.BigEndian.PutUint32(reply[4:8], stunMagicCookie)
					copy(reply[8:20], body[8:20])
					binary.BigEndian.PutUint16(reply[20:22], 0x0020)
					binary.BigEndian.PutUint16(reply[22:24], 8)
					reply[25] = 1
					binary.BigEndian.PutUint16(reply[26:28], 43640^uint16(stunMagicCookie>>16))
					var mc [4]byte
					binary.BigEndian.PutUint32(mc[:], stunMagicCookie)
					ip := netip.MustParseAddr("203.0.113.17").As4()
					for i := 0; i < 4; i++ {
						reply[28+i] = ip[i] ^ mc[i]
					}
				}
				pkt, _, _ := encodeSOCKS5UDPDatagram(src.String(), reply)
				_, _ = udpSock.WriteToUDP(pkt, addr)
			}
		}()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var buf [10]byte
			_, _ = io.ReadFull(c, buf[:3])
			_, _ = c.Write([]byte{5, 0})
			_, _ = io.ReadFull(c, buf[:10])
			rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
			_, _ = c.Write(rep)
			time.Sleep(time.Second)
		}()

		ap := netip.MustParseAddrPort(ln.Addr().String())
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := probeSOCKS5UDP(ctx, Endpoint{Host: "127.0.0.1", Port: int(ap.Port())}, nil, probeConfig{
			udpDNSAddr:   "127.0.0.1:5353",
			udpSTUNAddr:  "127.0.0.1:3478",
			expectedIPv4: "203.0.113.17",
		})
		if !res.verified || res.state != CapabilityStateVerified || res.mappedIP != "203.0.113.17" {
			t.Fatalf("expected verified UDP relay with 203.0.113.17, got %+v", res)
		}
		// Mismatched expected IPv4 MUST return unsupported (fail-closed).
		ln2, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln2.Close()
		go func() {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var buf [10]byte
			_, _ = io.ReadFull(c, buf[:3])
			_, _ = c.Write([]byte{5, 0})
			_, _ = io.ReadFull(c, buf[:10])
			_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)})
			time.Sleep(time.Second)
		}()
		ap2 := netip.MustParseAddrPort(ln2.Addr().String())
		res2 := probeSOCKS5UDP(ctx, Endpoint{Host: "127.0.0.1", Port: int(ap2.Port())}, nil, probeConfig{
			udpDNSAddr:   "127.0.0.1:5353",
			udpSTUNAddr:  "127.0.0.1:3478",
			expectedIPv4: "1.2.3.4",
		})
		if res2.verified || res2.state != CapabilityStateUnsupported {
			t.Fatalf("expected unsupported on STUN egress mismatch, got %+v", res2)
		}
	})
}
