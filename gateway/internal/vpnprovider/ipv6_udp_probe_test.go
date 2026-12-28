package vpnprovider

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSOCKS5UDPDatagramV6RoundTripAndProbe(t *testing.T) {
	target := netip.MustParseAddrPort("[::1]:5353")
	pkt, err := EncodeSOCKS5UDPDatagramV6(target, []byte("ping6"))
	if err != nil {
		t.Fatal(err)
	}
	gotSrc, gotBody, err := DecodeSOCKS5UDPDatagramV6(pkt)
	if err != nil || gotSrc != target || string(gotBody) != "ping6" {
		t.Fatalf("codec mismatch: src=%s body=%q err=%v", gotSrc, gotBody, err)
	}

	// Start isolated IPv6 UDP echo server.
	echo, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer echo.Close()
	echoTarget := netip.MustParseAddrPort(echo.LocalAddr().String())
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := echo.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = echo.WriteToUDP(append([]byte("OK:"), buf[:n]...), addr)
		}
	}()

	// Start isolated IPv6 SOCKS5 UDP ASSOCIATE relay.
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("TCP6 loopback unavailable: %v", err)
	}
	defer ln.Close()
	relay, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relayAP := netip.MustParseAddrPort(relay.LocalAddr().String())

	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		_, _ = io.ReadFull(c, greet[:])
		_, _ = c.Write([]byte{5, 0})
		var req [22]byte
		_, _ = io.ReadFull(c, req[:])
		rep := make([]byte, 22)
		rep[0], rep[1], rep[2], rep[3] = 5, 0, 0, 4
		ip6 := relayAP.Addr().As16()
		copy(rep[4:20], ip6[:])
		binary.BigEndian.PutUint16(rep[20:22], relayAP.Port())
		_, _ = c.Write(rep)

		buf := make([]byte, 2048)
		n, clientAddr, rErr := relay.ReadFromUDP(buf)
		if rErr != nil {
			return
		}
		dst, payload, dErr := DecodeSOCKS5UDPDatagramV6(buf[:n])
		if dErr != nil {
			return
		}
		out, dErr := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(dst))
		if dErr != nil {
			return
		}
		defer out.Close()
		_, _ = out.Write(payload)
		rn, _ := out.Read(buf)
		replyPkt, _ := EncodeSOCKS5UDPDatagramV6(dst, buf[:rn])
		_, _ = relay.WriteToUDP(replyPkt, clientAddr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := ProbeSOCKS5UDPIPv6(ctx, ln.Addr().String(), echoTarget, []byte("fw-r32-v6"), func(b []byte) error {
		if !bytes.Equal(b, []byte("OK:fw-r32-v6")) {
			return errors.New("echo mismatch")
		}
		return nil
	})
	if !res.Verified || res.State != CapabilityStateVerified {
		t.Fatalf("expected verified IPv6 UDP probe, got %+v", res)
	}
}

func TestValidateDualStackOutboundSpec(t *testing.T) {
	if err := ValidateDualStackOutboundSpec(DualStackOutboundSpec{
		Name: "wg-dual", Type: "wireguard", Server: "2001:db8::1", Port: 51820, IPVersion: "dual", UDP: true,
	}); err != nil {
		t.Fatalf("expected valid spec, got %v", err)
	}
	if err := ValidateDualStackOutboundSpec(DualStackOutboundSpec{
		Name: "bad", Type: "http", Server: "198.51.100.1", Port: 8080, IPVersion: "dual",
	}); err == nil {
		t.Fatal("HTTP must be rejected as dual-stack UDP outbound")
	}
	if err := ValidateDualStackOutboundSpec(DualStackOutboundSpec{
		Name: "bad-ver", Type: "vless", Server: "198.51.100.1", Port: 443, IPVersion: "ipv4",
	}); err == nil {
		t.Fatal("ipv4-only must be rejected for dual-stack outbound")
	}
}
