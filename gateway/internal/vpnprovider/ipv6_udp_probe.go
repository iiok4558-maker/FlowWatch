package vpnprovider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// EncodeSOCKS5UDPDatagramV6 wraps payload in an RFC 1928 ATYP=0x04 IPv6 UDP header.
func EncodeSOCKS5UDPDatagramV6(target netip.AddrPort, payload []byte) ([]byte, error) {
	if !target.IsValid() || !target.Addr().Is6() || target.Addr().Is4In6() || target.Port() == 0 {
		return nil, fmt.Errorf("invalid IPv6 UDP target %q", target)
	}
	ip6 := target.Addr().As16()
	pkt := make([]byte, 0, 22+len(payload))
	pkt = append(pkt, 0, 0, 0, 4) // RSV(2), FRAG(1), ATYP=IPv6(4)
	pkt = append(pkt, ip6[:]...)
	pkt = binary.BigEndian.AppendUint16(pkt, target.Port())
	pkt = append(pkt, payload...)
	return pkt, nil
}

// DecodeSOCKS5UDPDatagramV6 decodes an RFC 1928 ATYP=0x04 IPv6 UDP reply frame.
func DecodeSOCKS5UDPDatagramV6(pkt []byte) (netip.AddrPort, []byte, error) {
	if len(pkt) < 22 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 4 {
		return netip.AddrPort{}, nil, errors.New("unexpected SOCKS5 IPv6 UDP reply header")
	}
	var raw [16]byte
	copy(raw[:], pkt[4:20])
	addr := netip.AddrFrom16(raw)
	port := binary.BigEndian.Uint16(pkt[20:22])
	return netip.AddrPortFrom(addr, port), pkt[22:], nil
}

// IPv6UDPProbeResult holds actual round-trip verification data (handshake alone never passes).
type IPv6UDPProbeResult struct {
	Verified     bool   `json:"verified"`
	State        string `json:"state"`
	RelayAddr    string `json:"relay_addr,omitempty"`
	RTTMs        int64  `json:"rtt_ms,omitempty"`
	ReplyBytes   int    `json:"reply_bytes,omitempty"`
	Detail       string `json:"detail"`
}

// ProbeSOCKS5UDPIPv6 verifies real IPv6 UDP data forwarding through a SOCKS5
// proxy using UDP ASSOCIATE (ATYP=0x04) plus an actual round-trip payload validator.
func ProbeSOCKS5UDPIPv6(ctx context.Context, proxyAddr string, target netip.AddrPort, payload []byte, validateReply func([]byte) error) IPv6UDPProbeResult {
	res := IPv6UDPProbeResult{State: CapabilityStateProbeFailed}
	if len(payload) == 0 {
		res.Detail = "empty probe payload"
		return res
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	tcp, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		res.Detail = "TCP control dial failed: " + err.Error()
		return res
	}
	defer tcp.Close()
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stop()

	if err := socksGreeting(tcp); err != nil {
		res.Detail = err.Error()
		return res
	}
	req := make([]byte, 22)
	req[0], req[1], req[2], req[3] = 5, 3, 0, 4 // UDP ASSOCIATE, ATYP=IPv6
	if _, err := tcp.Write(req); err != nil {
		res.Detail = "UDP ASSOCIATE write failed"
		return res
	}
	var hdr [4]byte
	if _, err := io.ReadFull(tcp, hdr[:]); err != nil {
		res.Detail = "UDP ASSOCIATE reply incomplete"
		return res
	}
	if hdr[0] != 5 || hdr[1] != 0 || hdr[2] != 0 {
		res.State = CapabilityStateUnsupported
		res.Detail = fmt.Sprintf("UDP ASSOCIATE rejected (rep=%d)", hdr[1])
		return res
	}
	var relayIP netip.Addr
	var relayPort uint16
	switch hdr[3] {
	case 4:
		var rest [18]byte
		if _, err := io.ReadFull(tcp, rest[:]); err != nil {
			res.Detail = "IPv6 relay address incomplete"
			return res
		}
		var b16 [16]byte
		copy(b16[:], rest[:16])
		relayIP = netip.AddrFrom16(b16)
		relayPort = binary.BigEndian.Uint16(rest[16:18])
	case 1:
		var rest [6]byte
		if _, err := io.ReadFull(tcp, rest[:]); err != nil {
			res.Detail = "IPv4 relay address incomplete"
			return res
		}
		res.State = CapabilityStateUnsupported
		res.Detail = "SOCKS5 UDP ASSOCIATE returned IPv4-only relay address"
		return res
	default:
		res.State = CapabilityStateUnsupported
		res.Detail = fmt.Sprintf("unsupported relay atyp=%d", hdr[3])
		return res
	}
	if relayPort == 0 {
		res.State = CapabilityStateUnsupported
		res.Detail = "UDP ASSOCIATE returned port 0"
		return res
	}
	relayAP := netip.AddrPortFrom(relayIP, relayPort)
	res.RelayAddr = relayAP.String()

	udpConn, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(relayAP))
	if err != nil {
		res.Detail = "dial UDP6 relay failed: " + err.Error()
		return res
	}
	defer udpConn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = udpConn.SetDeadline(dl)
	} else {
		_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	}

	pkt, err := EncodeSOCKS5UDPDatagramV6(target, payload)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	t0 := time.Now()
	if _, err := udpConn.Write(pkt); err != nil {
		res.Detail = "UDP6 send failed: " + err.Error()
		return res
	}
	var buf [2048]byte
	n, err := udpConn.Read(buf[:])
	if err != nil {
		res.Detail = "UDP6 round-trip read failed: " + err.Error()
		return res
	}
	src, body, err := DecodeSOCKS5UDPDatagramV6(buf[:n])
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	if src != target {
		res.Detail = fmt.Sprintf("UDP6 reply source mismatch: got %s want %s", src, target)
		return res
	}
	if validateReply != nil {
		if err := validateReply(body); err != nil {
			res.Detail = "UDP6 payload validation failed: " + err.Error()
			return res
		}
	}
	res.Verified = true
	res.State = CapabilityStateVerified
	res.RTTMs = time.Since(t0).Milliseconds()
	res.ReplyBytes = len(body)
	res.Detail = "IPv6 UDP relay round-trip verified"
	return res
}

// DualStackOutboundSpec describes a vendor-neutral Mihomo outbound capable of
// dual-stack IPv4/IPv6 egress without extra resident software.
type DualStackOutboundSpec struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // wireguard | vless | hysteria2 | socks5
	Server    string `json:"server"`
	Port      int    `json:"port"`
	IPVersion string `json:"ip_version"` // dual | ipv6 | ipv6-prefer
	UDP       bool   `json:"udp"`
}

// ValidateDualStackOutboundSpec validates vendor-neutral outbound metadata
// without storing or accepting plaintext secrets in the descriptor.
func ValidateDualStackOutboundSpec(s DualStackOutboundSpec) error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("outbound name is required")
	}
	switch strings.ToLower(strings.TrimSpace(s.Type)) {
	case "wireguard", "vless", "hysteria2", "socks5":
	default:
		return fmt.Errorf("unsupported dual-stack outbound type %q", s.Type)
	}
	if strings.TrimSpace(s.Server) == "" || s.Port < 1 || s.Port > 65535 {
		return errors.New("valid server and port (1..65535) are required")
	}
	switch strings.ToLower(strings.TrimSpace(s.IPVersion)) {
	case "dual", "ipv6", "ipv6-prefer":
	default:
		return fmt.Errorf("ip_version must be dual, ipv6, or ipv6-prefer (got %q)", s.IPVersion)
	}
	return nil
}
