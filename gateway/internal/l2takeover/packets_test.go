package l2takeover

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildAndValidateARPUnicastReply(t *testing.T) {
	m6MAC := net.HardwareAddr{0xc8, 0x80, 0x6d, 0x5f, 0x1b, 0xa1}
	clientMAC := net.HardwareAddr{0xb6, 0x3a, 0x6a, 0x13, 0x1c, 0x47}
	routerIP := net.ParseIP("172.27.41.1")
	clientIP := net.ParseIP("172.27.41.117")

	frame, err := BuildARPUnicastReply(m6MAC, clientMAC, m6MAC, routerIP, clientMAC, clientIP)
	if err != nil {
		t.Fatalf("BuildARPUnicastReply() error = %v", err)
	}
	if len(frame) != arpFrameLen {
		t.Fatalf("ARP frame len = %d, want %d", len(frame), arpFrameLen)
	}
	if err := ValidateOutboundFrame(frame, m6MAC, clientMAC, routerIP, nil); err != nil {
		t.Fatalf("ValidateOutboundFrame() error = %v", err)
	}

	// Reject broadcast or wrong target MAC.
	bcastMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if _, err := BuildARPUnicastReply(m6MAC, bcastMAC, m6MAC, routerIP, bcastMAC, clientIP); err == nil {
		t.Fatalf("broadcast ARP reply MUST be rejected")
	}
	wrongClient := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	if err := ValidateOutboundFrame(frame, m6MAC, wrongClient, routerIP, nil); err == nil {
		t.Fatalf("mismatched target MAC MUST fail ValidateOutboundFrame")
	}
}

func TestBuildAndValidateNDPNeighborAdvertisement(t *testing.T) {
	m6MAC := net.HardwareAddr{0xc8, 0x80, 0x6d, 0x5f, 0x1b, 0xa1}
	clientMAC := net.HardwareAddr{0xb6, 0x3a, 0x6a, 0x13, 0x1c, 0x47}
	routerLL := net.ParseIP("fe80::42:10ff:fe20:3001")
	clientLL := net.ParseIP("fe80::a:b:c:d")

	frame, err := BuildNDPNeighborAdvertisement(
		m6MAC, clientMAC, routerLL, clientLL, m6MAC,
		NDPFlagRouter|NDPFlagSolicited|NDPFlagOverride,
	)
	if err != nil {
		t.Fatalf("BuildNDPNeighborAdvertisement() error = %v", err)
	}
	if len(frame) != ndpNAFrameLen || frame[21] != 255 || frame[54] != 136 {
		t.Fatalf("invalid NDP frame headers: len=%d hl=%d type=%d", len(frame), frame[21], frame[54])
	}
	// Verify ICMPv6 checksum recomputes to 0 when including embedded checksum field.
	if sum := icmpv6Checksum(routerLL, clientLL, frame[54:86]); sum != 0 {
		t.Fatalf("ICMPv6 checksum residual = 0x%04x, want 0x0000", sum)
	}
	if err := ValidateOutboundFrame(frame, m6MAC, clientMAC, nil, routerLL); err != nil {
		t.Fatalf("ValidateOutboundFrame(NDP) error = %v", err)
	}

	// Corrupt Hop Limit != 255 -> validator must fail.
	bad := append([]byte(nil), frame...)
	bad[21] = 64
	if err := ValidateOutboundFrame(bad, m6MAC, clientMAC, nil, routerLL); err == nil {
		t.Fatalf("hop limit 64 MUST be rejected by ValidateOutboundFrame")
	}
	_ = binary.BigEndian
}
