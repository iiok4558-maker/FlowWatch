package l2takeover

import (
	"encoding/binary"
	"fmt"
	"net"
)

const (
	etherTypeARP  uint16 = 0x0806
	etherTypeIPv6 uint16 = 0x86dd

	arpFrameLen  = 42
	ndpNAFrameLen = 86

	// NDP NA Flags: Router (0x80) | Solicited (0x40) | Override (0x20)
	NDPFlagRouter    byte = 0x80
	NDPFlagSolicited byte = 0x40
	NDPFlagOverride  byte = 0x20
)

func isUnicastMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	allZero := true
	allFF := true
	for _, b := range mac {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF && mac[0]&0x01 == 0
}

// BuildARPUnicastReply constructs an exact 42-byte Ethernet+ARP Reply frame
// targeting only targetMAC/targetIP without broadcast or shell commands.
func BuildARPUnicastReply(
	srcEthMAC net.HardwareAddr,
	dstEthMAC net.HardwareAddr,
	senderMAC net.HardwareAddr,
	senderRouterIP net.IP,
	targetMAC net.HardwareAddr,
	targetIP net.IP,
) ([]byte, error) {
	if !isUnicastMAC(srcEthMAC) || !isUnicastMAC(dstEthMAC) || !isUnicastMAC(senderMAC) || !isUnicastMAC(targetMAC) {
		return nil, fmt.Errorf("all ARP Ethernet/sender/target MACs must be strict 6-byte unicast")
	}
	if string(dstEthMAC) != string(targetMAC) {
		return nil, fmt.Errorf("ARP Ethernet dst MAC %s must match ARP target MAC %s", dstEthMAC, targetMAC)
	}
	router4 := senderRouterIP.To4()
	target4 := targetIP.To4()
	if router4 == nil || target4 == nil {
		return nil, fmt.Errorf("sender router IP and target IP must be valid IPv4")
	}
	if router4.IsUnspecified() || router4.IsMulticast() || target4.IsUnspecified() || target4.IsMulticast() {
		return nil, fmt.Errorf("ARP IPs must be unicast LAN addresses")
	}

	frame := make([]byte, arpFrameLen)
	copy(frame[0:6], dstEthMAC)
	copy(frame[6:12], srcEthMAC)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)

	// ARP Header & Payload (28 bytes)
	binary.BigEndian.PutUint16(frame[14:16], 1)          // HTYPE = Ethernet
	binary.BigEndian.PutUint16(frame[16:18], 0x0800)     // PTYPE = IPv4
	frame[18] = 6                                        // HLEN
	frame[19] = 4                                        // PLEN
	binary.BigEndian.PutUint16(frame[20:22], 2)          // OPER = Reply
	copy(frame[22:28], senderMAC)                        // SHA
	copy(frame[28:32], router4)                          // SPA (real router IP)
	copy(frame[32:38], targetMAC)                        // THA (target client MAC)
	copy(frame[38:42], target4)                          // TPA (target client IP)
	return frame, nil
}

// BuildNDPNeighborAdvertisement constructs an 86-byte Ethernet+IPv6+ICMPv6 NA
// frame with Hop Limit = 255, RFC 4861 checksum, and Target Link-Layer Option.
func BuildNDPNeighborAdvertisement(
	srcEthMAC net.HardwareAddr,
	dstEthMAC net.HardwareAddr,
	routerLL net.IP,
	targetClientIPv6 net.IP,
	targetLinkMAC net.HardwareAddr,
	rsoFlags byte,
) ([]byte, error) {
	if !isUnicastMAC(srcEthMAC) || !isUnicastMAC(dstEthMAC) || !isUnicastMAC(targetLinkMAC) {
		return nil, fmt.Errorf("NDP Ethernet and TLLA MACs must be strict 6-byte unicast")
	}
	src6 := routerLL.To16()
	dst6 := targetClientIPv6.To16()
	if src6 == nil || src6.To4() != nil || dst6 == nil || dst6.To4() != nil {
		return nil, fmt.Errorf("routerLL and targetClientIPv6 must be IPv6 addresses")
	}
	if !src6.IsLinkLocalUnicast() {
		return nil, fmt.Errorf("router IPv6 source %s must be link-local unicast", src6)
	}
	if dst6.IsMulticast() || dst6.IsUnspecified() {
		return nil, fmt.Errorf("NDP takeover target IPv6 %s must be unicast", dst6)
	}

	frame := make([]byte, ndpNAFrameLen)
	copy(frame[0:6], dstEthMAC)
	copy(frame[6:12], srcEthMAC)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	// IPv6 Header (40 bytes at [14:54])
	frame[14] = 0x60                                   // Version 6
	binary.BigEndian.PutUint16(frame[18:20], 32)       // Payload Length: 24 NA + 8 TLLA option
	frame[20] = 58                                     // Next Header = ICMPv6
	frame[21] = 255                                    // Hop Limit = 255 (RFC 4861 mandatory)
	copy(frame[22:38], src6)
	copy(frame[38:54], dst6)

	// ICMPv6 Neighbor Advertisement ([54:86])
	icmp := frame[54:86]
	icmp[0] = 136                                      // Type = Neighbor Advertisement
	icmp[1] = 0                                        // Code = 0
	icmp[4] = rsoFlags & 0xe0                          // R/S/O flags in MSB 3 bits
	copy(icmp[8:24], src6)                             // Target Address = router Link-Local
	icmp[24] = 2                                       // Option Type = Target Link-Layer Address
	icmp[25] = 1                                       // Length = 1 (in units of 8 octets)
	copy(icmp[26:32], targetLinkMAC)                   // Link-Layer Address

	csum := icmpv6Checksum(src6, dst6, icmp)
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return frame, nil
}

func icmpv6Checksum(src, dst net.IP, icmp []byte) uint16 {
	var sum uint32
	addBytes := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	addBytes(src.To16())
	addBytes(dst.To16())
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(icmp)))
	pseudo[7] = 58
	addBytes(pseudo[:])
	addBytes(icmp)
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ValidateOutboundFrame enforces PacketValidator invariants immediately before
// writing to BPF: no broadcast/multicast dstMAC, exact srcMAC, strict target
// scope, ARP sender IP == routerIP, IPv6 HopLimit == 255.
func ValidateOutboundFrame(
	frame []byte,
	expectedSrcMAC net.HardwareAddr,
	allowedDstMAC net.HardwareAddr,
	expectedRouterIP net.IP,
	expectedRouterLL net.IP,
) error {
	if len(frame) < 14 {
		return fmt.Errorf("frame too short (%d bytes)", len(frame))
	}
	dst := net.HardwareAddr(frame[0:6])
	src := net.HardwareAddr(frame[6:12])
	if !isUnicastMAC(dst) || !isUnicastMAC(src) {
		return fmt.Errorf("outbound frame MACs must be unicast (src=%s dst=%s)", src, dst)
	}
	if string(src) != string(expectedSrcMAC) {
		return fmt.Errorf("outbound frame src MAC %s != expected gateway MAC %s", src, expectedSrcMAC)
	}
	if string(dst) != string(allowedDstMAC) {
		return fmt.Errorf("outbound frame dst MAC %s outside authorized target %s", dst, allowedDstMAC)
	}

	ethType := binary.BigEndian.Uint16(frame[12:14])
	switch ethType {
	case etherTypeARP:
		if len(frame) != arpFrameLen {
			return fmt.Errorf("invalid ARP frame length %d", len(frame))
		}
		if binary.BigEndian.Uint16(frame[20:22]) != 2 {
			return fmt.Errorf("ARP frame opcode must be Reply (2)")
		}
		if r4 := expectedRouterIP.To4(); r4 != nil && string(frame[28:32]) != string(r4) {
			return fmt.Errorf("ARP SPA %s != expected router IP %s", net.IP(frame[28:32]), r4)
		}
		if string(frame[32:38]) != string(allowedDstMAC) {
			return fmt.Errorf("ARP THA %s != allowed dst MAC %s", net.HardwareAddr(frame[32:38]), allowedDstMAC)
		}
		return nil
	case etherTypeIPv6:
		if len(frame) != ndpNAFrameLen {
			return fmt.Errorf("invalid NDP NA frame length %d", len(frame))
		}
		if frame[20] != 58 || frame[21] != 255 || frame[54] != 136 {
			return fmt.Errorf("invalid NDP NA headers (nh=%d hl=%d type=%d)", frame[20], frame[21], frame[54])
		}
		if expectedRouterLL != nil {
			if ll := expectedRouterLL.To16(); ll != nil && string(frame[22:38]) != string(ll) {
				return fmt.Errorf("NDP source IPv6 does not match expected router LL")
			}
		}
		return nil
	default:
		return fmt.Errorf("forbidden ethertype 0x%04x in L2 takeover worker", ethType)
	}
}
