package macosnetwork

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Neighbor is a currently cached IPv4-to-MAC mapping on a macOS interface.
// The ARP cache is observation evidence only; it is not an ownership or
// authentication guarantee.
type Neighbor struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Interface  string `json:"interface"`
	Hostname   string `json:"hostname,omitempty"`
	DeviceType string `json:"device_type,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	NameSource string `json:"name_source,omitempty"`
}

func DiscoverNeighbors(ctx context.Context, interfaceName string) ([]Neighbor, error) {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" {
		return nil, fmt.Errorf("interface is required")
	}
	output, err := runCommand(ctx, "/usr/sbin/arp", "-an", "-i", interfaceName)
	if err != nil {
		return nil, err
	}
	rows := parseNeighbors(output, interfaceName)
	if ctx.Err() == nil {
		lanNames.enrich(rows)
	}
	return rows, nil
}

func parseNeighbors(output, interfaceName string) []Neighbor {
	neighbors := []Neighbor{}
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[2] != "at" || fields[4] != "on" || fields[5] != interfaceName {
			continue
		}
		ipText := strings.Trim(fields[1], "()")
		ip := net.ParseIP(ipText).To4()
		mac, ok := normalizeNeighborMAC(fields[3])
		if ip == nil || !ip.IsGlobalUnicast() || ip[0] == 0 || ip[0] >= 240 || !ok || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		neighbors = append(neighbors, Neighbor{IP: ip.String(), MAC: mac, Interface: interfaceName})
	}
	return neighbors
}

func normalizeNeighborMAC(value string) (string, bool) {
	mac, err := net.ParseMAC(strings.TrimSpace(value))
	if err != nil {
		// macOS arp can omit a leading zero in any octet.
		parts := strings.Split(strings.TrimSpace(value), ":")
		if len(parts) != 6 {
			return "", false
		}
		mac = make(net.HardwareAddr, 6)
		for i, part := range parts {
			if len(part) < 1 || len(part) > 2 {
				return "", false
			}
			octet, err := strconv.ParseUint(part, 16, 8)
			if err != nil {
				return "", false
			}
			mac[i] = byte(octet)
		}
	}
	if len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return "", false
	}
	return mac.String(), true
}

// IPv6Neighbors reads the local NDP cache without sending probes.
func IPv6Neighbors(ctx context.Context, iface string) []Neighbor {
	out, _ := runCommand(ctx, "/usr/sbin/ndp", "-an")
	return parseNDP(out, iface)
}
func parseNDP(out, iface string) []Neighbor {
	var rows []Neighbor
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[2] != iface {
			continue
		}
		ip := net.ParseIP(strings.Split(f[0], "%")[0])
		mac, ok := normalizeNeighborMAC(f[1])
		if ip != nil && ip.To4() == nil && !ip.IsMulticast() && !ip.IsLoopback() && !ip.IsUnspecified() && ok {
			rows = append(rows, Neighbor{IP: ip.String(), MAC: mac, Interface: iface})
		}
	}
	return rows
}
