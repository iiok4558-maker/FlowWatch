package macosnetwork

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

type HostInterface struct {
	Interface string   `json:"interface"`
	Label     string   `json:"label"`
	IPv4      string   `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	MAC       string   `json:"mac"`
}
type HostIdentity struct {
	Name                        string
	Interfaces                  []HostInterface
	ProtectedIPs, ProtectedMACs map[string]bool
}

// LocalIdentity includes tunnels and secondary addresses in the exclusion set,
// even when they do not correspond to a visible LAN port.
func LocalIdentity() (HostIdentity, error) {
	h := HostIdentity{ProtectedIPs: map[string]bool{}, ProtectedMACs: map[string]bool{}}
	ports, err := net.Interfaces()
	if err != nil {
		return h, err
	}
	for _, p := range ports {
		mac := strings.ToLower(p.HardwareAddr.String())
		if mac == "" || mac == "02:00:00:00:00:00" {
			if realMAC := ifconfigMAC(p.Name); realMAC != "" {
				mac = realMAC
			}
		}
		if mac == "02:00:00:00:00:00" {
			mac = ""
		}
		if mac != "" {
			h.ProtectedMACs[mac] = true
		}
		addrs, err := p.Addrs()
		if err != nil {
			return h, err
		}
		row := HostInterface{Interface: p.Name, Label: p.Name, MAC: mac, IPv6: []string{}}
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			h.ProtectedIPs[ip.String()] = true
			if ip.To4() == nil {
				row.IPv6 = append(row.IPv6, ip.String())
			} else if row.IPv4 == "" && ip.IsGlobalUnicast() {
				row.IPv4 = ip.String()
			}
		}
		if p.Flags&net.FlagUp != 0 && p.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 && (mac != "" || strings.HasPrefix(p.Name, "en")) && (row.IPv4 != "" || len(row.IPv6) > 0 && strings.HasPrefix(p.Name, "en")) {
			h.Interfaces = append(h.Interfaces, row)
		}
	}
	return h, nil
}

func DiscoverHostIdentity(ctx context.Context) (HostIdentity, error) {
	h, err := LocalIdentity()
	if err != nil {
		return h, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
	labels := hardwareLabels(string(out))
	for i, p := range h.Interfaces {
		if labels[p.Interface] != "" {
			h.Interfaces[i].Label = labels[p.Interface]
		}
	}
	for _, key := range []string{"ComputerName", "LocalHostName"} {
		if b, e := exec.CommandContext(ctx, "/usr/sbin/scutil", "--get", key).Output(); e == nil {
			h.Name = strings.TrimSpace(string(b))
			if h.Name != "" {
				break
			}
		}
	}
	if h.Name == "" {
		h.Name, _ = os.Hostname()
	}
	return h, nil
}

func ifconfigMAC(iface string) string {
	if strings.TrimSpace(iface) == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/ifconfig", iface).Output()
	if err != nil {
		return ""
	}
	return parseIfconfigMAC(string(out))
}

func parseIfconfigMAC(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "ether "); ok {
			mac := strings.ToLower(strings.TrimSpace(rest))
			if mac != "" && mac != "02:00:00:00:00:00" {
				if _, err := net.ParseMAC(mac); err == nil {
					return mac
				}
			}
		}
	}
	return ""
}

func hardwareLabels(out string) map[string]string {
	labels := map[string]string{}
	var label string
	for _, line := range strings.Split(out, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ": ")
		switch key {
		case "Hardware Port":
			label = value
		case "Device":
			labels[value] = label
			label = ""
		}
	}
	return labels
}
