package macosnetwork

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
)

// IPv6RARouter represents a router observed in `ndp -r` output.
type IPv6RARouter struct {
	Gateway    string `json:"gateway"`
	Interface  string `json:"interface"`
	Flags      string `json:"flags"`
	Preference string `json:"preference"`
	Expire     string `json:"expire"`
	IsExternal bool   `json:"is_external"`
}

// IPv6LANInterface summarizes a dynamically discovered physical interface's
// IPv4/IPv6 state without hardcoding interface names like en0 or en1.
type IPv6LANInterface struct {
	Name          string   `json:"name"`
	IPv4          string   `json:"ipv4,omitempty"`
	IPv6Prefixes  []string `json:"ipv6_prefixes,omitempty"`
	IPv6LinkLocal string   `json:"ipv6_link_local,omitempty"`
	Active        bool     `json:"active"`
}

// IPv6HostCapabilities reports read-only macOS host readiness for dual-stack
// IPv6 gateway operation. Calling InspectIPv6HostCapabilities never mutates
// network state, routes, PF rules, or daemons.
type IPv6HostCapabilities struct {
	IPv6ForwardingEnabled bool               `json:"ipv6_forwarding_enabled"`
	IPv6RedirectDisabled  bool               `json:"ipv6_redirect_disabled"`
	AcceptRTAdv           bool               `json:"accept_rtadv"`
	RTAdvDAvailable       bool               `json:"rtadvd_available"`
	PFCTLAvailable        bool               `json:"pfctl_available"`
	PhysicalLANs          []IPv6LANInterface `json:"physical_lans"`
	DualLANConflict       bool               `json:"dual_lan_conflict"`
	ExternalRARouters     []IPv6RARouter     `json:"external_ra_routers,omitempty"`
	HasExternalRA         bool               `json:"has_external_ra"`
	DefaultIPv6Routes     []string           `json:"default_ipv6_routes,omitempty"`
	MultipleDefaultRoutes bool               `json:"multiple_default_routes"`
	ReadyForRATakeover    bool               `json:"ready_for_ra_takeover"`
	Blockers              []string           `json:"blockers,omitempty"`
}

// ParseNDPRouters parses `ndp -r` output into structured router entries.
func ParseNDPRouters(output string) []IPv6RARouter {
	var routers []IPv6RARouter
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		gw := fields[0]
		r := IPv6RARouter{Gateway: gw}
		for _, f := range fields[1:] {
			f = strings.TrimSuffix(f, ",")
			switch {
			case strings.HasPrefix(f, "if="):
				r.Interface = strings.TrimPrefix(f, "if=")
			case strings.HasPrefix(f, "flags="):
				r.Flags = strings.TrimPrefix(f, "flags=")
			case strings.HasPrefix(f, "pref="):
				r.Preference = strings.TrimPrefix(f, "pref=")
			case strings.HasPrefix(f, "expire="):
				r.Expire = strings.TrimPrefix(f, "expire=")
			}
		}
		// Treat non-utun/non-loopback routers with link-local gateways as external LAN RA sources.
		isTunnel := strings.HasPrefix(r.Interface, "utun") || strings.HasPrefix(r.Interface, "lo")
		r.IsExternal = !isTunnel && r.Interface != "" && r.Expire != "Never"
		routers = append(routers, r)
	}
	return routers
}

// ParseDefaultIPv6Routes extracts default route lines from `netstat -rn -f inet6`.
func ParseDefaultIPv6Routes(output string) []string {
	var routes []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "default" {
			routes = append(routes, fields[1]+"%"+fields[3])
		}
	}
	return routes
}

// EvaluateIPv6Capabilities determines RA takeover readiness from discovered
// facts. It never assumes a specific interface name or router vendor.
func EvaluateIPv6Capabilities(caps IPv6HostCapabilities) IPv6HostCapabilities {
	caps.Blockers = nil
	caps.DualLANConflict = hasSharedIPv6PrefixAcrossLANs(caps.PhysicalLANs)
	caps.HasExternalRA = false
	for _, r := range caps.ExternalRARouters {
		if r.IsExternal {
			caps.HasExternalRA = true
			break
		}
	}
	caps.MultipleDefaultRoutes = len(caps.DefaultIPv6Routes) > 1

	if !caps.RTAdvDAvailable {
		caps.Blockers = append(caps.Blockers, "rtadvd_unavailable")
	}
	if !caps.PFCTLAvailable {
		caps.Blockers = append(caps.Blockers, "pfctl_unavailable")
	}
	if !caps.IPv6ForwardingEnabled {
		caps.Blockers = append(caps.Blockers, "ipv6_forwarding_disabled")
	}
	if caps.DualLANConflict {
		caps.Blockers = append(caps.Blockers, "dual_lan_ipv6_prefix_conflict")
	}
	if caps.HasExternalRA {
		caps.Blockers = append(caps.Blockers, "external_lan_ra_active")
	}
	if len(caps.PhysicalLANs) == 0 {
		caps.Blockers = append(caps.Blockers, "no_active_physical_lan")
	}
	caps.ReadyForRATakeover = len(caps.Blockers) == 0
	return caps
}

func hasSharedIPv6PrefixAcrossLANs(lans []IPv6LANInterface) bool {
	seen := map[string]string{}
	for _, lan := range lans {
		if !lan.Active {
			continue
		}
		for _, raw := range lan.IPv6Prefixes {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || !p.Addr().Is6() || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			key := p.Masked().String()
			if owner, ok := seen[key]; ok && owner != lan.Name {
				return true
			}
			seen[key] = lan.Name
		}
	}
	return false
}

// InspectIPv6HostCapabilities performs strictly read-only host discovery.
func InspectIPv6HostCapabilities(ctx context.Context) IPv6HostCapabilities {
	caps := IPv6HostCapabilities{
		RTAdvDAvailable: fileExistsExecutable("/usr/sbin/rtadvd"),
		PFCTLAvailable:  fileExistsExecutable("/sbin/pfctl"),
	}
	if out, err := runCommand(ctx, "/usr/sbin/sysctl", "-n", "net.inet6.ip6.forwarding"); err == nil {
		caps.IPv6ForwardingEnabled = strings.TrimSpace(out) == "1"
	}
	if out, err := runCommand(ctx, "/usr/sbin/sysctl", "-n", "net.inet6.ip6.redirect"); err == nil {
		caps.IPv6RedirectDisabled = strings.TrimSpace(out) == "0"
	}
	if out, err := runCommand(ctx, "/usr/sbin/sysctl", "-n", "net.inet6.ip6.accept_rtadv"); err == nil {
		caps.AcceptRTAdv = strings.TrimSpace(out) == "1"
	}
	if out, err := runCommand(ctx, "/usr/sbin/ndp", "-r"); err == nil {
		caps.ExternalRARouters = ParseNDPRouters(out)
	}
	if out, err := runCommand(ctx, "/usr/sbin/netstat", "-rn", "-f", "inet6"); err == nil {
		caps.DefaultIPv6Routes = ParseDefaultIPv6Routes(out)
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if strings.HasPrefix(iface.Name, "utun") || strings.HasPrefix(iface.Name, "lo") ||
				strings.HasPrefix(iface.Name, "awdl") || strings.HasPrefix(iface.Name, "llw") ||
				strings.HasPrefix(iface.Name, "nan") || strings.HasPrefix(iface.Name, "anpi") ||
				strings.HasPrefix(iface.Name, "gif") || strings.HasPrefix(iface.Name, "stf") ||
				strings.HasPrefix(iface.Name, "bridge") || strings.HasPrefix(iface.Name, "ap") {
				continue
			}
			active := iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0
			lan := IPv6LANInterface{
				Name:   iface.Name,
				Active: active,
			}
			addrs, aErr := iface.Addrs()
			if aErr != nil {
				continue
			}
			for _, rawAddr := range addrs {
				ipNet, ok := rawAddr.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					if lan.IPv4 == "" {
						lan.IPv4 = ip4.String()
					}
					continue
				}
				addr, ok := netip.AddrFromSlice(ipNet.IP.To16())
				if !ok || !addr.Is6() || addr.Is4In6() {
					continue
				}
				if addr.IsLinkLocalUnicast() {
					if lan.IPv6LinkLocal == "" {
						lan.IPv6LinkLocal = addr.String()
					}
					continue
				}
				if addr.IsGlobalUnicast() {
					ones, _ := ipNet.Mask.Size()
					if ones <= 0 || ones > 128 {
						ones = 64
					}
					lan.IPv6Prefixes = append(lan.IPv6Prefixes, netip.PrefixFrom(addr, ones).Masked().String())
				}
			}
			if lan.IPv4 != "" || len(lan.IPv6Prefixes) > 0 {
				caps.PhysicalLANs = append(caps.PhysicalLANs, lan)
			}
		}
	}
	return EvaluateIPv6Capabilities(caps)
}

func fileExistsExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}
